# Front desk (hive-server) — device-facing API

All types are in `crates/hive-proto`. JSON everywhere. The desk listens on plain HTTP on
`127.0.0.1:8080` behind Caddy (TLS + certificates, `deploy/caddy/Caddyfile`).

The desk is trusted for **road configuration and delivery only**. It never holds a
signing key; everything that grants identity or permission is signed elsewhere and
verified by the desk with `hive_crypto` (decisions D-01, plan §5).

## 1. Enrollment (new main-network device)

| Method | Path | Body → Response |
| --- | --- | --- |
| POST | `/api/v1/enroll` | `EnrollRequest` → `EnrollState` (normally `pending`) |
| GET | `/api/v1/enroll/{invite_id}?proof=<proof>` | → `EnrollState` (`issued` carries the chain + assignments) |

Rules:
- The invite must have been registered by an A (`invite.register` letter, params
  `InviteRegisterParams`), not be expired, not be used, and `device_id` must match.
- The desk cannot check the HMAC `proof` (it never sees the secret). It stores the request
  and pushes `ServerFrame::EnrollPending` to the issuing A's WebSocket (now, and again each
  time that A connects). The A answers `DeviceFrame::IssueBadge { invite_id, chain }` or
  `RejectEnrollment`.
- On `IssueBadge` the desk verifies the chain to the root (`hive_crypto::verify_chain`),
  checks leaf `device_id`/`pubkey`/`role` equal the request, allocates the main-network IP,
  asks the road for a credential (role A/S: admin `Secret`, others `Credential`), stores
  the device as `active`, and from then on `GET /api/v1/enroll/{id}` returns `issued`.
- GET requires `proof` equal to the stored request's proof (so only the device that made
  the request can fetch the result). Rate limit: 30 requests/min per IP.

## 2. Device WebSocket `GET /api/v1/device/ws`

Handshake (see `hive_proto::ws`):
1. desk → `challenge { nonce (32 random bytes b64url), server_time, server_version }`
2. device → `hello { chain, sig }`; `sig` = Ed25519 over `ws_auth_message(nonce, device_id)`
   by the leaf key. 10 s deadline.
3. desk verifies chain + signature + not revoked, then `welcome { device_id, server_time,
   assignments, directory, revocations, restores }`. Browser badges are refused here.

Then (device → desk):
- `heartbeat` — store latest + metrics history; update light; push UI events.
  The optional `hb.update_confirmed` defaults to false. Promotion requires the target
  version, local startup confirmation and a fresh, continuously ready road (including
  relayed C heartbeats). Failed beats or gaps restart the observation window.
  `hello` and `heartbeat.hb` optionally include `rollback_order` (failed rollout nonce,
  absent by default). A rollback detected on reconnect or reported by a signed line
  heartbeat pauses that target and blocks promotion until a new signed rollout.
- `relay_heartbeat` (from a B, carrying its C's signed heartbeat + C chain) — verify the C
  chain, `manager == sender`, signature; store as the C's heartbeat.
- `send { client_ref, letter }` — mailbox relay. The desk checks the sender's chain and that
  `letter.envelope.from == this device` (no forwarding of others' letters), then
  `send_ack { client_ref, relay_id }` and delivers (`deliver`) to the recipient now or when
  it connects, until the envelope expires. `request.submit` letters are additionally
  stored in the inbox and copied to the owner's dashboard (D-05). For a request,
  `send_ack` means queued, not delivered or approved. The sender records the request ID
  immediately; other operations still wait for an actual reply.
- `reply { relay_id, reply }` / `ack { relay_id }` — route the reply back to the sender
  (`deliver_reply { client_ref, reply }` or to a waiting browser request).
- `issue_badge`, `issue_web_badge`, `reject_enrollment`, `renew_badge` — issuers only (A).
- `publish_revocation { notice }` — validated with `RevocationSet::add_notice`; persisted;
  broadcast `revocations` to every connected device; the target's road credential is
  revoked; the roster marks it revoked. **Rate limit**: an A revoking more than 3 devices
  within an hour → the extra ones are *held* (not applied), the owner is notified, and an
  X `held.release` letter applies or drops them.
- `publish_restore { restore }` — root-signed only.
- `report_c_lines { lines }` — from a B: remember each C (chain verified, manager == B) and
  the line network names; they become the standby relay's whitelist (exact names, D-08).
- `assignment_applied { id, revision }` — ends card-renewal overlap; rekey progress uses heartbeats.
- `pong`.

Desk → device additionally: `assignments` (changed road config), `directory` (roster
changes), `rollout`, `badge_renewed`, `notify`, `ping` every 25 s.

`rollout` carries the signed `manifest` and `order`, plus optional zero-based `stage`,
resolved `targets` (default `[]`) and `issuer_chain`. Each delivery identifies its
actual recipient, including on reconnect. B does not apply an ambiguous legacy B/C
delivery to itself. For C, B queues a separate `update_offer` (`manifest`, `order_id`)
on `POST /peer/v1/line/sync` responses (absent by default) until C's signed heartbeat
confirms installation or rollback. C requests bytes only from B via mutually authenticated
`POST /peer/v1/line/update {chain, sha256}`. B selects the compact artifact from the
queued signed manifest; both sides check size and hash. No desk or external download by C.

Relayed file bytes ride in the optional `body_b64` field of `send` / `deliver` / `reply` /
`deliver_reply` (up to 50 MiB plaintext). The device frame budget includes the serialized
seal and a second base64 encoding; browser multipart uploads remain capped at 50 MiB raw.
Device ↔ device bytes are sealed with `hive_crypto::seal`
(the `files.put` letter's `body_sha256` is the hash of the plaintext).

Desktop app reads: a device may send `ui_query { query_ref, path }` (read-only `/ui/v1/...`
GET paths) and gets `ui_answer { query_ref, status, body }`, computed as if that device were
the viewer; `ui_subscribe { on }` turns on `ui_event` pushes. This lets the desktop app show
the dashboard without a separate login.

Unknown devices: a `hello` with a valid chain (root-anchored, not revoked) from a device the
roster does not know is accepted and registered (IP + assignment). This covers appointing an
A with the root key, and rebuilding the roster after losing the database (D-13).

## 3. Letters addressed to the desk (`to: "server"`)

Opened with `hive_crypto::open_letter(.., Me::Server, ..)`. Allowed senders per action:

| action | params | who |
| --- | --- | --- |
| `request.sync` | `{ "after": Nonce or null }` (optional cursor) | agent, own pending requests only |
| `exec.result` | `{ "exec_id": Nonce }` (original `exec.run` letter ID) | original submitting agent only |
| `meta.set` | `MetaSetParams` | X (agent or browser) for any device; A for any device |
| `invite.register` | `InviteRegisterParams` | A (the invite's issuer must equal the sender) |
| `web.invite` | `WebInviteParams` | A |
| `web.unban` | `WebUnbanParams` | A |
| `rollout.start` | `RolloutStartParams` | A (manifest must verify with the update key) |
| `relay.fallback` | `RelayFallbackParams` | A or X |
| `road.rekey` | `RoadRekeyParams` (`{ "admission": "credential" \| "shared" }`, optional) | A or X (rate-limited, §5a) |
| `phone.add` | `PhoneAddParams` `{ "name" }` → `PhoneConfig` | A or X (D-27) |
| `phone.renew` | `PhoneParams` `{ "phone" }` → `PhoneConfig`; the old card stops working at once | A or X |
| `phone.remove` | `PhoneParams` | A or X |
| `held.release` | `HeldReleaseParams` | X |

After reconnect, `request.sync` returns up to 16 `{ signed: Signed<AccessRequest>, chain: BadgeChain }`
records in ascending request ID order. Use a fresh signed letter for each page with the last
ID as `after`, until an empty array. The request's own expiry applies. The target verifies
the chain, revocations, policy, signature, sender, recipient and times before inserting
each ID once. An inbox record cannot execute a command or grant access. The original
submission envelope is never extended or dispatched after expiry.

For relayed device commands the original envelope only authorizes **starting** the job.
The desk keeps a separate reply route until its expiry plus the requested execution
timeout (default 600 s) and 60 s for cleanup and delivery. It still sends `deliver_reply`.
If that live wait ends without a reply, the caller uses fresh `exec.result` letters:
`result` is null while pending or the target's `Signed<Reply>` on completion. The caller
checks its signature, both device IDs and the original command ID. Unknown, unauthorized
or expired IDs return an error. The desk keeps the latest 64 signed completions in memory
for up to five minutes, not in backups. Restarting the desk clears this cache.

The desk has no key, so it never signs answers. Over the WebSocket it answers a `send`
whose letter is addressed to `"server"` with `desk_reply { client_ref, reply: DeskReply }`;
over HTTP (browsers) it returns the `DeskReply` JSON directly. A `DeskReply` only reports
what the desk did; nobody treats it as authority.

## 4. Road administration (on the VPS)

The desk runs next to the VPS's own `hive-agent` (role S), which supervises EasyTier.
The desk talks to EasyTier only through `hive_et::cli::EtCli` against the S node's RPC
portal (`127.0.0.1:<rpc>`, instance `main`): `credential_generate`, `credential_revoke`,
`credential_list`. Road behaviour is changed by sending the S device new assignments:
its main node is fixed (`relay_data = ControlOnly`, empty whitelist + `relay_all_peer_rpc`:
it introduces devices and passes control traffic of private lines, never data); while the
fallback is on it also gets a second assignment `id = "relay"`, `kind = relay` — the
standby relay, which the S agent runs as a separate `easytier-core` process.

## 5. Standby relay switch (plan §7.3, D-07 revised 2026-12-14)

The VPS runs two EasyTier nodes. The **main node** never carries data. The **standby relay**
(hostname `hive-relay`, no address, TCP `road.relay_port`, default 11020) carries data for
the main network and the whitelisted private lines, and runs only while the fallback is on.
Every member lists `tcp://<desk domain>:<relay_port>` among its bootstrap peers all the time
(EasyTier retries it once a second), so starting the relay is the whole switch: no device
restarts anything, connections pick it up within a second or two.

Pure state machine (`fallback.rs`, unit-tested without EasyTier), fed every 10 s:
- Online devices = main-network devices connected to the desk, heartbeat within 90 s, road
  running. Agents send a heartbeat as soon as what they reach changes (checked every 10 s).
- ON when two online devices have been mutually unreachable for ≥ 30 s, or a B cannot
  reach its C (heard from within 10 min) for ≥ 120 s.
- OFF: after the wait (10 min, doubled after each failed try, max 4 h), only when nothing is
  unreachable **and** the reports say every pair would stay connected without the standby
  relay (graph of devices + the public relays they hang on (`NetStatus.relays`) + direct
  links; only public relays and A/B/D devices pass traffic on). Anything unreachable within
  90 s of switching off → straight back on, wait doubles.
- `relay.fallback` letters can force ON/OFF/AUTO.
- Applying = add/remove the S device's `relay` assignment, bump its revision, notify the
  owner ("备用中继已启用：… / 已关闭").

## 5a. Admission and rekeying (D-24, design `docs/spec/d24-road-admission.md`)

- One switch for the main network, `RoadAdmission`: `credential` (default; secure mode, A and
  S hold the secret, other devices a pass card) or `shared` (plain mode, every main-network
  device holds the secret). Private lines always use a shared line secret. The VPS's nodes
  follow the main network's admission.
- **Direct rekey**: a new network name and secret (and, with `road.rekey { admission }`, a new
  admission) are decided in one transaction together with a new **generation**; the S device
  gets its new assignments first; with credential admission no pass card is issued until
  S reports running the new generation; then every other valid main-network device gets
  its new assignment (online now, offline ones in `Welcome`). Every `NetworkAssignment`
  carries its `generation`; agents report the generation they run in
  `NetStatus.generation`, and the desk counts progress from that.
- Triggers: `road.rekey`; revoking a device that holds the current secret (credential: A, S;
  shared: every main-network device); shared admission every `SHARED_REKEY_EVERY_SECS`
  (30 days) and when a main-network badge expires. Each trigger immediately supersedes
  any unfinished generation. While waiting for S, other devices keep their previous
  assignments; there is no timeout for issuing cards without S.
- `road.rekey` letters beyond `REKEY_PER_HOUR` across A and X wait for the owner
  (`held.release`); the successful reply has `result: { "held_id": number }` instead of
  `null`. Switching to shared admission returns a `conflict` error listing online agents
  reporting no main generation. The same check on release leaves the hold pending if blocked.
- For `REKEY_SETTLE_SECS` after a rekey the fallback controller neither switches on nor
  probes off.
- Each generation's management nodes start with a new, empty credential file: a pass card is
  not bound to the network name (lab X4), so this is what voids the old cards.
- `Summary.road` (`RoadOverview`) shows admission, generation and a rekey in progress;
  `DeviceView.road_join` how a device joins and whether it runs the current generation;
  `DeviceView.open_ports` the extra road ports it opened itself (from its heartbeat,
  `RoadStatus.open_ports`).

## 6. Notifications

Stored (last 500) and pushed to UIs; `warning`/`critical` also go to Telegram when
configured (`[telegram] bot_token_env`, `chat_id`). Telegram messages never contain
approve buttons or secrets.

## 7. Backups (D-13)

`hive-server backup --out <file>` and a daily task: SQLite `VACUUM INTO` into
`<data>/backups/hive-YYYYMMDD.db`, keep 14.
