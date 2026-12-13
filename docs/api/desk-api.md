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
- `relay_heartbeat` (from a B, carrying its C's signed heartbeat + C chain) — verify the C
  chain, `manager == sender`, signature; store as the C's heartbeat.
- `send { client_ref, letter }` — mailbox relay. The desk checks the sender's chain and that
  `letter.envelope.from == this device` (no forwarding of others' letters), then
  `send_ack { client_ref, relay_id }` and delivers (`deliver`) to the recipient now or when
  it connects, until the envelope expires. `request.submit` letters are additionally
  stored in the inbox and copied to the owner's dashboard (D-05).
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
  the line network names; regenerate the VPS relay whitelist (exact names, D-08).
- `assignment_applied { id, revision }` — progress of rekeys.
- `pong`.

Desk → device additionally: `assignments` (changed road config), `directory` (roster
changes), `rollout`, `badge_renewed`, `notify`, `ping` every 25 s.

Relayed file bytes ride in the optional `body_b64` field of `send` / `deliver` / `reply` /
`deliver_reply` (≤ 50 MB). Device ↔ device bytes are sealed with `hive_crypto::seal`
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
| `meta.set` | `MetaSetParams` | X (agent or browser) for any device; A for any device |
| `invite.register` | `InviteRegisterParams` | A (the invite's issuer must equal the sender) |
| `web.invite` | `WebInviteParams` | A |
| `web.unban` | `WebUnbanParams` | A |
| `rollout.start` | `RolloutStartParams` | A (manifest must verify with the update key) |
| `relay.fallback` | `RelayFallbackParams` | A or X |
| `held.release` | `HeldReleaseParams` | X |

The desk has no key, so it never signs answers. Over the WebSocket it answers a `send`
whose letter is addressed to `"server"` with `desk_reply { client_ref, reply: DeskReply }`;
over HTTP (browsers) it returns the `DeskReply` JSON directly. A `DeskReply` only reports
what the desk did; nobody treats it as authority.

## 4. Road administration (on the VPS)

The desk runs next to the VPS's own `hive-agent` (role S), which supervises EasyTier.
The desk talks to EasyTier only through `hive_et::cli::EtCli` against the S node's RPC
portal (`127.0.0.1:<rpc>`, instance `main`): `credential_generate`, `credential_revoke`,
`credential_list`. Road behaviour (relay switch, whitelist) is changed by sending the S
device a new `NetworkAssignment` (field `relay_data`, `relay_network_whitelist`).

## 5. Fallback relay controller (plan §7.3, D-07)

Pure state machine, unit-tested without EasyTier:
- Input every 10 s: the set of online devices and, from heartbeats, which pairs can reach
  each other on the main network (`NetStatus.peers` with `path != Unreachable`).
- ON when any two online devices have been mutually unreachable for ≥ 60 s.
- OFF by probing: after 10 min ON, switch off; if within 60 s a pair becomes unreachable,
  switch on again and double the wait (max 4 h). Stable for the wait → stay off, reset.
- `relay.fallback` letters can force ON/OFF/AUTO.
- Applying = update the S device's main assignment `relay_data` (`ControlOnly` ⇄ `Normal`)
  and bump its revision; notify the owner ("兜底中继已启用/已关闭").

## 6. Notifications

Stored (last 500) and pushed to UIs; `warning`/`critical` also go to Telegram when
configured (`[telegram] bot_token_env`, `chat_id`). Telegram messages never contain
approve buttons or secrets.

## 7. Backups (D-13)

`hive-server backup --out <file>` and a daily task: SQLite `VACUUM INTO` into
`<data>/backups/hive-YYYYMMDD.db`, keep 14.
