# UI API `/ui/v1` — shared by the front desk (browsers) and the local agent (desktop app)

DTOs: `crates/hive-proto/src/ui.rs` (+ `device.rs`, `grant.rs`, `files.rs`, `exec.rs`).
The React app (`apps/ui`) talks to one of two back ends with the **same paths and shapes**:

| | Front desk (web entry) | Local agent (desktop app) |
| --- | --- | --- |
| Base URL | `https://<domain>/ui/v1` | `http://127.0.0.1:7480/ui/v1` |
| Auth | session cookie `hive_session` (HttpOnly, Secure, SameSite=Strict, 12 h) | `Authorization: Bearer <token>` from the agent's token file |
| Writes | the browser signs a letter itself (P-256 WebCrypto key) and posts it | plain JSON; the agent signs letters with the device key |
| Reach | everything relayed through the desk (files ≤ 50 MB) | direct over the road (any size), desk for the rest |

Errors: HTTP status + `{"code": ErrorCode, "message": "..."}` (`hive_proto::envelope::ErrorBody`).
401 = not logged in, 403 = forbidden/banned, 404 = unknown, 409 = conflict, 413 = too large,
422 = invalid, 429 = rate limited, 502/504 = device unreachable / timeout.

## 1. Login (desk only)

| Method | Path | Body → Response |
| --- | --- | --- |
| GET | `/auth/entry` | no login → `WebEntry` `{ "fixed_pin": bool }`: whether a first login must also send `fixed_pin` |
| POST | `/auth/enroll` | `WebEnrollBody` → `SessionInfo` + cookie |
| POST | `/auth/challenge` | `{"pubkey": "p256:…"}` → `WebChallenge` |
| POST | `/auth/login` | `WebLoginBody` → `SessionInfo` + cookie |
| POST | `/auth/logout` | → 204 |
| GET | `/auth/session` | → `SessionInfo` (401 if none) |

- First login (`enroll`): find the web invite whose `login_hash == sha256(login_token)`;
  wrong → failure for this IP and browser fingerprint; **3 failures → ban** IP and
  fingerprint. Right → store `Argon2id(pin)`, register the browser key as a pending
  browser device, push `EnrollPending.browsers` to the issuing A, mark the invite used
  (one-time), create a session. Until the A signs the browser badge, the session is
  read-only (`Viewer.can_sign = false`).
- Later logins: `challenge` (nonce valid 2 min, single use) → browser signs
  `ui::web_login_message(nonce)` → `login` with PIN. Wrong PIN or signature → failure for
  this key and IP; **5 failures → ban** the key and the IP. A registered, unbanned key is
  not blocked by an IP ban (plan §15.3).
- Bans are lifted only by an A (`web.unban` letter) or the root key.
- Responses never say which part was wrong.

## 2. Reading (desk and agent)

| Method | Path | Response |
| --- | --- | --- |
| GET | `/me` | `Viewer` |
| GET | `/summary` | `Summary` |
| GET | `/network` | `NetworkView`: how online devices reach each other (`path: null` = through the desk), the relay nodes and who is connected to them, and when the standby relay next tries to switch off |
| GET | `/devices` | `DeviceView[]` (each with `viewer_capabilities` for this viewer) |
| GET | `/devices/{id}` | `DeviceDetail` |
| GET | `/devices/{id}/metrics?range=24h\|30d` | `MetricsPoint[]` |
| GET | `/inbox` | `InboxItem[]` (requests to me; for X viewers also copies of everyone's) |
| GET | `/holds` | `HeldItem[]`: operations the desk held back for the owner (decision 1). X viewers only (others: 403); oldest first |
| GET | `/phones` | `PhoneList`: phones joining the road with the official EasyTier app (D-27); `available: false` while shared-password mode is active |
| GET | `/activity?device=&kind=&before=&limit=` | `ActivityPage` |
| GET | `/events` | Server-Sent Events, each `data:` is a `UiEvent` JSON |

`DeviceView.light`: a deliberately stopped road is disconnected/gray. A fresh beat with
missing or failed networks is yellow; a running network need not have peers to be green.
Local update confirmation is a separate rollout gate, not a peer path.

`viewer_capabilities` is computed with `hive_proto::policy::decide` for (viewer → device),
listing capabilities that are `Allow`, plus `NeedsGrant` ones the viewer holds a live grant
for. **The UI shows exactly those features and nothing else** (不显差异化).

## 3. Doing things

### Desk (browser): post a signed letter

| Method | Path | Body → Response |
| --- | --- | --- |
| POST | `/letters` | `LetterSubmit` → `Signed<Reply>` (device answered) or `DeskReply` (`to: "server"`) |
| POST | `/upload` | multipart: part `letter` (JSON `LetterSubmit`, action `files.put`, `body_sha256` set) + part `file` (≤ 50 MB) → `Signed<Reply>` |
| POST | `/download` | `LetterSubmit` (action `files.get`) → file bytes (`Content-Disposition: attachment`) |

The desk verifies the browser's badge chain and the letter signature (`open_letter` with
the recipient check skipped for relay), rate-limits, delivers over the target's
WebSocket, waits up to `wait_ms` (max 30 s) and returns the reply. Browser ↔ device files
pass the desk in plain bytes over TLS and are not stored (known limitation; device ↔
device relays are sealed end-to-end).

### Agent (desktop): plain JSON, the agent signs

| Method | Path | Body → Response |
| --- | --- | --- |
| POST | `/devices/{id}/meta` | `MetaSetParams` → `DeskReply` |
| POST | `/devices/{id}/ps` | `PsParams` → `ProcessInfo[]` |
| GET | `/devices/{id}/files?folder=public&c=&path=` | → `FileListing` |
| GET | `/devices/{id}/files/content?folder=&c=&path=` | → bytes |
| PUT | `/devices/{id}/files/content?folder=&c=&path=` | bytes → `PutResult` |
| DELETE | `/devices/{id}/files/content?folder=&c=&path=` | → 204 |
| POST | `/inbox/{id}/decide` | `{"approve": bool, "scopes": [...], "ttl_secs": n, "note": ""}` → `DeskReply` |
| POST | `/holds/{id}` | `{"release": bool}` → the desk's result; the agent signs `held.release` (this device must be X); 409 with the desk's message when refused |
| GET | `/grants` | → `GrantList` (this device's grants) |
| POST | `/grants` | `GrantsCreateParams` → `GrantView` |
| DELETE | `/grants/{id}` (`all` = 全部收回) | → 204 |
| POST | `/requests` | `{"to": id, "kind": RequestKind, "reason": ""}` → the submitted `AccessRequest` |

`folder` is `public`, `depot`, `client` (with `c=<c device id>`), `inbox`, `path`.

### Agent only: local status

| Method | Path | Body → Response |
| --- | --- | --- |
| GET | `/local` | `LocalStatus` |
| POST | `/local/enroll` | `LocalEnrollBody` → `LocalStatus` |
| POST | `/road/rekey` | `{ "admission"?: "credential" \| "shared" }` → desk result (`null` or `{ "held_id": n }`); 409 with the desk's message when refused (D-24; this device must be A or X) |
| POST | `/road/fallback` | `{ "mode": "auto" \| "force_on" \| "force_off" }` → desk result; 409 when refused (A or X). `auto` while the standby relay is on in automatic mode: try to do without it now. Browsers send the letter `relay.fallback` |
| POST | `/road/relays` | `RelayNodesParams` `{ "nodes": [{ "uri", "secure", "enabled", "note" }] }`: the whole new list of public relays → desk result; 409 when refused (A or X). Browsers send the letter `relay.nodes` |
| POST | `/phones` | `PhoneAddParams` `{ "name" }` → `PhoneConfig` (`Cache-Control: no-store`); 409 when refused (A or X, D-27). Response holds the phone's pass card — never logged or audited |
| POST | `/phones/{id}/renew` | → `PhoneConfig` (`Cache-Control: no-store`); issues a new pass card and voids the old one; 409 when refused (A or X) |
| DELETE | `/phones/{id}` | → desk result (`Cache-Control: no-store`); removes the phone at once; 409 when refused (A or X) |
| GET/PUT | `/local/settings` | `LocalSettings` (`road_open`: extra road ports, D-24/D-27; only this device can set them; a change restarts its road for a few seconds) |
| POST | `/local/update/apply` | → 202 |
| POST | `/local/road/stop`, `/local/road/start` | → 204 (owner's own machine only) |

`PUT /local/settings` replaces the full settings object. Read it first and preserve unrelated
fields. `road_open` is `{"tcp":[3389,8080],"udp":[3389],"own_tcp":["7444"],"own_udp":["49152-65535"]}`
(empty `own_tcp` / `own_udp` are omitted when serialized); empty lists (or an omitted
`road_open`) clear all extras. `own_tcp` and `own_udp` take port or port-range strings
(`"7444"`, `"49152-65535"`): the local agent sorts, deduplicates, and joins overlapping
ranges before returning them. They allow inbound traffic only from pass cards carrying the
`hive-own` group (D-27) and have no effect in shared-password mode. At most 16 entries
combined across `tcp`, `udp`, `own_tcp`, and `own_udp` (each range counts as one), ports
1–65535; the local API and EasyTier RPC ports (`rpc_port` through `rpc_port + 2`) are
reserved on TCP (422). The peer port stays open.

Only the local bearer-token API can change these lists. A change is audited as `road_ports`
and restarts only this device's main network; a deliberately stopped road stays stopped.
Private lines and the standby relay ignore the lists. Every heartbeat reports the setting in
`road.open_ports`. Any main-network device can reach the allowed services, including services
bound to `127.0.0.1` in no-TUN mode.

While a main-network enrollment waits for its badge, `LocalStatus.pending_since` is set. When
the desk answers that it was turned down or that the invite ran out before anyone approved it,
the agent stops waiting: `pending_since` becomes `null` and `enroll_failed` is
`{ "reason": "rejected" | "expired", "at": <unix> }` (kept across restarts, cleared by the next
code or a badge). An enrollment approved in time is still collected after the invite's expiry;
one whose device was revoked before it collected the badge is answered as rejected (if the
device is restored later, invite it again: the original code cannot be submitted twice).
Older agents omit `enroll_failed`.

`LocalStatus.update` only advertises a newer compatible release. Stable builds exclude
prereleases; changes to SemVer build metadata alone are not upgrades. Apply is single-flight.
