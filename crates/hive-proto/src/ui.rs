//! UI API DTOs (`/ui/v1/...`).
//!
//! The same endpoints are served by:
//! - the front desk for **browsers** (session cookie; writes carry a letter signed in the
//!   browser with its non-extractable P-256 key), and
//! - the local agent for the **desktop app** (bearer token from the local token file;
//!   the agent signs letters itself).
//!
//! Endpoint list and semantics: `docs/api/ui-api.md`.

use serde::{Deserialize, Serialize};

use crate::audit::AuditEvent;
use crate::device::{DeviceView, MetricsPoint};
use crate::envelope::Letter;
use crate::files::FileEntry;
use crate::grant::{AccessRequest, GrantView};
use crate::heartbeat::RoadStatus;
use crate::ids::{DeviceId, Nonce, Role, UnixTime};
use crate::keys::PublicKey;
use crate::net::{FallbackState, OpenPorts, RoadOverview};
use crate::signed::Signed;
use crate::ws::Notification;

/// Who is looking (`GET /ui/v1/me`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Viewer {
    pub device_id: DeviceId,
    /// Back-end only; never displayed.
    pub role: Role,
    pub name: String,
    /// `agent` (desktop app via local agent) or `browser`.
    pub via: ViewerVia,
    /// False for a browser whose badge has not been signed yet (read-only until then).
    pub can_sign: bool,
    /// Pages/features this viewer gets (the UI renders exactly these).
    pub features: Vec<Feature>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewerVia {
    Agent,
    Browser,
}

/// UI sections. The compact (C) app gets `Connection`, `Files`, `Requests` only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    Dashboard,
    Map,
    Files,
    Inbox,
    Activity,
    Grants,
    Settings,
    Security,
    /// Compact app: connection page ("已连接到 …").
    Connection,
    /// Compact app: requests page (submit to the managing device).
    Requests,
}

/// Top status bar (`GET /ui/v1/summary`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub online: u32,
    pub total: u32,
    pub fallback: FallbackState,
    /// Admission, generation and a rekey in progress (D-24).
    #[serde(default)]
    pub road: RoadOverview,
    pub pending_inbox: u32,
    pub alerts: Vec<Notification>,
    pub server_time: UnixTime,
}

/// `GET /ui/v1/network`: how the devices reach each other, from their last heartbeats.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetworkView {
    pub fallback: FallbackState,
    /// When the standby relay next tries to switch itself off; `None` while it is off or
    /// fixed by hand.
    pub fallback_retry_at: Option<UnixTime>,
    pub nodes: Vec<RelayNode>,
    /// One entry per pair of online devices that have a way to each other (`a` < `b`).
    pub links: Vec<NetworkLink>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayNodeKind {
    /// A community node.
    Public,
    /// The VPS's main node: introduces devices to each other, never carries data.
    Introducer,
    /// The VPS's standby relay; not connected while it is off.
    Standby,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RelayNode {
    pub kind: RelayNodeKind,
    /// `host:port`.
    pub name: String,
    pub uri: String,
    /// On the owner's list and switched on; always true for the VPS's own nodes.
    pub enabled: bool,
    /// It accepts secure mode. Without it the node is of no use while devices join with pass
    /// cards: nobody connects to it then (`expected` is 0).
    pub secure: bool,
    /// The owner's remark.
    #[serde(default)]
    pub note: String,
    /// Online devices connected to it now, out of those that should be.
    pub connected: u32,
    pub expected: u32,
    pub seen: Vec<RelaySeen>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RelaySeen {
    pub device: DeviceId,
    pub up: bool,
    pub latency_ms: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetworkLink {
    pub a: DeviceId,
    pub b: DeviceId,
    /// `None`: through the front desk, because one of them never joins the road
    /// (`desk_only`) or the owner wants it so (`prefer_desk`).
    pub path: Option<crate::net::PathKind>,
    pub latency_ms: Option<u32>,
    pub loss_pct: Option<f32>,
}

/// `GET /ui/v1/phones`: phones that join the road with the official EasyTier app (D-27). They
/// run no agent, so they are not devices: no light, no files, no commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneList {
    /// False while the devices share one password: phones only join with a pass card.
    pub available: bool,
    pub phones: Vec<PhoneView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneView {
    /// Also its name on the road, e.g. `phone-1a2b`.
    pub id: DeviceId,
    pub name: String,
    /// Its address on the road, without prefix.
    pub ipv4: String,
    pub added_at: UnixTime,
    /// Until when its card works.
    pub expires_at: UnixTime,
    pub state: PhoneState,
    /// Connected to the road now, as the other devices see it.
    pub online: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhoneState {
    Ready,
    /// The lock was changed: it needs a new file (`phone.renew`).
    Reimport,
    /// Its card ran out: it needs a new file too.
    Expired,
}

/// `GET /ui/v1/devices/{id}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceDetail {
    pub device: DeviceView,
    /// Last 24 h at 30 s resolution, older at 5 min (plan §12.4).
    pub history: Vec<MetricsPoint>,
    pub recent_activity: Vec<AuditEvent>,
}

/// `GET /ui/v1/inbox`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InboxItem {
    pub id: Nonce,
    pub request: AccessRequest,
    pub signed: Signed<AccessRequest>,
    pub state: InboxState,
    pub from_name: String,
    pub to_name: String,
    /// True when this item is in the owner's inbox as a copy (D-05).
    pub cc_owner: bool,
    pub received_at: UnixTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxState {
    Pending,
    Approved,
    Denied,
    Expired,
}

/// `GET /ui/v1/activity?device=&kind=&before=&limit=`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActivityPage {
    pub events: Vec<AuditEvent>,
    pub next_before: Option<u64>,
}

/// `GET /ui/v1/devices/{id}/files?folder=…&path=…`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileListing {
    pub device: DeviceId,
    pub entries: Vec<FileEntry>,
    /// Sender quota on that folder, when applicable.
    pub quota: Option<crate::files::Quota>,
}

/// `GET /ui/v1/devices/{id}/grants`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GrantList {
    pub device: DeviceId,
    pub grants: Vec<GrantView>,
}

/// A browser-signed letter wrapped for the desk (`POST /ui/v1/letters`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LetterSubmit {
    pub letter: Letter,
    /// Wait up to this many ms for the reply (0 = don't wait).
    #[serde(default)]
    pub wait_ms: u64,
}

// ---------------------------------------------------------------- web login (plan §15)

/// Facts about the browser recorded as auxiliary information (not as the identity).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserInfo {
    pub user_agent: String,
    /// Client-computed fingerprint hash (auxiliary only).
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub screen: String,
    #[serde(default)]
    pub timezone: String,
}

/// `GET /ui/v1/auth/entry` (no login needed): what the first login asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebEntry {
    /// A new browser must also give the fixed PIN set on the server.
    pub fixed_pin: bool,
}

/// `POST /ui/v1/auth/enroll`: first login of a new browser with the 64-character key + PIN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebEnrollBody {
    /// Hex SHA-256 of `invite::web_login_token_input(key64)`.
    pub login_token: String,
    /// The PIN chosen for this browser (4–12 digits); stored only as an Argon2id hash.
    pub pin: String,
    /// The fixed PIN of this web entry, when one is set (see [`WebEntry`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_pin: Option<String>,
    /// Non-extractable P-256 key generated in the browser.
    pub pubkey: PublicKey,
    /// HMAC proof for the issuing A (see `invite::web_proof_message`). The desk cannot
    /// compute it because it never sees the 64-character key.
    pub proof: String,
    pub browser: BrowserInfo,
}

/// `POST /ui/v1/auth/challenge` → a nonce to sign for login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebChallenge {
    pub nonce: String,
    pub expires_at: UnixTime,
}

/// `POST /ui/v1/auth/login`: registered browser + PIN.
/// `sig` signs `"hive/web-login/v1" ‖ 0 ‖ nonce` with the browser key (ECDSA P-256, P1363).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebLoginBody {
    pub pubkey: PublicKey,
    pub nonce: String,
    pub sig: String,
    pub pin: String,
    pub browser: BrowserInfo,
}

/// Message a browser signs to log in.
pub fn web_login_message(nonce: &str) -> Vec<u8> {
    format!("hive/web-login/v1\0{nonce}").into_bytes()
}

/// Session state (`GET /ui/v1/auth/session`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub device_id: DeviceId,
    pub expires_at: UnixTime,
    /// The browser's badge chain once its A signed it (needed to sign letters).
    pub chain: Option<crate::badge::BadgeChain>,
}

// ---------------------------------------------------------------- held operations

/// What kind of operation the desk held back for the owner (decision 1: high-risk
/// operations beyond the hourly limits wait for the owner).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldKind {
    /// A revocation from A beyond `limits::A_REVOCATIONS_PER_HOUR`.
    Revocation,
    /// A `road.rekey` letter beyond `limits::REKEY_PER_HOUR`.
    Rekey,
}

/// One held operation, `GET /ui/v1/holds` (the owner, role X, only). Released or dropped
/// with the X-signed `held.release` letter (`HeldReleaseParams`). Never carries secrets,
/// network names or the signed documents themselves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldItem {
    /// The `held_id` for `held.release`.
    pub id: u64,
    pub kind: HeldKind,
    /// Who asked for it (the revocation's issuer / the letter's sender).
    pub requested_by: Option<DeviceId>,
    /// The device it is about (the device to revoke); `None` for a rekey.
    pub target: Option<DeviceId>,
    /// A revocation's reason, as its issuer wrote it.
    #[serde(default)]
    pub reason: Option<String>,
    /// A rekey that also switches the admission.
    #[serde(default)]
    pub admission: Option<crate::net::RoadAdmission>,
    /// When it was held; `None` for holds older than this field.
    #[serde(default)]
    pub held_at: Option<UnixTime>,
}

// ---------------------------------------------------------------- live events (SSE)

/// `GET /ui/v1/events` (Server-Sent Events, `data:` lines carry these as JSON).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum UiEvent {
    // Boxed: a device view is several times larger than the other events.
    Device { device: Box<DeviceView> },
    DeviceRemoved { device_id: DeviceId },
    Summary { summary: Summary },
    Notification { notification: Notification },
    Inbox { item: InboxItem },
    Activity { event: AuditEvent },
}

// ---------------------------------------------------------------- desktop-only (local agent)

/// `GET /ui/v1/local` — only the local agent serves this.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LocalStatus {
    pub enrolled: bool,
    pub device_id: Option<DeviceId>,
    pub server: Option<String>,
    pub desk_connected: bool,
    pub road: Option<RoadStatus>,
    /// For the compact app: the managing device's name ("已连接到 …").
    pub manager_name: Option<String>,
    pub agent_version: String,
    /// Waiting for a badge after enrolling.
    pub pending_since: Option<UnixTime>,
    pub update: Option<LocalUpdate>,
    /// The last enrollment ended without a badge: the desk said it was turned down or ran
    /// out before approval. Cleared by the next code. Absent from older agents.
    #[serde(default)]
    pub enroll_failed: Option<EnrollFailed>,
}

/// How a main-network enrollment ended without a badge (`EnrollState::Rejected` / `Expired`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollFailed {
    pub reason: EnrollFailReason,
    /// When the agent learned it.
    pub at: UnixTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollFailReason {
    /// The approving A turned it down.
    Rejected,
    /// The invite ran out before anyone approved it.
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalUpdate {
    pub version: String,
    pub notes: String,
    pub downloaded: bool,
}

/// `POST /ui/v1/local/enroll` — paste an invite code on first run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalEnrollBody {
    pub code: String,
}

/// `PUT /ui/v1/local/settings`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSettings {
    /// X devices: may agents use my public shelf without asking (D-03)?
    pub public_shelf_open: bool,
    /// Quiet hours for installing updates, local time, e.g. (3, 5).
    pub update_window: Option<(u8, u8)>,
    pub notify_file_arrived: bool,
    /// Extra ports opened on the road besides the agent port (D-24). Only this device can
    /// change them; changing them restarts the road on this device for a few seconds.
    #[serde(default)]
    pub road_open: OpenPorts,
}
