//! Signed letters (签名信件). Every command in Hive is one.
//!
//! A letter is the same whether it travels directly over the road (peer API, mutual TLS)
//! or through the front desk's mailbox when the road is down. The receiver checks, in
//! this order (see `hive_crypto::check_letter`):
//!
//! 1. the sender's badge chain verifies back to the root key and nothing in it is revoked;
//! 2. the envelope signature verifies with the leaf badge's key, and `from` matches it;
//! 3. `to` is this device (or `*` for the few broadcastable actions from A);
//! 4. `issued_at - skew <= now <= expires_at` and `expires_at - issued_at <= MAX_TTL`;
//! 5. the nonce `id` was not seen before from this sender (replay cache until expiry);
//! 6. the policy table allows the action, or the attached grant covers it.

use serde::{Deserialize, Serialize};

use crate::badge::BadgeChain;
use crate::grant::Grant;
use crate::ids::{DeviceId, Nonce, Recipient, Role, UnixTime};
use crate::signed::{Signed, SignedType};

/// Every action a letter can carry. Serialized as dotted strings, e.g. `"files.put"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Action {
    // --- looking ---
    #[serde(rename = "status.get")]
    StatusGet,
    #[serde(rename = "ps.list")]
    PsList,
    // --- files ---
    #[serde(rename = "files.list")]
    FilesList,
    #[serde(rename = "files.get")]
    FilesGet,
    #[serde(rename = "files.put")]
    FilesPut,
    #[serde(rename = "files.delete")]
    FilesDelete,
    // --- doing ---
    #[serde(rename = "exec.run")]
    ExecRun,
    #[serde(rename = "exec.cancel")]
    ExecCancel,
    #[serde(rename = "shell.open")]
    ShellOpen,
    // --- grants & approvals ---
    #[serde(rename = "grants.list")]
    GrantsList,
    #[serde(rename = "grants.create")]
    GrantsCreate,
    #[serde(rename = "grants.revoke")]
    GrantsRevoke,
    /// Deliver an access request or a C application to the target's inbox.
    #[serde(rename = "request.submit")]
    RequestSubmit,
    /// Deliver an approval/denial (from the owner) to the target, which then issues the grant.
    #[serde(rename = "request.decide")]
    RequestDecide,
    /// Deliver a grant to its grantee (informational; the grantee attaches it later).
    #[serde(rename = "grant.deliver")]
    GrantDeliver,
    // --- maintenance ---
    #[serde(rename = "update.apply")]
    UpdateApply,
    #[serde(rename = "net.disconnect")]
    NetDisconnect,
    #[serde(rename = "net.reconnect")]
    NetReconnect,
    // --- addressed to the front desk (`to: "server"`) ---
    #[serde(rename = "exec.result")]
    ExecResult,
    #[serde(rename = "request.sync")]
    RequestSync,
    #[serde(rename = "meta.set")]
    MetaSet,
    #[serde(rename = "invite.register")]
    InviteRegister,
    #[serde(rename = "rollout.start")]
    RolloutStart,
    #[serde(rename = "web.invite")]
    WebInvite,
    #[serde(rename = "web.unban")]
    WebUnban,
    #[serde(rename = "relay.fallback")]
    RelayFallback,
    /// Replace the list of public relays the devices may use (A or X).
    #[serde(rename = "relay.nodes")]
    RelayNodes,
    /// Rekey the road, optionally switching the admission (A or X, decision D-24).
    #[serde(rename = "road.rekey")]
    RoadRekey,
    /// The owner releases a high-risk operation the desk held back (rate limit, plan §5.6).
    #[serde(rename = "held.release")]
    HeldRelease,
    /// A phone with the official EasyTier app joins the road with its own pass card (A or X,
    /// decision D-27). `phone.renew` gives it a new card and voids the old one.
    #[serde(rename = "phone.add")]
    PhoneAdd,
    #[serde(rename = "phone.renew")]
    PhoneRenew,
    #[serde(rename = "phone.remove")]
    PhoneRemove,
}

impl Action {
    /// The capability the policy table is asked about. File actions are refined by
    /// `policy::files_capability` once the folder is known; this returns the coarse one.
    pub fn base_capability(self) -> Option<crate::policy::Capability> {
        use crate::policy::Capability as K;
        Some(match self {
            Action::StatusGet | Action::PsList => K::View,
            Action::FilesList | Action::FilesGet | Action::FilesPut | Action::FilesDelete => {
                return None; // depends on folder
            }
            Action::ExecRun | Action::ExecCancel => K::Exec,
            Action::ShellOpen => K::Shell,
            Action::GrantsList | Action::GrantsCreate | Action::GrantsRevoke => K::GrantsManage,
            Action::RequestSubmit => K::Request,
            Action::UpdateApply => K::Update,
            Action::NetDisconnect | Action::NetReconnect => K::Network,
            // Approvals and grant deliveries are validated by their own signatures
            // (see `grant` module), not by the matrix.
            Action::RequestDecide | Action::GrantDeliver => return None,
            // Server-addressed actions are checked by the front desk.
            Action::ExecResult
            | Action::RequestSync
            | Action::MetaSet
            | Action::InviteRegister
            | Action::RolloutStart
            | Action::WebInvite
            | Action::WebUnban
            | Action::RelayFallback
            | Action::RelayNodes
            | Action::RoadRekey
            | Action::HeldRelease
            | Action::PhoneAdd
            | Action::PhoneRenew
            | Action::PhoneRemove => return None,
        })
    }

    /// May a sender with this role address this action to `*` (everyone)?
    pub fn broadcast_allowed(self, sender: Role) -> bool {
        sender == Role::A && matches!(self, Action::NetDisconnect | Action::NetReconnect)
    }

    /// Actions that only make sense with `to: "server"`.
    pub fn is_server_action(self) -> bool {
        matches!(
            self,
            Action::ExecResult
                | Action::RequestSync
                | Action::MetaSet
                | Action::InviteRegister
                | Action::RolloutStart
                | Action::WebInvite
                | Action::WebUnban
                | Action::RelayFallback
                | Action::RelayNodes
                | Action::RoadRekey
                | Action::HeldRelease
                | Action::PhoneAdd
                | Action::PhoneRenew
                | Action::PhoneRemove
        )
    }
}

/// The signed content of a letter.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u8,
    /// One-time number; also the letter id.
    pub id: Nonce,
    pub from: DeviceId,
    pub to: Recipient,
    pub action: Action,
    /// Action-specific parameters (see the `*Params` types in `files`, `exec`, `grant`, …).
    pub params: serde_json::Value,
    pub issued_at: UnixTime,
    pub expires_at: UnixTime,
    /// A grant signed by the target, when the policy says `NeedsGrant`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<Signed<Grant>>,
    /// Hex SHA-256 of a streamed request body (file uploads), checked after the last byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_sha256: Option<String>,
}

impl SignedType for Envelope {
    const DOMAIN: &'static str = "hive/envelope/v1";
}

/// What actually travels: the signed envelope plus the sender's badge chain.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Letter {
    pub envelope: Signed<Envelope>,
    pub chain: BadgeChain,
}

/// Machine-readable error codes used in replies and HTTP error bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadSignature,
    BadChain,
    Revoked,
    Expired,
    Replay,
    WrongRecipient,
    Forbidden,
    NeedsGrant,
    NotFound,
    Conflict,
    QuotaExceeded,
    TooLarge,
    Invalid,
    Busy,
    Timeout,
    Unavailable,
    RateLimited,
    Banned,
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: ErrorCode,
    /// Human-readable, safe to show; never contains secrets or file contents.
    pub message: String,
}

impl std::fmt::Display for ErrorBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for ErrorBody {}

/// The answer to a letter. Signed by the responder so that a relaying front desk cannot
/// alter it. Over the direct road the TLS session already authenticates it, but it is
/// still signed so audit logs on both sides match.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    pub v: u8,
    /// The `id` of the letter this answers.
    pub in_reply_to: Nonce,
    pub from: DeviceId,
    pub to: DeviceId,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
    /// Action-specific result (`files::PutResult`, `exec::ExecResult`, …).
    #[serde(default)]
    pub result: serde_json::Value,
    pub issued_at: UnixTime,
}

impl SignedType for Reply {
    const DOMAIN: &'static str = "hive/reply/v1";
}

/// The desk's answer to a letter addressed to it (`to: "server"`). Not signed: the desk
/// has no key, and its answers never carry authority (they only report what it did).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeskReply {
    pub in_reply_to: Nonce,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
    #[serde(default)]
    pub result: serde_json::Value,
}

/// Parameters of `meta.set` (to the front desk): edit a device's dashboard card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaSetParams {
    pub device: DeviceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// `data:image/png;base64,…` or `data:image/webp;base64,…`, ≤ `limits::AVATAR_MAX` bytes.
    /// An empty string removes the avatar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    /// The owner's choice, or `auto: true` to go by the IP again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<crate::device::GeoHint>,
    /// Send everything to and from this device through the front desk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer_desk: Option<bool>,
}

/// One public relay the devices may use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConfig {
    /// `tcp://host:port`, also `udp`, `ws`, `wss`, `quic`, `txt` and `srv`.
    pub uri: String,
    /// It accepts members in secure mode. Others can only be used with the shared password.
    #[serde(default)]
    pub secure: bool,
    /// Off: stays on the list, no device connects to it.
    pub enabled: bool,
    /// The owner's remark, such as "上海电信，可中转".
    #[serde(default)]
    pub note: String,
}

/// Parameters of `relay.nodes` (to the front desk, from A or X): the whole new list, at most
/// [`crate::limits::RELAY_NODES_MAX`]. The VPS's own two nodes are not part of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayNodesParams {
    pub nodes: Vec<RelayConfig>,
}

/// Parameters of `relay.fallback` (to the front desk, from A): force the last-resort relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackMode {
    /// Let the automatic controller decide (default).
    Auto,
    ForceOn,
    ForceOff,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayFallbackParams {
    pub mode: FallbackMode,
}

/// Parameters of `road.rekey` (to the front desk, from A or X; decision D-24): give the
/// main network a new name and secret now. With `admission`, the new network uses that
/// admission (switching between pass cards and a shared secret is one rekey).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoadRekeyParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<crate::net::RoadAdmission>,
}

/// `phone.add` (A or X → desk): let a phone join the road. Answered with [`PhoneConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneAddParams {
    /// Shown in the list, 1–32 characters.
    pub name: String,
}

/// `phone.renew` (answered with a new [`PhoneConfig`]; the old card stops working at once) and
/// `phone.remove` (no result).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneParams {
    pub phone: DeviceId,
}

/// The file to import into the EasyTier app. It holds the phone's pass card, so it is a key:
/// never logged, never stored by the desk (a lost file means `phone.renew`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneConfig {
    pub phone: crate::ui::PhoneView,
    /// Suggested file name, e.g. `hive-phone-1a2b.toml`.
    pub file_name: String,
    pub config: String,
}

impl std::fmt::Debug for PhoneConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhoneConfig")
            .field("phone", &self.phone)
            .finish_non_exhaustive()
    }
}

/// `invite.register` (A → desk): park an invite so the new device can enroll.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRegisterParams {
    pub invite: Signed<crate::invite::Invite>,
}

/// `web.invite` (A → desk): register a browser invitation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebInviteParams {
    pub invite: Signed<crate::invite::WebInvite>,
}

/// The desk's answer to `web.invite` (`DeskReply::result`): the hidden web entry the new
/// browser signs in at, `https://<domain>/_p/<entry token>/`. The entry token is not a login
/// credential, but it stays out of logs and audit records like the rest of the path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebInviteResult {
    pub entry_url: String,
}

/// `web.unban` (A → desk): lift a web-entry ban. At least one field must be set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebUnbanParams {
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub pubkey: Option<crate::keys::PublicKey>,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

/// `rollout.start` (A → desk).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutStartParams {
    pub manifest: Signed<crate::release::ReleaseManifest>,
    pub order: Signed<crate::release::RolloutOrder>,
    /// Supersede a rollout that still has stages to dispatch. Without it the desk answers
    /// `Conflict` and keeps the running one. Omitted when false, so older desks read it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replace: bool,
}

/// `held.release` (X → desk): let a held high-risk operation proceed (or drop it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldReleaseParams {
    pub held_id: u64,
    pub release: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_names() {
        assert_eq!(
            serde_json::to_string(&Action::FilesPut).unwrap(),
            "\"files.put\""
        );
        assert_eq!(
            serde_json::from_str::<Action>("\"exec.run\"").unwrap(),
            Action::ExecRun
        );
        assert!(Action::NetDisconnect.broadcast_allowed(Role::A));
        assert!(!Action::NetDisconnect.broadcast_allowed(Role::B));
        assert!(!Action::ExecRun.broadcast_allowed(Role::A));
        assert!(Action::MetaSet.is_server_action());
    }
}
