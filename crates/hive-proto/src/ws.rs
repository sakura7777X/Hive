//! Device ⇄ front desk WebSocket (`wss://<domain>/api/v1/device/ws`), the out-of-band line.
//!
//! Handshake:
//! 1. desk → `Challenge { nonce }`
//! 2. device → `Hello { chain, sig }` where `sig` signs [`ws_auth_message`] with the device key
//! 3. desk verifies the chain to the root key and revocations → `Welcome { … }`
//!
//! After that both sides send frames freely. JSON text frames, one object each,
//! discriminated by `"t"`.

use serde::{Deserialize, Serialize};

use crate::badge::BadgeChain;
use crate::envelope::{DeskReply, ErrorCode, Letter, Reply};
use crate::heartbeat::Heartbeat;
use crate::ids::{DeviceId, Nonce, Platform, Role, UnixTime};
use crate::invite::{PendingEnrollment, PendingWebEnrollment};
use crate::keys::{PublicKey, SignatureBytes};
use crate::net::NetworkAssignment;
use crate::release::{ReleaseManifest, RolloutOrder};
use crate::revocation::{Restore, RevocationNotice};
use crate::signed::Signed;

/// Message a device signs to authenticate the WebSocket:
/// `"hive/ws-auth/v1" ‖ 0 ‖ nonce ‖ "|" ‖ device_id`. Signed with the device key, no
/// further domain prefix (the string itself carries the domain).
pub fn ws_auth_message(nonce: &str, device_id: &DeviceId) -> Vec<u8> {
    format!("hive/ws-auth/v1\0{nonce}|{device_id}").into_bytes()
}

/// A roster entry devices use to find and pin each other on the road.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PeerEntry {
    pub device_id: DeviceId,
    pub role: Role,
    pub manager: Option<DeviceId>,
    pub name: String,
    pub pubkey: PublicKey,
    /// X25519 key from the badge (to seal files relayed through the desk).
    #[serde(default)]
    pub enc_pubkey: Option<crate::keys::EncPublicKey>,
    /// Address on the main network, if any.
    pub ipv4: Option<String>,
    pub peer_port: u16,
    pub revoked: bool,
}

/// B → desk: the private lines it runs (names only; secrets never leave B).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CLineReport {
    pub c: DeviceId,
    pub network_name: String,
    pub c_chain: BadgeChain,
    pub c_line_ip: String,
    pub b_line_ip: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyLevel {
    Info,
    Warning,
    Critical,
}

/// Shown in apps and (for warnings/critical) pushed to Telegram. Never contains buttons
/// that approve anything (plan §12.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    pub id: u64,
    pub at: UnixTime,
    pub level: NotifyLevel,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub device: Option<DeviceId>,
    /// Machine-readable kind, e.g. `"device_red"`, `"fallback_on"`, `"high_risk"`, `"file_arrived"`.
    pub kind: String,
}

/// Front desk → device.
#[allow(clippy::large_enum_variant)] // short-lived frames; boxing would only add noise
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerFrame {
    Challenge {
        nonce: String,
        server_time: UnixTime,
        server_version: String,
    },
    Welcome {
        device_id: DeviceId,
        server_time: UnixTime,
        assignments: Vec<NetworkAssignment>,
        directory: Vec<PeerEntry>,
        revocations: Vec<RevocationNotice>,
        restores: Vec<Signed<Restore>>,
    },
    Assignments {
        assignments: Vec<NetworkAssignment>,
    },
    Directory {
        peers: Vec<PeerEntry>,
    },
    Revocations {
        revocations: Vec<RevocationNotice>,
        restores: Vec<Signed<Restore>>,
    },
    /// A letter for this device from the mailbox. Answer with `Reply` or `Ack`.
    /// `body_b64` carries the bytes of a relayed `files.put` (≤ `limits::RELAY_FILE_MAX`).
    Deliver {
        relay_id: u64,
        letter: Letter,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_b64: Option<String>,
    },
    /// The answer to a letter this device sent with `Send` (`body_b64`: bytes of a relayed `files.get`).
    DeliverReply {
        client_ref: u64,
        reply: Signed<Reply>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_b64: Option<String>,
    },
    /// Answer to a `UiQuery` (the desktop app reading dashboard data through its agent).
    UiAnswer {
        query_ref: u64,
        status: u16,
        body: serde_json::Value,
    },
    /// Live dashboard event for a device that sent `UiSubscribe { on: true }`.
    UiEvent {
        event: crate::ui::UiEvent,
    },
    /// The desk's own answer to a `Send` whose letter was addressed to `"server"`.
    DeskReply {
        client_ref: u64,
        reply: DeskReply,
    },
    /// The desk accepted a `Send` and queued it.
    SendAck {
        client_ref: u64,
        relay_id: u64,
    },
    /// For issuers (A): enrollments waiting for a signature.
    EnrollPending {
        devices: Vec<PendingEnrollment>,
        browsers: Vec<PendingWebEnrollment>,
    },
    /// For issuers (A): badges close to expiry that should be re-signed.
    RenewPending {
        chains: Vec<BadgeChain>,
    },
    /// For any device: its renewed badge chain.
    BadgeRenewed {
        chain: BadgeChain,
    },
    /// An update is available for this device.
    Rollout {
        manifest: Signed<ReleaseManifest>,
        order: Signed<RolloutOrder>,
        #[serde(default)]
        stage: Option<usize>,
        #[serde(default)]
        targets: Vec<DeviceId>,
        #[serde(default)]
        issuer_chain: Option<BadgeChain>,
    },
    Notify {
        notification: Notification,
    },
    Ping {
        at: UnixTime,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// Device → front desk.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum DeviceFrame {
    Hello {
        chain: BadgeChain,
        sig: SignatureBytes,
        agent_version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rollback_order: Option<Nonce>,
        platform: Platform,
        hostname: String,
        /// The port this agent's peer API listens on (others reach it there over the road).
        /// Absent from old agents: the default.
        #[serde(default)]
        peer_port: Option<u16>,
    },
    Heartbeat {
        hb: Heartbeat,
    },
    /// A B forwarding a heartbeat signed by one of its C.
    RelayHeartbeat {
        hb: Signed<Heartbeat>,
        chain: BadgeChain,
    },
    /// Ask the desk to deliver a letter (road down, or the recipient is a browser/desk).
    Send {
        client_ref: u64,
        letter: Letter,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_b64: Option<String>,
    },
    /// Answer to a `Deliver`.
    Reply {
        relay_id: u64,
        reply: Signed<Reply>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_b64: Option<String>,
    },
    /// Read-only UI API request on behalf of this device's own desktop app
    /// (`method` is always `GET`; `path` like `/ui/v1/devices`). The desk answers with
    /// `UiAnswer`, computing `viewer_capabilities` for this device.
    UiQuery {
        query_ref: u64,
        path: String,
    },
    /// Start/stop receiving `UiEvent` frames (desktop app open/closed).
    UiSubscribe {
        on: bool,
    },
    Ack {
        relay_id: u64,
    },
    /// Issuer (A) hands over a signed badge chain for a pending device enrollment.
    IssueBadge {
        invite_id: Nonce,
        chain: BadgeChain,
    },
    IssueWebBadge {
        invite_id: Nonce,
        chain: BadgeChain,
    },
    RejectEnrollment {
        invite_id: Nonce,
        reason: String,
    },
    /// Issuer (A) hands over a renewed badge chain.
    RenewBadge {
        chain: BadgeChain,
    },
    PublishRevocation {
        notice: RevocationNotice,
    },
    PublishRestore {
        restore: Signed<Restore>,
    },
    ReportCLines {
        lines: Vec<CLineReport>,
    },
    /// Confirms which revision of an assignment is running (drives two-phase rekey).
    AssignmentApplied {
        id: String,
        revision: u64,
    },
    Pong {
        at: UnixTime,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_tagged() {
        let f = ServerFrame::Ping { at: 5 };
        assert_eq!(serde_json::to_string(&f).unwrap(), r#"{"t":"ping","at":5}"#);
        let d: DeviceFrame = serde_json::from_str(r#"{"t":"ack","relay_id":9}"#).unwrap();
        assert_eq!(d, DeviceFrame::Ack { relay_id: 9 });
        let m = ws_auth_message("abc", &DeviceId::parse("b2-7f3a").unwrap());
        assert_eq!(m, b"hive/ws-auth/v1\0abc|b2-7f3a".to_vec());
    }
}
