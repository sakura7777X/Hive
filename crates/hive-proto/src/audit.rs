//! Audit events (留痕). Both the device and the front desk keep a hash chain:
//! `hash = hex(SHA-256(prev_hash ‖ 0 ‖ canonical JSON of the event without `hash`))`,
//! so deleting or editing a past record breaks every later hash.

use serde::{Deserialize, Serialize};

use crate::ids::{DeviceId, UnixTime};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    Exec,
    Shell,
    FilePut,
    FileGet,
    FileDelete,
    GrantCreate,
    GrantRevoke,
    RequestSubmit,
    RequestDecide,
    Enroll,
    BadgeIssue,
    Revoke,
    Restore,
    Rekey,
    Disconnect,
    Reconnect,
    Update,
    Rollback,
    Fallback,
    Login,
    LoginFailed,
    Ban,
    Unban,
    MetaSet,
    Denied,
    /// A device changed the extra ports it opens on the road (local settings, D-24).
    RoadPorts,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub at: UnixTime,
    pub kind: AuditKind,
    pub actor: Option<DeviceId>,
    pub target: Option<DeviceId>,
    /// One line for humans, e.g. `exec "df -h" → exit 0`.
    pub summary: String,
    /// Structured detail (never secrets or file contents; command lines are kept).
    #[serde(default)]
    pub detail: serde_json::Value,
    pub prev_hash: String,
    pub hash: String,
}

/// Bytes hashed for an event: `prev_hash ‖ 0 ‖ json(seq, at, kind, actor, target, summary, detail)`.
pub fn audit_hash_input(e: &AuditEvent) -> Vec<u8> {
    let body = serde_json::json!({
        "seq": e.seq,
        "at": e.at,
        "kind": e.kind,
        "actor": e.actor,
        "target": e.target,
        "summary": e.summary,
        "detail": e.detail,
    });
    let mut v = e.prev_hash.as_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(serde_json::to_string(&body).expect("json").as_bytes());
    v
}

/// The `prev_hash` of the very first event.
pub const AUDIT_GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
