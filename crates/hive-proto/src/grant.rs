//! Grants (授权凭条), access requests and approvals (plan §11).
//!
//! - A **grant** is always signed by the device being accessed (the grantor). Only the
//!   grantor's own agent honours it, so the front desk cannot forge one.
//! - An **access request** is signed by the requester and parked in the target's inbox
//!   (and, by default, copied to the owner's dashboard so it does not time out while the
//!   target agent sleeps — decision D-07).
//! - An **approval** is signed either by the target itself or by any of the owner's (X)
//!   devices/browsers. The target's agent, on receiving a valid approval, issues the grant.

use serde::{Deserialize, Serialize};

use crate::badge::BadgeChain;
use crate::ids::{DeviceId, Nonce, UnixTime};
use crate::policy::Capability;
use crate::signed::{Signed, SignedType};

/// Why a grant exists (shown in the UI next to its countdown).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantOrigin {
    /// The owner flipped a switch in the app (允许读取/允许写入/完全访问).
    Toggle,
    /// Issued because a request was approved.
    Approval {
        request_id: Nonce,
        approver: DeviceId,
    },
}

/// Signed by the grantor (the target device).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub v: u8,
    pub id: Nonce,
    pub grantor: DeviceId,
    pub grantee: DeviceId,
    /// Only `Capability::grantable()` values are honoured.
    pub scopes: Vec<Capability>,
    pub issued_at: UnixTime,
    /// `None` = until the grantor revokes it (直到我关掉).
    pub expires_at: Option<UnixTime>,
    pub origin: GrantOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl SignedType for Grant {
    const DOMAIN: &'static str = "hive/grant/v1";
}

impl Grant {
    /// Does this grant (ignoring signature/revocation, which the caller checks) cover `cap`
    /// for `grantee` at time `now`?
    pub fn covers(&self, grantee: &DeviceId, cap: Capability, now: UnixTime) -> bool {
        &self.grantee == grantee
            && self.expires_at.is_none_or(|t| now <= t)
            && self.issued_at <= now + crate::limits::MAX_CLOCK_SKEW_SECS
            && self.scopes.iter().any(|s| s.grantable() && s.covers(cap))
    }
}

/// What the requester wants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RequestKind {
    /// "Let me do these things on your machine for a while."
    Access {
        scopes: Vec<Capability>,
        ttl_secs: u64,
    },
    /// A C asking its B for something in plain words ("请取走这个文件", "请重启我").
    Application { text: String },
}

/// Signed by the requester.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequest {
    pub v: u8,
    pub id: Nonce,
    pub from: DeviceId,
    pub to: DeviceId,
    pub kind: RequestKind,
    pub reason: String,
    pub issued_at: UnixTime,
    /// After this the request is dropped and the requester is told it timed out.
    pub expires_at: UnixTime,
}

impl SignedType for AccessRequest {
    const DOMAIN: &'static str = "hive/request/v1";
}

/// A pending inbox record, not an executable letter.
#[derive(Serialize, Deserialize)]
pub struct PendingRequest {
    pub signed: Signed<AccessRequest>,
    pub chain: BadgeChain,
}

#[derive(Default, Serialize, Deserialize)]
pub struct RequestSyncParams {
    #[serde(default)]
    pub after: Option<Nonce>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalDecision {
    /// Approve, optionally narrowing scopes and/or shortening the time.
    Approve {
        scopes: Vec<Capability>,
        ttl_secs: u64,
    },
    Deny {
        #[serde(default)]
        note: String,
    },
}

/// Signed by the target device itself or by one of the owner's (X) devices/browsers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub v: u8,
    pub id: Nonce,
    pub request_id: Nonce,
    /// The device the request was addressed to (who will issue the grant).
    pub target: DeviceId,
    pub requester: DeviceId,
    pub approver: DeviceId,
    pub decision: ApprovalDecision,
    pub issued_at: UnixTime,
    pub expires_at: UnixTime,
}

impl SignedType for Approval {
    const DOMAIN: &'static str = "hive/approval/v1";
}

/// Parameters of `grants.create` (X → X: the owner managing a device's switches).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantsCreateParams {
    pub grantee: DeviceId,
    pub scopes: Vec<Capability>,
    /// `None` = until revoked.
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Parameters of `grants.revoke`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantsRevokeParams {
    /// `None` = revoke every active grant (全部收回).
    pub grant_id: Option<Nonce>,
}

/// One row of `grants.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantView {
    pub grant: Grant,
    pub revoked: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(b: u8) -> Nonce {
        Nonce::from_bytes([b; 16])
    }

    #[test]
    fn grant_covers() {
        let g = Grant {
            v: 1,
            id: n(1),
            grantor: DeviceId::parse("x1-0001").unwrap(),
            grantee: DeviceId::parse("a1-0001").unwrap(),
            scopes: vec![Capability::Shell, Capability::View],
            issued_at: 100,
            expires_at: Some(200),
            origin: GrantOrigin::Toggle,
            reason: None,
        };
        let a = DeviceId::parse("a1-0001").unwrap();
        let b = DeviceId::parse("b1-0001").unwrap();
        assert!(g.covers(&a, Capability::Exec, 150));
        assert!(g.covers(&a, Capability::Shell, 200));
        assert!(!g.covers(&a, Capability::Exec, 201));
        assert!(!g.covers(&b, Capability::Exec, 150));
        // `View` is not grantable, so it is never covered by a grant.
        assert!(!g.covers(&a, Capability::View, 150));
        assert!(!g.covers(&a, Capability::FilesWrite, 150));
    }
}
