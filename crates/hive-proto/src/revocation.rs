//! Revocations (吊销) and root restores (plan §5.5, decision D-01).
//!
//! Each revocation is its own signed statement (not a numbered list), so statements
//! from different issuers merge without conflicts: the revoked set only grows, and the
//! only way out is a root-signed [`Restore`].
//!
//! Who may revoke whom (checked by `hive_crypto::revocation_is_authorized`):
//! - root key: anyone (this is also how an A is frozen);
//! - an A: any device except an A;
//! - a B: only a C it manages.

use serde::{Deserialize, Serialize};

use crate::badge::Issuer;
use crate::ids::{DeviceId, Nonce, Role, UnixTime};
use crate::keys::PublicKey;
use crate::signed::SignedType;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revocation {
    pub v: u8,
    pub id: Nonce,
    pub target_device: DeviceId,
    /// The exact key being revoked (a device that re-enrolls gets a new key and badge).
    pub target_pubkey: PublicKey,
    /// Role and manager of the target as known to the issuer (used for the authorization rule).
    pub target_role: Role,
    #[serde(default)]
    pub target_manager: Option<DeviceId>,
    pub reason: String,
    pub issuer: Issuer,
    pub issued_at: UnixTime,
}

impl SignedType for Revocation {
    const DOMAIN: &'static str = "hive/revocation/v1";
}

/// A revocation as distributed: the statement plus the issuer's badge chain (empty when
/// signed by the root key), so every receiver can check the issuer by itself.
///
/// Receivers decide whether a stored revocation applies to a badge using the badge's
/// **actual** role and manager, not the `target_role` claimed in the statement:
/// root → anyone; A → anyone except an A; B → only a C whose manager is that B.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RevocationNotice {
    pub revocation: crate::signed::Signed<Revocation>,
    #[serde(default)]
    pub issuer_chain: crate::badge::BadgeChain,
}

/// Root-only: undo revocations of this key that were issued before `issued_at`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Restore {
    pub v: u8,
    pub id: Nonce,
    pub target_pubkey: PublicKey,
    pub reason: String,
    pub issued_at: UnixTime,
}

impl SignedType for Restore {
    const DOMAIN: &'static str = "hive/restore/v1";
}

/// Root-only: where to find the front desk if the main domain is lost (plan §8.3, §9.1).
/// Devices read signed copies of this from the fallback list (GitHub / second domain).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerDirectory {
    pub v: u8,
    pub seq: u64,
    /// `https://…` base URLs, in order of preference.
    pub servers: Vec<String>,
    pub issued_at: UnixTime,
}

impl SignedType for ServerDirectory {
    const DOMAIN: &'static str = "hive/server-directory/v1";
}
