//! Joining: appointing an A, inviting devices, B adding its C, enrolling a browser.
//!
//! Decision D-01 (who signs badges) in one picture:
//!
//! ```text
//! owner's computer:  hive root appoint <AppointRequest code>   → root-signed A badge (BadgeCode)
//! A's agent:         hive invite --role B --name B5            → InviteCode (HIVE1-…), shown once
//! new device:        hive-agent enroll HIVE1-…                 → EnrollRequest to the front desk
//! front desk:        parks it, pushes it to A's agent          (A's machine may be asleep: it waits)
//! A's agent:         checks the HMAC proof with the invite secret it kept, signs the badge
//! front desk:        verifies the chain, assigns an IP + EasyTier credential, hands both over
//!
//! B's agent:         hive c add --name worker-7                → CInviteCode (HIVEC1-…), shown once
//! C:                 hive-agent enroll HIVEC1-…                → joins B's private line, asks B directly
//! B's agent:         checks the proof, signs the C badge (manager = B). C never talks to the front desk.
//! ```
//!
//! Proofs bind the new device's keys to the one-time secret without revealing it:
//! `proof = HMAC-SHA256(secret, enroll_proof_message(...))`, computed in `hive-crypto`.

use serde::{Deserialize, Serialize};

use crate::badge::BadgeChain;
use crate::ids::{DeviceId, Nonce, Platform, Role, UnixTime};
use crate::keys::{EncPublicKey, PublicKey};
use crate::net::NetworkAssignment;
use crate::signed::{Signed, SignedType};

/// Code prefixes (all codes are `PREFIX-<base64url(json)>`, see `signed::encode_code`).
pub const INVITE_CODE_PREFIX: &str = "HIVE1";
pub const C_INVITE_CODE_PREFIX: &str = "HIVEC1";
pub const APPOINT_REQUEST_PREFIX: &str = "HIVEAPPT1";
pub const BADGE_CODE_PREFIX: &str = "HIVEBADGE1";

/// An invitation for one device, signed by the issuing A and registered with the front desk.
/// The secret is **not** in here (only in the code handed to the new device).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub v: u8,
    pub id: Nonce,
    pub device_id: DeviceId,
    pub name: String,
    /// X, B, D or S (A is appointed by root; C is added by its B).
    pub role: Role,
    pub issuer: DeviceId,
    pub issued_at: UnixTime,
    pub expires_at: UnixTime,
}

impl SignedType for Invite {
    const DOMAIN: &'static str = "hive/invite/v1";
}

/// What the new device is given (as `HIVE1-…`). Contains a one-time secret: show once.
/// (`Debug` is implemented by hand so the secret never lands in logs.)
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct InviteCode {
    pub v: u8,
    /// Front desk base URL, e.g. `https://hive.example.com`.
    pub server: String,
    /// The owner's root public key — the trust anchor the device pins from now on.
    pub root: PublicKey,
    pub invite: Signed<Invite>,
    /// The issuing A's badge chain, so the device can verify the invite before using it.
    pub issuer_chain: BadgeChain,
    /// base64url of 32 random bytes.
    pub secret: String,
}

/// Sent by the new device to the front desk (`POST /api/v1/enroll`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub v: u8,
    pub invite_id: Nonce,
    pub device_id: DeviceId,
    pub pubkey: PublicKey,
    pub enc_pubkey: EncPublicKey,
    /// base64url HMAC-SHA256(secret, enroll_proof_message(invite_id, pubkey, enc_pubkey)).
    pub proof: String,
    pub hostname: String,
    pub platform: Platform,
    pub agent_version: String,
}

/// The exact message the enrollment proof is computed over.
pub fn enroll_proof_message(invite_id: &Nonce, pubkey: &PublicKey, enc: &EncPublicKey) -> Vec<u8> {
    format!(
        "hive/enroll/v1\0{}|{}|{}",
        invite_id.as_str(),
        pubkey.to_canonical(),
        enc.to_canonical()
    )
    .into_bytes()
}

/// State of an enrollment as seen by the new device (`GET /api/v1/enroll/{invite_id}`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EnrollState {
    /// Waiting for the issuing A's agent to come online and sign.
    Pending,
    Issued {
        chain: BadgeChain,
        assignments: Vec<NetworkAssignment>,
    },
    Rejected {
        reason: String,
    },
    Expired,
}

/// Pushed to the issuing A's agent so it can check the proof and sign.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PendingEnrollment {
    pub invite: Signed<Invite>,
    pub request: EnrollRequest,
    pub received_at: UnixTime,
}

/// Printed by a machine that wants to become an A (`HIVEAPPT1-…`); the owner signs it
/// with the root key on their own computer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppointRequest {
    pub v: u8,
    pub device_id: DeviceId,
    pub name: String,
    pub pubkey: PublicKey,
    pub enc_pubkey: EncPublicKey,
    pub hostname: String,
    pub created_at: UnixTime,
}

/// A finished badge handed back to a device (`HIVEBADGE1-…`), e.g. a root-signed A badge.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BadgeCode {
    pub v: u8,
    pub server: String,
    pub root: PublicKey,
    pub chain: BadgeChain,
}

/// What a C is given by its B (`HIVEC1-…`). Contains a one-time secret and the C's
/// EasyTier credential for its private line: show once. (`Debug` hides the secret.)
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct CInviteCode {
    pub v: u8,
    pub invite_id: Nonce,
    pub device_id: DeviceId,
    pub name: String,
    pub root: PublicKey,
    /// The managing B's badge chain (the C pins B's key from it).
    pub b_chain: BadgeChain,
    /// The C's side of the private line (credential auth).
    pub line: NetworkAssignment,
    /// B's address on the line and its agent port.
    pub b_line_ip: String,
    pub b_peer_port: u16,
    /// base64url of 32 random bytes.
    pub secret: String,
    pub expires_at: UnixTime,
}

/// A browser invitation registered by an A (`web.invite` letter to the front desk).
/// Its `id` is derived from the 64-character key (`hive_crypto::proofs::web_invite_id`) so
/// the browser can compute it without asking anyone.
///
/// The 64-character key never reaches the front desk. The browser sends
/// `login_token = SHA-256("hive/web-login/v1" ‖ 0 ‖ key64)`; the desk stores only
/// `login_hash = SHA-256(login_token)`. The A that created the invite keeps `key64` and
/// checks the browser's HMAC proof before signing its badge, so a compromised desk
/// cannot mint a browser badge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebInvite {
    pub v: u8,
    pub id: Nonce,
    pub device_id: DeviceId,
    pub name: String,
    /// Hex SHA-256 of the login token.
    pub login_hash: String,
    pub issuer: DeviceId,
    pub issued_at: UnixTime,
    pub expires_at: UnixTime,
}

impl SignedType for WebInvite {
    const DOMAIN: &'static str = "hive/web-invite/v1";
}

/// The exact message of a browser's enrollment proof:
/// `proof = HMAC-SHA256(key64 as ASCII bytes, web_proof_message(pubkey))`.
pub fn web_proof_message(invite_id: &Nonce, pubkey: &PublicKey) -> Vec<u8> {
    format!(
        "hive/web-enroll/v1\0{}|{}",
        invite_id.as_str(),
        pubkey.to_canonical()
    )
    .into_bytes()
}

/// The login token a browser derives from the 64-character key (hashing done by callers):
/// `SHA-256(web_login_token_input(key64))`.
pub fn web_login_token_input(key64: &str) -> Vec<u8> {
    let mut v = b"hive/web-login/v1\0".to_vec();
    v.extend_from_slice(key64.as_bytes());
    v
}

/// Pushed to the issuing A's agent when a browser redeemed a web invite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWebEnrollment {
    pub invite_id: Nonce,
    pub device_id: DeviceId,
    pub name: String,
    pub pubkey: PublicKey,
    /// base64url HMAC, see [`web_proof_message`].
    pub proof: String,
    pub received_at: UnixTime,
}

impl std::fmt::Debug for InviteCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteCode")
            .field("server", &self.server)
            .field("root", &self.root)
            .field("invite", &self.invite)
            .field("secret", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for CInviteCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CInviteCode")
            .field("invite_id", &self.invite_id)
            .field("device_id", &self.device_id)
            .field("line", &self.line)
            .field("b_line_ip", &self.b_line_ip)
            .field("secret", &"<redacted>")
            .finish_non_exhaustive()
    }
}
