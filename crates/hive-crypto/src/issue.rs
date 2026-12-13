//! Issuing badges (the only place badges are signed).

use hive_proto::badge::{BadgeBody, BadgeChain, check_issuance};

use crate::error::CryptoError;
use crate::keys::DeviceKey;
use crate::root::RootKey;

/// Who is signing.
pub enum IssuerKey<'a> {
    /// The owner's root key (appoint A, restore a device).
    Root(&'a RootKey),
    /// An A (for X/B/D/S) or a B (for its own C), with its own badge chain.
    Device {
        key: &'a DeviceKey,
        chain: &'a BadgeChain,
    },
}

/// Sign `body` and return the full chain (new badge first, then the issuer's chain).
///
/// Refuses anything the issuance rules forbid, so a buggy caller cannot mint a badge that
/// every verifier would reject anyway.
pub fn issue_badge(issuer: IssuerKey<'_>, body: BadgeBody) -> Result<BadgeChain, CryptoError> {
    match issuer {
        IssuerKey::Root(root) => {
            check_issuance(None, &body).map_err(|e| CryptoError::BadChain(e.to_string()))?;
            Ok(BadgeChain(vec![root.sign(&body)]))
        }
        IssuerKey::Device { key, chain } => {
            let parent: BadgeBody = chain
                .leaf()
                .ok_or_else(|| CryptoError::BadChain("issuer has no badge".into()))?
                .decode_unverified()?;
            if parent.pubkey != key.public() {
                return Err(CryptoError::BadChain(
                    "issuer key does not match its badge".into(),
                ));
            }
            check_issuance(Some(&parent), &body)
                .map_err(|e| CryptoError::BadChain(e.to_string()))?;
            let mut v = Vec::with_capacity(chain.0.len() + 1);
            v.push(key.sign(&body));
            v.extend(chain.0.iter().cloned());
            if v.len() > BadgeChain::MAX_LEN {
                return Err(CryptoError::BadChain("chain too long".into()));
            }
            Ok(BadgeChain(v))
        }
    }
}

/// Re-sign an existing leaf with fresh validity (A's agent renewing a badge it issued).
/// The new badge keeps device id, role, manager, holder and keys; gets a new serial.
pub fn renew_badge(
    issuer: IssuerKey<'_>,
    old: &BadgeBody,
    now: hive_proto::UnixTime,
) -> Result<BadgeChain, CryptoError> {
    let mut body = old.clone();
    body.issued_at = now;
    body.valid_until = now + hive_proto::badge::default_validity_secs(old.role);
    body.serial = crate::rand::new_serial();
    issue_badge(issuer, body)
}
