//! Badges (工牌) and badge chains.
//!
//! A badge binds a device id + role to the device's public key. Chains go back to the
//! owner's root key (房产证), which only ever signs from the owner's own computer:
//!
//! ```text
//! root ──signs──▶ A badge (appointment, ~3 years)
//! A    ──signs──▶ X / B / D / S badges (180 days, auto-renewed by A's agent)
//! B    ──signs──▶ C badge whose `manager` is that B (180 days)
//! root ──signs──▶ any badge (recovery: restore a device, appoint a new A)
//! ```
//!
//! Issuance rules are a pure function here ([`check_issuance`]); signatures, validity
//! windows and revocations are checked by `hive_crypto::verify_chain`.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::ProtoError;
use crate::ids::{DeviceId, Role, UnixTime};
use crate::keys::{EncPublicKey, PublicKey};
use crate::signed::{Signed, SignedType};

/// Who signed a badge.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Issuer {
    /// The owner's offline root key.
    Root,
    /// Another device's key (an A, or the B that manages a C).
    Device(DeviceId),
}

impl TryFrom<String> for Issuer {
    type Error = ProtoError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        if s == "root" {
            Ok(Issuer::Root)
        } else {
            Ok(Issuer::Device(DeviceId::parse(&s)?))
        }
    }
}

impl From<Issuer> for String {
    fn from(i: Issuer) -> Self {
        match i {
            Issuer::Root => "root".into(),
            Issuer::Device(d) => d.into(),
        }
    }
}

impl fmt::Display for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Issuer::Root => f.write_str("root"),
            Issuer::Device(d) => write!(f, "{d}"),
        }
    }
}

/// What kind of holder the badge is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HolderKind {
    /// A machine running `hive-agent`.
    Agent,
    /// A browser session of the owner (role X only). Has no agent: peers never accept a
    /// browser badge on their peer API; it is used with the front desk and for approvals.
    Browser,
}

/// The signed content of a badge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadgeBody {
    pub v: u8,
    pub device_id: DeviceId,
    /// Display name at issuance time (informational; the dashboard name can change).
    pub name: String,
    pub role: Role,
    /// Only for C: the B that manages it. Must be `None` for every other role.
    pub manager: Option<DeviceId>,
    pub holder: HolderKind,
    /// The holder's signing key (never leaves the holder).
    pub pubkey: PublicKey,
    /// The holder's X25519 key for sealed files (agents only).
    pub enc_pubkey: Option<EncPublicKey>,
    pub issuer: Issuer,
    pub issued_at: UnixTime,
    pub valid_until: UnixTime,
    /// Random 64-bit serial chosen by the issuer.
    pub serial: u64,
}

impl SignedType for BadgeBody {
    const DOMAIN: &'static str = "hive/badge/v1";
}

pub type Badge = Signed<BadgeBody>;

/// Leaf first. `chain[i]` is signed by `chain[i+1].pubkey`; the last element is signed by the
/// root key. Length 1 (root-signed), 2 (A-signed) or 3 (B-signed C).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BadgeChain(pub Vec<Badge>);

impl BadgeChain {
    pub const MAX_LEN: usize = 3;

    pub fn leaf(&self) -> Option<&Badge> {
        self.0.first()
    }
}

/// Why an issuance is not allowed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssuanceError {
    /// The issuer role may not sign this role.
    RoleNotAllowed { issuer: Option<Role>, child: Role },
    /// A C badge must name its manager, and only C badges may have a manager.
    ManagerMismatch,
    /// The child says it was issued by someone else.
    IssuerFieldMismatch,
    /// Browser badges must be role X.
    BrowserNotX,
    /// Validity window is empty or longer than allowed.
    BadValidity,
}

impl fmt::Display for IssuanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IssuanceError::RoleNotAllowed { issuer, child } => match issuer {
                Some(r) => write!(f, "role {r} may not issue role {child}"),
                None => write!(f, "root may not issue role {child}"),
            },
            IssuanceError::ManagerMismatch => f.write_str("manager field does not match rules"),
            IssuanceError::IssuerFieldMismatch => f.write_str("issuer field does not match signer"),
            IssuanceError::BrowserNotX => f.write_str("browser badges must be role X"),
            IssuanceError::BadValidity => f.write_str("invalid validity window"),
        }
    }
}

/// Maximum lifetime of a badge, by role of the child.
pub fn max_validity_secs(child: Role) -> i64 {
    const DAY: i64 = 86_400;
    match child {
        Role::A => 5 * 365 * DAY, // appointment by root; renewing needs the root key
        _ => 400 * DAY,
    }
}

/// Default lifetime used by issuers.
pub fn default_validity_secs(child: Role) -> i64 {
    const DAY: i64 = 86_400;
    match child {
        Role::A => 3 * 365 * DAY,
        _ => 180 * DAY,
    }
}

/// Pure issuance rule: may `issuer` (None = root key) sign `child`?
///
/// - root: any role (appointing A, restoring devices).
/// - A: X, B, D, S (not A — only root appoints A; not C — C belongs to its B).
/// - B: C only, and only with `child.manager == issuer.device_id`.
/// - C, D, S, X: nothing.
pub fn check_issuance(issuer: Option<&BadgeBody>, child: &BadgeBody) -> Result<(), IssuanceError> {
    // Field consistency.
    match (issuer, &child.issuer) {
        (None, Issuer::Root) => {}
        (Some(i), Issuer::Device(d)) if &i.device_id == d => {}
        _ => return Err(IssuanceError::IssuerFieldMismatch),
    }
    if (child.role == Role::C) != child.manager.is_some() {
        return Err(IssuanceError::ManagerMismatch);
    }
    if child.holder == HolderKind::Browser && child.role != Role::X {
        return Err(IssuanceError::BrowserNotX);
    }
    if child.valid_until <= child.issued_at
        || child.valid_until - child.issued_at > max_validity_secs(child.role)
    {
        return Err(IssuanceError::BadValidity);
    }
    let Some(issuer) = issuer else {
        return Ok(()); // root may sign any role
    };
    if issuer.holder != HolderKind::Agent {
        return Err(IssuanceError::RoleNotAllowed {
            issuer: Some(issuer.role),
            child: child.role,
        });
    }
    let allowed = match issuer.role {
        Role::A => matches!(child.role, Role::X | Role::B | Role::D | Role::S),
        Role::B => child.role == Role::C && child.manager.as_ref() == Some(&issuer.device_id),
        Role::X | Role::C | Role::D | Role::S => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(IssuanceError::RoleNotAllowed {
            issuer: Some(issuer.role),
            child: child.role,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(id: &str, role: Role, issuer: Issuer, manager: Option<&str>) -> BadgeBody {
        BadgeBody {
            v: 1,
            device_id: DeviceId::parse(id).unwrap(),
            name: id.into(),
            role,
            manager: manager.map(|m| DeviceId::parse(m).unwrap()),
            holder: HolderKind::Agent,
            pubkey: PublicKey::Ed25519([1; 32]),
            enc_pubkey: None,
            issuer,
            issued_at: 1_000,
            valid_until: 1_000 + 86_400,
            serial: 1,
        }
    }

    fn dev(id: &str) -> Issuer {
        Issuer::Device(DeviceId::parse(id).unwrap())
    }

    #[test]
    fn root_can_issue_anything() {
        for r in Role::ALL {
            let m = (r == Role::C).then_some("b1-0001");
            assert!(
                check_issuance(None, &body("dev-1", r, Issuer::Root, m)).is_ok(),
                "{r}"
            );
        }
    }

    #[test]
    fn a_issues_x_b_d_s_only() {
        let a = body("a1-0001", Role::A, Issuer::Root, None);
        for r in Role::ALL {
            let m = (r == Role::C).then_some("b1-0001");
            let ok = check_issuance(Some(&a), &body("dev-1", r, dev("a1-0001"), m)).is_ok();
            assert_eq!(
                ok,
                matches!(r, Role::X | Role::B | Role::D | Role::S),
                "{r}"
            );
        }
    }

    #[test]
    fn b_issues_only_its_own_c() {
        let b = body("b1-0001", Role::B, dev("a1-0001"), None);
        assert!(
            check_issuance(
                Some(&b),
                &body("c1-0001", Role::C, dev("b1-0001"), Some("b1-0001"))
            )
            .is_ok()
        );
        assert!(
            check_issuance(
                Some(&b),
                &body("c1-0001", Role::C, dev("b1-0001"), Some("b2-0002"))
            )
            .is_err()
        );
        assert!(check_issuance(Some(&b), &body("x1-0001", Role::X, dev("b1-0001"), None)).is_err());
    }

    #[test]
    fn others_issue_nothing() {
        for ir in [Role::X, Role::C, Role::D, Role::S] {
            let m = (ir == Role::C).then_some("b1-0001");
            let i = body("i1-0001", ir, dev("a1-0001"), m);
            for r in Role::ALL {
                let cm = (r == Role::C).then_some("i1-0001");
                assert!(check_issuance(Some(&i), &body("dev-1", r, dev("i1-0001"), cm)).is_err());
            }
        }
    }

    #[test]
    fn field_rules() {
        let a = body("a1-0001", Role::A, Issuer::Root, None);
        // issuer field must match
        assert_eq!(
            check_issuance(Some(&a), &body("b1-0001", Role::B, dev("a9-0009"), None)),
            Err(IssuanceError::IssuerFieldMismatch)
        );
        // only C has a manager
        assert_eq!(
            check_issuance(
                Some(&a),
                &body("b1-0001", Role::B, dev("a1-0001"), Some("a1-0001"))
            ),
            Err(IssuanceError::ManagerMismatch)
        );
        // browser must be X
        let mut br = body("web-0001", Role::B, dev("a1-0001"), None);
        br.holder = HolderKind::Browser;
        assert_eq!(
            check_issuance(Some(&a), &br),
            Err(IssuanceError::BrowserNotX)
        );
        // validity
        let mut long = body("b1-0001", Role::B, dev("a1-0001"), None);
        long.valid_until = long.issued_at + 1000 * 86_400;
        assert_eq!(
            check_issuance(Some(&a), &long),
            Err(IssuanceError::BadValidity)
        );
    }
}
