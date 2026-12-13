//! Badge chains back to the root key, and the set of revocations.

use std::collections::HashSet;

use hive_proto::badge::{BadgeBody, BadgeChain, check_issuance};
use hive_proto::ids::{DeviceId, Nonce, Role, UnixTime};
use hive_proto::keys::PublicKey;
use hive_proto::limits::MAX_CLOCK_SKEW_SECS;
use hive_proto::revocation::{Restore, Revocation, RevocationNotice};
use hive_proto::signed::Signed;
use serde::{Deserialize, Serialize};

use crate::error::CryptoError;
use crate::verify::{verify, verify_by};

/// A chain that passed every check. `leaf` is the holder; `issuers[0]` signed it, and so on.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedChain {
    pub leaf: BadgeBody,
    pub issuers: Vec<BadgeBody>,
}

impl VerifiedChain {
    pub fn device_id(&self) -> &DeviceId {
        &self.leaf.device_id
    }
    pub fn role(&self) -> Role {
        self.leaf.role
    }
    pub fn manager(&self) -> Option<&DeviceId> {
        self.leaf.manager.as_ref()
    }
    pub fn pubkey(&self) -> &PublicKey {
        &self.leaf.pubkey
    }
}

/// Verify a badge chain:
/// 1. the last badge is signed by `root`, every other badge by the next one's key;
/// 2. every link follows `hive_proto::badge::check_issuance`;
/// 3. every badge is inside its validity window at `now` (with clock-skew tolerance);
/// 4. no badge in the chain is revoked.
pub fn verify_chain(
    chain: &BadgeChain,
    root: &PublicKey,
    now: UnixTime,
    revocations: &RevocationSet,
) -> Result<VerifiedChain, CryptoError> {
    let n = chain.0.len();
    if n == 0 || n > BadgeChain::MAX_LEN {
        return Err(CryptoError::BadChain(format!("length {n}")));
    }
    let mut parent: Option<BadgeBody> = None;
    let mut bodies: Vec<BadgeBody> = Vec::with_capacity(n);
    for badge in chain.0.iter().rev() {
        let expected = match &parent {
            None => root,
            Some(p) => &p.pubkey,
        };
        let body: BadgeBody = verify_by(badge, expected)
            .map_err(|_| CryptoError::BadChain("signature does not match issuer".into()))?;
        if body.v != hive_proto::PROTO_VERSION {
            return Err(CryptoError::BadChain(format!(
                "unsupported version {}",
                body.v
            )));
        }
        check_issuance(parent.as_ref(), &body)
            .map_err(|e| CryptoError::BadChain(format!("{}: {e}", body.device_id)))?;
        if body.issued_at > now + MAX_CLOCK_SKEW_SECS {
            return Err(CryptoError::NotYetValid);
        }
        if now > body.valid_until {
            return Err(CryptoError::BadChain(format!(
                "badge of {} expired",
                body.device_id
            )));
        }
        if revocations.is_revoked(&body) {
            return Err(CryptoError::Revoked(body.device_id.to_string()));
        }
        parent = Some(body.clone());
        bodies.push(body);
    }
    bodies.reverse();
    let leaf = bodies.remove(0);
    Ok(VerifiedChain {
        leaf,
        issuers: bodies,
    })
}

/// Who signed a stored revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum RevSigner {
    Root,
    A,
    B { id: DeviceId },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StoredRev {
    id: Nonce,
    target: PublicKey,
    signer: RevSigner,
    issued_at: UnixTime,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StoredRestore {
    target: PublicKey,
    issued_at: UnixTime,
}

/// Everything revoked so far, plus root restores.
///
/// Statements are validated when added ([`RevocationSet::add_notice`],
/// [`RevocationSet::add_restore`]). Whether a revocation applies to a badge is decided
/// with the badge's **actual** role/manager ([`RevocationSet::is_revoked`]):
/// root → anyone; A → anyone but an A; B → only its own C.
///
/// Persist with serde (`to_json` / `from_json`): stored entries are trusted on reload
/// (they were validated when they arrived), so later expiry of an issuer's badge does not
/// silently drop older revocations.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RevocationSet {
    revs: Vec<StoredRev>,
    restores: Vec<StoredRestore>,
    /// Original documents, for redistributing to others.
    notices: Vec<RevocationNotice>,
    restore_docs: Vec<Signed<Restore>>,
    #[serde(skip)]
    seen: HashSet<Nonce>,
}

impl RevocationSet {
    pub fn new() -> Self {
        Self::default()
    }

    fn rebuild_seen(&mut self) {
        self.seen = self.revs.iter().map(|r| r.id.clone()).collect();
        for d in &self.restore_docs {
            if let Ok(r) = d.decode_unverified() {
                self.seen.insert(r.id);
            }
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("serializable")
    }

    pub fn from_json(s: &str) -> Result<Self, CryptoError> {
        let mut set: Self = serde_json::from_str(s)
            .map_err(|e| CryptoError::Proto(hive_proto::ProtoError::InvalidJson(e.to_string())))?;
        set.rebuild_seen();
        Ok(set)
    }

    /// Validate and add a revocation. Returns `Ok(true)` if it was new.
    ///
    /// Accepted signers: the root key, or a device whose (currently valid, unrevoked) badge
    /// chain says role A or B.
    pub fn add_notice(
        &mut self,
        notice: &RevocationNotice,
        root: &PublicKey,
        now: UnixTime,
    ) -> Result<bool, CryptoError> {
        let rev: Revocation = verify(&notice.revocation)?;
        if self.seen.contains(&rev.id) {
            return Ok(false);
        }
        if rev.issued_at > now + MAX_CLOCK_SKEW_SECS {
            return Err(CryptoError::NotYetValid);
        }
        let signer = if &notice.revocation.signer == root {
            RevSigner::Root
        } else {
            let issuer = verify_chain(&notice.issuer_chain, root, now, self)?;
            if issuer.pubkey() != &notice.revocation.signer {
                return Err(CryptoError::BadChain(
                    "issuer chain does not match signer".into(),
                ));
            }
            match issuer.role() {
                Role::A => RevSigner::A,
                Role::B => RevSigner::B {
                    id: issuer.device_id().clone(),
                },
                other => {
                    return Err(CryptoError::Forbidden(format!(
                        "role {other} cannot revoke"
                    )));
                }
            }
        };
        self.seen.insert(rev.id.clone());
        self.revs.push(StoredRev {
            id: rev.id,
            target: rev.target_pubkey,
            signer,
            issued_at: rev.issued_at,
        });
        self.notices.push(notice.clone());
        Ok(true)
    }

    /// Validate and add a root-signed restore. Returns `Ok(true)` if it was new.
    pub fn add_restore(
        &mut self,
        doc: &Signed<Restore>,
        root: &PublicKey,
    ) -> Result<bool, CryptoError> {
        let r: Restore = verify_by(doc, root)?;
        if self.seen.contains(&r.id) {
            return Ok(false);
        }
        self.seen.insert(r.id.clone());
        self.restores.push(StoredRestore {
            target: r.target_pubkey,
            issued_at: r.issued_at,
        });
        self.restore_docs.push(doc.clone());
        Ok(true)
    }

    /// Is this badge revoked (by a signer allowed to revoke it, and not restored since)?
    pub fn is_revoked(&self, badge: &BadgeBody) -> bool {
        self.revs.iter().any(|r| {
            r.target == badge.pubkey
                && Self::signer_may_revoke(&r.signer, badge)
                && !self
                    .restores
                    .iter()
                    .any(|s| s.target == r.target && s.issued_at >= r.issued_at)
        })
    }

    fn signer_may_revoke(signer: &RevSigner, badge: &BadgeBody) -> bool {
        match signer {
            RevSigner::Root => true,
            RevSigner::A => badge.role != Role::A,
            RevSigner::B { id } => badge.role == Role::C && badge.manager.as_ref() == Some(id),
        }
    }

    pub fn notices(&self) -> &[RevocationNotice] {
        &self.notices
    }

    pub fn restores(&self) -> &[Signed<Restore>] {
        &self.restore_docs
    }

    pub fn len(&self) -> usize {
        self.revs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.revs.is_empty()
    }

    /// A short digest of the set, so two parties can tell whether they are in sync.
    pub fn digest(&self) -> String {
        let mut ids: Vec<&str> = self.revs.iter().map(|r| r.id.as_str()).collect();
        let mut rs: Vec<String> = self
            .restores
            .iter()
            .map(|r| format!("{}@{}", r.target, r.issued_at))
            .collect();
        ids.sort_unstable();
        rs.sort_unstable();
        crate::verify::sha256_hex(format!("{}|{}", ids.join(","), rs.join(",")).as_bytes())[..16]
            .to_string()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::issue::{IssuerKey, issue_badge};
    use crate::keys::DeviceKey;
    use crate::rand::{new_nonce, new_serial};
    use crate::root::RootKey;
    use hive_proto::badge::{HolderKind, Issuer};

    pub const NOW: UnixTime = 1_800_000_000;

    pub fn body(
        id: &str,
        role: Role,
        issuer: Issuer,
        manager: Option<&DeviceId>,
        key: &DeviceKey,
    ) -> BadgeBody {
        BadgeBody {
            v: 1,
            device_id: DeviceId::parse(id).unwrap(),
            name: id.into(),
            role,
            manager: manager.cloned(),
            holder: HolderKind::Agent,
            pubkey: key.public(),
            enc_pubkey: None,
            issuer,
            issued_at: NOW - 100,
            valid_until: NOW + 86_400 * 100,
            serial: new_serial(),
        }
    }

    /// root → A, A → B, B → C
    pub struct World {
        pub root: RootKey,
        pub a_key: DeviceKey,
        pub a: BadgeChain,
        pub b_key: DeviceKey,
        pub b: BadgeChain,
        pub c_key: DeviceKey,
        pub c: BadgeChain,
        pub x_key: DeviceKey,
        pub x: BadgeChain,
    }

    pub fn world() -> World {
        let root = RootKey::from_seed_for_tests([9; 32]);
        let a_key = DeviceKey::generate();
        let a = issue_badge(
            IssuerKey::Root(&root),
            body("a1-0001", Role::A, Issuer::Root, None, &a_key),
        )
        .unwrap();
        let a_id = DeviceId::parse("a1-0001").unwrap();
        let b_key = DeviceKey::generate();
        let b = issue_badge(
            IssuerKey::Device {
                key: &a_key,
                chain: &a,
            },
            body(
                "b1-0001",
                Role::B,
                Issuer::Device(a_id.clone()),
                None,
                &b_key,
            ),
        )
        .unwrap();
        let b_id = DeviceId::parse("b1-0001").unwrap();
        let c_key = DeviceKey::generate();
        let c = issue_badge(
            IssuerKey::Device {
                key: &b_key,
                chain: &b,
            },
            body(
                "c1-0001",
                Role::C,
                Issuer::Device(b_id.clone()),
                Some(&b_id),
                &c_key,
            ),
        )
        .unwrap();
        let x_key = DeviceKey::generate();
        let x = issue_badge(
            IssuerKey::Device {
                key: &a_key,
                chain: &a,
            },
            body("x1-0001", Role::X, Issuer::Device(a_id), None, &x_key),
        )
        .unwrap();
        World {
            root,
            a_key,
            a,
            b_key,
            b,
            c_key,
            c,
            x_key,
            x,
        }
    }

    pub fn revoke(
        by: &DeviceKey,
        by_chain: Option<&BadgeChain>,
        target: &BadgeChain,
    ) -> RevocationNotice {
        let t = target.leaf().unwrap().decode_unverified().unwrap();
        let rev = Revocation {
            v: 1,
            id: new_nonce(),
            target_device: t.device_id.clone(),
            target_pubkey: t.pubkey.clone(),
            target_role: t.role,
            target_manager: t.manager.clone(),
            reason: "test".into(),
            issuer: match by_chain {
                None => Issuer::Root,
                Some(c) => Issuer::Device(c.leaf().unwrap().decode_unverified().unwrap().device_id),
            },
            issued_at: NOW,
        };
        RevocationNotice {
            revocation: by.sign(&rev),
            issuer_chain: by_chain.cloned().unwrap_or_default(),
        }
    }

    #[test]
    fn chains_verify() {
        let w = world();
        let rp = w.root.public();
        let set = RevocationSet::new();
        assert_eq!(verify_chain(&w.a, &rp, NOW, &set).unwrap().role(), Role::A);
        assert_eq!(verify_chain(&w.b, &rp, NOW, &set).unwrap().role(), Role::B);
        let c = verify_chain(&w.c, &rp, NOW, &set).unwrap();
        assert_eq!(c.role(), Role::C);
        assert_eq!(c.issuers.len(), 2);
        assert_eq!(c.manager().unwrap().as_str(), "b1-0001");
        // wrong root
        let other = RootKey::from_seed_for_tests([1; 32]).public();
        assert!(verify_chain(&w.b, &other, NOW, &set).is_err());
        // expired / not yet valid
        assert!(verify_chain(&w.b, &rp, NOW + 86_400 * 200, &set).is_err());
        assert!(matches!(
            verify_chain(&w.b, &rp, NOW - 10_000, &set),
            Err(CryptoError::NotYetValid)
        ));
        // truncated chain (B badge without its A) fails
        let cut = BadgeChain(vec![w.b.0[0].clone()]);
        assert!(verify_chain(&cut, &rp, NOW, &set).is_err());
        // empty
        assert!(verify_chain(&BadgeChain::default(), &rp, NOW, &set).is_err());
    }

    #[test]
    fn forged_issuance_is_rejected() {
        let w = world();
        // B tries to issue an X badge: signature is fine but the rule forbids it.
        let evil_key = DeviceKey::generate();
        let b_id = DeviceId::parse("b1-0001").unwrap();
        let body = body("x9-0009", Role::X, Issuer::Device(b_id), None, &evil_key);
        let signed = w.b_key.sign(&body);
        let mut chain = vec![signed];
        chain.extend(w.b.0.iter().cloned());
        let err = verify_chain(
            &BadgeChain(chain),
            &w.root.public(),
            NOW,
            &RevocationSet::new(),
        );
        assert!(matches!(err, Err(CryptoError::BadChain(_))), "{err:?}");
    }

    #[test]
    fn revocation_rules() {
        let w = world();
        let rp = w.root.public();
        let mut set = RevocationSet::new();

        // A revokes B → B and its C are out (cascade through the chain).
        assert!(
            set.add_notice(&revoke(&w.a_key, Some(&w.a), &w.b), &rp, NOW)
                .unwrap()
        );
        assert!(matches!(
            verify_chain(&w.b, &rp, NOW, &set),
            Err(CryptoError::Revoked(_))
        ));
        assert!(matches!(
            verify_chain(&w.c, &rp, NOW, &set),
            Err(CryptoError::Revoked(_))
        ));
        assert!(verify_chain(&w.x, &rp, NOW, &set).is_ok());

        // duplicate is ignored
        let n = revoke(&w.a_key, Some(&w.a), &w.x);
        assert!(set.add_notice(&n, &rp, NOW).unwrap());
        assert!(!set.add_notice(&n, &rp, NOW).unwrap());

        // root restore brings X back
        let restore = Restore {
            v: 1,
            id: new_nonce(),
            target_pubkey: w.x_key.public(),
            reason: "mine".into(),
            issued_at: NOW + 1,
        };
        assert!(set.add_restore(&w.root.sign(&restore), &rp).unwrap());
        assert!(verify_chain(&w.x, &rp, NOW + 2, &set).is_ok());
        // a restore not signed by root is rejected
        assert!(set.add_restore(&w.a_key.sign(&restore), &rp).is_err());
    }

    #[test]
    fn a_cannot_revoke_a_but_root_can() {
        let w = world();
        let rp = w.root.public();
        let mut set = RevocationSet::new();
        // A tries to revoke itself / another A: stored, but does not apply to an A badge.
        set.add_notice(&revoke(&w.a_key, Some(&w.a), &w.a), &rp, NOW)
            .unwrap();
        assert!(verify_chain(&w.a, &rp, NOW, &set).is_ok());
        // Root freezes A.
        set.add_notice(&revoke(w.root.as_device_key(), None, &w.a), &rp, NOW)
            .unwrap();
        assert!(verify_chain(&w.a, &rp, NOW, &set).is_err());
        assert!(verify_chain(&w.b, &rp, NOW, &set).is_err());
    }

    #[test]
    fn b_revokes_only_its_own_c() {
        let w = world();
        let rp = w.root.public();
        let mut set = RevocationSet::new();
        // B revoking X: stored but not applicable.
        set.add_notice(&revoke(&w.b_key, Some(&w.b), &w.x), &rp, NOW)
            .unwrap();
        assert!(verify_chain(&w.x, &rp, NOW, &set).is_ok());
        // B revoking its C: applies.
        set.add_notice(&revoke(&w.b_key, Some(&w.b), &w.c), &rp, NOW)
            .unwrap();
        assert!(verify_chain(&w.c, &rp, NOW, &set).is_err());
        // C cannot revoke anyone.
        assert!(
            set.add_notice(&revoke(&w.c_key, Some(&w.c), &w.b), &rp, NOW)
                .is_err()
        );
    }

    #[test]
    fn persistence_roundtrip() {
        let w = world();
        let rp = w.root.public();
        let mut set = RevocationSet::new();
        set.add_notice(&revoke(&w.a_key, Some(&w.a), &w.b), &rp, NOW)
            .unwrap();
        let back = RevocationSet::from_json(&set.to_json()).unwrap();
        assert!(verify_chain(&w.b, &rp, NOW, &back).is_err());
        assert_eq!(back.digest(), set.digest());
        assert_eq!(back.notices().len(), 1);
    }
}
