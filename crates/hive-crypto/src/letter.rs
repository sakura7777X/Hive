//! Opening and writing signed letters (签名信件).

use std::collections::HashMap;

use hive_proto::badge::{BadgeBody, BadgeChain};
use hive_proto::envelope::{Action, Envelope, ErrorBody, Letter, Reply};
use hive_proto::grant::{Approval, ApprovalDecision, Grant};
use hive_proto::ids::{DeviceId, Nonce, Recipient, Role, UnixTime};
use hive_proto::keys::PublicKey;
use hive_proto::limits::{ENVELOPE_MAX_TTL_SECS, MAX_CLOCK_SKEW_SECS};
use hive_proto::policy::{Capability, Decision, PolicyInput, TargetSettings, decide};
use hive_proto::signed::Signed;
use serde::Serialize;

use crate::chain::{RevocationSet, VerifiedChain, verify_chain};
use crate::error::CryptoError;
use crate::keys::DeviceKey;
use crate::rand::new_nonce;
use crate::verify::verify_by;

/// Who is opening the letter.
#[derive(Clone, Copy, Debug)]
pub enum Me<'a> {
    Device(&'a DeviceId),
    Server,
}

/// Remembers (sender, letter id) until the letter expires, to refuse replays.
#[derive(Debug, Default)]
pub struct ReplayCache {
    seen: HashMap<(DeviceId, Nonce), UnixTime>,
    max_entries: usize,
}

impl ReplayCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            seen: HashMap::new(),
            max_entries,
        }
    }

    /// Record the id; error if it was already recorded and has not expired.
    pub fn check_and_insert(
        &mut self,
        from: &DeviceId,
        id: &Nonce,
        forget_after: UnixTime,
        now: UnixTime,
    ) -> Result<(), CryptoError> {
        if self.seen.len() >= self.max_entries.max(1) {
            self.seen.retain(|_, until| *until >= now);
            if self.seen.len() >= self.max_entries.max(1) {
                // Refuse rather than forget: forgetting would reopen replays.
                return Err(CryptoError::Forbidden("too many letters in flight".into()));
            }
        }
        let key = (from.clone(), id.clone());
        if let Some(until) = self.seen.get(&key) {
            if *until >= now {
                return Err(CryptoError::Replay);
            }
        }
        self.seen.insert(key, forget_after);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// A letter that passed signature, chain, recipient, time and replay checks.
#[derive(Clone, Debug)]
pub struct OpenedLetter {
    pub envelope: Envelope,
    pub sender: VerifiedChain,
}

/// Open a letter: chain → signature → sender id → recipient → time window → replay.
/// Policy is checked separately with [`authorize`] (it needs the folder, settings, grants).
pub fn open_letter(
    letter: &Letter,
    me: Me<'_>,
    root: &PublicKey,
    revocations: &RevocationSet,
    replay: &mut ReplayCache,
    now: UnixTime,
) -> Result<OpenedLetter, CryptoError> {
    let sender = verify_chain(&letter.chain, root, now, revocations)?;
    let env: Envelope = verify_by(&letter.envelope, sender.pubkey())?;
    if env.v != hive_proto::PROTO_VERSION {
        return Err(CryptoError::Forbidden(format!(
            "unsupported letter version {}",
            env.v
        )));
    }
    if &env.from != sender.device_id() {
        return Err(CryptoError::SenderMismatch);
    }
    let addressed = match (me, &env.to) {
        (Me::Device(id), Recipient::Device(to)) => to == id,
        (Me::Device(_), Recipient::Broadcast) => env.action.broadcast_allowed(sender.role()),
        (Me::Server, Recipient::Server) => true,
        _ => false,
    };
    if !addressed {
        return Err(CryptoError::WrongRecipient);
    }
    if env.expires_at < env.issued_at || env.expires_at - env.issued_at > ENVELOPE_MAX_TTL_SECS {
        return Err(CryptoError::TtlTooLong);
    }
    if env.issued_at > now + MAX_CLOCK_SKEW_SECS {
        return Err(CryptoError::NotYetValid);
    }
    if now > env.expires_at + MAX_CLOCK_SKEW_SECS {
        return Err(CryptoError::Expired);
    }
    replay.check_and_insert(
        &env.from,
        &env.id,
        env.expires_at + MAX_CLOCK_SKEW_SECS,
        now,
    )?;
    Ok(OpenedLetter {
        envelope: env,
        sender,
    })
}

/// How an action was allowed (recorded in the audit log).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthzPath {
    Policy,
    Grant(Nonce),
}

/// Decide whether the sender of `opened` may use `cap` on this device (`me`).
///
/// `grant_revoked` tells whether this device has revoked a grant id (全部收回).
pub fn authorize(
    opened: &OpenedLetter,
    me: &BadgeBody,
    cap: Capability,
    settings: TargetSettings,
    now: UnixTime,
    grant_revoked: &dyn Fn(&Nonce) -> bool,
) -> Result<AuthzPath, CryptoError> {
    let decision = decide(&PolicyInput {
        caller_role: opened.sender.role(),
        caller_id: opened.sender.device_id(),
        caller_manager: opened.sender.manager(),
        target_role: me.role,
        target_id: &me.device_id,
        target_manager: me.manager.as_ref(),
        cap,
        settings,
    });
    match decision {
        Decision::Allow => Ok(AuthzPath::Policy),
        Decision::Deny => Err(CryptoError::Forbidden(format!(
            "{} may not use {cap} here",
            opened.sender.device_id()
        ))),
        Decision::NeedsGrant => {
            let Some(signed) = &opened.envelope.grant else {
                return Err(CryptoError::NeedsGrant);
            };
            let grant: Grant = verify_by(signed, &me.pubkey)
                .map_err(|_| CryptoError::BadGrant("not signed by this device".into()))?;
            if grant.grantor != me.device_id {
                return Err(CryptoError::BadGrant("granted by another device".into()));
            }
            if grant_revoked(&grant.id) {
                return Err(CryptoError::BadGrant("revoked".into()));
            }
            if !grant.covers(opened.sender.device_id(), cap, now) {
                return Err(CryptoError::BadGrant(
                    "does not cover this action now".into(),
                ));
            }
            Ok(AuthzPath::Grant(grant.id))
        }
    }
}

/// Check an approval carried by `opened` (a `request.decide` letter) for a request that
/// targets this device. Valid approvers: this device itself, or any of the owner's (X)
/// devices/browsers.
pub fn check_approval(
    opened: &OpenedLetter,
    approval: &Signed<Approval>,
    me: &BadgeBody,
    now: UnixTime,
) -> Result<Approval, CryptoError> {
    let a: Approval = verify_by(approval, opened.sender.pubkey())
        .map_err(|_| CryptoError::BadApproval("not signed by the sender".into()))?;
    if &a.approver != opened.sender.device_id() {
        return Err(CryptoError::BadApproval("approver mismatch".into()));
    }
    if a.target != me.device_id {
        return Err(CryptoError::BadApproval(
            "approval is for another device".into(),
        ));
    }
    let is_me = opened.sender.pubkey() == &me.pubkey;
    if !(is_me || opened.sender.role() == Role::X) {
        return Err(CryptoError::BadApproval(
            "only the owner or the device itself may approve".into(),
        ));
    }
    if a.issued_at > now + MAX_CLOCK_SKEW_SECS || now > a.expires_at + MAX_CLOCK_SKEW_SECS {
        return Err(CryptoError::BadApproval("expired".into()));
    }
    if let ApprovalDecision::Approve { scopes, .. } = &a.decision {
        if scopes.iter().any(|s| !s.grantable()) {
            return Err(CryptoError::BadApproval("scope cannot be granted".into()));
        }
    }
    Ok(a)
}

/// Writes letters for one device.
pub struct LetterBuilder<'a> {
    pub key: &'a DeviceKey,
    pub chain: &'a BadgeChain,
    pub from: &'a DeviceId,
}

impl LetterBuilder<'_> {
    /// Build and sign a letter. `ttl` is clamped to the protocol maximum.
    #[allow(clippy::too_many_arguments)]
    pub fn letter<P: Serialize>(
        &self,
        to: Recipient,
        action: Action,
        params: &P,
        now: UnixTime,
        ttl: i64,
        grant: Option<Signed<Grant>>,
        body_sha256: Option<String>,
    ) -> Letter {
        let env = Envelope {
            v: hive_proto::PROTO_VERSION,
            id: new_nonce(),
            from: self.from.clone(),
            to,
            action,
            params: serde_json::to_value(params).expect("params are serializable"),
            issued_at: now,
            expires_at: now + ttl.clamp(1, ENVELOPE_MAX_TTL_SECS),
            grant,
            body_sha256,
        };
        Letter {
            envelope: self.key.sign(&env),
            chain: self.chain.clone(),
        }
    }

    /// Sign a reply to `letter_id` from `to`.
    pub fn reply(
        &self,
        to: &DeviceId,
        letter_id: &Nonce,
        result: Result<serde_json::Value, ErrorBody>,
        now: UnixTime,
    ) -> Signed<Reply> {
        let (ok, error, result) = match result {
            Ok(v) => (true, None, v),
            Err(e) => (false, Some(e), serde_json::Value::Null),
        };
        self.key.sign(&Reply {
            v: hive_proto::PROTO_VERSION,
            in_reply_to: letter_id.clone(),
            from: self.from.clone(),
            to: to.clone(),
            ok,
            error,
            result,
            issued_at: now,
        })
    }
}

/// Check a reply: signed by the expected responder key and answering our letter.
pub fn verify_reply(
    reply: &Signed<Reply>,
    responder: &PublicKey,
    letter_id: &Nonce,
) -> Result<Reply, CryptoError> {
    let r: Reply = verify_by(reply, responder)?;
    if &r.in_reply_to != letter_id {
        return Err(CryptoError::Forbidden("reply to another letter".into()));
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::tests::{NOW, World, revoke, world};
    use hive_proto::grant::GrantOrigin;

    fn builder<'a>(
        key: &'a DeviceKey,
        chain: &'a BadgeChain,
        id: &'a DeviceId,
    ) -> LetterBuilder<'a> {
        LetterBuilder {
            key,
            chain,
            from: id,
        }
    }

    fn id_of(c: &BadgeChain) -> DeviceId {
        c.leaf().unwrap().decode_unverified().unwrap().device_id
    }

    fn body_of(c: &BadgeChain) -> BadgeBody {
        c.leaf().unwrap().decode_unverified().unwrap()
    }

    fn open(
        w: &World,
        letter: &Letter,
        me: &DeviceId,
        set: &RevocationSet,
        rc: &mut ReplayCache,
        now: UnixTime,
    ) -> Result<OpenedLetter, CryptoError> {
        open_letter(letter, Me::Device(me), &w.root.public(), set, rc, now)
    }

    #[test]
    fn open_checks() {
        let w = world();
        let a_id = id_of(&w.a);
        let b_id = id_of(&w.b);
        let set = RevocationSet::new();
        let mut rc = ReplayCache::new(1000);
        let l = builder(&w.a_key, &w.a, &a_id).letter(
            Recipient::Device(b_id.clone()),
            Action::StatusGet,
            &serde_json::json!({}),
            NOW,
            60,
            None,
            None,
        );
        let o = open(&w, &l, &b_id, &set, &mut rc, NOW).unwrap();
        assert_eq!(o.sender.role(), Role::A);
        // replay
        assert!(matches!(
            open(&w, &l, &b_id, &set, &mut rc, NOW),
            Err(CryptoError::Replay)
        ));
        // wrong recipient
        let x_id = id_of(&w.x);
        assert!(matches!(
            open(&w, &l, &x_id, &set, &mut ReplayCache::new(10), NOW),
            Err(CryptoError::WrongRecipient)
        ));
        // expired
        assert!(matches!(
            open(&w, &l, &b_id, &set, &mut ReplayCache::new(10), NOW + 1000),
            Err(CryptoError::Expired)
        ));
        // from the future
        assert!(matches!(
            open(&w, &l, &b_id, &set, &mut ReplayCache::new(10), NOW - 1000),
            Err(CryptoError::NotYetValid)
        ));
        // tampered envelope (signature no longer matches)
        let mut t = l.clone();
        let mut env = t.envelope.decode_unverified().unwrap();
        env.action = Action::ExecRun;
        t.envelope = Signed::from_parts(
            &serde_json::to_vec(&env).unwrap(),
            t.envelope.signer.clone(),
            t.envelope.sig.clone(),
        );
        assert!(open(&w, &t, &b_id, &set, &mut ReplayCache::new(10), NOW).is_err());
        // claims to be someone else (B's chain, A's signature)
        let mut s = l.clone();
        s.chain = w.b.clone();
        assert!(open(&w, &s, &b_id, &set, &mut ReplayCache::new(10), NOW).is_err());
        // revoked sender
        let mut revoked = RevocationSet::new();
        revoked
            .add_notice(
                &revoke(w.root.as_device_key(), None, &w.a),
                &w.root.public(),
                NOW,
            )
            .unwrap();
        assert!(matches!(
            open(&w, &l, &b_id, &revoked, &mut ReplayCache::new(10), NOW),
            Err(CryptoError::Revoked(_))
        ));
    }

    #[test]
    fn broadcast_only_for_allowed_actions() {
        let w = world();
        let a_id = id_of(&w.a);
        let b_id = id_of(&w.b);
        let x_id = id_of(&w.x);
        let set = RevocationSet::new();
        let ok = builder(&w.a_key, &w.a, &a_id).letter(
            Recipient::Broadcast,
            Action::NetDisconnect,
            &(),
            NOW,
            60,
            None,
            None,
        );
        assert!(open(&w, &ok, &x_id, &set, &mut ReplayCache::new(10), NOW).is_ok());
        let bad = builder(&w.a_key, &w.a, &a_id).letter(
            Recipient::Broadcast,
            Action::ExecRun,
            &(),
            NOW,
            60,
            None,
            None,
        );
        assert!(open(&w, &bad, &x_id, &set, &mut ReplayCache::new(10), NOW).is_err());
        let by_b = builder(&w.b_key, &w.b, &b_id).letter(
            Recipient::Broadcast,
            Action::NetDisconnect,
            &(),
            NOW,
            60,
            None,
            None,
        );
        assert!(open(&w, &by_b, &x_id, &set, &mut ReplayCache::new(10), NOW).is_err());
    }

    #[test]
    fn grants_unlock_x() {
        let w = world();
        let a_id = id_of(&w.a);
        let x_id = id_of(&w.x);
        let x_body = body_of(&w.x);
        let set = RevocationSet::new();
        let never = |_: &Nonce| false;

        // A → X exec without grant: needs grant
        let l = builder(&w.a_key, &w.a, &a_id).letter(
            Recipient::Device(x_id.clone()),
            Action::ExecRun,
            &(),
            NOW,
            60,
            None,
            None,
        );
        let o = open(&w, &l, &x_id, &set, &mut ReplayCache::new(10), NOW).unwrap();
        assert!(matches!(
            authorize(
                &o,
                &x_body,
                Capability::Exec,
                TargetSettings::default(),
                NOW,
                &never
            ),
            Err(CryptoError::NeedsGrant)
        ));

        // X signs a 1-hour full-access grant for A
        let grant = w.x_key.sign(&Grant {
            v: 1,
            id: new_nonce(),
            grantor: x_id.clone(),
            grantee: a_id.clone(),
            scopes: vec![Capability::Shell],
            issued_at: NOW,
            expires_at: Some(NOW + 3600),
            origin: GrantOrigin::Toggle,
            reason: None,
        });
        let l = builder(&w.a_key, &w.a, &a_id).letter(
            Recipient::Device(x_id.clone()),
            Action::ExecRun,
            &(),
            NOW,
            60,
            Some(grant.clone()),
            None,
        );
        let o = open(&w, &l, &x_id, &set, &mut ReplayCache::new(10), NOW).unwrap();
        assert!(matches!(
            authorize(
                &o,
                &x_body,
                Capability::Exec,
                TargetSettings::default(),
                NOW,
                &never
            ),
            Ok(AuthzPath::Grant(_))
        ));
        // revoked grant
        assert!(
            authorize(
                &o,
                &x_body,
                Capability::Exec,
                TargetSettings::default(),
                NOW,
                &|_| true
            )
            .is_err()
        );
        // expired grant
        let later = NOW + 7200;
        let l2 = builder(&w.a_key, &w.a, &a_id).letter(
            Recipient::Device(x_id.clone()),
            Action::ExecRun,
            &(),
            later,
            60,
            Some(grant.clone()),
            None,
        );
        let o2 = open(&w, &l2, &x_id, &set, &mut ReplayCache::new(10), later).unwrap();
        assert!(
            authorize(
                &o2,
                &x_body,
                Capability::Exec,
                TargetSettings::default(),
                later,
                &never
            )
            .is_err()
        );

        // a grant forged by A itself is useless
        let forged = w.a_key.sign(&grant.decode_unverified().unwrap());
        let l3 = builder(&w.a_key, &w.a, &a_id).letter(
            Recipient::Device(x_id.clone()),
            Action::ExecRun,
            &(),
            NOW,
            60,
            Some(forged),
            None,
        );
        let o3 = open(&w, &l3, &x_id, &set, &mut ReplayCache::new(10), NOW).unwrap();
        assert!(matches!(
            authorize(
                &o3,
                &x_body,
                Capability::Exec,
                TargetSettings::default(),
                NOW,
                &never
            ),
            Err(CryptoError::BadGrant(_))
        ));
    }

    #[test]
    fn approvals_only_from_owner_or_self() {
        let w = world();
        let a_id = id_of(&w.a);
        let b_id = id_of(&w.b);
        let x_id = id_of(&w.x);
        let b_body = body_of(&w.b);
        let set = RevocationSet::new();
        let approval = |approver: &DeviceId| Approval {
            v: 1,
            id: new_nonce(),
            request_id: new_nonce(),
            target: b_id.clone(),
            requester: a_id.clone(),
            approver: approver.clone(),
            decision: ApprovalDecision::Approve {
                scopes: vec![Capability::Exec],
                ttl_secs: 3600,
            },
            issued_at: NOW,
            expires_at: NOW + 600,
        };
        // from X: ok
        let ap = w.x_key.sign(&approval(&x_id));
        let l = builder(&w.x_key, &w.x, &x_id).letter(
            Recipient::Device(b_id.clone()),
            Action::RequestDecide,
            &ap,
            NOW,
            60,
            None,
            None,
        );
        let o = open(&w, &l, &b_id, &set, &mut ReplayCache::new(10), NOW).unwrap();
        assert!(check_approval(&o, &ap, &b_body, NOW).is_ok());
        // from A (not owner, not the target): refused
        let ap = w.a_key.sign(&approval(&a_id));
        let l = builder(&w.a_key, &w.a, &a_id).letter(
            Recipient::Device(b_id.clone()),
            Action::RequestDecide,
            &ap,
            NOW,
            60,
            None,
            None,
        );
        let o = open(&w, &l, &b_id, &set, &mut ReplayCache::new(10), NOW).unwrap();
        assert!(check_approval(&o, &ap, &b_body, NOW).is_err());
    }

    #[test]
    fn replies() {
        let w = world();
        let b_id = id_of(&w.b);
        let a_id = id_of(&w.a);
        let letter_id = new_nonce();
        let r = builder(&w.b_key, &w.b, &b_id).reply(
            &a_id,
            &letter_id,
            Ok(serde_json::json!({"x":1})),
            NOW,
        );
        assert!(verify_reply(&r, &w.b_key.public(), &letter_id).unwrap().ok);
        assert!(verify_reply(&r, &w.a_key.public(), &letter_id).is_err());
        assert!(verify_reply(&r, &w.b_key.public(), &new_nonce()).is_err());
    }

    #[test]
    fn replay_cache_bounds() {
        let mut rc = ReplayCache::new(2);
        let d = DeviceId::parse("dev-1").unwrap();
        rc.check_and_insert(&d, &new_nonce(), 10, 0).unwrap();
        rc.check_and_insert(&d, &new_nonce(), 10, 0).unwrap();
        // full and nothing expired → refuse
        assert!(rc.check_and_insert(&d, &new_nonce(), 10, 5).is_err());
        // after expiry, room again
        assert!(rc.check_and_insert(&d, &new_nonce(), 30, 20).is_ok());
    }
}
