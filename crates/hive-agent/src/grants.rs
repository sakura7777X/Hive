//! Grants (授权凭条) this device issued about itself, and grants others gave to it.
//!
//! A grant is valid on this device only if this device remembers it and it is not
//! revoked — a grant signed long ago by an old install is treated as revoked.

use hive_crypto::DeviceKey;
use hive_proto::DeviceId;
use hive_proto::grant::{Grant, GrantOrigin, GrantView};
use hive_proto::ids::{Nonce, UnixTime};
use hive_proto::keys::PublicKey;
use hive_proto::policy::Capability;
use hive_proto::signed::Signed;
use rusqlite::{OptionalExtension, params};

use crate::store::Store;

pub struct Grants {
    store: Store,
}

impl Grants {
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Sign and remember a grant about this device.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        key: &DeviceKey,
        me: &DeviceId,
        grantee: &DeviceId,
        scopes: Vec<Capability>,
        ttl_secs: Option<u64>,
        origin: GrantOrigin,
        reason: Option<String>,
        now: UnixTime,
    ) -> anyhow::Result<Signed<Grant>> {
        let scopes: Vec<Capability> = scopes.into_iter().filter(|s| s.grantable()).collect();
        anyhow::ensure!(!scopes.is_empty(), "nothing grantable was requested");
        anyhow::ensure!(grantee != me, "cannot grant yourself");
        let grant = Grant {
            v: hive_proto::PROTO_VERSION,
            id: hive_crypto::new_nonce(),
            grantor: me.clone(),
            grantee: grantee.clone(),
            scopes,
            issued_at: now,
            expires_at: ttl_secs.map(|t| now + t as i64),
            origin,
            reason,
        };
        let signed = key.sign(&grant);
        self.store.with(|c| {
            c.execute(
                "INSERT INTO grants (id, grantee, signed, expires_at, revoked, created_at) VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                params![grant.id.as_str(), grantee.as_str(), serde_json::to_string(&signed).unwrap_or_default(), grant.expires_at, now],
            )
            .map(|_| ())
        })?;
        Ok(signed)
    }

    /// Is this grant id unknown or revoked? (Used by `hive_crypto::authorize`.)
    pub fn is_revoked(&self, id: &Nonce) -> bool {
        let row: Option<i64> = self
            .store
            .with(|c| {
                c.query_row(
                    "SELECT revoked FROM grants WHERE id = ?1",
                    params![id.as_str()],
                    |r| r.get(0),
                )
                .optional()
            })
            .unwrap_or(None);
        row != Some(0)
    }

    /// Revoke one grant, or all (全部收回). Returns how many were revoked.
    pub fn revoke(&self, id: Option<&Nonce>) -> anyhow::Result<usize> {
        self.store.with(|c| match id {
            Some(id) => c.execute(
                "UPDATE grants SET revoked = 1 WHERE id = ?1 AND revoked = 0",
                params![id.as_str()],
            ),
            None => c.execute("UPDATE grants SET revoked = 1 WHERE revoked = 0", []),
        })
    }

    /// Everything this device has granted, newest first (expired ones included for history).
    pub fn list(&self, limit: u32) -> Vec<GrantView> {
        self.store
            .with(|c| {
                let mut st = c.prepare(
                    "SELECT signed, revoked FROM grants ORDER BY created_at DESC LIMIT ?1",
                )?;
                let rows = st.query_map(params![limit as i64], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })?;
                Ok(rows
                    .filter_map(|r| r.ok())
                    .filter_map(|(s, rev)| {
                        let signed: Signed<Grant> = serde_json::from_str(&s).ok()?;
                        Some(GrantView {
                            grant: signed.decode_unverified().ok()?,
                            revoked: rev != 0,
                        })
                    })
                    .collect())
            })
            .unwrap_or_default()
    }

    /// Live grants given to `grantee` (for `viewer_capabilities` and the UI).
    pub fn active_for(&self, grantee: &DeviceId, now: UnixTime) -> Vec<Grant> {
        self.list(500)
            .into_iter()
            .filter(|g| {
                !g.revoked
                    && &g.grant.grantee == grantee
                    && g.grant.expires_at.is_none_or(|t| now <= t)
            })
            .map(|g| g.grant)
            .collect()
    }

    /// Remember a grant another device gave us (after checking its signature).
    pub fn store_held(
        &self,
        signed: &Signed<Grant>,
        grantor_key: &PublicKey,
        me: &DeviceId,
        now: UnixTime,
    ) -> anyhow::Result<Grant> {
        let g: Grant = hive_crypto::verify_by(signed, grantor_key)?;
        anyhow::ensure!(&g.grantee == me, "grant is for someone else");
        self.store.with(|c| {
            c.execute(
                "INSERT OR REPLACE INTO held_grants (id, grantor, signed, expires_at, received_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![g.id.as_str(), g.grantor.as_str(), serde_json::to_string(signed).unwrap_or_default(), g.expires_at, now],
            )
            .map(|_| ())
        })?;
        Ok(g)
    }

    /// A live grant from `target` covering `cap`, to attach to an outgoing letter.
    pub fn held_for(
        &self,
        me: &DeviceId,
        target: &DeviceId,
        cap: Capability,
        now: UnixTime,
    ) -> Option<Signed<Grant>> {
        let rows: Vec<String> = self
            .store
            .with(|c| {
                let mut st = c.prepare(
                    "SELECT signed FROM held_grants WHERE grantor = ?1 AND (expires_at IS NULL OR expires_at >= ?2) ORDER BY received_at DESC",
                )?;
                let r = st.query_map(params![target.as_str(), now], |r| r.get::<_, String>(0))?;
                Ok(r.filter_map(|x| x.ok()).collect())
            })
            .unwrap_or_default();
        rows.into_iter()
            .filter_map(|s| serde_json::from_str::<Signed<Grant>>(&s).ok())
            .find(|s| s.decode_unverified().is_ok_and(|g| g.covers(me, cap, now)))
    }

    /// Forget a held grant (e.g. the target said it was revoked).
    pub fn drop_held(&self, id: &Nonce) {
        let _ = self.store.with(|c| {
            c.execute(
                "DELETE FROM held_grants WHERE id = ?1",
                params![id.as_str()],
            )
            .map(|_| ())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_revoke_hold() {
        let g = Grants::new(Store::open_in_memory().unwrap());
        let key = DeviceKey::generate();
        let me = DeviceId::parse("x1-0001").unwrap();
        let a = DeviceId::parse("a1-0001").unwrap();
        let s = g
            .issue(
                &key,
                &me,
                &a,
                vec![Capability::Exec, Capability::View],
                Some(3600),
                GrantOrigin::Toggle,
                None,
                100,
            )
            .unwrap();
        let grant = s.decode_unverified().unwrap();
        assert_eq!(grant.scopes, vec![Capability::Exec]); // View is not grantable
        assert!(!g.is_revoked(&grant.id));
        assert!(g.is_revoked(&hive_crypto::new_nonce())); // unknown = revoked
        assert_eq!(g.active_for(&a, 200).len(), 1);
        assert_eq!(g.revoke(None).unwrap(), 1);
        assert!(g.is_revoked(&grant.id));
        assert!(
            g.issue(
                &key,
                &me,
                &me,
                vec![Capability::Exec],
                None,
                GrantOrigin::Toggle,
                None,
                1
            )
            .is_err()
        );

        // the grantee side
        let held = Grants::new(Store::open_in_memory().unwrap());
        held.store_held(&s, &key.public(), &a, 100).unwrap();
        assert!(held.held_for(&a, &me, Capability::Exec, 200).is_some());
        assert!(held.held_for(&a, &me, Capability::Shell, 200).is_none());
        assert!(
            held.held_for(&a, &me, Capability::Exec, 100 + 3601)
                .is_none()
        );
        // a forged grant (wrong key) is refused
        assert!(
            held.store_held(&s, &DeviceKey::generate().public(), &a, 100)
                .is_err()
        );
    }
}
