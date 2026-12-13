//! Local audit log (hash chain, plan §5.6). Every action on this device is recorded here;
//! the desk keeps its own copy of what passes through it.

use hive_proto::DeviceId;
use hive_proto::audit::{AuditEvent, AuditKind};
use rusqlite::{OptionalExtension, params};

use crate::store::Store;

pub struct Audit {
    store: Store,
    lock: std::sync::Mutex<()>,
}

impl Audit {
    pub fn new(store: Store) -> Self {
        Self {
            store,
            lock: std::sync::Mutex::new(()),
        }
    }

    /// Append one event. Never put secrets or file contents into `detail`.
    pub fn record(
        &self,
        kind: AuditKind,
        actor: Option<&DeviceId>,
        target: Option<&DeviceId>,
        summary: impl Into<String>,
        detail: serde_json::Value,
    ) {
        let _g = self.lock.lock();
        let res = (|| -> anyhow::Result<()> {
            let last: Option<String> = self.store.with(|c| {
                c.query_row(
                    "SELECT json FROM audit ORDER BY seq DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()
            })?;
            let (seq, prev) = match last {
                Some(j) => {
                    let e: AuditEvent = serde_json::from_str(&j)?;
                    (e.seq + 1, Some(e.hash))
                }
                None => (1, None),
            };
            let ev = hive_crypto::audit::seal_event(
                AuditEvent {
                    seq,
                    at: crate::now(),
                    kind,
                    actor: actor.cloned(),
                    target: target.cloned(),
                    summary: summary.into(),
                    detail,
                    prev_hash: String::new(),
                    hash: String::new(),
                },
                prev.as_deref(),
            );
            let json = serde_json::to_string(&ev)?;
            self.store.with(|c| {
                c.execute(
                    "INSERT INTO audit (seq, json) VALUES (?1, ?2)",
                    params![seq as i64, json],
                )
                .map(|_| ())
            })?;
            Ok(())
        })();
        if let Err(e) = res {
            tracing::error!("audit write failed: {e}");
        }
    }

    /// Newest first.
    pub fn recent(&self, limit: u32, before: Option<u64>) -> Vec<AuditEvent> {
        let before = before.map(|b| b as i64).unwrap_or(i64::MAX);
        self.store
            .with(|c| {
                let mut st =
                    c.prepare("SELECT json FROM audit WHERE seq < ?1 ORDER BY seq DESC LIMIT ?2")?;
                let rows =
                    st.query_map(params![before, limit as i64], |r| r.get::<_, String>(0))?;
                Ok(rows
                    .filter_map(|r| r.ok())
                    .filter_map(|j| serde_json::from_str(&j).ok())
                    .collect())
            })
            .unwrap_or_default()
    }

    /// Verify the whole local chain.
    pub fn verify(&self) -> Result<(), usize> {
        let mut all = self.recent(u32::MAX, None);
        all.reverse();
        hive_crypto::audit::verify_audit_chain(&all, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_chain() {
        let a = Audit::new(Store::open_in_memory().unwrap());
        a.record(AuditKind::Exec, None, None, "one", serde_json::json!({}));
        a.record(
            AuditKind::FilePut,
            None,
            None,
            "two",
            serde_json::json!({"n": 2}),
        );
        assert_eq!(a.recent(10, None).len(), 2);
        assert!(a.verify().is_ok());
    }
}
