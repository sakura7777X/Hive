//! Audit hash chains.

use hive_proto::audit::{AUDIT_GENESIS, AuditEvent, audit_hash_input};

use crate::verify::sha256_hex;

/// Hash of an event (its `hash` field is ignored).
pub fn audit_hash(e: &AuditEvent) -> String {
    sha256_hex(&audit_hash_input(e))
}

/// Fill in `prev_hash` and `hash` for a new event appended after `prev` (None = first).
pub fn seal_event(mut e: AuditEvent, prev_hash: Option<&str>) -> AuditEvent {
    e.prev_hash = prev_hash.unwrap_or(AUDIT_GENESIS).to_string();
    e.hash = audit_hash(&e);
    e
}

/// Check a contiguous run of events. Returns the index of the first broken event.
pub fn verify_audit_chain(events: &[AuditEvent], start_prev: Option<&str>) -> Result<(), usize> {
    let mut prev = start_prev.unwrap_or(AUDIT_GENESIS).to_string();
    for (i, e) in events.iter().enumerate() {
        if e.prev_hash != prev || audit_hash(e) != e.hash {
            return Err(i);
        }
        prev = e.hash.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_proto::audit::AuditKind;

    fn ev(seq: u64, s: &str) -> AuditEvent {
        AuditEvent {
            seq,
            at: 1000 + seq as i64,
            kind: AuditKind::Exec,
            actor: None,
            target: None,
            summary: s.into(),
            detail: serde_json::json!({"n": seq}),
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    #[test]
    fn chain_detects_edits() {
        let a = seal_event(ev(1, "one"), None);
        let b = seal_event(ev(2, "two"), Some(&a.hash));
        let c = seal_event(ev(3, "three"), Some(&b.hash));
        let mut log = vec![a, b, c];
        assert!(verify_audit_chain(&log, None).is_ok());
        log[1].summary = "TWO".into();
        assert_eq!(verify_audit_chain(&log, None), Err(1));
        log.remove(1);
        assert!(verify_audit_chain(&log, None).is_err());
    }
}
