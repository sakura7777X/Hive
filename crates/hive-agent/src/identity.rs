//! This device's identity: keys (never leave the machine), badge chain, trust anchor,
//! and where its boss is (the desk, or for a C its B).

use std::sync::Arc;

use hive_crypto::{DeviceKey, EncKey, LetterBuilder};
use hive_proto::badge::{BadgeBody, BadgeChain};
use hive_proto::ids::{DeviceId, Nonce, Role, UnixTime};
use hive_proto::keys::PublicKey;
use hive_proto::ui::EnrollFailed;
use serde::{Deserialize, Serialize};

use crate::paths::{Paths, write_private};

/// How a C reaches its B.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagerLink {
    pub b: DeviceId,
    pub b_pubkey: PublicKey,
    pub b_ip: String,
    pub b_port: u16,
}

/// An enrollment still waiting for its badge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Pending {
    /// Main network via the desk; poll `GET /api/v1/enroll/{invite_id}?proof=…`.
    Main {
        invite_id: Nonce,
        proof: String,
        since: UnixTime,
    },
    /// A C asking its B over the private line.
    Line {
        invite_id: Nonce,
        proof: String,
        since: UnixTime,
    },
    /// Waiting for the owner to sign an appointment (A).
    Appoint { since: UnixTime },
}

/// `identity.json` as this version writes it: the badge chain is inside (see `save`).
const FORMAT: u32 = 2;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct IdentityFile {
    /// 1 (absent: written before 0.1.3): the badge chain is in `chain.json`.
    /// 2: the badge chain is the `chain` field below, and `chain.json` is only a copy.
    #[serde(default = "first_format")]
    format: u32,
    device_id: DeviceId,
    name: String,
    root: Option<PublicKey>,
    server: Option<String>,
    manager_link: Option<ManagerLink>,
    pending: Option<Pending>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enroll_failed: Option<EnrollFailed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain: Option<BadgeChain>,
}

fn first_format() -> u32 {
    1
}

/// Loaded identity. Cheap to clone (keys are shared).
#[derive(Clone)]
pub struct Identity {
    pub device_id: DeviceId,
    pub name: String,
    pub key: Arc<DeviceKey>,
    pub enc: Arc<EncKey>,
    /// Pinned from the first invite code; never changes afterwards.
    pub root: Option<PublicKey>,
    pub server: Option<String>,
    pub manager_link: Option<ManagerLink>,
    pub pending: Option<Pending>,
    /// Why the last main enrollment ended without a badge (shown on the join screen).
    pub enroll_failed: Option<EnrollFailed>,
    pub chain: Option<BadgeChain>,
    pub badge: Option<BadgeBody>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("device_id", &self.device_id)
            .field("role", &self.role())
            .field("server", &self.server)
            .field("pending", &self.pending)
            .field("enroll_failed", &self.enroll_failed)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Create keys if missing and a fresh identity record. Not saved until it is installed
    /// (`Agent::set_identity`): a code the desk then refuses leaves the old record as it was.
    pub fn create(paths: &Paths, device_id: DeviceId, name: String) -> anyhow::Result<Self> {
        let (key, enc) = load_or_create_keys(paths)?;
        let id = Identity {
            device_id,
            name,
            key: Arc::new(key),
            enc: Arc::new(enc),
            root: None,
            server: None,
            manager_link: None,
            pending: None,
            enroll_failed: None,
            chain: None,
            badge: None,
        };
        Ok(id)
    }

    /// Load from disk. `Ok(None)` when this machine has never been set up.
    pub fn load(paths: &Paths) -> anyhow::Result<Option<Self>> {
        Self::read(paths, true)
    }

    /// Like `load`, but never writes anything: keys that are missing are an error instead
    /// of made (`hive-agent status`, review Q-06).
    pub fn peek(paths: &Paths) -> anyhow::Result<Option<Self>> {
        Self::read(paths, false)
    }

    fn read(paths: &Paths, make_keys: bool) -> anyhow::Result<Option<Self>> {
        let text = match std::fs::read_to_string(paths.identity()) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let file: IdentityFile = serde_json::from_str(&text)?;
        let (key, enc) = if make_keys {
            load_or_create_keys(paths)?
        } else {
            load_keys(paths)?
        };
        let chain = if file.format >= FORMAT {
            file.chain
        } else {
            // Only a missing file means "no badge". Any other error (locked, no access) is
            // reported, never taken as a device that has no badge (review P-01).
            match std::fs::read_to_string(paths.chain()) {
                Ok(t) => Some(serde_json::from_str(&t)?),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            }
        };
        let mut id = Identity {
            device_id: file.device_id,
            name: file.name,
            key: Arc::new(key),
            enc: Arc::new(enc),
            root: file.root,
            server: file.server,
            manager_link: file.manager_link,
            pending: file.pending,
            enroll_failed: file.enroll_failed,
            chain,
            badge: None,
        };
        id.settle();
        Ok(Some(id))
    }

    /// Bring what was read to one consistent state before anything uses it: whether this
    /// device has joined, which request it waits for and which role it runs (reviews M-01,
    /// M-02, P-03). Records this version saved are consistent already (`save` writes the
    /// badge and the request together). Older versions wrote two files one after the other
    /// and could leave a badge saved next to a record still waiting. That badge ends the
    /// wait only if it is the answer to it (`answers`); otherwise it is left from a request
    /// a newer one replaced, or the rest of its answer was never saved: it is not
    /// activated, and the request keeps waiting (an appointment code can be entered again).
    fn settle(&mut self) {
        self.badge = None;
        let Some(chain) = &self.chain else { return };
        let leaf = chain.leaf().and_then(|b| b.decode_unverified().ok());
        match leaf {
            Some(b)
                if b.device_id == self.device_id
                    && b.pubkey == self.key.public()
                    && self.pending.as_ref().is_none_or(|p| self.answers(p, &b)) =>
            {
                if self.pending.take().is_some() {
                    tracing::info!("enrollment finished: its badge was saved before a restart");
                }
                self.enroll_failed = None;
                self.badge = Some(b);
            }
            _ => {
                tracing::warn!("a saved badge does not belong to this device's request; ignored");
                self.chain = None;
            }
        }
    }

    /// Is `badge` (for this device and key) the answer to `pending`, with everything the
    /// device needs to run in that role saved next to it? The same device number can come
    /// back in another kind of request (an appointment reuses it), so the kind must match.
    fn answers(&self, pending: &Pending, badge: &BadgeBody) -> bool {
        let line = self.manager_link.as_ref().map(|l| &l.b);
        self.root.is_some()
            && match pending {
                Pending::Line { .. } => {
                    badge.role == Role::C && line.is_some() && badge.manager.as_ref() == line
                }
                Pending::Main { .. } => {
                    matches!(badge.role, Role::X | Role::B | Role::D | Role::S)
                        && line.is_none()
                        && self.server.is_some()
                }
                // The desk address an appointment brings is in the code, not in the badge:
                // a badge saved alone cannot show that the address next to it is the one
                // that came with it (an earlier request's may be). The code is entered
                // again (review Q-02).
                Pending::Appoint { .. } => false,
            }
    }

    pub fn save(&self, paths: &Paths) -> anyhow::Result<()> {
        let file = IdentityFile {
            format: FORMAT,
            device_id: self.device_id.clone(),
            name: self.name.clone(),
            root: self.root.clone(),
            server: self.server.clone(),
            manager_link: self.manager_link.clone(),
            pending: self.pending.clone(),
            enroll_failed: self.enroll_failed.clone(),
            chain: self.chain.clone(),
        };
        // `chain.json` is where versions before 0.1.3 look for the badge, so that an
        // automatic rollback finds the device as it is now. Only a copy: this version reads
        // it only next to a record in the older layout, so it is written before the record,
        // and a copy that cannot be written is only logged. One exception to "a failed save
        // changes nothing" follows (review Q-03): if the record in the older layout cannot
        // be replaced after this copy was written, the next start reads the copy, and
        // `settle` takes it if it answers the request that record waits for (never an
        // appointment): the device then comes back joined with that answer. Rollback
        // compatibility is best effort: a copy that failed is only logged.
        if let Some(c) = &self.chain
            && let Err(e) =
                write_private(&paths.chain(), serde_json::to_string_pretty(c)?.as_bytes())
        {
            tracing::warn!("the badge copy for older versions was not updated: {e}");
        }
        // One file, replaced in one step: the badge and the request it answers are saved
        // together or not at all. Two files written one after the other could pair one
        // request's badge with another request's wait after a crash or a failed write
        // (reviews N-03, M-01).
        write_private(
            &paths.identity(),
            serde_json::to_string_pretty(&file)?.as_bytes(),
        )?;
        // No badge: the copy goes only once the record without it is saved.
        if self.chain.is_none()
            && let Err(e) = std::fs::remove_file(paths.chain())
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("the badge copy for older versions was not removed: {e}");
        }
        Ok(())
    }

    /// Accept a badge chain for this device after verifying it fully.
    pub fn install_chain(
        &mut self,
        chain: BadgeChain,
        revocations: &hive_crypto::RevocationSet,
        now: UnixTime,
    ) -> anyhow::Result<()> {
        let root = self
            .root
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no trust anchor yet"))?;
        let v = hive_crypto::verify_chain(&chain, &root, now, revocations)?;
        anyhow::ensure!(
            v.leaf.pubkey == self.key.public(),
            "badge is for another key"
        );
        anyhow::ensure!(
            v.leaf.device_id == self.device_id,
            "badge is for another device id"
        );
        self.badge = Some(v.leaf);
        self.chain = Some(chain);
        self.pending = None;
        self.enroll_failed = None;
        Ok(())
    }

    pub fn role(&self) -> Option<Role> {
        self.badge.as_ref().map(|b| b.role)
    }

    pub fn is_ready(&self) -> bool {
        self.chain.is_some() && self.root.is_some()
    }

    /// Letter writer (requires a badge).
    pub fn letters(&self) -> Option<LetterBuilder<'_>> {
        Some(LetterBuilder {
            key: &self.key,
            chain: self.chain.as_ref()?,
            from: &self.device_id,
        })
    }
}

fn load_keys(paths: &Paths) -> anyhow::Result<(DeviceKey, EncKey)> {
    Ok((
        DeviceKey::from_secret_string(&std::fs::read_to_string(paths.device_key())?)?,
        EncKey::from_secret_string(&std::fs::read_to_string(paths.enc_key())?)?,
    ))
}

fn load_or_create_keys(paths: &Paths) -> anyhow::Result<(DeviceKey, EncKey)> {
    let key = match std::fs::read_to_string(paths.device_key()) {
        Ok(s) => DeviceKey::from_secret_string(&s)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let k = DeviceKey::generate();
            write_private(&paths.device_key(), k.to_secret_string().as_bytes())?;
            k
        }
        Err(e) => return Err(e.into()),
    };
    let enc = match std::fs::read_to_string(paths.enc_key()) {
        Ok(s) => EncKey::from_secret_string(&s)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let k = EncKey::generate();
            write_private(&paths.enc_key(), k.to_secret_string().as_bytes())?;
            k
        }
        Err(e) => return Err(e.into()),
    };
    Ok((key, enc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentConfig;

    #[test]
    fn create_save_load() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AgentConfig {
            state_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let paths = Paths::resolve(&cfg);
        paths.prepare().unwrap();
        let id = Identity::create(
            &paths,
            DeviceId::parse("x1-0001").unwrap(),
            "我的电脑".into(),
        )
        .unwrap();
        assert!(Identity::load(&paths).unwrap().is_none());
        id.save(&paths).unwrap();
        let back = Identity::load(&paths).unwrap().unwrap();
        assert_eq!(back.device_id, id.device_id);
        assert_eq!(back.key.public(), id.key.public());
        assert!(!back.is_ready());
        assert!(!format!("{back:?}").contains("seed"));
    }
}
