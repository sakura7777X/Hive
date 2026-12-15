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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct IdentityFile {
    device_id: DeviceId,
    name: String,
    root: Option<PublicKey>,
    server: Option<String>,
    manager_link: Option<ManagerLink>,
    pending: Option<Pending>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enroll_failed: Option<EnrollFailed>,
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
        let text = match std::fs::read_to_string(paths.identity()) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let file: IdentityFile = serde_json::from_str(&text)?;
        let (key, enc) = load_or_create_keys(paths)?;
        let chain: Option<BadgeChain> = match std::fs::read_to_string(paths.chain()) {
            Ok(t) => Some(serde_json::from_str(&t)?),
            Err(_) => None,
        };
        let badge = chain
            .as_ref()
            .and_then(|c| c.leaf())
            .and_then(|b| b.decode_unverified().ok());
        Ok(Some(Identity {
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
            badge,
        }))
    }

    pub fn save(&self, paths: &Paths) -> anyhow::Result<()> {
        let file = IdentityFile {
            device_id: self.device_id.clone(),
            name: self.name.clone(),
            root: self.root.clone(),
            server: self.server.clone(),
            manager_link: self.manager_link.clone(),
            pending: self.pending.clone(),
            enroll_failed: self.enroll_failed.clone(),
        };
        // The badge first, then the identity that stops waiting for it: a crash or a failed
        // write in between leaves "badge saved, still waiting", which the background task
        // settles by asking again (the issuer hands the same badge to the same key). The
        // other order could leave neither a badge nor a wait (review N-03).
        if let Some(c) = &self.chain {
            write_private(&paths.chain(), serde_json::to_string_pretty(c)?.as_bytes())?;
        }
        write_private(
            &paths.identity(),
            serde_json::to_string_pretty(&file)?.as_bytes(),
        )?;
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
