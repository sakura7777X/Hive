//! # hive-et — the road
//!
//! Everything that knows about EasyTier lives in this crate (CLAUDE.md §2: swapping the
//! road later must only touch this module). Other crates speak in terms of
//! `hive_proto::net::NetworkAssignment` and `hive_proto::heartbeat::NetStatus`.
//!
//! - [`config`]     NetworkAssignment + local options → EasyTier TOML + environment
//! - [`cli`]        `easytier-cli -o json …` wrapper (status, credentials)
//! - [`supervisor`] runs one `easytier-core --config-dir …` process, restarts it, applies changes
//! - [`status`]     EasyTier peer/route rows → `NetStatus`
//!
//! Facts this crate relies on are recorded in `docs/findings/easytier-lab.md` (v2.6.4).
//! Items marked 未验证 there are kept behind options with safe defaults.

pub mod cli;
pub mod config;
pub mod status;
pub mod supervisor;

use std::path::PathBuf;

/// The EasyTier release this Hive version is tested with (plan §13.5).
pub const PINNED_EASYTIER_VERSION: &str = "2.6.4";

#[derive(Debug, thiserror::Error)]
pub enum EtError {
    #[error("easytier binary not found: {0}")]
    BinaryMissing(PathBuf),
    #[error("could not start {what}: {source}")]
    Spawn {
        what: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("easytier-cli {cmd} failed: {stderr}")]
    CliFailed { cmd: String, stderr: String },
    #[error("easytier-cli {cmd} timed out")]
    Timeout { cmd: String },
    #[error("unexpected easytier-cli output for {cmd}: {detail}")]
    Parse { cmd: String, detail: String },
    #[error("invalid assignment: {0}")]
    InvalidAssignment(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// Remove anything that looks like a secret from text that came out of EasyTier
/// (it prints `network_secret` in INFO logs and in `node info`/`node config`).
pub fn scrub(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("secret")
            || lower.contains("credential")
            || lower.contains("private_key")
            || lower.contains("privatekey")
        {
            out.push_str("<line hidden: may contain a secret>");
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn scrub_hides_secret_lines() {
        let t = "ok line\nnetwork_secret = \"abc\"\nCredential: xyz\nfine";
        let s = super::scrub(t);
        assert!(!s.contains("abc"));
        assert!(!s.contains("xyz"));
        assert!(s.contains("ok line"));
        assert!(s.contains("fine"));
    }
}
