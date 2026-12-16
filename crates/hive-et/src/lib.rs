//! # hive-et — the road
//!
//! Everything that knows about EasyTier lives in this crate (CLAUDE.md §2: swapping the
//! road later must only touch this module). Other crates speak in terms of
//! `hive_proto::net::NetworkAssignment` and `hive_proto::heartbeat::NetStatus`.
//!
//! - [`config`]     NetworkAssignment + local options → EasyTier TOML + environment
//! - [`cli`]        `easytier-cli -o json …` wrapper (status, credentials)
//! - [`phone`]      the config file for the official EasyTier phone app
//! - [`supervisor`] runs one `easytier-core --config-dir …` process, restarts it, applies changes
//! - [`status`]     EasyTier peer/route rows → `NetStatus`
//!
//! Facts this crate relies on are recorded in `docs/findings/easytier-lab.md` (v2.6.4).
//! Items marked 未验证 there are kept behind options with safe defaults.

pub mod cli;
pub mod config;
pub mod phone;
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
/// (it prints `network_secret` in INFO logs and in `node info`/`node config`), and mask
/// our network names (`hv-…`): revoked devices must not learn the current one (D-24).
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
            out.push_str(&mask_network_names(line));
        }
        out.push('\n');
    }
    out
}

/// `… network hv-7Qm2xK9pLa not found` → `… network hv-<…> not found`.
fn mask_network_names(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(i) = rest.find("hv-") {
        let starts_word = rest[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        out.push_str(&rest[..i + 3]);
        rest = &rest[i + 3..];
        if starts_word {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .unwrap_or(rest.len());
            if end > 0 {
                out.push_str("<…>");
                rest = &rest[end..];
            }
        }
    }
    out.push_str(rest);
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

    #[test]
    fn scrub_masks_network_names() {
        let s = super::scrub("join hv-7Qm2xK9pLa failed (\"hv-Ab_c-9\"), shv-x stays\nhv-");
        assert!(!s.contains("7Qm2xK9pLa") && !s.contains("Ab_c-9"));
        assert!(s.contains("join hv-<…> failed (\"hv-<…>\"), shv-x stays"));
        assert!(s.ends_with("hv-\n"));
    }
}
