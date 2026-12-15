//! Signed releases and rollouts (plan §13).
//!
//! - A **release manifest** is produced and signed by CI with the update key (never on the
//!   VPS). Devices only install artifacts listed in a manifest that verifies against the
//!   update public key built into them.
//! - A **rollout order** is signed by an A: which devices get which version, in stages.

use serde::{Deserialize, Serialize};

use crate::ids::{DeviceId, Nonce, UnixTime};
use crate::signed::SignedType;

/// Which install package an artifact belongs to (plan §14.1: one general package + the C package).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Package {
    /// `hive-agent` with management features (CLI binaries live in [`ReleaseManifest::cli`]).
    Full,
    /// The C package (management code compiled out).
    Compact,
    /// The desktop app (Windows/macOS).
    Desktop,
    /// The bundled EasyTier binaries pinned to this release.
    EasyTier,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// Rust target triple, e.g. `x86_64-unknown-linux-musl`.
    pub target: String,
    pub package: Package,
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

/// A standalone `hive` CLI binary for a target platform.
///
/// Kept in its own field on [`ReleaseManifest`] instead of adding a new [`Package`]
/// variant: 0.1.3 agents reject the entire manifest if they see an unknown `Package`
/// variant, whereas they ignore unknown struct fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliArtifact {
    /// Rust target triple, e.g. `x86_64-unknown-linux-musl`.
    pub target: String,
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub v: u8,
    /// SemVer, e.g. `0.3.1`.
    pub version: String,
    pub published_at: UnixTime,
    /// Pinned EasyTier version shipped with this release, e.g. `2.6.4`.
    pub easytier_version: String,
    pub notes: String,
    pub artifacts: Vec<Artifact>,
    /// Standalone `hive` CLI binaries per target. Omitted from JSON when empty; kept
    /// separate from `artifacts` so 0.1.3 agents can still deserialize the manifest
    /// (they reject unknown `Package` variants, but ignore unknown fields).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cli: Vec<CliArtifact>,
}

impl SignedType for ReleaseManifest {
    const DOMAIN: &'static str = "hive/release/v1";
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutStage {
    /// Explicit devices for this stage (e.g. the canary, or the C devices next to the
    /// last 100 % batch). Desks before 0.1.2 accept either devices or `percent`, not both.
    #[serde(default)]
    pub devices: Vec<DeviceId>,
    /// Percentage of the remaining eligible devices (0–100).
    #[serde(default)]
    pub percent: u8,
    /// How long the previous stage must stay healthy before this one starts.
    pub wait_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutOrder {
    pub v: u8,
    pub id: Nonce,
    pub version: String,
    /// Hex SHA-256 of the signed manifest payload being rolled out.
    pub manifest_sha256: String,
    pub stages: Vec<RolloutStage>,
    pub issuer: DeviceId,
    pub issued_at: UnixTime,
}

impl SignedType for RolloutOrder {
    const DOMAIN: &'static str = "hive/rollout/v1";
}

/// `update.apply` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateApplyParams {
    pub manifest: crate::signed::Signed<ReleaseManifest>,
    /// Install only when idle (default true). The owner's devices always ask first.
    #[serde(default = "yes")]
    pub when_idle: bool,
}

fn yes() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_field_is_omitted_when_empty_and_ignored_by_old_manifest_schema() {
        let without_cli = ReleaseManifest {
            v: 1,
            version: "0.1.4".into(),
            published_at: 1_700_000_000,
            easytier_version: "2.6.4".into(),
            notes: "release".into(),
            artifacts: vec![Artifact {
                target: "x86_64-unknown-linux-musl".into(),
                package: Package::Full,
                url: "https://example.test/hive-agent".into(),
                sha256: "a".repeat(64),
                size: 123,
            }],
            cli: vec![],
        };
        let json_without_cli = serde_json::to_value(&without_cli).unwrap();
        assert!(json_without_cli.get("cli").is_none());
        let decoded_without_cli: ReleaseManifest =
            serde_json::from_value(json_without_cli).unwrap();
        assert_eq!(decoded_without_cli, without_cli);

        let with_cli = ReleaseManifest {
            cli: vec![CliArtifact {
                target: "x86_64-unknown-linux-musl".into(),
                url: "https://example.test/hive".into(),
                sha256: "b".repeat(64),
                size: 456,
            }],
            ..without_cli
        };
        let json_with_cli = serde_json::to_string(&with_cli).unwrap();
        let roundtrip: ReleaseManifest = serde_json::from_str(&json_with_cli).unwrap();
        assert_eq!(roundtrip, with_cli);

        // Mirrors the 0.1.3 ReleaseManifest schema (no `cli` field): it must still
        // deserialize a manifest carrying `cli` entries without error.
        #[derive(Debug, PartialEq, Eq, Deserialize)]
        struct LegacyReleaseManifest {
            v: u8,
            version: String,
            published_at: UnixTime,
            easytier_version: String,
            notes: String,
            artifacts: Vec<Artifact>,
        }
        let legacy: LegacyReleaseManifest = serde_json::from_str(&json_with_cli).unwrap();
        assert_eq!(legacy.v, 1);
        assert_eq!(legacy.version, "0.1.4");
        assert_eq!(legacy.published_at, 1_700_000_000);
        assert_eq!(legacy.easytier_version, "2.6.4");
        assert_eq!(legacy.notes, "release");
        assert_eq!(legacy.artifacts, with_cli.artifacts);
    }
}
