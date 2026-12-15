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
    /// `hive-agent` + `hive` CLI with management features.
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
