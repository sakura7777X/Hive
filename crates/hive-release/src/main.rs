//! `hive-release` — the update-signing tool (plan §13.4, iron rule 3).
//!
//! The update key signs release manifests; agents only install artifacts listed in a manifest
//! that verifies against the public key built into them (`HIVE_UPDATE_PUBKEY`). The private
//! seed lives only in CI's encrypted secrets — never on the VPS, never in the repository.
//!
//! - `keygen <seed-file>`: make a key pair once, on the owner's machine. The seed goes to a
//!   new private file (to paste into the CI secret `HIVE_UPDATE_SEED`, then delete); the
//!   public key is printed (repository variable `HIVE_UPDATE_PUBKEY`, desk `update_pubkey`).
//! - `sign`: in CI, with `HIVE_UPDATE_SEED` in the environment — hash the built artifacts and
//!   print the signed `ReleaseManifest`.
//! - `verify`: check a signed manifest against a public key (and optionally the files).

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use clap::{Parser, Subcommand};
use hive_crypto::{DeviceKey, sha256_hex, verify_by};
use hive_proto::PublicKey;
use hive_proto::release::{Artifact, CliArtifact, Package, ReleaseManifest};
use hive_proto::signed::Signed;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "hive-release",
    version,
    about = "Sign Hive release manifests with the update key"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Make the update key pair (once). Writes the private seed to a new file.
    Keygen {
        /// Where to write the private seed (must not exist yet).
        seed_file: PathBuf,
    },
    /// Hash artifacts and print the signed manifest (reads HIVE_UPDATE_SEED).
    Sign {
        /// SemVer of this release, e.g. 0.2.0.
        #[arg(long)]
        version: String,
        /// Pinned EasyTier version shipped with it.
        #[arg(long, default_value = "2.6.4")]
        easytier: String,
        #[arg(long, default_value = "")]
        notes: String,
        /// Where devices download the files from (the file name is appended).
        #[arg(long)]
        base_url: String,
        /// `<target>:<full|compact|desktop|easytier|cli>:<path>`, repeatable.
        #[arg(long = "artifact", required = true)]
        artifacts: Vec<String>,
        /// Unix time to record (default: now).
        #[arg(long)]
        published_at: Option<i64>,
    },
    /// Check a signed manifest (and, with --dir, the files next to it).
    Verify {
        manifest: PathBuf,
        /// `ed25519:…` public key.
        #[arg(long)]
        pubkey: String,
        /// Directory holding the artifact files (matched by file name).
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Keygen { seed_file } => keygen(&seed_file),
        Cmd::Sign {
            version,
            easytier,
            notes,
            base_url,
            artifacts,
            published_at,
        } => {
            let seed = std::env::var("HIVE_UPDATE_SEED")
                .map(Zeroizing::new)
                .context("HIVE_UPDATE_SEED is not set")?;
            let key = key_from_seed(&seed)?;
            let manifest = manifest(
                &version,
                &easytier,
                &notes,
                &base_url,
                &artifacts,
                published_at.unwrap_or_else(now),
            )?;
            println!("{}", serde_json::to_string_pretty(&key.sign(&manifest))?);
            Ok(())
        }
        Cmd::Verify {
            manifest,
            pubkey,
            dir,
        } => {
            let m = verify(&manifest, &pubkey, dir.as_deref())?;
            if m.cli.is_empty() {
                println!("OK: {} ({} artifacts)", m.version, m.artifacts.len());
            } else {
                println!(
                    "OK: {} ({} artifacts, {} cli)",
                    m.version,
                    m.artifacts.len(),
                    m.cli.len()
                );
            }
            Ok(())
        }
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn keygen(seed_file: &Path) -> Result<()> {
    let key = DeviceKey::generate();
    let seed = Zeroizing::new(STANDARD.encode(key.expose_seed().as_slice()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(seed_file)
        .with_context(|| {
            format!(
                "{} already exists or cannot be created",
                seed_file.display()
            )
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(seed.as_bytes())?;
    f.sync_all()?;
    println!("public key: {}", key.public());
    println!("private seed written to {}", seed_file.display());
    println!("Put the file's content into the CI secret HIVE_UPDATE_SEED, then delete the file.");
    Ok(())
}

fn key_from_seed(b64: &str) -> Result<DeviceKey> {
    let bytes = Zeroizing::new(STANDARD.decode(b64.trim()).context("seed is not base64")?);
    let seed: &[u8; 32] = bytes
        .as_slice()
        .try_into()
        .ok()
        .context("seed must be 32 bytes")?;
    Ok(DeviceKey::from_seed(seed))
}

fn package(s: &str) -> Result<Package> {
    Ok(match s {
        "full" => Package::Full,
        "compact" => Package::Compact,
        "desktop" => Package::Desktop,
        "easytier" => Package::EasyTier,
        other => bail!("unknown package {other:?}"),
    })
}

fn manifest(
    version: &str,
    easytier: &str,
    notes: &str,
    base_url: &str,
    specs: &[String],
    published_at: i64,
) -> Result<ReleaseManifest> {
    ensure!(
        version.split('.').count() == 3 && !version.starts_with('v'),
        "version must be SemVer without a leading v"
    );
    let base = base_url.trim_end_matches('/');
    let mut artifacts = Vec::new();
    let mut cli = Vec::new();
    for spec in specs {
        let mut parts = spec.splitn(3, ':');
        let (Some(target), Some(pkg), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            bail!("artifact must be <target>:<package>:<path>, got {spec:?}");
        };
        let path = PathBuf::from(path);
        let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("artifact path has no file name")?;
        let url = format!("{base}/{name}");
        let sha256 = sha256_hex(&bytes);
        let size = bytes.len() as u64;
        if pkg == "cli" {
            cli.push(CliArtifact {
                target: target.to_string(),
                url,
                sha256,
                size,
            });
        } else {
            artifacts.push(Artifact {
                target: target.to_string(),
                package: package(pkg)?,
                url,
                sha256,
                size,
            });
        }
    }
    Ok(ReleaseManifest {
        v: 1,
        version: version.to_string(),
        published_at,
        easytier_version: easytier.to_string(),
        notes: notes.to_string(),
        artifacts,
        cli,
    })
}

fn verify_file(dir: &Path, url: &str, sha256: &str, size: u64) -> Result<()> {
    let name = url.rsplit('/').next().unwrap_or_default();
    let bytes = std::fs::read(dir.join(name)).with_context(|| format!("missing {name}"))?;
    ensure!(
        sha256_hex(&bytes) == sha256 && bytes.len() as u64 == size,
        "{name} does not match the manifest"
    );
    Ok(())
}

fn verify(manifest: &Path, pubkey: &str, dir: Option<&Path>) -> Result<ReleaseManifest> {
    let signed: Signed<ReleaseManifest> = serde_json::from_slice(&std::fs::read(manifest)?)?;
    let key = PublicKey::parse(pubkey).context("bad public key")?;
    let m = verify_by(&signed, &key).context("signature does not verify with this key")?;
    if let Some(dir) = dir {
        for a in &m.artifacts {
            verify_file(dir, &a.url, &a.sha256, a.size)?;
        }
        for c in &m.cli {
            verify_file(dir, &c.url, &c.sha256, c.size)?;
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_then_verify_and_reject_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hive-agent-x86_64-unknown-linux-musl");
        std::fs::write(&file, b"binary").unwrap();
        let seed_file = dir.path().join("seed");
        keygen(&seed_file).unwrap();
        assert!(keygen(&seed_file).is_err(), "never overwrite a seed");
        let key = key_from_seed(&std::fs::read_to_string(&seed_file).unwrap()).unwrap();
        let m = manifest(
            "0.2.0",
            "2.6.4",
            "",
            "https://example.test/releases/0.2.0/",
            &[format!("x86_64-unknown-linux-musl:full:{}", file.display())],
            1,
        )
        .unwrap();
        assert_eq!(
            m.artifacts[0].url,
            "https://example.test/releases/0.2.0/hive-agent-x86_64-unknown-linux-musl"
        );
        let out = dir.path().join("manifest.json");
        std::fs::write(&out, serde_json::to_vec(&key.sign(&m)).unwrap()).unwrap();
        let pubkey = key.public().to_string();
        assert_eq!(verify(&out, &pubkey, Some(dir.path())).unwrap(), m);
        // Another key, or a changed file, fails.
        let other = DeviceKey::generate().public().to_string();
        assert!(verify(&out, &other, None).is_err());
        std::fs::write(&file, b"tampered").unwrap();
        assert!(verify(&out, &pubkey, Some(dir.path())).is_err());
        assert!(manifest("v0.2", "2.6.4", "", "x", &[], 1).is_err());
    }

    #[test]
    fn sign_and_verify_cli_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let agent = dir.path().join("hive-agent-x86_64-unknown-linux-musl");
        let cli = dir.path().join("hive-x86_64-unknown-linux-musl");
        std::fs::write(&agent, b"agent-binary").unwrap();
        std::fs::write(&cli, b"cli-binary").unwrap();
        let key = DeviceKey::generate();
        let m = manifest(
            "0.1.4",
            "2.6.4",
            "with cli",
            "https://example.test/releases/v0.1.4/",
            &[
                format!("x86_64-unknown-linux-musl:full:{}", agent.display()),
                format!("x86_64-unknown-linux-musl:cli:{}", cli.display()),
            ],
            42,
        )
        .unwrap();
        assert_eq!(m.artifacts.len(), 1);
        assert_eq!(m.cli.len(), 1);
        assert_eq!(m.cli[0].target, "x86_64-unknown-linux-musl");
        assert_eq!(
            m.cli[0].url,
            "https://example.test/releases/v0.1.4/hive-x86_64-unknown-linux-musl"
        );
        assert_eq!(m.cli[0].size, b"cli-binary".len() as u64);
        assert_eq!(m.cli[0].sha256, sha256_hex(b"cli-binary"));

        let out = dir.path().join("manifest.json");
        std::fs::write(&out, serde_json::to_vec(&key.sign(&m)).unwrap()).unwrap();
        let pubkey = key.public().to_string();
        assert_eq!(verify(&out, &pubkey, Some(dir.path())).unwrap(), m);

        // Tampering with or removing the CLI file must fail --dir verification.
        std::fs::write(&cli, b"tampered-cli").unwrap();
        assert!(verify(&out, &pubkey, Some(dir.path())).is_err());
        std::fs::remove_file(&cli).unwrap();
        assert!(verify(&out, &pubkey, Some(dir.path())).is_err());
    }
}
