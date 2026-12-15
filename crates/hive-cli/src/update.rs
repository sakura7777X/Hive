use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use hive_proto::release::ReleaseManifest;
use hive_proto::signed::Signed;
use reqwest::Client;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use url::Url;

use crate::api::Api;

const MANIFEST_MAX: usize = 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

enum ManifestSource<'a> {
    Https(Url),
    File(&'a Path),
}

fn classify_source(input: &str) -> Result<ManifestSource<'_>> {
    if let Ok(url) = Url::parse(input) {
        if url.scheme() == "https" {
            ensure!(
                url.host().is_some() && url.username().is_empty() && url.password().is_none(),
                "清单网址格式不对，请提供完整的 https:// 网址"
            );
            return Ok(ManifestSource::Https(url));
        }
        // Single-letter schemes like `c:` are Windows drive paths, not URLs.
        if url.scheme().len() > 1 {
            bail!("清单网址只支持 https://");
        }
    } else if input.contains("://") {
        bail!("清单网址只支持 https://");
    }
    Ok(ManifestSource::File(Path::new(input)))
}

async fn read_file_bytes(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    tokio::fs::File::open(path)
        .await
        .with_context(|| format!("无法打开清单文件 {}", path.display()))?
        .take((MANIFEST_MAX + 1) as u64)
        .read_to_end(&mut bytes)
        .await
        .with_context(|| format!("读取清单文件失败 {}", path.display()))?;
    ensure!(bytes.len() <= MANIFEST_MAX, "清单文件超过 1 MiB 限制");
    Ok(bytes)
}

async fn fetch_https_bytes(url: Url) -> Result<Vec<u8>> {
    // Workspace reqwest uses rustls without a default provider.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            attempt.error("跳转次数过多")
        } else if attempt.url().scheme() != "https" {
            attempt.error("清单网址只允许跳转到 https://")
        } else {
            attempt.follow()
        }
    });
    // Fresh unauthenticated client so the local bearer token never leaves loopback.
    let client = Client::builder()
        .redirect(policy)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .context("下载清单失败，请检查网址和网络连接")?;
    ensure!(
        resp.status().is_success(),
        "下载清单失败：HTTP {}",
        resp.status().as_u16()
    );
    if let Some(len) = resp.content_length() {
        ensure!(len <= MANIFEST_MAX as u64, "清单文件超过 1 MiB 限制");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("下载清单中断")? {
        ensure!(
            bytes.len().saturating_add(chunk.len()) <= MANIFEST_MAX,
            "清单文件超过 1 MiB 限制"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub async fn load_manifest(source: &str) -> Result<Signed<ReleaseManifest>> {
    let bytes = match classify_source(source)? {
        ManifestSource::Https(url) => fetch_https_bytes(url).await?,
        ManifestSource::File(path) => read_file_bytes(path).await?,
    };
    let manifest: Signed<ReleaseManifest> =
        serde_json::from_slice(&bytes).context("清单不是有效的签名 manifest.json")?;
    manifest
        .decode_unverified()
        .context("清单内容不是有效的 ReleaseManifest")?;
    Ok(manifest)
}

pub async fn push(
    api: &Api,
    source: &str,
    canary: &[String],
    wait_secs: u64,
    replace: bool,
) -> Result<Value> {
    let manifest = load_manifest(source).await?;
    let mut resolved = Vec::with_capacity(canary.len());
    for dev in canary {
        resolved.push(api.device(dev).await?);
    }
    api.post_explained(
        "/cli/v1/rollout",
        &json!({
            "manifest": manifest,
            "canary": resolved,
            "wait_secs": wait_secs,
            "replace": replace,
        }),
        true,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_classification_allows_only_https_urls_and_local_paths() {
        assert!(matches!(
            classify_source("https://example.test/releases/v0.2.0/manifest.json").unwrap(),
            ManifestSource::Https(_)
        ));
        for local in [
            "manifest.json",
            "./manifest.json",
            "/var/www/manifest.json",
            r"C:\releases\manifest.json",
            "C:/releases/manifest.json",
        ] {
            assert!(
                matches!(classify_source(local).unwrap(), ManifestSource::File(_)),
                "{local}"
            );
        }
        for bad in [
            "http://example.test/manifest.json",
            "ftp://example.test/manifest.json",
            "file:///etc/passwd",
            "file:/etc/passwd",
            "http://",
            "https://",
            "https://user:pass@example.test/manifest.json",
        ] {
            assert!(classify_source(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn local_manifest_over_one_mib_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b' '; MANIFEST_MAX + 1]).unwrap();
        let err = load_manifest(big.to_str().unwrap()).await.unwrap_err();
        assert!(err.to_string().contains("1 MiB"), "{err}");
    }
}
