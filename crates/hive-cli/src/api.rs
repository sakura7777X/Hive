use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use url::{Host, Url};
use zeroize::Zeroizing;

fn token_path() -> Result<PathBuf> {
    let state = match std::env::var_os("HIVE_STATE_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => default_state_dir()?,
    };
    Ok(state.join("local-api.token"))
}

#[cfg(windows)]
fn default_state_dir() -> Result<PathBuf> {
    Ok(
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()))
            .join("Hive"),
    )
}

#[cfg(unix)]
fn default_state_dir() -> Result<PathBuf> {
    // SAFETY: geteuid takes no arguments and cannot fail.
    let root = unsafe { libc::geteuid() == 0 };
    let base = if root {
        PathBuf::from("/")
    } else {
        std::env::home_dir().context("找不到主目录，请指定 --token-file")?
    };
    Ok(base.join(if cfg!(target_os = "macos") {
        "Library/Application Support/Hive"
    } else if root {
        "var/lib/hive"
    } else {
        ".local/share/hive"
    }))
}

fn local_url(input: &str) -> Result<Url> {
    let mut url = Url::parse(input).context("--api 地址格式不对")?;
    ensure!(
        url.scheme() == "http"
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "--api 只接受本机 HTTP 地址，如 http://127.0.0.1:7480"
    );
    match url.host() {
        Some(Host::Ipv4(ip)) if ip.is_loopback() => (),
        Some(Host::Ipv6(ip)) if ip.is_loopback() => (),
        Some(Host::Domain("localhost")) => url.set_host(Some("127.0.0.1"))?,
        _ => bail!("为保护口令，--api 只能连接本机管家"),
    }
    Ok(url)
}

pub struct Api {
    client: Client,
    base: Url,
}

impl Api {
    pub fn new(input: &str, file: Option<PathBuf>) -> Result<Self> {
        let base = local_url(input)?;
        let path = match file {
            Some(path) => path,
            None => token_path()?,
        };
        let token = Zeroizing::new(
            std::fs::read_to_string(path)
                .context("读不到管家口令，请检查管家是否启动或指定 --token-file")?,
        );
        ensure!(!token.trim().is_empty(), "管家口令文件为空");
        let mut auth = HeaderValue::from_str(&format!("Bearer {}", token.trim()))
            .context("管家口令格式不对")?;
        auth.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, auth);
        // Workspace reqwest requires an explicit provider even for loopback HTTP.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .default_headers(headers)
            .build()?;
        Ok(Self { client, base })
    }

    // Never join a user-provided URL onto the authenticated client.
    pub fn request(&self, method: Method, path: &str) -> RequestBuilder {
        let mut url = self.base.clone();
        url.set_path(path);
        self.client.request(method, url)
    }

    pub async fn get(&self, path: &str) -> Result<Value> {
        json_response(self.request(Method::GET, path)).await
    }

    pub async fn post(&self, path: &str, body: &impl Serialize) -> Result<Value> {
        json_response(self.request(Method::POST, path).json(body)).await
    }

    /// POST to a route whose 409 Conflict body carries a safe desk refusal message
    /// (e.g. `POST /ui/v1/holds/{id}`).
    pub async fn post_with_conflict(&self, path: &str, body: &impl Serialize) -> Result<Value> {
        self.post_explained(path, body, false).await
    }

    /// Send a request whose 409 Conflict body carries a safe desk refusal message.
    pub async fn send_with_conflict(&self, req: RequestBuilder) -> Result<Value> {
        let response = req
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("无法连接本机管家，请检查服务和 --api"))?;
        if response.status() == StatusCode::CONFLICT {
            let err: Value = response.json().await.unwrap_or(Value::Null);
            if let Some(why) = err["message"].as_str().filter(|s| !s.is_empty()) {
                bail!("前台拒绝了请求：{why}");
            }
            bail!("HTTP 409：当前状态不允许此操作");
        }
        check_status(response.status())?;
        parse_json(response).await
    }

    /// Like [`Self::post_with_conflict`], and also shows the reason of a 422 when `checks`
    /// is set. Only for `POST /cli/v1/rollout`, whose 422 reasons are the agent's pre-checks:
    /// fixed text plus the canary id and versions the user gave, never secrets (review M-06).
    pub async fn post_explained(
        &self,
        path: &str,
        body: &impl Serialize,
        checks: bool,
    ) -> Result<Value> {
        let response = self
            .request(Method::POST, path)
            .json(body)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("无法连接本机管家，请检查服务和 --api"))?;
        if response.status() == StatusCode::CONFLICT {
            let err: Value = response.json().await.unwrap_or(Value::Null);
            if let Some(why) = err["message"].as_str().filter(|s| !s.is_empty()) {
                bail!("前台拒绝了请求：{why}");
            }
            bail!("HTTP 409：当前状态不允许此操作");
        }
        if checks && response.status() == StatusCode::UNPROCESSABLE_ENTITY {
            let err: Value = response.json().await.unwrap_or(Value::Null);
            if let Some(why) = err["message"].as_str().filter(|s| !s.is_empty()) {
                bail!("请求没通过检查：{why}");
            }
            bail!("HTTP 422：请检查参数和完整设备编号");
        }
        check_status(response.status())?;
        parse_json(response).await
    }

    pub async fn device(&self, id: &str) -> Result<String> {
        if id == "me" {
            return self.get("/ui/v1/local").await?["device_id"]
                .as_str()
                .map(str::to_owned)
                .context("这台设备还没入网");
        }
        Ok(segment(id)?.to_owned())
    }
}

pub fn segment(s: &str) -> Result<&str> {
    ensure!(
        !s.is_empty()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
        "设备或申请编号格式不对"
    );
    Ok(s)
}

fn check_status(status: StatusCode) -> Result<()> {
    // Error bodies can contain echoed input (e.g. an enrollment code).
    if !status.is_success() {
        let hint = match status.as_u16() {
            401 => "口令不对，请检查 --token-file",
            403 => "没有权限",
            404 => "找不到设备、文件或接口",
            409 => "当前状态不允许此操作",
            413 => "文件太大；不走道路的设备一次最多 50 MB",
            400 | 422 => "请检查参数和完整设备编号",
            429 => "操作太频繁，请稍后重试",
            502..=504 => "请检查设备连接、授权和请求参数",
            _ => "管家没有完成操作",
        };
        bail!("HTTP {}：{hint}", status.as_u16());
    }
    Ok(())
}

pub async fn send(req: RequestBuilder) -> Result<Response> {
    let response = req
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("无法连接本机管家，请检查服务和 --api"))?;
    check_status(response.status())?;
    Ok(response)
}

async fn parse_json(response: Response) -> Result<Value> {
    if response.status() == StatusCode::NO_CONTENT {
        return Ok(json!({"ok":true}));
    }
    let value: Value = response.json().await.context("管家没有返回有效的 JSON")?;
    if value["ok"] == false {
        // The desk says why (e.g. which agents must be upgraded before a switch).
        match value["error"]["message"].as_str() {
            Some(why) => bail!("前台拒绝了请求：{why}"),
            None => bail!("前台拒绝了请求，请检查权限和参数"),
        }
    }
    Ok(value)
}

pub async fn json_response(req: RequestBuilder) -> Result<Value> {
    parse_json(send(req).await?).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_never_leaves_loopback() {
        for bad in [
            "http://localhost.example",
            "http://localhost@evil.test",
            "file:///x",
            "http://127.0.0.1/?token=x",
            "http://127.0.0.1/a",
        ] {
            assert!(local_url(bad).is_err());
        }
        assert_eq!(
            local_url("http://localhost:7480").unwrap().host_str(),
            Some("127.0.0.1")
        );
        assert!(local_url("http://[::1]").is_ok());
    }
}
