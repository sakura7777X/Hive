//! Calling other agents directly over the road (mutual TLS with pinned keys).
//! No-TUN devices reach peers through EasyTier's local SOCKS5 proxy.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hive_crypto::DeviceKey;
use hive_proto::envelope::{ErrorBody, Letter, Reply};
use hive_proto::exec::ExecEvent;
use hive_proto::signed::Signed;

use crate::tls::PinStore;

#[derive(Clone)]
pub struct PeerClient {
    http: reqwest::Client,
}

impl PeerClient {
    /// `socks5_base`: on a no-TUN device, our peer port; each network has its own local
    /// proxy and the destination's address picks it (`hive_et::config::socks5_port`).
    pub fn new(
        key: &DeviceKey,
        pins: Arc<PinStore>,
        socks5_base: Option<u16>,
    ) -> anyhow::Result<Self> {
        let tls = crate::tls::client_config(key, pins)?;
        let mut b = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(60))
            .no_proxy();
        if let Some(base) = socks5_base {
            b = b.proxy(reqwest::Proxy::custom(move |url| {
                let host = url.host_str()?;
                let port = hive_et::config::socks5_port(base, host);
                format!("socks5h://127.0.0.1:{port}")
                    .parse::<reqwest::Url>()
                    .ok()
            }));
        }
        Ok(Self { http: b.build()? })
    }

    /// The peer itself answered with a typed error. That answer is final: sending the same
    /// letter again through the front desk reaches the same device and only hides the
    /// reason (on the real network a 403 came back as 502/422 after the detour). Only a
    /// failed delivery (no connection, timeout, TLS) is worth the detour.
    pub fn answered(e: &anyhow::Error) -> bool {
        e.downcast_ref::<ErrorBody>().is_some()
    }

    fn url(ip: IpAddr, port: u16, path: &str) -> String {
        match ip {
            IpAddr::V4(v4) => format!("https://{v4}:{port}{path}"),
            IpAddr::V6(v6) => format!("https://[{v6}]:{port}{path}"),
        }
    }

    async fn check(resp: reqwest::Response) -> anyhow::Result<reqwest::Response> {
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        // The peer's own typed refusal (e.g. forbidden): keep it typed, see `answered`.
        if let Ok(body) = serde_json::from_str::<ErrorBody>(&text) {
            return Err(body.into());
        }
        anyhow::bail!(
            "peer answered {status}: {}",
            text.chars().take(300).collect::<String>()
        )
    }

    /// A plain letter (status, ps, list, delete, grants, requests…).
    pub async fn letter(
        &self,
        ip: IpAddr,
        port: u16,
        letter: &Letter,
    ) -> anyhow::Result<Signed<Reply>> {
        let resp = self
            .http
            .post(Self::url(ip, port, "/peer/v1/letter"))
            .timeout(Duration::from_secs(60))
            .json(letter)
            .send()
            .await?;
        Ok(Self::check(resp).await?.json().await?)
    }

    /// Upload: the letter rides in a header, the file streams as the body.
    pub async fn put(
        &self,
        ip: IpAddr,
        port: u16,
        letter: &Letter,
        body: reqwest::Body,
    ) -> anyhow::Result<Signed<Reply>> {
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(letter)?);
        let resp = self
            .http
            .post(Self::url(ip, port, "/peer/v1/put"))
            .header("hive-letter", header)
            .body(body)
            .send()
            .await?;
        Ok(Self::check(resp).await?.json().await?)
    }

    /// Download: returns the streaming response (body = file bytes).
    pub async fn get(
        &self,
        ip: IpAddr,
        port: u16,
        letter: &Letter,
    ) -> anyhow::Result<reqwest::Response> {
        let resp = self
            .http
            .post(Self::url(ip, port, "/peer/v1/get"))
            .json(letter)
            .send()
            .await?;
        Self::check(resp).await
    }

    /// Run a command; `on_event` receives the streamed output.
    pub async fn exec(
        &self,
        ip: IpAddr,
        port: u16,
        letter: &Letter,
        mut on_event: impl FnMut(ExecEvent),
    ) -> anyhow::Result<()> {
        use futures::StreamExt;
        let resp = self
            .http
            .post(Self::url(ip, port, "/peer/v1/exec"))
            .json(letter)
            .send()
            .await?;
        let resp = Self::check(resp).await?;
        let mut stream = resp.bytes_stream();
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            buf.extend_from_slice(&chunk?);
            while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                if let Ok(ev) = serde_json::from_slice::<ExecEvent>(&line) {
                    on_event(ev);
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn line_download(
        &self,
        ip: IpAddr,
        port: u16,
        request: &crate::update::LineDownload,
    ) -> anyhow::Result<reqwest::Response> {
        self.http
            .post(Self::url(ip, port, "/peer/v1/line/update"))
            .json(request)
            .timeout(Duration::from_secs(300))
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("private line download failed"))
    }

    /// C → its B: enrollment over the private line (no badge yet).
    pub async fn line_post<T: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        ip: IpAddr,
        port: u16,
        path: &str,
        body: &T,
    ) -> anyhow::Result<R> {
        let resp = self
            .http
            .post(Self::url(ip, port, path))
            .json(body)
            .timeout(Duration::from_secs(60))
            .send()
            .await?;
        Ok(Self::check(resp).await?.json().await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_proto::envelope::ErrorCode;

    fn response(status: u16, body: &str) -> reqwest::Response {
        axum::http::Response::builder()
            .status(status)
            .body(body.to_owned())
            .unwrap()
            .into()
    }

    #[tokio::test]
    async fn a_typed_refusal_is_final_and_a_bare_failure_is_not() {
        let refused = r#"{"code":"forbidden","message":"c1 may not use files.public here"}"#;
        let e = PeerClient::check(response(403, refused)).await.unwrap_err();
        assert!(PeerClient::answered(&e));
        assert_eq!(
            e.downcast_ref::<ErrorBody>().unwrap().code,
            ErrorCode::Forbidden
        );
        // A proxy's or an old peer's plain error page is not the device's answer.
        let e = PeerClient::check(response(502, "Bad Gateway"))
            .await
            .unwrap_err();
        assert!(!PeerClient::answered(&e));
        assert!(PeerClient::check(response(200, "{}")).await.is_ok());
    }
}
