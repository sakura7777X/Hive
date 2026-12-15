//! The WebSocket to the front desk: through the HTTP proxy the environment names (agent
//! sandboxes and office networks often let nothing else out), or directly when there is none
//! or it does not work. TLS runs end to end inside, with the same certificate check on both
//! ways, so a proxy learns only the desk's name. Downloads and enrollment use `reqwest`,
//! which follows the same variables.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, client_async_tls_with_config};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

const PROXY_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECT_TIMEOUT: Duration = Duration::from_secs(20);

/// An `http://` proxy that understands CONNECT. No `Debug`: it may hold a password.
#[derive(Clone, PartialEq, Eq)]
struct Proxy {
    addr: String,
    auth: Option<String>,
}

/// Open the WebSocket at `url` (`wss://…` or `ws://…`).
pub async fn websocket(url: &str, config: WebSocketConfig) -> anyhow::Result<Socket> {
    let parsed = Url::parse(url)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("no host in the desk address"))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("no port in the desk address"))?;
    let proxy = (parsed.scheme() == "wss")
        .then(|| from_env(host, |k| std::env::var(k).ok()))
        .flatten();
    open(url, config, proxy, host, port).await
}

/// One try through the proxy, up to and including the WebSocket handshake (some proxies
/// agree to connect and then break off); if it fails for any reason, one direct try.
async fn open(
    url: &str,
    config: WebSocketConfig,
    proxy: Option<Proxy>,
    host: &str,
    port: u16,
) -> anyhow::Result<Socket> {
    if let Some(p) = proxy {
        let through = async { handshake(url, config, tunnel(&p, host, port).await?).await };
        match timeout(PROXY_TIMEOUT, through).await {
            Ok(Ok(ws)) => return Ok(ws),
            Ok(Err(e)) => tracing::info!("the system proxy did not help ({e}); going direct"),
            Err(_) => tracing::info!("the system proxy is too slow; going direct"),
        }
    }
    let direct = async {
        let s = TcpStream::connect((host.trim_matches(['[', ']']), port)).await?;
        s.set_nodelay(true)?;
        handshake(url, config, s).await
    };
    timeout(DIRECT_TIMEOUT, direct)
        .await
        .map_err(|_| anyhow::anyhow!("connect timeout"))?
}

async fn handshake(url: &str, config: WebSocketConfig, s: TcpStream) -> anyhow::Result<Socket> {
    Ok(client_async_tls_with_config(url, s, Some(config), None)
        .await?
        .0)
}

async fn tunnel(p: &Proxy, host: &str, port: u16) -> anyhow::Result<TcpStream> {
    let mut s = TcpStream::connect(&p.addr).await?;
    s.set_nodelay(true)?;
    let auth = p.auth.as_ref().map_or(String::new(), |a| {
        format!("Proxy-Authorization: Basic {a}\r\n")
    });
    s.write_all(
        format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n").as_bytes(),
    )
    .await?;
    // Byte by byte, so nothing that belongs to the tunnel is read with the answer.
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        anyhow::ensure!(head.len() < 8192, "answer too long");
        head.push(s.read_u8().await?);
    }
    let status = head.split(|b| *b == b' ').nth(1).unwrap_or_default();
    anyhow::ensure!(
        status == b"200",
        "it answered {}",
        String::from_utf8_lossy(&status[..status.len().min(3)])
    );
    Ok(s)
}

/// The proxy for `host` from the usual variables; `NO_PROXY` is honoured.
fn from_env(host: &str, var: impl Fn(&str) -> Option<String>) -> Option<Proxy> {
    let get = |name: &str| {
        [name.to_string(), name.to_uppercase()]
            .iter()
            .find_map(|n| var(n).filter(|v| !v.trim().is_empty()))
    };
    let excluded = get("no_proxy").is_some_and(|list| {
        list.split(',').map(str::trim).any(|rule| {
            let name = rule.trim_start_matches('.');
            rule == "*"
                || (!name.is_empty()
                    && (host.eq_ignore_ascii_case(name)
                        || host
                            .to_ascii_lowercase()
                            .ends_with(&format!(".{}", name.to_ascii_lowercase()))))
        })
    });
    if excluded {
        return None;
    }
    let text = get("https_proxy").or_else(|| get("all_proxy"))?;
    let text = text.trim();
    let url = if text.contains("://") {
        Url::parse(text)
    } else {
        Url::parse(&format!("http://{text}"))
    }
    .ok()
    .filter(|u| u.scheme() == "http")?;
    let auth = (!url.username().is_empty()).then(|| {
        let mut pair = percent_decode(url.username());
        pair.push(b':');
        pair.extend(percent_decode(url.password().unwrap_or_default()));
        STANDARD.encode(pair)
    });
    Some(Proxy {
        addr: format!("{}:{}", url.host_str()?, url.port_or_known_default()?),
        auth,
    })
}

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| s.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(hex.unwrap_or(b[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use tokio::net::TcpListener;

    /// One connection: read a CONNECT head and answer it (a proxy), then be the desk if
    /// `desk` is set, otherwise hang up. Returns the head.
    async fn fake(
        answer: Option<&'static str>,
        desk: bool,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut head = Vec::new();
            if let Some(answer) = answer {
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(s.read_u8().await.unwrap());
                }
                s.write_all(answer.as_bytes()).await.unwrap();
            }
            if desk {
                let mut ws = tokio_tungstenite::accept_async(s).await.unwrap();
                ws.send("hello".into()).await.unwrap();
            }
            String::from_utf8(head).unwrap()
        });
        (addr, task)
    }

    async fn greeted(ws: anyhow::Result<Socket>) -> bool {
        matches!(ws.unwrap().next().await, Some(Ok(m)) if m.to_text().is_ok_and(|t| t == "hello"))
    }

    #[tokio::test]
    async fn the_desk_is_reached_through_the_proxy() {
        let (addr, seen) = fake(Some("HTTP/1.1 200 OK\r\nVia: x\r\n\r\n"), true).await;
        let env = format!("http://me:p%40ss@{addr}");
        let p = from_env("hive.example.com", |k| {
            (k == "https_proxy").then(|| env.clone())
        });
        // The desk's own address goes nowhere here: only the proxy can have answered.
        let url = "ws://hive.example.com:443/x";
        assert!(greeted(open(url, Default::default(), p, "hive.example.com", 443).await).await);
        let head = seen.await.unwrap();
        assert!(head.starts_with("CONNECT hive.example.com:443 HTTP/1.1\r\n"));
        assert!(head.contains("Proxy-Authorization: Basic bWU6cEBzcw==\r\n")); // me:p@ss
    }

    #[tokio::test]
    async fn a_proxy_that_refuses_or_breaks_off_is_skipped() {
        for answer in ["HTTP/1.1 403 Forbidden\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n"] {
            let (proxy, _task) = fake(Some(answer), false).await;
            let (desk, _task) = fake(None, true).await;
            let port = desk.rsplit_once(':').unwrap().1.parse().unwrap();
            let p = from_env("127.0.0.1", |k| (k == "HTTPS_PROXY").then(|| proxy.clone()));
            assert!(p.is_some());
            let url = format!("ws://{desk}/x");
            assert!(greeted(open(&url, Default::default(), p, "127.0.0.1", port).await).await);
        }
    }

    #[test]
    fn the_usual_variables_are_followed() {
        let pick = |host: &str, vars: &[(&str, &str)]| {
            from_env(host, |k| {
                vars.iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            })
            .map(|p| p.addr)
        };
        let host = "hive.example.com";
        assert_eq!(pick(host, &[]), None);
        assert_eq!(pick(host, &[("https_proxy", "")]), None);
        assert_eq!(
            pick(host, &[("ALL_PROXY", "proxy.local:3128")]).as_deref(),
            Some("proxy.local:3128")
        );
        // Only plain HTTP proxies: anything else means a direct connection.
        assert_eq!(
            pick(host, &[("https_proxy", "socks5://127.0.0.1:1080")]),
            None
        );
        for (rule, used) in [
            ("localhost,127.0.0.1", true),
            ("ample.com", true),
            ("example.com", false),
            (".example.com", false),
            ("HIVE.example.com", false),
            ("*", false),
        ] {
            let vars = [("https_proxy", "http://10.0.0.1:3128"), ("no_proxy", rule)];
            assert_eq!(pick(host, &vars).is_some(), used, "{rule}");
        }
    }
}
