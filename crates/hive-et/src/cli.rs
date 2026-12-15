//! `easytier-cli` wrapper. Always uses `-o json` (table output follows the OS language).
//!
//! Recorded shapes (v2.6.4, `docs/findings/easytier-lab.md` §10): numbers in `peer list`
//! are strings (`"-"` when unknown); `route list` `ipv4` has a prefix, `peer list` `ipv4`
//! does not; `credential list` on a non-admin node prints plain text.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::process::Command;

use crate::{EtError, scrub};

const CLI_TIMEOUT: Duration = Duration::from_secs(15);

/// Talks to one `easytier-core` process through its RPC portal.
#[derive(Clone, Debug)]
pub struct EtCli {
    bin: PathBuf,
    rpc_portal: String,
    instance: Option<String>,
}

/// A credential (过路卡) just issued by a management node.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuedCredential {
    pub credential_id: String,
    /// base64 private key; give it only to the device it is for.
    pub credential_secret: String,
}

impl std::fmt::Debug for IssuedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedCredential")
            .field("credential_id", &self.credential_id)
            .field("credential_secret", &"<redacted>")
            .finish()
    }
}

/// Options for `credential generate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRequest {
    /// Our own id for it (a UUID string); generating twice with the same id returns the same credential.
    pub credential_id: String,
    pub ttl_secs: u64,
    /// May this member relay for others (A/B/D: yes; X/C: no — plan §6.2).
    pub allow_relay: bool,
    pub groups: Vec<String>,
    /// One device per credential (`--reusable false`).
    pub reusable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialRow {
    pub credential_id: String,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub allow_relay: bool,
    #[serde(default)]
    pub expiry_unix: i64,
    #[serde(default)]
    pub reusable: bool,
}

/// One row of `peer list`, normalized.
#[derive(Clone, Debug, PartialEq)]
pub struct PeerRow {
    pub peer_id: String,
    pub ipv4: Option<String>,
    pub hostname: String,
    /// `"Local"` for this node itself; otherwise EasyTier's cost text (e.g. `"p2p"`, `"relay(2)"`).
    pub cost: String,
    pub latency_ms: Option<f64>,
    pub loss_rate: Option<f64>,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub tunnel_proto: Option<String>,
    pub version: Option<String>,
}

impl PeerRow {
    pub fn is_local(&self) -> bool {
        self.cost.eq_ignore_ascii_case("local")
    }
}

/// One row of `route list`, normalized.
#[derive(Clone, Debug, PartialEq)]
pub struct RouteRow {
    /// Without prefix length.
    pub ipv4: Option<String>,
    pub hostname: String,
    /// `None` when this is a direct neighbour or the local node.
    pub next_hop_ipv4: Option<String>,
    pub next_hop_hostname: Option<String>,
    pub path_len: u32,
    pub path_latency_ms: Option<f64>,
}

/// One configured peer address (`connector list`) and whether we are connected to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorRow {
    pub url: String,
    pub connected: bool,
}

/// `node info`, without the `config` field (it contains the network secret in plain text).
#[derive(Clone, Debug, PartialEq)]
pub struct NodeInfo {
    pub peer_id: String,
    pub ipv4: Option<String>,
    pub hostname: String,
    pub version: String,
    pub listeners: Vec<String>,
    pub public_ips: Vec<String>,
}

impl EtCli {
    pub fn new(bin: impl Into<PathBuf>, rpc_portal: impl Into<String>) -> Self {
        Self {
            bin: bin.into(),
            rpc_portal: rpc_portal.into(),
            instance: None,
        }
    }

    /// Select one network instance of a `--config-dir` process (`-n <instance_name>`).
    pub fn instance(mut self, name: impl Into<String>) -> Self {
        self.instance = Some(name.into());
        self
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }

    fn base_args(&self) -> Vec<String> {
        let mut a = vec![
            "-p".to_string(),
            self.rpc_portal.clone(),
            "-o".into(),
            "json".into(),
        ];
        if let Some(i) = &self.instance {
            a.push("-n".into());
            a.push(i.clone());
        }
        a
    }

    async fn run(&self, args: &[&str]) -> Result<String, EtError> {
        let cmd_label = args.iter().take(2).copied().collect::<Vec<_>>().join(" ");
        if !self.bin.exists() {
            return Err(EtError::BinaryMissing(self.bin.clone()));
        }
        let mut c = Command::new(&self.bin);
        c.args(self.base_args())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            // CREATE_NO_WINDOW: never flash a console window from the service or the app.
            c.creation_flags(0x0800_0000);
        }
        let child = c.spawn().map_err(|source| EtError::Spawn {
            what: "easytier-cli",
            source,
        })?;
        let out = tokio::time::timeout(CLI_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| EtError::Timeout {
                cmd: cmd_label.clone(),
            })??;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let msg = if stderr.trim().is_empty() {
                stdout.as_str()
            } else {
                &stderr
            };
            return Err(EtError::CliFailed {
                cmd: cmd_label,
                stderr: scrub(msg).chars().take(500).collect(),
            });
        }
        Ok(stdout)
    }

    async fn run_json(&self, args: &[&str]) -> Result<Value, EtError> {
        let label = args.iter().take(2).copied().collect::<Vec<_>>().join(" ");
        let text = self.run(args).await?;
        serde_json::from_str(text.trim()).map_err(|e| EtError::Parse {
            cmd: label,
            detail: format!("not json ({e})"),
        })
    }

    /// `easytier-cli --version` → e.g. `2.6.4-8428a89d`.
    pub async fn version(&self) -> Result<String, EtError> {
        let out = Command::new(&self.bin)
            .arg("--version")
            .stdin(Stdio::null())
            .output()
            .await
            .map_err(|source| EtError::Spawn {
                what: "easytier-cli",
                source,
            })?;
        let s = String::from_utf8_lossy(&out.stdout);
        Ok(s.split_whitespace().last().unwrap_or("").to_string())
    }

    pub async fn node_info(&self) -> Result<NodeInfo, EtError> {
        let v = self.run_json(&["node", "info"]).await?;
        Ok(parse_node_info(&v))
    }

    pub async fn peers(&self) -> Result<Vec<PeerRow>, EtError> {
        let v = self.run_json(&["peer", "list"]).await?;
        parse_peers(&v).ok_or_else(|| EtError::Parse {
            cmd: "peer list".into(),
            detail: "expected array".into(),
        })
    }

    /// Map each peer's EasyTier hostname to the `remote_addr` URLs of its open tunnels.
    ///
    /// Uses a separate `-v peer list` call because v2.6.4 `-v` switches the JSON schema from
    /// flat rows to raw RPC `{route, peer}` objects (missing the local row and summary fields).
    pub async fn peer_remotes(&self) -> Result<HashMap<String, Vec<String>>, EtError> {
        let v = self.run_json(&["-v", "peer", "list"]).await?;
        parse_peer_remotes(&v).ok_or_else(|| EtError::Parse {
            cmd: "-v peer list".into(),
            detail: "expected array".into(),
        })
    }

    pub async fn routes(&self) -> Result<Vec<RouteRow>, EtError> {
        let v = self.run_json(&["route", "list"]).await?;
        parse_routes(&v).ok_or_else(|| EtError::Parse {
            cmd: "route list".into(),
            detail: "expected array".into(),
        })
    }

    /// Configured peers and their state. v2.6.4 prints the RPC response as JSON:
    /// `[{"url":{"url":"tcp://…"},"status":0}]`, status 0 = CONNECTED (api_instance.proto).
    pub async fn connectors(&self) -> Result<Vec<ConnectorRow>, EtError> {
        let v = self.run_json(&["connector", "list"]).await?;
        parse_connectors(&v).ok_or_else(|| EtError::Parse {
            cmd: "connector list".into(),
            detail: "expected array".into(),
        })
    }

    /// Issue a credential on this (management) node.
    pub async fn credential_generate(
        &self,
        req: &CredentialRequest,
    ) -> Result<IssuedCredential, EtError> {
        let ttl = req.ttl_secs.to_string();
        let groups = req.groups.join(",");
        let reusable = if req.reusable { "true" } else { "false" };
        let mut args = vec![
            "credential",
            "generate",
            "--ttl",
            ttl.as_str(),
            "--credential-id",
            req.credential_id.as_str(),
            "--reusable",
            reusable,
        ];
        if req.allow_relay {
            args.push("--allow-relay");
        }
        if !groups.is_empty() {
            args.push("--groups");
            args.push(groups.as_str());
        }
        let v = self.run_json(&args).await?;
        serde_json::from_value(v).map_err(|e| EtError::Parse {
            cmd: "credential generate".into(),
            detail: e.to_string(),
        })
    }

    /// `easytier-cli` exits 0 even when the revocation is refused (`{"success": false}`,
    /// e.g. on a node that does not hold the credential), so the answer is read, not the
    /// exit code (lab: docs/findings/shared-secret-netns.md X7).
    pub async fn credential_revoke(&self, credential_id: &str) -> Result<(), EtError> {
        let text = self.run(&["credential", "revoke", credential_id]).await?;
        if revoke_succeeded(&text) {
            Ok(())
        } else {
            Err(EtError::CliFailed {
                cmd: "credential revoke".into(),
                stderr: "refused (success = false)".into(),
            })
        }
    }

    /// Active credentials on this management node (empty on non-admin nodes).
    pub async fn credential_list(&self) -> Result<Vec<CredentialRow>, EtError> {
        let text = self.run(&["credential", "list"]).await?;
        parse_credential_list(&text).ok_or_else(|| EtError::Parse {
            cmd: "credential list".into(),
            detail: "unexpected output".into(),
        })
    }
}

// ------------------------------------------------------------------ parsing (pure, tested)

fn s(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        Value::String(x) if x != "-" && !x.is_empty() => Some(x.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn f(v: &Value, k: &str) -> Option<f64> {
    match v.get(k)? {
        Value::Number(n) => n.as_f64(),
        Value::String(x) => x.trim_end_matches('%').trim().parse().ok(),
        _ => None,
    }
}

fn strip_prefix_len(ip: String) -> String {
    ip.split('/').next().unwrap_or("").to_string()
}

pub(crate) fn parse_node_info(v: &Value) -> NodeInfo {
    let list = |k: &str| -> Vec<String> {
        v.get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let public_ips = v
        .get("stun_info")
        .and_then(|x| x.get("public_ip"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    NodeInfo {
        peer_id: s(v, "peer_id").unwrap_or_default(),
        ipv4: s(v, "ipv4_addr").map(strip_prefix_len),
        hostname: s(v, "hostname").unwrap_or_default(),
        version: s(v, "version").unwrap_or_default(),
        listeners: list("listeners"),
        public_ips,
    }
}

pub(crate) fn parse_peers(v: &Value) -> Option<Vec<PeerRow>> {
    let arr = v.as_array()?;
    Some(
        arr.iter()
            .map(|p| PeerRow {
                peer_id: s(p, "id").unwrap_or_default(),
                ipv4: s(p, "ipv4").map(strip_prefix_len),
                hostname: s(p, "hostname").unwrap_or_default(),
                cost: s(p, "cost").unwrap_or_default(),
                latency_ms: f(p, "lat_ms"),
                loss_rate: f(p, "loss_rate"),
                rx_bytes: f(p, "rx_bytes").map(|x| x as u64),
                tx_bytes: f(p, "tx_bytes").map(|x| x as u64),
                tunnel_proto: s(p, "tunnel_proto"),
                version: s(p, "version"),
            })
            .collect(),
    )
}

pub(crate) fn parse_peer_remotes(v: &Value) -> Option<HashMap<String, Vec<String>>> {
    let arr = v.as_array()?;
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for item in arr {
        let Some(hostname) = item.get("route").and_then(|r| s(r, "hostname")) else {
            continue;
        };
        let Some(conns) = item
            .get("peer")
            .and_then(|p| p.get("conns"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for conn in conns {
            if conn.get("is_closed").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let url = conn
                .get("tunnel")
                .and_then(|t| t.get("remote_addr"))
                .and_then(|a| match a {
                    Value::String(u) => Some(u.as_str()),
                    o => o.get("url").and_then(Value::as_str),
                })
                .filter(|u| !u.is_empty());
            if let Some(url) = url {
                let entry = map.entry(hostname.clone()).or_default();
                if !entry.iter().any(|u| u == url) {
                    entry.push(url.to_string());
                }
            }
        }
    }
    Some(map)
}

pub(crate) fn parse_routes(v: &Value) -> Option<Vec<RouteRow>> {
    let arr = v.as_array()?;
    Some(
        arr.iter()
            .map(|r| RouteRow {
                ipv4: s(r, "ipv4").map(strip_prefix_len),
                hostname: s(r, "hostname").unwrap_or_default(),
                // v2.6.4 writes "DIRECT" for neighbours and "Local" for ourselves.
                next_hop_ipv4: s(r, "next_hop_ipv4")
                    .filter(|h| h != "DIRECT")
                    .map(strip_prefix_len),
                next_hop_hostname: s(r, "next_hop_hostname")
                    .filter(|h| h != "Local" && h != "DIRECT"),
                path_len: f(r, "path_len").unwrap_or(0.0) as u32,
                path_latency_ms: f(r, "path_latency"),
            })
            .collect(),
    )
}

pub(crate) fn parse_connectors(v: &Value) -> Option<Vec<ConnectorRow>> {
    let arr = v
        .as_array()
        .or_else(|| v.get("connectors").and_then(Value::as_array))?;
    Some(
        arr.iter()
            .filter_map(|c| {
                let url = match c.get("url")? {
                    Value::String(u) => u.clone(),
                    o => o.get("url")?.as_str()?.to_string(),
                };
                let connected = match c.get("status") {
                    Some(Value::Number(n)) => n.as_i64() == Some(0),
                    Some(Value::String(t)) => t.eq_ignore_ascii_case("connected"),
                    // proto3 omits default values: a missing status is CONNECTED (0).
                    None => true,
                    _ => false,
                };
                Some(ConnectorRow { url, connected })
            })
            .collect(),
    )
}

/// `{"success": false}` is a refusal; anything else that exited 0 counts as done (no
/// recorded success output other than the JSON object).
pub(crate) fn revoke_succeeded(text: &str) -> bool {
    match serde_json::from_str::<Value>(text.trim()) {
        Ok(v) => v.get("success").and_then(Value::as_bool) != Some(false),
        Err(_) => true,
    }
}

pub(crate) fn parse_credential_list(text: &str) -> Option<Vec<CredentialRow>> {
    let t = text.trim();
    if t.is_empty() || t.starts_with("No active credentials") {
        return Some(Vec::new());
    }
    let v: Value = serde_json::from_str(t).ok()?;
    let list = v
        .get("credentials")
        .cloned()
        .unwrap_or(Value::Array(vec![]));
    serde_json::from_value(list).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_refused_revocation_is_an_error() {
        assert!(!revoke_succeeded("{\"success\": false}\n"));
        assert!(revoke_succeeded("{\"success\": true}"));
        assert!(revoke_succeeded(""));
    }

    #[test]
    fn parses_recorded_shapes() {
        let node = json!({"peer_id":4074273145u64,"ipv4_addr":"10.77.0.1/24","hostname":"smoke-admin",
            "stun_info":{"public_ip":["203.0.113.7"]},"listeners":["tcp://127.0.0.1:47011"],
            "config":"network_secret = \"SHOULD-NOT-LEAK\"","version":"2.6.4-8428a89d"});
        let n = parse_node_info(&node);
        assert_eq!(n.ipv4.as_deref(), Some("10.77.0.1"));
        assert_eq!(n.public_ips, vec!["203.0.113.7"]);
        assert!(!format!("{n:?}").contains("SHOULD-NOT-LEAK"));

        let peers = json!([{"cidr":"10.77.1.2/24","ipv4":"10.77.1.2","hostname":"M1","cost":"Local","lat_ms":"-",
            "loss_rate":"-","rx_bytes":"-","tx_bytes":"-","tunnel_proto":"-","nat_type":"Unknown","id":"2761720453","version":"2.6.4"},
            {"ipv4":"10.77.1.3","hostname":"M2","cost":"p2p","lat_ms":"12.5","loss_rate":"0.0","rx_bytes":"1024","tx_bytes":"2048","tunnel_proto":"udp","id":"5"}]);
        let p = parse_peers(&peers).unwrap();
        assert!(p[0].is_local());
        assert_eq!(p[0].latency_ms, None);
        assert_eq!(p[1].latency_ms, Some(12.5));
        assert_eq!(p[1].rx_bytes, Some(1024));

        let routes = json!([{"ipv4":"10.77.1.2/24","hostname":"M1","next_hop_ipv4":"-","next_hop_hostname":"Local","path_len":0,"path_latency":0},
            {"ipv4":"10.77.1.9/24","hostname":"M9","next_hop_ipv4":"10.77.1.3","next_hop_hostname":"M2","path_len":2,"path_latency":40}]);
        let r = parse_routes(&routes).unwrap();
        assert_eq!(r[0].ipv4.as_deref(), Some("10.77.1.2"));
        assert_eq!(r[0].next_hop_hostname, None);
        assert_eq!(r[1].next_hop_ipv4.as_deref(), Some("10.77.1.3"));
        assert_eq!(r[1].path_len, 2);

        let direct = json!([{"ipv4":"10.77.1.3/24","hostname":"M2","next_hop_ipv4":"DIRECT","next_hop_hostname":"DIRECT","path_len":1,"path_latency":3}]);
        let d = parse_routes(&direct).unwrap();
        assert_eq!(d[0].next_hop_hostname, None);
        assert_eq!(d[0].next_hop_ipv4, None);

        let conns = json!([{"url":{"url":"tcp://public.example:11010"},"status":0},
            {"url":{"url":"tcp://hive.example:11020"},"status":1},{"url":{"url":"udp://x:1"}}]);
        let c = parse_connectors(&conns).unwrap();
        assert_eq!(c.len(), 3);
        assert!(c[0].connected && !c[1].connected && c[2].connected);
        assert_eq!(c[1].url, "tcp://hive.example:11020");

        assert_eq!(
            parse_credential_list("No active credentials\n").unwrap(),
            vec![]
        );
        let cl = parse_credential_list(r#"{"credentials":[{"credential_id":"9099","groups":["g"],"allow_relay":true,"expiry_unix":1797169838,"allowed_proxy_cidrs":[],"reusable":false}]}"#).unwrap();
        assert_eq!(cl[0].credential_id, "9099");
        assert!(cl[0].allow_relay);
    }

    #[test]
    fn parses_verbose_peer_remotes() {
        // Anonymized EasyTier v2.6.4 `easytier-cli -o json -v peer list` shape.
        let verbose = json!([
            {
                "route": {
                    "peer_id": 3408859545u64,
                    "ipv4_addr": null,
                    "cost": 1,
                    "hostname": "PublicServer_relay-east_server"
                },
                "peer": {
                    "peer_id": 3408859545u64,
                    "conns": [
                        {
                            "tunnel": {
                                "tunnel_type": "tcp",
                                "local_addr": { "url": "tcp://192.0.2.10:40953" },
                                "remote_addr": { "url": "tcp://relay-east.example:11010" },
                                "resolved_remote_addr": { "url": "tcp://198.51.100.10:11010" }
                            },
                            "is_client": true,
                            "is_closed": false
                        },
                        {
                            "tunnel": {
                                "tunnel_type": "tcp",
                                "remote_addr": { "url": "tcp://closed.example:11010" }
                            },
                            "is_client": true,
                            "is_closed": true
                        }
                    ]
                }
            },
            {
                "route": {
                    "peer_id": 111,
                    "hostname": "PublicServer_relay-far"
                },
                "peer": null
            }
        ]);
        let remotes = parse_peer_remotes(&verbose).unwrap();
        assert_eq!(
            remotes.get("PublicServer_relay-east_server"),
            Some(&vec!["tcp://relay-east.example:11010".to_string()])
        );
        assert!(!remotes.contains_key("PublicServer_relay-far"));
    }

    #[test]
    fn credential_debug_is_redacted() {
        let c = IssuedCredential {
            credential_id: "x".into(),
            credential_secret: "TOPSECRET".into(),
        };
        assert!(!format!("{c:?}").contains("TOPSECRET"));
    }
}
