mod access;
mod api;
mod exec;
mod files;
mod mcp;
mod output;
mod phone;
mod root;
mod update;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Parser, Subcommand, ValueEnum};
use hive_proto::envelope::{Action, FallbackMode};
use hive_proto::limits::{AVATAR_MAX, ROAD_OPEN_PORTS_MAX};
use hive_proto::net::{OpenPorts, PortRange};
use reqwest::Method;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;

use api::{Api, json_response, segment};
use files::Remote;

#[derive(Parser)]
#[command(name = "hive", version, about = "通过本机管家管理 Hive 设备")]
struct Cli {
    /// 只在标准输出写 JSON
    #[arg(long, global = true)]
    json: bool,
    /// 本机管家地址
    #[arg(
        long,
        global = true,
        env = "HIVE_API",
        hide_env_values = true,
        default_value = "http://127.0.0.1:7480"
    )]
    api: String,
    /// 本机管家口令文件
    #[arg(long, global = true)]
    token_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Entry,
}

#[derive(Subcommand)]
enum Entry {
    #[command(flatten)]
    Agent(Command),
    /// 通过标准输入输出提供 MCP 工具
    Mcp,
    /// 仅供本人在离线终端使用的房产证工具
    #[command(subcommand)]
    Root(root::Root),
}

#[derive(Subcommand)]
enum Command {
    /// 查看本机或指定设备状态
    Status { dev: Option<String> },
    /// 查看设备列表
    Devices,
    /// 查看进程
    Ps {
        dev: String,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// 执行一次命令：hive exec b02 -- df -h
    Exec(exec::Exec),
    /// 上传文件，例如 hive put a.txt b02:/public/
    Put { local: PathBuf, remote: Remote },
    /// 下载文件到本机文件或目录
    Get { remote: Remote, local: PathBuf },
    /// 列出文件，例如 hive ls me:/public/
    Ls { remote: Remote },
    /// 删除指定文件
    Rm { remote: Remote },
    /// 申请权限或提交文字申请
    Request(access::Request),
    /// 查看待办
    Inbox,
    /// 批准待办
    Approve(access::Approve),
    /// 拒绝待办
    Deny(access::Deny),
    /// 主动授权，默认一小时
    Allow(access::Allow),
    /// 查看本机发出的授权
    Grants,
    /// 收回某个授权，all 表示全部收回
    RevokeGrant { id: String },
    /// 创建一次性邀请码
    Invite {
        #[arg(long, value_parser = ["X", "B", "D", "S"])]
        role: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "24h", value_parser = invite_hours)]
        ttl: u64,
    },
    /// 管理网页登录
    #[command(subcommand)]
    Web(Web),
    /// 吊销设备工牌
    Revoke {
        dev: String,
        #[arg(long)]
        reason: String,
    },
    /// 推送或管理软件更新
    #[command(subcommand)]
    Update(Update),
    /// 通知所有设备断开道路
    DisconnectAll,
    /// 通知所有设备恢复道路
    ReconnectAll,
    /// 切换兜底中继
    Fallback { mode: Mode },
    /// 立即给全网换锁（新的网络名和密码）；加 --admission 同时切换入网方式
    Rekey {
        /// cards = 过路卡（默认方式），shared = 共享密码
        #[arg(long, value_parser = ["cards", "shared"])]
        admission: Option<String>,
    },
    /// 查看或处理被拦下的高危操作（仅本人可用）
    Held {
        #[command(subcommand)]
        action: Option<HeldAction>,
    },
    /// 管理专线
    #[command(subcommand)]
    C(Line),
    /// 管理手机（通过官方 EasyTier App 入网）
    #[command(subcommand)]
    Phone(phone::Phone),
    /// 修改设备名称、备注或头像
    Meta {
        dev: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        avatar: Option<PathBuf>,
    },
    /// 查看本机审计记录
    Audit {
        #[arg(long)]
        limit: Option<u32>,
    },
    /// 凭邀请码或工牌入网
    Enroll { code: String },
    /// 生成任命申请码
    AppointRequest {
        #[arg(long)]
        name: String,
    },
    /// 停止或启动本机道路
    Road {
        #[arg(value_parser = ["stop", "start"])]
        what: String,
    },
    /// 查看设置，开关公共文件夹或调整本机主网端口
    Settings {
        #[arg(long, value_parser = ["on", "off"])]
        public_shelf: Option<String>,
        /// 替换额外开放的 TCP 端口，逗号分隔；改动会短暂重启本机道路
        #[arg(long, value_delimiter = ',', value_parser = clap::value_parser!(u16).range(1..))]
        road_tcp: Option<Vec<u16>>,
        /// 替换额外开放的 UDP 端口，逗号分隔
        #[arg(long, value_delimiter = ',', value_parser = clap::value_parser!(u16).range(1..))]
        road_udp: Option<Vec<u16>>,
        /// 只给我自己的设备开的 TCP 端口或端口段
        #[arg(long, value_delimiter = ',')]
        own_tcp: Option<Vec<PortRange>>,
        /// 只给我自己的设备开的 UDP 端口或端口段
        #[arg(long, value_delimiter = ',')]
        own_udp: Option<Vec<PortRange>>,
        /// 开关 tailremote 所需端口（仅自己的设备：TCP 7444、UDP 49152-65535）
        #[arg(long, value_parser = ["on", "off"])]
        tailremote: Option<String>,
        /// 关闭所有额外开放的道路端口（含只给自己设备开的）
        #[arg(long, conflicts_with_all = ["road_tcp", "road_udp", "own_tcp", "own_udp"])]
        road_clear: bool,
    },
}

#[derive(Subcommand)]
enum Web {
    /// 生成一次性网页登录密钥
    Invite {
        #[arg(long)]
        name: String,
    },
    /// 解除 IP 或浏览器指纹的封禁
    Unban {
        #[arg(long, required_unless_present = "fingerprint")]
        ip: Option<std::net::IpAddr>,
        #[arg(long)]
        fingerprint: Option<String>,
    },
}

#[derive(Subcommand)]
enum Update {
    /// 推送已签名的更新清单
    Push {
        /// manifest.json 本地路径或 https:// 网址
        manifest: String,
        /// 先推给哪台金丝雀设备（必填，可多次指定，支持 me）
        #[arg(long, required = true)]
        canary: Vec<String>,
        /// 每一批健康多久后再推下一批（金丝雀 → 25% → 全部），默认 30m
        #[arg(long, default_value = "30m", value_parser = access::seconds)]
        wait: u64,
        /// 替换正在进行的推送（不加时，有推送在进行就拒绝）
        #[arg(long)]
        replace: bool,
    },
}

#[derive(Subcommand)]
enum HeldAction {
    /// 放行指定编号的操作
    Release { id: u64 },
    /// 不放行指定编号的操作
    Drop { id: u64 },
}

#[derive(Subcommand)]
enum Line {
    /// 创建专线并生成邀请码
    Add {
        #[arg(long)]
        name: String,
    },
    /// 查看已有专线
    List,
    /// 移除指定专线
    Remove { c: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    On,
    Off,
    Auto,
}

/// Checked before anything is sent: a code that lost a piece while it was copied otherwise
/// looks like a network failure. Says nothing of the code but its length.
fn whole_code(code: &str) -> Result<()> {
    use hive_proto::invite::{BADGE_CODE_PREFIX, C_INVITE_CODE_PREFIX, INVITE_CODE_PREFIX};
    let code = code.trim();
    let prefix = [INVITE_CODE_PREFIX, C_INVITE_CODE_PREFIX, BADGE_CODE_PREFIX]
        .into_iter()
        .find(|p| {
            code.strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('-'))
        })
        .context("这不是完整的 Hive 邀请码：开头应该是 HIVE1-、HIVEC1- 或 HIVEBADGE1-")?;
    anyhow::ensure!(
        hive_proto::signed::decode_code::<Value>(prefix, code).is_ok(),
        "邀请码不完整或有错字（收到 {} 个字符），还没有发出去，码没有用掉。\
         请把整段重新复制一次再试",
        code.chars().filter(|c| !c.is_whitespace()).count()
    );
    Ok(())
}

const TAILREMOTE_TCP: PortRange = PortRange {
    first: 7444,
    last: 7444,
};
const TAILREMOTE_UDP: PortRange = PortRange {
    first: 49152,
    last: 65535,
};

fn subtract_range(list: Vec<PortRange>, cut: PortRange) -> Vec<PortRange> {
    let mut out = Vec::with_capacity(list.len());
    for r in list {
        if r.last < cut.first || r.first > cut.last {
            out.push(r);
        } else {
            if r.first < cut.first {
                out.push(PortRange {
                    first: r.first,
                    last: cut.first - 1,
                });
            }
            if r.last > cut.last {
                out.push(PortRange {
                    first: cut.last + 1,
                    last: r.last,
                });
            }
        }
    }
    out
}

fn invite_hours(ttl: &str) -> Result<u64> {
    let seconds = access::seconds(ttl)?;
    ensure!(
        seconds.is_multiple_of(3600) && seconds <= 30 * 86400,
        "invite 只支持整小时，最长 30 天"
    );
    Ok(seconds / 3600)
}

async fn png(path: &Path) -> Result<String> {
    let mut bytes = Vec::new();
    tokio::fs::File::open(path)
        .await
        .context("无法打开头像")?
        .take(AVATAR_MAX as u64)
        .read_to_end(&mut bytes)
        .await?;
    ensure!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"), "头像需要 PNG 文件");
    let url = format!("data:image/png;base64,{}", STANDARD.encode(bytes));
    ensure!(url.len() <= AVATAR_MAX, "头像编码后不能超过 96 KB");
    Ok(url)
}

impl Command {
    async fn run(&self, api: &Api, live: bool) -> Result<Value> {
        match self {
            Self::Status { dev: None } => api.get("/ui/v1/local").await,
            Self::Status { dev: Some(dev) } => {
                api.get(&format!("/cli/v1/status/{}", segment(dev)?)).await
            }
            Self::Devices => api.get("/ui/v1/devices").await,
            Self::Ps { dev, limit } => {
                api.post(
                    &format!("/ui/v1/devices/{}/ps", segment(dev)?),
                    &json!({"limit":limit}),
                )
                .await
            }
            Self::Exec(exec) => Ok(serde_json::to_value(exec.run(api, live).await?)?),
            Self::Put { local, remote } => remote.clone().put(api, local).await,
            Self::Get { remote, local } => remote.get(api, local).await,
            Self::Ls { remote } => remote.list(api).await,
            Self::Rm { remote } => remote.remove(api).await,
            Self::Request(r) => r.run(api).await,
            Self::Inbox => api.get("/ui/v1/inbox").await,
            Self::Approve(a) => a.run(api).await,
            Self::Deny(d) => d.run(api).await,
            Self::Allow(a) => a.run(api).await,
            Self::Grants => api.get("/ui/v1/grants").await,
            Self::RevokeGrant { id } => {
                json_response(
                    api.request(Method::DELETE, &format!("/ui/v1/grants/{}", segment(id)?)),
                )
                .await
            }
            Self::Invite { role, name, ttl } => {
                api.post(
                    "/cli/v1/invite",
                    &json!({"role":role,"name":name,"ttl_hours":ttl}),
                )
                .await
            }
            Self::Web(Web::Invite { name }) => {
                api.post("/cli/v1/web-invite", &json!({"name":name})).await
            }
            Self::Web(Web::Unban { ip, fingerprint }) => {
                api.post(
                    "/cli/v1/desk",
                    &json!({
                        "action":Action::WebUnban, "params":{"ip":ip,"fingerprint":fingerprint}
                    }),
                )
                .await
            }
            Self::Revoke { dev, reason } => {
                ensure!(!reason.trim().is_empty(), "请填写吊销原因");
                api.post(
                    "/cli/v1/revoke",
                    &json!({"device":api.device(dev).await?, "reason":reason}),
                )
                .await
            }
            Self::Update(Update::Push {
                manifest,
                canary,
                wait,
                replace,
            }) => update::push(api, manifest, canary, *wait, *replace).await,
            Self::DisconnectAll | Self::ReconnectAll => {
                let action = if matches!(self, Self::DisconnectAll) {
                    Action::NetDisconnect
                } else {
                    Action::NetReconnect
                };
                api.post("/cli/v1/broadcast", &json!({"action":action}))
                    .await
            }
            Self::Fallback { mode } => {
                let mode = match mode {
                    Mode::On => FallbackMode::ForceOn,
                    Mode::Off => FallbackMode::ForceOff,
                    Mode::Auto => FallbackMode::Auto,
                };
                api.post(
                    "/cli/v1/desk",
                    &json!({"action":Action::RelayFallback,"params":{"mode":mode}}),
                )
                .await
            }
            Self::Rekey { admission } => {
                let params = match admission.as_deref() {
                    Some("cards") => json!({"admission":"credential"}),
                    Some(_) => json!({"admission":"shared"}),
                    None => json!({}),
                };
                api.post(
                    "/cli/v1/desk",
                    &json!({"action":Action::RoadRekey,"params":params}),
                )
                .await
            }
            Self::Held { action: None } => api.get("/ui/v1/holds").await,
            Self::Held {
                action: Some(HeldAction::Release { id }),
            } => {
                api.post_with_conflict(&format!("/ui/v1/holds/{id}"), &json!({"release":true}))
                    .await
            }
            Self::Held {
                action: Some(HeldAction::Drop { id }),
            } => {
                api.post_with_conflict(&format!("/ui/v1/holds/{id}"), &json!({"release":false}))
                    .await
            }
            Self::C(Line::Add { name }) => api.post("/cli/v1/c/add", &json!({"name":name})).await,
            Self::C(Line::List) => api.get("/cli/v1/c").await,
            Self::C(Line::Remove { c }) => api.post("/cli/v1/c/remove", &json!({"c":c})).await,
            Self::Phone(phone) => phone.run(api).await,
            Self::Meta {
                dev,
                name,
                note,
                avatar,
            } => {
                ensure!(
                    name.is_some() || note.is_some() || avatar.is_some(),
                    "meta 至少需要修改一项"
                );
                let avatar = match avatar {
                    Some(path) => Some(png(path).await?),
                    None => None,
                };
                let device = api.device(dev).await?;
                api.post(
                    &format!("/ui/v1/devices/{dev}/meta"),
                    &json!({
                        "device":device,"name":name,"note":note,"avatar":avatar
                    }),
                )
                .await
            }
            Self::Audit { limit } => {
                json_response(
                    api.request(Method::GET, "/cli/v1/audit")
                        .query(&[("limit", limit)]),
                )
                .await
            }
            Self::Enroll { code } => {
                whole_code(code)?;
                let since = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs() as i64);
                match api.post("/ui/v1/local/enroll", &json!({"code":code})).await {
                    // The agent's error text is never shown (it can echo the code); the
                    // outcome it saved during this attempt is.
                    Err(e) => match api.get("/ui/v1/local").await {
                        Ok(s) if s["enroll_failed"]["at"].as_i64() >= Some(since) => {
                            match output::enroll_failed(&s) {
                                Some(why) => anyhow::bail!("这次{why}"),
                                None => Err(e),
                            }
                        }
                        _ => Err(e),
                    },
                    ok => ok,
                }
            }
            Self::AppointRequest { name } => {
                api.post("/cli/v1/appoint-request", &json!({"name":name}))
                    .await
            }
            Self::Road { what } => {
                json_response(api.request(Method::POST, &format!("/ui/v1/local/road/{what}"))).await
            }
            Self::Settings {
                public_shelf,
                road_tcp,
                road_udp,
                own_tcp,
                own_udp,
                tailremote,
                road_clear,
            } => {
                let path = "/ui/v1/local/settings";
                let mut settings = api.get(path).await?;
                let edit_ports = *road_clear
                    || road_tcp.is_some()
                    || road_udp.is_some()
                    || own_tcp.is_some()
                    || own_udp.is_some()
                    || tailremote.is_some();
                if public_shelf.is_none() && !edit_ports {
                    return Ok(settings);
                }
                ensure!(
                    settings["public_shelf_open"].is_boolean(),
                    "无法确认原有设置"
                );
                if let Some(switch) = public_shelf {
                    settings["public_shelf_open"] = json!(switch == "on");
                }
                let mut expected_own: Option<OpenPorts> = None;
                if edit_ports {
                    let mut ports: OpenPorts =
                        serde_json::from_value(settings["road_open"].clone())
                            .context("本机管家未返回道路端口设置，请检查版本")?;
                    if *road_clear {
                        ports = OpenPorts::default();
                    }
                    if let Some(tcp) = road_tcp {
                        ports.tcp.clone_from(tcp);
                    }
                    if let Some(udp) = road_udp {
                        ports.udp.clone_from(udp);
                    }
                    if let Some(tcp) = own_tcp {
                        ports.own_tcp.clone_from(tcp);
                    }
                    if let Some(udp) = own_udp {
                        ports.own_udp.clone_from(udp);
                    }
                    if let Some(switch) = tailremote {
                        if switch == "on" {
                            ports.own_tcp.push(TAILREMOTE_TCP);
                            ports.own_udp.push(TAILREMOTE_UDP);
                        } else {
                            ports.own_tcp = subtract_range(ports.own_tcp, TAILREMOTE_TCP);
                            ports.own_udp = subtract_range(ports.own_udp, TAILREMOTE_UDP);
                        }
                    }
                    let ports = ports.normalized(&[]).map_err(|_| {
                        anyhow::anyhow!(
                            "额外开放的端口（含端口段）合计最多 {ROAD_OPEN_PORTS_MAX} 项"
                        )
                    })?;
                    if !ports.own_tcp.is_empty() || !ports.own_udp.is_empty() {
                        expected_own = Some(ports.clone());
                    }
                    settings["road_open"] = json!(ports);
                }
                let updated = json_response(api.request(Method::PUT, path).json(&settings)).await?;
                if let Some(expected) = expected_own {
                    let got: OpenPorts =
                        serde_json::from_value(updated["road_open"].clone()).unwrap_or_default();
                    ensure!(
                        got.own_tcp == expected.own_tcp && got.own_udp == expected.own_udp,
                        "本机管家版本太旧，不支持这个设置，请先更新"
                    );
                }
                Ok(updated)
            }
        }
    }
}

async fn run(cli: Cli) -> Result<i32> {
    if let Entry::Root(root) = cli.command {
        root.run(cli.json)?;
        return Ok(0);
    }
    let api = Api::new(&cli.api, cli.token_file)?;
    let Entry::Agent(command) = cli.command else {
        mcp::serve(api).await?;
        return Ok(0);
    };
    let value = command.run(&api, !cli.json).await?;
    output::show(&command, &value, cli.json)?;
    if matches!(command, Command::Exec(_)) {
        return Ok(value["exit_code"].as_i64().unwrap_or(1) as i32);
    }
    Ok(0)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let cli = Cli::parse();
    let code = run(cli).await.unwrap_or_else(|e| {
        eprintln!("hive：{e}");
        1
    });
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn arguments() {
        Cli::command().debug_assert();
        assert!(
            Cli::try_parse_from(["hive", "exec", "b02", "--script", "echo abc", "--", "df"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["hive", "exec", "b02"]).is_err());
        assert!(Cli::try_parse_from(["hive", "invite", "--role", "A", "--name", "new"]).is_err());
        assert!(Cli::try_parse_from(["hive", "held"]).is_ok());
        assert!(Cli::try_parse_from(["hive", "held", "release", "1"]).is_ok());
        assert!(Cli::try_parse_from(["hive", "held", "drop", "2"]).is_ok());
        assert!(Cli::try_parse_from(["hive", "held", "release", "abc"]).is_err());
        // A rollout always starts with a canary.
        assert!(Cli::try_parse_from(["hive", "update", "push", "manifest.json"]).is_err());
        assert!(
            Cli::try_parse_from([
                "hive",
                "update",
                "push",
                "manifest.json",
                "--canary",
                "b02",
                "--replace"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "hive",
                "update",
                "push",
                "manifest.json",
                "--canary",
                "b02",
                "--canary",
                "me",
                "--wait",
                "2h"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "hive",
                "update",
                "push",
                "manifest.json",
                "--canary",
                "b02",
                "--wait",
                "0m"
            ])
            .is_err()
        );
        assert_eq!(invite_hours("2d").unwrap(), 48);
        assert!(invite_hours("90m").is_err());

        // Settings own ports and tailremote flags.
        assert!(
            Cli::try_parse_from([
                "hive",
                "settings",
                "--own-tcp",
                "7444,8000-8010",
                "--own-udp",
                "49152-65535",
                "--tailremote",
                "on"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["hive", "settings", "--road-clear", "--own-tcp", "7444"]).is_err()
        );
        assert!(Cli::try_parse_from(["hive", "settings", "--own-tcp", "0"]).is_err());
        assert!(Cli::try_parse_from(["hive", "phone", "list"]).is_ok());
        assert!(
            Cli::try_parse_from(["hive", "phone", "add", "我的手机", "--out", "p.toml"]).is_ok()
        );
        assert!(Cli::try_parse_from(["hive", "phone", "renew", "phone-1a2b"]).is_ok());
        assert!(Cli::try_parse_from(["hive", "phone", "remove", "phone-1a2b"]).is_ok());

        // Range subtraction splits merged ranges cleanly.
        assert_eq!(
            subtract_range(vec!["7443-7445".parse().unwrap()], TAILREMOTE_TCP),
            vec!["7443".parse().unwrap(), "7445".parse().unwrap()]
        );
        assert_eq!(
            subtract_range(vec!["40000-65535".parse().unwrap()], TAILREMOTE_UDP),
            vec!["40000-49151".parse().unwrap()]
        );
        assert!(subtract_range(vec![TAILREMOTE_TCP], TAILREMOTE_TCP).is_empty());
    }
}
