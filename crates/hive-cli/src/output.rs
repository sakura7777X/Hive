use anyhow::{Context, Result};
use serde_json::Value;

use crate::{Command, HeldAction, Line};

fn text(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) => s.chars().filter(|c| !c.is_control()).collect(),
        Value::Bool(true) => "是".into(),
        Value::Bool(false) => "否".into(),
        _ => v.to_string(),
    }
}

/// How a device runs the road; one that never does says so instead of "stopped".
fn road(v: &Value) -> String {
    if v["road"]["desk_only"] == true {
        "不组网，只走前台".into()
    } else {
        text(&v["road"]["mode"])
    }
}

const DEVICE_STATUS: &[(&str, &str)] = &[
    ("pending", "待批准"),
    ("active", "在用"),
    ("disconnected", "道路已断开"),
    ("revoked", "已吊销"),
];
const INBOX_STATE: &[(&str, &str)] = &[
    ("pending", "待处理"),
    ("approved", "已批准"),
    ("denied", "已拒绝"),
    ("expired", "已过期"),
];
const PHONE_STATE: &[(&str, &str)] = &[
    ("ready", "正常"),
    ("reimport", "要重新导入"),
    ("expired", "已到期"),
];

/// The list with one status word per row shown in Chinese (unknown words stay as they are;
/// `--json` output is never translated).
fn localized(list: &Value, field: &str, words: &[(&str, &str)]) -> Value {
    let mut list = list.clone();
    for item in list.as_array_mut().into_iter().flatten() {
        if let Some(v) = item.pointer_mut(field)
            && let Some((_, zh)) = words.iter().find(|(en, _)| v.as_str() == Some(en))
        {
            *v = Value::String((*zh).into());
        }
    }
    list
}

fn rows(list: &Value, fields: &[&str]) -> Result<()> {
    let items = list.as_array().context("管家没有返回列表")?;
    if items.is_empty() {
        println!("暂无记录");
    }
    for item in items {
        let columns = fields
            .iter()
            .map(|field| {
                let value = field
                    .split('|')
                    .filter_map(|p| item.pointer(p))
                    .find(|v| !v.is_null());
                text(value.unwrap_or(&Value::Null))
            })
            .collect::<Vec<_>>();
        println!("{}", columns.join("  "));
    }
    Ok(())
}

fn wait_text(secs: u64) -> String {
    if secs.is_multiple_of(86_400) {
        format!("{} 天", secs / 86_400)
    } else if secs.is_multiple_of(3_600) {
        format!("{} 小时", secs / 3_600)
    } else if secs.is_multiple_of(60) {
        format!("{} 分钟", secs / 60)
    } else {
        format!("{secs} 秒")
    }
}

/// Why the last enrollment ended without a badge, from a `LocalStatus`.
pub fn enroll_failed(status: &Value) -> Option<&'static str> {
    match status["enroll_failed"]["reason"].as_str()? {
        "rejected" => Some("的入网申请被拒绝了；需要的话请向管理员要一个新的邀请码。"),
        "expired" => Some("的邀请码在批准前过期了；请向管理员要一个新的邀请码。"),
        _ => None,
    }
}

pub fn show(command: &Command, v: &Value, json: bool) -> Result<()> {
    use Command::*;
    match command {
        Web(crate::Web::Invite { .. }) => {
            eprintln!("web invite：64 位登录密钥只显示一次，请私下交给本人，不要发到聊天或日志。")
        }
        Invite { .. } | C(Line::Add { .. }) => eprintln!("邀请码只显示一次，请私下交给接收方。"),
        _ => (),
    }
    if json {
        println!("{v}");
        return Ok(());
    }
    match command {
        Exec(_) => (),
        Status { dev: None } | Enroll { .. } => {
            println!(
                "本机 {}  已入网：{}  前台已连接：{}  道路：{}  版本：{}",
                text(&v["device_id"]),
                text(&v["enrolled"]),
                text(&v["desk_connected"]),
                road(v),
                text(&v["agent_version"])
            );
            match enroll_failed(v) {
                Some(why) => println!("上次{why}"),
                None if !v["pending_since"].is_null() => println!("正在等待批准。"),
                None => (),
            }
        }
        Status { dev: Some(_) } => println!(
            "设备 {}  主机：{}  道路：{}  版本：{}",
            text(&v["device_id"]),
            text(&v["hostname"]),
            road(v),
            text(&v["agent_version"])
        ),
        Devices => {
            println!("设备编号  名称  状态或缓存地址");
            rows(
                &localized(v, "/status", DEVICE_STATUS),
                &["/device_id", "/meta/name|/name", "/status|/ipv4"],
            )?;
        }
        Ps { .. } => {
            println!("PID  进程名  CPU(%)  内存(字节)");
            rows(v, &["/pid", "/name", "/cpu_pct", "/mem_bytes"])?;
        }
        Ls { .. } => {
            println!("路径  大小(字节)  所有者");
            rows(&v["entries"], &["/path", "/size", "/owner/id|/owner/kind"])?;
        }
        Get { .. } | Put { .. } => {
            println!("已传输 {}（{} 字节）", text(&v["path"]), text(&v["size"]))
        }
        Inbox => {
            println!("编号  状态  申请方  接收方  文字或权限  时长(秒)  原因");
            rows(
                &localized(v, "/state", INBOX_STATE),
                &[
                    "/id",
                    "/state",
                    "/request/from",
                    "/request/to",
                    "/request/kind/text|/request/kind/scopes",
                    "/request/kind/ttl_secs",
                    "/request/reason",
                ],
            )?;
        }
        Request(_) => println!("已提交申请 {}", text(&v["id"])),
        Allow(_) => println!("已授权，编号 {}", text(&v["grant"]["id"])),
        Grants => {
            println!("编号  授权给  权限  到期时间(UTC，- 表示手动收回)  已收回");
            let grants = v["grants"].as_array().context("管家没有返回授权列表")?;
            if grants.is_empty() {
                println!("暂无授权");
            }
            for row in grants {
                let g = &row["grant"];
                let expiry = match g["expires_at"].as_i64() {
                    Some(t) => time::OffsetDateTime::from_unix_timestamp(t)
                        .context("到期时间不正确")?
                        .to_string(),
                    None => "-".to_owned(),
                };
                println!(
                    "{}  {}  {}  {expiry}  {}",
                    text(&g["id"]),
                    text(&g["grantee"]),
                    text(&g["scopes"]),
                    text(&row["revoked"])
                );
            }
        }
        Web(crate::Web::Invite { .. }) => {
            println!("{}", v["key"].as_str().context("缺少登录密钥")?);
            if let Some(url) = v["entry_url"].as_str() {
                println!("网页入口：{url}");
            }
        }
        Invite { .. } | C(Line::Add { .. }) | AppointRequest { .. } => {
            println!("{}", v["code"].as_str().context("缺少返回码")?)
        }
        C(Line::List) => rows(v, &["/c", "/name", "/state", "/b_ip", "/c_ip"])?,
        Audit { .. } => {
            println!("审计链完整：{}", text(&v["chain_ok"]));
            rows(&v["events"], &["/seq", "/actor", "/target", "/summary"])?;
        }
        Settings { .. } => {
            println!(
                "开放公共文件夹：{}  更新时段：{}  收件通知：{}",
                text(&v["public_shelf_open"]),
                text(&v["update_window"]),
                text(&v["notify_file_arrived"])
            );
            let ports = &v["road_open"];
            if ports.is_object() {
                println!(
                    "主网额外开放：TCP {}  UDP {}",
                    text(&ports["tcp"]),
                    text(&ports["udp"])
                );
                let own_tcp = ports["own_tcp"].as_array().filter(|a| !a.is_empty());
                let own_udp = ports["own_udp"].as_array().filter(|a| !a.is_empty());
                if own_tcp.is_some() || own_udp.is_some() {
                    let fmt = |list: Option<&Vec<Value>>| -> String {
                        match list {
                            Some(items) => items.iter().map(text).collect::<Vec<_>>().join(","),
                            None => "-".into(),
                        }
                    };
                    println!(
                        "只给我自己的设备：TCP {}  UDP {}",
                        fmt(own_tcp),
                        fmt(own_udp)
                    );
                }
            }
        }
        Phone(crate::phone::Phone::List) => {
            if v["available"] == false {
                println!(
                    "现在用的是共享密码，手机只能用过路卡入网；先执行 hive rekey --admission cards"
                );
            }
            let phones = v["phones"].as_array().context("管家没有返回手机列表")?;
            if phones.is_empty() {
                if v["available"] != false {
                    println!("暂无手机");
                }
            } else {
                println!("编号  名字  地址  到期日  状态  在线");
                for p in phones {
                    let expiry = match p["expires_at"].as_i64() {
                        Some(t) => time::OffsetDateTime::from_unix_timestamp(t)
                            .map(|dt| dt.date().to_string())
                            .unwrap_or_else(|_| "-".into()),
                        None => "-".into(),
                    };
                    let state = p["state"]
                        .as_str()
                        .and_then(|s| {
                            PHONE_STATE
                                .iter()
                                .find(|(en, _)| *en == s)
                                .map(|(_, zh)| *zh)
                        })
                        .map(str::to_owned)
                        .unwrap_or_else(|| text(&p["state"]));
                    println!(
                        "{}  {}  {}  {expiry}  {state}  {}",
                        text(&p["id"]),
                        text(&p["name"]),
                        text(&p["ipv4"]),
                        text(&p["online"])
                    );
                }
            }
        }
        Phone(crate::phone::Phone::Add { .. } | crate::phone::Phone::Renew { .. }) => {
            println!("配置文件已保存到：{}", text(&v["path"]));
            println!("1. iPhone 上装 EasyTier（App Store，要外区 Apple ID）");
            println!("2. 把这个文件发到手机，在 EasyTier 里导入");
            println!("3. 打开开关");
            println!("这个文件等于一把钥匙，导入后请删掉，别发给别人。");
        }
        Phone(crate::phone::Phone::Remove { id }) => println!("已移除手机 {id}"),
        // The desk tells every other device; this one's road is left as it is (review of the
        // real-network test: "disconnect-all" did not stop A's own road).
        DisconnectAll => println!(
            "已通知其他设备断开道路（和前台的联系保留，可用 hive reconnect-all 恢复）；本机道路没动，要断开本机请再执行 hive road stop"
        ),
        ReconnectAll => println!("已通知其他设备恢复道路"),
        Update(crate::Update::Push { canary, wait, .. }) => {
            let version = text(&v["version"]);
            let ids = |key: &str| {
                v[key]
                    .as_array()
                    .map(|a| a.iter().map(text).collect::<Vec<_>>())
                    .unwrap_or_default()
            };
            println!(
                "已开始推送 {version}：先给 {} 台金丝雀；每批健康 {}后，再推 25% 的主网设备，最后推全部（你自己的设备只在最后一批收到提示）",
                canary.len(),
                wait_text(*wait)
            );
            let lines = ids("lines");
            if !lines.is_empty() {
                println!(
                    "最后一批计划交给 {} 台专线设备的上级转交（上级离线或还没报上这条专线时，等它报上来再转交）：{}",
                    lines.len(),
                    lines.join("、")
                );
            }
            let left_out = ids("lines_without_package");
            if !left_out.is_empty() {
                println!(
                    "注意：清单里没有精简版，{} 台专线设备这次不会更新：{}",
                    left_out.len(),
                    left_out.join("、")
                );
            }
            for w in v["warnings"].as_array().into_iter().flatten() {
                println!("注意：{}", text(w));
            }
        }
        // Accepted is not done: the rekey runs in the background (review G-08).
        Rekey { .. } => match v["result"]["held_id"].as_u64() {
            Some(id) => println!(
                "这次换锁被拦下了：一小时内最多换锁 3 次。编号 #{id}，要等你放行，网络没有变化。"
            ),
            None => println!("已提交换锁：设备会陆续换到新锁，在线设备断开几秒；看板会显示进度。"),
        },
        Held { action: None } => {
            let items = v.as_array().context("管家没有返回待放行列表")?;
            if items.is_empty() {
                println!("暂无待放行的操作");
            } else {
                println!("编号  操作  发起方  目标或详情  时间(UTC)");
                for item in items {
                    let id = text(&item["id"]);
                    let kind = match item["kind"].as_str() {
                        Some("revocation") => "吊销设备",
                        Some("rekey") => match item["admission"].as_str() {
                            Some("credential") => "换锁并切换为过路卡",
                            Some("shared") => "换锁并切换为共享密码",
                            _ => "全网换锁",
                        },
                        _ => "-",
                    };
                    let by = text(&item["requested_by"]);
                    let detail = match item["kind"].as_str() {
                        Some("revocation") => {
                            let target = text(&item["target"]);
                            let reason = text(&item["reason"]);
                            if item["reason"]
                                .as_str()
                                .is_some_and(|s| !s.trim().is_empty())
                            {
                                format!("{target}（原因：{reason}）")
                            } else {
                                target
                            }
                        }
                        _ => "-".into(),
                    };
                    let at = match item["held_at"].as_i64() {
                        Some(t) => time::OffsetDateTime::from_unix_timestamp(t)
                            .map(|dt| dt.to_string())
                            .unwrap_or_else(|_| "-".into()),
                        None => "-".into(),
                    };
                    println!("#{id}  {kind}  {by}  {detail}  {at}");
                }
            }
        }
        Held {
            action: Some(HeldAction::Release { id }),
        } => println!("已放行 #{id}"),
        Held {
            action: Some(HeldAction::Drop { id }),
        } => println!("已不放行 #{id}"),
        _ => println!("已完成"),
    }
    Ok(())
}
