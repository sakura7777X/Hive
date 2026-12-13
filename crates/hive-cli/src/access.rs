use anyhow::{Context, Result, ensure};
use clap::{Args, ValueEnum};
use hive_proto::grant::RequestKind;
use hive_proto::policy::Capability;
use rmcp::schemars;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{Api, segment};

pub fn seconds(input: &str) -> Result<u64> {
    let (number, factor) = match input.as_bytes().last() {
        Some(b's') => (&input[..input.len() - 1], 1),
        Some(b'm') => (&input[..input.len() - 1], 60),
        Some(b'h') => (&input[..input.len() - 1], 3600),
        Some(b'd') => (&input[..input.len() - 1], 86400),
        _ => anyhow::bail!("期限示例：30s、10m、2h、1d"),
    };
    ensure!(
        number.bytes().all(|b| b.is_ascii_digit()),
        "期限必须为正整数加单位"
    );
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .filter(|s| *s > 0 && *s <= i64::MAX as u64 / 2)
        .context("期限为零或太长")
}

#[derive(Args, Default, Deserialize, schemars::JsonSchema)]
#[serde(default)]
struct Flags {
    #[arg(long)]
    exec: bool,
    #[arg(long)]
    shell: bool,
    #[arg(long)]
    read: bool,
    #[arg(long)]
    write: bool,
}

impl Flags {
    fn scopes(&self) -> Vec<Capability> {
        [
            (self.exec, Capability::Exec),
            (self.shell, Capability::Shell),
            (self.read, Capability::FilesRead),
            (self.write, Capability::FilesWrite),
        ]
        .into_iter()
        .filter_map(|(yes, cap)| yes.then_some(cap))
        .collect()
    }
}

#[derive(Args, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Request {
    dev: String,
    #[command(flatten)]
    #[serde(flatten)]
    flags: Flags,
    /// 授权时长，例如 2h
    #[arg(long)]
    ttl: Option<String>,
    #[arg(long)]
    reason: Option<String>,
    /// 只提交文字申请，不申请权限
    #[arg(long)]
    text: Option<String>,
}

impl Request {
    fn kind(&self) -> Result<RequestKind> {
        let scopes = self.flags.scopes();
        if let Some(text) = &self.text {
            ensure!(
                !text.trim().is_empty() && scopes.is_empty() && self.ttl.is_none(),
                "--text 不能为空，不能同时申请权限或设置期限"
            );
            return Ok(RequestKind::Application { text: text.clone() });
        }
        ensure!(
            !scopes.is_empty() && self.reason.as_ref().is_some_and(|s| !s.trim().is_empty()),
            "request 请指定权限并用 --reason 说明原因"
        );
        let ttl_secs = seconds(self.ttl.as_deref().context("请用 --ttl 指定申请时长")?)?;
        ensure!(ttl_secs >= 60, "审批授权最短为 60 秒");
        Ok(RequestKind::Access { scopes, ttl_secs })
    }

    pub async fn run(&self, api: &Api) -> Result<Value> {
        let kind = self.kind()?;
        api.post(
            "/ui/v1/requests",
            &json!({"to":api.device(&self.dev).await?,
            "kind":kind, "reason":self.reason.as_deref().unwrap_or_default()}),
        )
        .await
    }
}

#[derive(Args)]
pub struct Allow {
    dev: String,
    #[command(flatten)]
    flags: Flags,
    #[arg(long)]
    public: bool,
    #[arg(long, conflicts_with = "until_revoked", value_parser = seconds)]
    ttl: Option<u64>,
    #[arg(long)]
    until_revoked: bool,
}

impl Allow {
    fn params(&self) -> Result<Value> {
        let mut scopes = self.flags.scopes();
        if self.public {
            scopes.push(Capability::FilesPublic);
        }
        ensure!(!scopes.is_empty(), "allow 请至少选择一项权限");
        let ttl = (!self.until_revoked).then_some(self.ttl.unwrap_or(3600));
        Ok(json!({"grantee":self.dev, "scopes":scopes, "ttl_secs":ttl}))
    }

    pub async fn run(&self, api: &Api) -> Result<Value> {
        let mut params = self.params()?;
        params["grantee"] = Value::String(api.device(&self.dev).await?);
        api.post("/ui/v1/grants", &params).await
    }
}

#[derive(Clone, Copy, ValueEnum, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
enum Scope {
    Exec,
    Shell,
    Read,
    Write,
    Public,
}

impl Scope {
    fn capability(self) -> Capability {
        match self {
            Self::Exec => Capability::Exec,
            Self::Shell => Capability::Shell,
            Self::Read => Capability::FilesRead,
            Self::Write => Capability::FilesWrite,
            Self::Public => Capability::FilesPublic,
        }
    }
}

#[derive(Args, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Approve {
    /// 待办编号或唯一前缀
    id: String,
    #[arg(long)]
    ttl: Option<String>,
    #[arg(long, value_delimiter = ',')]
    scopes: Option<Vec<Scope>>,
}

#[derive(Args, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Deny {
    /// 待办编号或唯一前缀
    id: String,
    #[arg(long)]
    note: Option<String>,
}

async fn resolve(api: &Api, prefix: &str) -> Result<Value> {
    segment(prefix)?;
    let inbox = api.get("/ui/v1/inbox").await?;
    let mut matches = inbox
        .as_array()
        .context("待办格式不对")?
        .iter()
        .filter(|i| i["id"].as_str().is_some_and(|s| s.starts_with(prefix)));
    let item = matches.next().context("inbox 中没有这个编号")?;
    ensure!(matches.next().is_none(), "编号不唯一，请多输入几位");
    ensure!(
        item["state"].is_null() || item["state"] == "pending",
        "这条申请已处理或过期"
    );
    Ok(item.clone())
}

async fn decide(api: &Api, item: Value, mut body: Value) -> Result<Value> {
    let id = segment(item["id"].as_str().context("缺少申请编号")?)?;
    if item["cc_owner"] == true {
        body["target"] = item["request"]["to"].clone();
        body["requester"] = item["request"]["from"].clone();
        ensure!(
            body["target"].is_string() && body["requester"].is_string(),
            "抄送申请缺少设备编号"
        );
    }
    api.post(&format!("/ui/v1/inbox/{id}/decide"), &body).await
}

impl Approve {
    pub async fn run(&self, api: &Api) -> Result<Value> {
        let item = resolve(api, &self.id).await?;
        let kind: RequestKind = serde_json::from_value(item["request"]["kind"].clone())
            .context("无法核对待办的权限和时长")?;
        let mut body = json!({"approve":true});
        match kind {
            RequestKind::Access { scopes, ttl_secs } => {
                let given = self
                    .scopes
                    .as_ref()
                    .map(|s| s.iter().map(|s| s.capability()).collect::<Vec<_>>())
                    .unwrap_or_else(|| scopes.clone());
                ensure!(
                    !given.is_empty() && given.iter().all(|s| s.grantable() && scopes.contains(s)),
                    "只能批准申请中列出的权限"
                );
                let ttl = self
                    .ttl
                    .as_deref()
                    .map(seconds)
                    .transpose()?
                    .unwrap_or(ttl_secs);
                ensure!(
                    (60..=ttl_secs).contains(&ttl) && ttl <= i64::MAX as u64 / 2,
                    "批准时长至少 60 秒，且不能超过申请时长"
                );
                body["scopes"] = json!(given);
                body["ttl_secs"] = json!(ttl);
            }
            RequestKind::Application { .. } => {
                ensure!(
                    self.scopes.is_none() && self.ttl.is_none(),
                    "文字申请不能附加权限或时长"
                );
            }
        }
        decide(api, item, body).await
    }
}

impl Deny {
    pub async fn run(&self, api: &Api) -> Result<Value> {
        let item = resolve(api, &self.id).await?;
        decide(
            api,
            item,
            json!({"approve":false, "note":self.note.as_deref().unwrap_or_default()}),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Command, Entry};
    use clap::Parser;

    #[test]
    fn duration_units_and_overflow() {
        for (input, expected) in [("30s", 30), ("10m", 600), ("2h", 7200), ("1d", 86400)] {
            assert_eq!(seconds(input).unwrap(), expected);
        }
        for bad in ["", "0m", "3", "-1h", "1.5d", "3天", "18446744073709551615d"] {
            assert!(seconds(bad).is_err());
        }
    }

    #[test]
    fn grants_are_timed_unless_explicit() {
        let args = ["hive", "allow", "b02", "--read", "--public"];
        let Entry::Agent(Command::Allow(a)) = Cli::parse_from(args).command else {
            panic!()
        };
        assert_eq!(
            a.params().unwrap(),
            json!({"grantee":"b02","scopes":["files.read","files.public"],"ttl_secs":3600})
        );
        let Entry::Agent(Command::Allow(a)) =
            Cli::parse_from(args.into_iter().chain(["--until-revoked"])).command
        else {
            panic!()
        };
        assert!(a.params().unwrap()["ttl_secs"].is_null());
        assert!(
            Cli::try_parse_from(args.into_iter().chain(["--ttl", "2h", "--until-revoked"]))
                .is_err()
        );
    }
}
