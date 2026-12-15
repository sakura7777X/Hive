use std::io::{self, Write};

use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use futures::{StreamExt, TryStreamExt};
use hive_proto::exec::{ExecEvent, ExecParams, ExecResult};
use hive_proto::limits::EXEC_OUTPUT_CAP;
use reqwest::Method;
use rmcp::schemars;
use serde::Deserialize;
use serde_json::json;
use tokio_util::codec::{FramedRead, LinesCodec};
use tokio_util::io::StreamReader;

use crate::api::{Api, segment, send};

#[derive(Args, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Exec {
    dev: String,
    /// 超时秒数
    #[arg(long)]
    timeout: Option<u64>,
    /// 由对方系统的 shell 执行
    #[arg(long, conflicts_with = "argv")]
    script: Option<String>,
    /// 程序和参数，逐项传递，不经过 shell
    #[arg(last = true, required_unless_present = "script", num_args = 1..)]
    #[serde(default)]
    argv: Vec<String>,
}

impl Exec {
    fn params(&self) -> Result<ExecParams> {
        ensure!(
            self.argv.is_empty() == self.script.is_some()
                && self
                    .script
                    .as_ref()
                    .or(self.argv.first())
                    .is_some_and(|s| !s.trim().is_empty()),
            "exec 只能指定一种：-- 程序 参数，或 --script 脚本"
        );
        ensure!(
            self.timeout
                .is_none_or(|t| (1..=u32::MAX as u64).contains(&t)),
            "超时秒数不正确"
        );
        Ok(ExecParams {
            argv: self.argv.clone(),
            script: self.script.clone(),
            timeout_secs: self.timeout,
            cwd: None,
            env: vec![],
            stdin: None,
        })
    }

    pub async fn run(&self, api: &Api, live: bool) -> Result<ExecResult> {
        let body = json!({"target": segment(&self.dev)?, "params": self.params()?});
        let response = send(api.request(Method::POST, "/cli/v1/exec").json(&body)).await?;
        let bytes = response.bytes_stream().map_err(io::Error::other);
        // A final result includes both capped streams, possibly JSON-escaped.
        let codec = LinesCodec::new_with_max_length(12 * EXEC_OUTPUT_CAP + 4096);
        let mut lines = FramedRead::new(StreamReader::new(bytes), codec);
        let (mut stdout_seen, mut stderr_seen) = (false, false);
        let mut result = None;
        while let Some(line) = lines.next().await {
            let line = line.context("exec 输出中断")?;
            if line.trim().is_empty() {
                continue;
            }
            let event: serde_json::Value =
                serde_json::from_str(&line).context("exec 输出格式错误")?;
            if event["t"] == "error" {
                let dev = &self.dev;
                bail!(match event["code"].as_str() {
                    Some("needs_grant") => format!(
                        "没有在 {dev} 上执行命令的权限；可以用 hive request {dev} --exec --ttl 1h --reason \"<原因>\" 申请"
                    ),
                    Some("forbidden") => format!("没有在 {dev} 上执行命令的权限"),
                    Some("unavailable" | "timeout") => format!("连不上 {dev}，请检查它是否在线"),
                    Some("replay") => format!(
                        "命令可能只跑了一半：中途 {dev} 重启了，或者连接断了。没有自动重跑，请先看看做到哪一步，再决定要不要重来"
                    ),
                    Some("not_found") => format!("找不到设备 {dev} 或要执行的程序"),
                    _ => "exec 失败，请检查设备连接、程序和执行权限".to_owned(),
                });
            }
            ensure!(result.is_none(), "exec 结束后仍收到数据");
            match serde_json::from_value::<ExecEvent>(event).context("exec 事件不完整")? {
                ExecEvent::Stdout { data } if live => {
                    stdout_seen = true;
                    write_chunk(io::stdout(), &data)?;
                }
                ExecEvent::Stderr { data } if live => {
                    stderr_seen = true;
                    write_chunk(io::stderr(), &data)?;
                }
                ExecEvent::Exit { result: r } => result = Some(r),
                _ => (),
            }
        }
        let result = result.context("exec 没有收到退出结果")?;
        if live {
            // Desk relays send only Exit. Direct streams already printed the output.
            if !stdout_seen {
                write_chunk(io::stdout(), &result.stdout)?;
            }
            if !stderr_seen {
                write_chunk(io::stderr(), &result.stderr)?;
            }
            if result.timed_out {
                eprintln!("exec 超时");
            } else if result.cancelled {
                eprintln!("exec 已取消");
            } else if result.exit_code.is_none() {
                eprintln!("exec 异常结束");
            }
        }
        Ok(result)
    }
}

fn write_chunk(mut out: impl Write, chunk: &str) -> Result<()> {
    out.write_all(chunk.as_bytes())?;
    out.flush()?;
    Ok(())
}
