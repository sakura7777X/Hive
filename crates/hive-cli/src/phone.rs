use std::future::Future;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use hive_proto::envelope::{PhoneAddParams, PhoneConfig};
use reqwest::Method;
use serde_json::{Value, json};

use crate::api::{Api, segment};

#[derive(Subcommand)]
pub enum Phone {
    /// 查看已添加的手机
    List,
    /// 添加一台手机并导出 EasyTier 配置文件
    Add {
        /// 手机名称（1–32 个字符）
        name: String,
        /// 保存配置文件的路径（默认保存在当前目录）
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// 重新生成手机的过路卡配置文件（旧卡立刻失效）
    Renew {
        /// 手机编号，例如 phone-1a2b
        id: String,
        /// 保存配置文件的路径（默认保存在当前目录）
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// 移除指定手机，它马上连不上
    Remove {
        /// 手机编号，例如 phone-1a2b
        id: String,
    },
}

impl Phone {
    pub async fn run(&self, api: &Api) -> Result<Value> {
        match self {
            Self::List => api.get("/ui/v1/phones").await,
            Self::Add { name, out } => {
                ensure!(!name.trim().is_empty(), "请填写手机名称");
                let body = PhoneAddParams { name: name.clone() };
                save_phone_config(
                    out.as_deref(),
                    api.post_with_conflict("/ui/v1/phones", &body),
                )
                .await
            }
            Self::Renew { id, out } => {
                let path = format!("/ui/v1/phones/{}/renew", segment(id)?);
                // The default name is known here, so take it before asking: the request voids
                // the old file, and the new one must have a place to go.
                let name = format!("hive-{id}.toml");
                let out = match out {
                    Some(out) => out.clone(),
                    None => PathBuf::from(safe_file_name(&name)?),
                };
                save_phone_config(
                    Some(&out),
                    api.send_with_conflict(api.request(Method::POST, &path)),
                )
                .await
            }
            Self::Remove { id } => {
                let path = format!("/ui/v1/phones/{}", segment(id)?);
                api.send_with_conflict(api.request(Method::DELETE, &path))
                    .await
            }
        }
    }
}

struct RemoveOnDrop(Option<PathBuf>);

impl RemoveOnDrop {
    fn keep(mut self) -> PathBuf {
        self.0.take().expect("path already kept")
    }
}

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn create_private_new(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Only accept a single plain file name from the desk (never a path, `..`, or empty).
pub fn safe_file_name(name: &str) -> Result<&str> {
    ensure!(
        !name.is_empty()
            && !name.contains('/')
            && !name.contains('\\')
            && !name.contains("..")
            && !name.contains(':')
            && name != "."
            && !name.chars().any(char::is_control),
        "前台返回的文件名不安全，已拒绝保存"
    );
    let mut comps = Path::new(name).components();
    ensure!(
        matches!(comps.next(), Some(Component::Normal(part)) if part == name)
            && comps.next().is_none(),
        "前台返回的文件名不安全，已拒绝保存"
    );
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    ensure!(
        !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            && !(stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.as_bytes()[3].is_ascii_digit())
            && !name.ends_with([' ', '.']),
        "前台返回的文件名不安全，已拒绝保存"
    );
    Ok(name)
}

/// Confirm the output file can be created exclusively before contacting the desk so we never
/// issue a pass card with nowhere to store it; delete the empty file if the request fails.
/// Never returns `PhoneConfig.config` to callers (neither human output nor `--json` may show it).
async fn save_phone_config(
    out: Option<&Path>,
    request: impl Future<Output = Result<Value>>,
) -> Result<Value> {
    if let Some(dest) = out {
        let mut file = create_private_new(dest).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow::anyhow!("目标文件已存在，不会覆盖：{}", dest.display())
            } else {
                anyhow::Error::new(e).context(format!("无法创建文件：{}", dest.display()))
            }
        })?;
        let guard = RemoveOnDrop(Some(dest.to_path_buf()));
        let raw = request.await?;
        let cfg: PhoneConfig = serde_json::from_value(raw).context("管家返回的手机配置格式不对")?;
        file.write_all(cfg.config.as_bytes())
            .context("写入手机配置文件失败")?;
        file.flush().context("写入手机配置文件失败")?;
        drop(file);
        let path = guard.keep();
        Ok(json!({ "phone": cfg.phone, "path": path }))
    } else {
        // Pre-check that the current directory is writable before issuing a card.
        let mut temp = tempfile::Builder::new()
            .prefix(".hive-phone-")
            .suffix(".tmp")
            .tempfile_in(".")
            .context("当前目录无法创建文件，请用 --out 指定保存位置")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .context("无法设置配置文件权限")?;
        }
        let raw = request.await?;
        let cfg: PhoneConfig = serde_json::from_value(raw).context("管家返回的手机配置格式不对")?;
        let name = safe_file_name(&cfg.file_name)?;
        let dest = PathBuf::from(name);
        temp.as_file_mut()
            .write_all(cfg.config.as_bytes())
            .context("写入手机配置文件失败")?;
        temp.as_file_mut().flush().context("写入手机配置文件失败")?;
        temp.persist_noclobber(&dest).map_err(|e| {
            if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow::anyhow!("目标文件已存在，不会覆盖：{}", dest.display())
            } else {
                anyhow::Error::new(e.error)
                    .context(format!("保存手机配置文件失败：{}", dest.display()))
            }
        })?;
        Ok(json!({ "phone": cfg.phone, "path": dest }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_file_name_rejects_paths_traversal_and_empty() {
        assert_eq!(
            safe_file_name("hive-phone-1a2b.toml").unwrap(),
            "hive-phone-1a2b.toml"
        );
        for bad in [
            "",
            ".",
            "..",
            "../a.toml",
            "a/b.toml",
            "a\\b.toml",
            "a..b.toml",
            "C:a.toml",
            "CON.toml",
            "a.toml ",
            "a\nb.toml",
        ] {
            assert!(safe_file_name(bad).is_err(), "{bad:?}");
        }
    }
}
