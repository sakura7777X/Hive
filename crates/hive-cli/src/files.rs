use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, Result, ensure};
use reqwest::{Method, RequestBuilder};
use serde_json::{Value, json};
use tokio::fs::File;
use tokio::io::AsyncWriteExt;

use crate::api::{Api, json_response, segment, send};

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(try_from = "String")]
pub struct Remote {
    dev: String,
    folder: String,
    c: String,
    path: String,
}

impl TryFrom<String> for Remote {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl FromStr for Remote {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let (dev, rest) = s.split_once(":/").context("路径示例：b02:/public/a.txt")?;
        segment(dev)?;
        let (folder, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (folder, c, path) = match folder {
            "public" | "depot" | "inbox" => (folder, "", path),
            "clients" => {
                let (c, rest) = path.split_once('/').unwrap_or((path, ""));
                ("client", segment(c)?, rest)
            }
            "fs" => {
                let drive = matches!(path.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', b'/', ..]);
                ensure!(
                    drive || path.starts_with('/'),
                    "fs 后需要绝对路径，如 fs//etc/hosts 或 fs/C:/Users"
                );
                ("path", "", path)
            }
            _ => anyhow::bail!("文件夹应为 public、depot、inbox、clients/<编号> 或 fs"),
        };
        validate_path(path, folder == "path")?;
        Ok(Self {
            dev: dev.into(),
            folder: folder.into(),
            c: c.into(),
            path: path.into(),
        })
    }
}

fn validate_path(path: &str, absolute: bool) -> Result<()> {
    ensure!(
        !path.contains('\\')
            && !path.chars().any(char::is_control)
            && !path.split('/').any(|part| matches!(part, "." | ".."))
            && (absolute || !path.starts_with('/') && !path.contains(':')),
        "路径不安全，请用 / 分隔，不要用 . 或 .."
    );
    Ok(())
}

impl Remote {
    fn filename(&self) -> Result<&str> {
        self.path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .context("请写明远端文件名")
    }

    fn request(&self, api: &Api, method: Method, list: bool) -> RequestBuilder {
        let suffix = if list { "" } else { "/content" };
        api.request(
            method,
            &format!("/ui/v1/devices/{}/files{suffix}", self.dev),
        )
        .query(&[
            ("folder", &self.folder),
            ("c", &self.c),
            ("path", &self.path),
        ])
    }

    pub async fn list(&self, api: &Api) -> Result<Value> {
        json_response(self.request(api, Method::GET, true)).await
    }

    pub async fn remove(&self, api: &Api) -> Result<Value> {
        self.filename()?;
        json_response(self.request(api, Method::DELETE, false)).await
    }

    pub async fn put(mut self, api: &Api, local: &Path) -> Result<Value> {
        if self.path.is_empty() || self.path.ends_with('/') {
            let name = local
                .file_name()
                .and_then(|s| s.to_str())
                .context("缺少有效的本机文件名")?;
            validate_path(name, false)?;
            self.path.push_str(name);
        }
        let file = File::open(local).await.context("打不开本机文件")?;
        ensure!(file.metadata().await?.is_file(), "put 只能发送普通文件");
        json_response(self.request(api, Method::PUT, false).body(file)).await
    }

    pub async fn get(&self, api: &Api, dest: &Path) -> Result<Value> {
        let name = self.filename()?;
        let dest = if dest.is_dir() {
            validate_path(name, false)?;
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
                "不安全的文件名，请指定本机文件名"
            );
            dest.join(name)
        } else {
            dest.to_owned()
        };
        ensure!(!dest.exists(), "目标文件已存在，请换一个文件名");
        let mut response = send(self.request(api, Method::GET, false)).await?;
        // Never expose a partial download or overwrite a concurrently created file.
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let (file, temp) = tempfile::NamedTempFile::new_in(parent)?.into_parts();
        let mut file = File::from_std(file);
        let mut size = 0u64;
        while let Some(chunk) = response.chunk().await? {
            file.write_all(&chunk).await?;
            size += chunk.len() as u64;
        }
        file.flush().await?;
        drop(file);
        temp.persist_noclobber(&dest)
            .context("保存失败，请检查目录权限和文件名")?;
        Ok(json!({"path":dest, "size":size}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_remote() {
        for (input, folder, c, path) in [
            ("me:/public/", "public", "", ""),
            ("d1:/depot/资料", "depot", "", "资料"),
            ("c7:/inbox/a b", "inbox", "", "a b"),
            ("b2:/clients/c7/doc", "client", "c7", "doc"),
            ("b2:/fs//etc/hosts", "path", "", "/etc/hosts"),
            ("w1:/fs/C:/Users/x/a.txt", "path", "", "C:/Users/x/a.txt"),
        ] {
            let r = input.parse::<Remote>().unwrap();
            assert_eq!(
                (r.folder.as_str(), r.c.as_str(), r.path.as_str()),
                (folder, c, path)
            );
        }
        for bad in [
            "a",
            ":/public",
            "a:/clients/",
            "a:/bad",
            "a:/fs/etc",
            "a:/fs/C:foo",
            "a:/public/../x",
            "a:/public//x",
            "a:/public/a\\b",
            "a/b:/depot",
        ] {
            assert!(bad.parse::<Remote>().is_err(), "{bad}");
        }
    }
}
