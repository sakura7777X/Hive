//! Offline owner operations. No API client, token, or device private keys.

use std::io::{self, IsTerminal, Write};

use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use hive_crypto::issue::{IssuerKey, issue_badge};
use hive_crypto::{RootKey, fingerprint, new_nonce, new_serial};
use hive_proto::PROTO_VERSION;
use hive_proto::badge::{BadgeBody, HolderKind, Issuer};
use hive_proto::ids::{DeviceId, Role};
use hive_proto::invite::{APPOINT_REQUEST_PREFIX, AppointRequest, BADGE_CODE_PREFIX, BadgeCode};
use hive_proto::keys::PublicKey;
use hive_proto::revocation::{Restore, Revocation, RevocationNotice};
use hive_proto::signed::{Signed, decode_code, encode_code};
use serde::Serialize;
use time::OffsetDateTime;
use url::Url;
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub enum Root {
    /// 首次创建房产证，只在本人终端显示一次
    Init,
    /// 核对申请码并任命主管设备
    Appoint {
        code: String,
        #[arg(long, value_parser = server_url)]
        server: String,
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=5))]
        years: u8,
    },
    /// 离线签发恢复声明
    Restore {
        #[arg(value_parser = ed25519)]
        pubkey: PublicKey,
        #[arg(long)]
        reason: String,
    },
    /// 离线签发吊销声明
    Revoke {
        device: DeviceId,
        #[arg(value_parser = ed25519)]
        pubkey: PublicKey,
        #[arg(long)]
        role: Role,
        #[arg(long)]
        reason: String,
    },
}

fn server_url(s: &str) -> Result<String> {
    let url = Url::parse(s).context("前台地址格式不对")?;
    ensure!(
        url.scheme() == "https"
            && url.domain().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "--server 请填写 https:// 开头的前台域名"
    );
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

fn ed25519(s: &str) -> Result<PublicKey> {
    match PublicKey::parse(s) {
        Ok(key @ PublicKey::Ed25519(_)) => Ok(key),
        _ => anyhow::bail!("请填写完整的 ed25519: 公钥"),
    }
}

fn init(json: bool) -> Result<()> {
    ensure!(
        io::stdout().is_terminal(),
        "root init 只能在终端显示，禁止重定向或保存到文件"
    );
    eprintln!(
        "房产证只显示一次！请抄在纸上、存进密码管理器。不要拍照，不要发给任何人或任何 agent，也不要保存到文件。"
    );
    let (words, root) = RootKey::generate();
    let public = root.public();
    drop(root);
    let fingerprint = fingerprint(&public);
    let mut out = io::stdout().lock();
    if json {
        // Serialize borrowed words directly; don't create a second owned JSON string.
        #[derive(Serialize)]
        struct Display<'a> {
            words: &'a str,
            public_key: PublicKey,
            fingerprint: String,
        }
        serde_json::to_writer(
            &mut out,
            &Display {
                words: &words,
                public_key: public,
                fingerprint,
            },
        )?;
        writeln!(out)?;
    } else {
        writeln!(
            out,
            "{}\n根公钥：{public}\n指纹：{fingerprint}",
            words.as_str()
        )?;
    }
    out.flush()?;
    Ok(())
}

fn read_words() -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(
        rpassword::prompt_password(
            "请本人在离线终端输入 24 个单词（不显示），不要交给任何 agent：",
        )
        .context("无法从终端安全读取")?,
    ))
}

fn derive(words: Zeroizing<String>) -> Result<RootKey> {
    RootKey::from_words(&words).context("房产证校验失败，请核对单词和顺序")
}

fn confirm() -> Result<()> {
    eprint!("确认签发？[y/N] ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    ensure!(answer.trim().eq_ignore_ascii_case("y"), "已取消，未签名");
    Ok(())
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn appointment(code: &str) -> Result<AppointRequest> {
    let req: AppointRequest = decode_code(APPOINT_REQUEST_PREFIX, code)
        .context("任命申请码格式不对，请核对 HIVEAPPT1 码")?;
    ensure!(
        req.v == PROTO_VERSION && matches!(req.pubkey, PublicKey::Ed25519(_)),
        "不支持的申请版本或设备公钥"
    );
    ensure!(
        !req.name.trim().is_empty() && !req.name.chars().any(char::is_control),
        "设备名称无效"
    );
    Ok(req)
}

fn appoint(
    req: AppointRequest,
    server: String,
    years: u8,
    words: Zeroizing<String>,
) -> Result<String> {
    let issued_at = now();
    let body = BadgeBody {
        v: PROTO_VERSION,
        device_id: req.device_id,
        name: req.name,
        role: Role::A,
        manager: None,
        holder: HolderKind::Agent,
        pubkey: req.pubkey,
        enc_pubkey: Some(req.enc_pubkey),
        issuer: Issuer::Root,
        issued_at,
        valid_until: issued_at + i64::from(years) * 365 * 86400,
        serial: new_serial(),
    };
    let key = derive(words)?;
    let root = key.public();
    let chain = issue_badge(IssuerKey::Root(&key), body).context("无法签发工牌，请核对有效期")?;
    drop(key);
    Ok(encode_code(
        BADGE_CODE_PREFIX,
        &BadgeCode {
            v: PROTO_VERSION,
            server,
            root,
            chain,
        },
    ))
}

fn restore(key: RootKey, target_pubkey: PublicKey, reason: String) -> Signed<Restore> {
    key.sign(&Restore {
        v: PROTO_VERSION,
        id: new_nonce(),
        target_pubkey,
        reason,
        issued_at: now(),
    })
}

fn revoke(
    key: RootKey,
    target_device: DeviceId,
    target_pubkey: PublicKey,
    target_role: Role,
    reason: String,
) -> RevocationNotice {
    RevocationNotice {
        revocation: key.sign(&Revocation {
            v: PROTO_VERSION,
            id: new_nonce(),
            target_device,
            target_pubkey,
            target_role,
            target_manager: None,
            reason,
            issuer: Issuer::Root,
            issued_at: now(),
        }),
        issuer_chain: Default::default(),
    }
}

impl Root {
    pub fn run(self, json: bool) -> Result<()> {
        ensure!(
            io::stdin().is_terminal(),
            "root 只接受本人在终端操作，不接受管道或文件输入"
        );
        match self {
            Self::Init => return init(json),
            Self::Appoint {
                code,
                server,
                years,
            } => {
                let req = appointment(&code)?;
                eprintln!(
                    "任命主管设备：{}  名称：{:?}\n设备公钥指纹：{}\n前台：{server}  有效期：{years} 年",
                    req.device_id,
                    req.name,
                    fingerprint(&req.pubkey)
                );
                confirm()?;
                let code = appoint(req, server, years, read_words()?)?;
                if json {
                    println!("{}", serde_json::json!({"code":code}));
                } else {
                    println!("{code}");
                }
            }
            Self::Restore { pubkey, reason } => {
                ensure!(!reason.trim().is_empty(), "请填写恢复原因");
                eprintln!("恢复公钥指纹：{}  原因：{reason:?}", fingerprint(&pubkey));
                confirm()?;
                let signed = restore(derive(read_words()?)?, pubkey, reason);
                println!("{}", serde_json::to_string(&signed)?);
            }
            Self::Revoke {
                device,
                pubkey,
                role,
                reason,
            } => {
                ensure!(!reason.trim().is_empty(), "请填写吊销原因");
                eprintln!(
                    "吊销设备：{device}  角色：{role}  公钥指纹：{}  原因：{reason:?}",
                    fingerprint(&pubkey)
                );
                confirm()?;
                let notice = revoke(derive(read_words()?)?, device, pubkey, role, reason);
                println!("{}", serde_json::to_string(&notice)?);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_crypto::{DeviceKey, EncKey, RevocationSet, verify_chain};

    #[test]
    fn offline_appointment_revocation_and_restore() {
        let (words, key) = RootKey::generate();
        let restore_key = RootKey::from_words(&words).unwrap();
        let public = key.public();
        let request = AppointRequest {
            v: PROTO_VERSION,
            device_id: "a01".parse().unwrap(),
            name: "test".into(),
            pubkey: DeviceKey::generate().public(),
            enc_pubkey: EncKey::generate().public(),
            hostname: "test".into(),
            created_at: now(),
        };
        let req = appointment(&encode_code(APPOINT_REQUEST_PREFIX, &request)).unwrap();
        let code = appoint(req, "https://desk.test".into(), 3, words).unwrap();
        let badge: BadgeCode = decode_code(BADGE_CODE_PREFIX, &code).unwrap();
        let mut set = RevocationSet::new();
        assert_eq!(badge.root, public);
        let leaf = verify_chain(&badge.chain, &public, now(), &set)
            .unwrap()
            .leaf;
        assert_eq!(leaf.device_id, request.device_id);
        assert_eq!(leaf.pubkey, request.pubkey);
        assert_eq!(leaf.enc_pubkey, Some(request.enc_pubkey));
        assert_eq!(leaf.role, Role::A);
        assert_eq!(leaf.holder, HolderKind::Agent);
        assert_eq!(leaf.valid_until - leaf.issued_at, 3 * 365 * 86400);
        let notice = revoke(
            key,
            leaf.device_id.clone(),
            leaf.pubkey.clone(),
            Role::A,
            "test".into(),
        );
        set.add_notice(&notice, &public, now()).unwrap();
        assert!(verify_chain(&badge.chain, &public, now(), &set).is_err());
        let signed = restore(restore_key, leaf.pubkey, "test".into());
        set.add_restore(&signed, &public).unwrap();
        verify_chain(&badge.chain, &public, now(), &set).unwrap();
    }

    #[test]
    fn restore_only_trusted_by_its_root() {
        let (_, key) = RootKey::generate();
        let public = key.public();
        let signed = restore(key, DeviceKey::generate().public(), "test".into());
        let mut set = RevocationSet::new();
        assert!(
            set.add_restore(&signed, &DeviceKey::generate().public())
                .is_err()
        );
        assert!(set.add_restore(&signed, &public).unwrap());
    }
}
