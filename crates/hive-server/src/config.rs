use crate::db::{Db, private_file};
use anyhow::{Result, ensure};
use hive_crypto::rand::random_base62;
use hive_proto::PublicKey;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use url::Url;

#[derive(Deserialize, Serialize)]
pub struct Config {
    #[serde(default = "listen")]
    pub listen: SocketAddr,
    pub public_url: Url,
    pub root_pubkey: PublicKey,
    pub data_dir: PathBuf,
    pub web: Web,
    #[serde(default)]
    pub road: Road,
    pub telegram: Option<Telegram>,
    pub update_pubkey: Option<PublicKey>,
    /// Offline MaxMind/DB-IP City database for rough device map locations.
    /// Defaults to `<data_dir>/geo.mmdb` when omitted.
    #[serde(default)]
    pub geo_db: Option<PathBuf>,
}
fn listen() -> SocketAddr {
    ([127, 0, 0, 1], 8080).into()
}

#[derive(Deserialize, Serialize)]
pub struct Web {
    pub entry_token: String,
    pub web_root: PathBuf,
}

#[derive(Deserialize, Serialize, Clone)]
pub struct Telegram {
    pub bot_token_env: String,
    pub chat_id: String,
}

#[derive(Deserialize, Serialize)]
pub struct PublicPeer {
    pub uri: String,
    pub public_key: Option<String>,
    #[serde(default)]
    pub secure: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(default)]
pub struct Road {
    pub cli_bin: PathBuf,
    pub rpc_portal: SocketAddr,
    pub instance: String,
    pub main_subnet: Ipv4Net,
    pub member_listeners: Vec<String>,
    pub vps_listeners: Vec<String>,
    pub peers: Vec<PublicPeer>,
    /// TCP port of the standby relay (decision D-07, revised). Members reach it at
    /// `tcp://<public_url host>:<relay_port>`; it only listens while the fallback is on.
    /// 0 = no standby relay.
    pub relay_port: u16,
}
impl Default for Road {
    fn default() -> Self {
        let member_listeners = vec!["tcp://0.0.0.0:11010".into(), "udp://0.0.0.0:11010".into()];
        let mut vps_listeners = member_listeners.clone();
        vps_listeners.push("wss://0.0.0.0:11012".into());
        Self {
            cli_bin: "/usr/local/bin/easytier-cli".into(),
            rpc_portal: ([127, 0, 0, 1], 15888).into(),
            instance: "main".into(),
            main_subnet: "10.88.0.0/24".parse().unwrap(),
            member_listeners,
            vps_listeners,
            peers: vec![],
            relay_port: hive_proto::limits::RELAY_PORT,
        }
    }
}
impl Road {
    /// The port the VPS's main node listens on for TCP (the standby relay meets it there).
    pub fn vps_tcp_port(&self) -> Option<u16> {
        self.vps_listeners
            .iter()
            .filter_map(|l| l.strip_prefix("tcp://"))
            .filter_map(|a| a.rsplit_once(':')?.1.parse().ok())
            .next()
    }
}
impl Config {
    pub fn path(&self) -> PathBuf {
        self.data_dir.join("hive.db")
    }
    pub fn geo_db_path(&self) -> PathBuf {
        self.geo_db
            .clone()
            .unwrap_or_else(|| self.data_dir.join("geo.mmdb"))
    }
    /// The hidden web entry, `<public_url>/_p/<entry_token>/` (what a new browser opens).
    pub fn entry_url(&self) -> Result<Url> {
        Ok(self
            .public_url
            .join(&format!("/_p/{}/", self.web.entry_token))?)
    }
    fn validate(&self) -> Result<()> {
        ensure!(self.listen.ip().is_loopback() && self.road.rpc_portal.ip().is_loopback());
        ensure!(self.public_url.scheme() == "https" && self.public_url.host().is_some());
        ensure!(
            matches!(self.root_pubkey, PublicKey::Ed25519(_))
                && !matches!(self.update_pubkey, Some(PublicKey::P256(_)))
        );
        ensure!(
            self.web.entry_token.len() == 32
                && self
                    .web
                    .entry_token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric())
        );
        ensure!(self.road.main_subnet.prefix_len() <= 30);
        Ok(())
    }
    pub fn load(path: &Path) -> Result<Self> {
        let c: Self = toml::from_str(&fs::read_to_string(path)?)?;
        c.validate()?;
        Ok(c)
    }
    pub async fn init(dir: PathBuf, public_url: Url, root_pubkey: PublicKey) -> Result<Self> {
        let data_dir = std::path::absolute(dir)?;
        let web = Web {
            entry_token: random_base62(32),
            web_root: data_dir.join("web"),
        };
        let c = Self {
            listen: listen(),
            public_url,
            root_pubkey,
            data_dir,
            web,
            road: Road::default(),
            telegram: None,
            update_pubkey: None,
            geo_db: None,
        };
        c.validate()?;
        let text = toml::to_string_pretty(&c)?;
        fs::create_dir_all(&c.data_dir)?;
        let config = c.data_dir.join("hive-server.toml");
        ensure!(!config.try_exists()? && !c.path().try_exists()?);
        let mut file = private_file(&config)?;
        Db::open(c.path(), true).await?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        Ok(c)
    }
}
