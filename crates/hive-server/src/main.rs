mod audit;
mod backup;
mod config;
mod db;

use anyhow::Result;
use clap::Parser;
use config::Config;
use db::Db;
use hive_proto::PublicKey;
use std::{path::PathBuf, process::ExitCode};
use time::OffsetDateTime;
use url::Url;

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

#[derive(Parser)]
#[command(version)]
enum Command {
    Init {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        public_url: Url,
        #[arg(long)]
        root_pubkey: String,
    },
    Backup {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Check {
        #[arg(long)]
        config: PathBuf,
    },
}
async fn run() -> Result<()> {
    match Command::parse() {
        Command::Init {
            data_dir,
            public_url,
            root_pubkey,
        } => {
            Config::init(data_dir, public_url, PublicKey::parse(&root_pubkey)?).await?;
        }
        Command::Backup { config, out } => {
            Db::open(Config::load(&config)?.path(), false)
                .await?
                .run(move |db| backup::backup(db, &out))
                .await?;
        }
        Command::Check { config } => {
            Db::open(Config::load(&config)?.path(), false)
                .await?
                .run(audit::check)
                .await?;
        }
    }
    Ok(())
}
#[tokio::main]
async fn main() -> ExitCode {
    // Workspace deliberately uses ring, without the AWS-LC toolchain.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();
    if run().await.is_err() {
        // Config/parser/HTTP errors may include credentials. Never print their source chains.
        eprintln!(
            "hive-server: operation failed; check configuration, permissions and database integrity"
        );
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
