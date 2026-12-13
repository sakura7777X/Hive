use anyhow::Result;
use clap::Parser;
use hive_proto::PublicKey;
use hive_server::{Config, EtRoadAdmin};
use std::{path::PathBuf, process::ExitCode};
use url::Url;

#[derive(Parser)]
#[command(version)]
enum Command {
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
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
        Command::Serve { config } => {
            let config = Config::load(&config)?;
            let listener = tokio::net::TcpListener::bind(config.listen).await?;
            let road = std::sync::Arc::new(EtRoadAdmin::new(&config.road));
            hive_server::serve(listener, config, road).await?;
        }
        Command::Init {
            data_dir,
            public_url,
            root_pubkey,
        } => {
            Config::init(data_dir, public_url, PublicKey::parse(&root_pubkey)?).await?;
        }
        Command::Backup { config, out } => {
            hive_server::backup(Config::load(&config)?, out).await?;
        }
        Command::Check { config } => {
            hive_server::check(Config::load(&config)?).await?;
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
