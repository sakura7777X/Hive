use anyhow::Result;
use clap::{Parser, Subcommand};
use hive_proto::PublicKey;
use hive_server::{Config, EtRoadAdmin};
use std::{
    io::{self, BufRead, IsTerminal},
    path::PathBuf,
    process::ExitCode,
};
use url::Url;
use zeroize::Zeroizing;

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
    WebPin {
        #[command(subcommand)]
        action: WebPinCommand,
    },
}

#[derive(Subcommand)]
enum WebPinCommand {
    Set {
        #[arg(long)]
        config: PathBuf,
    },
    Clear {
        #[arg(long)]
        config: PathBuf,
    },
    Status {
        #[arg(long)]
        config: PathBuf,
    },
}

fn read_pin_from_reader(reader: &mut impl BufRead) -> Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    reader.read_line(&mut line)?;
    let pin = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string());
    if !hive_server::valid_web_pin(&pin) {
        eprintln!("hive-server: fixed PIN must be 4-12 ASCII digits");
        anyhow::bail!("invalid fixed PIN");
    }
    Ok(pin)
}

fn read_web_pin() -> Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        let first = Zeroizing::new(rpassword::prompt_password("Web fixed PIN (4-12 digits): ")?);
        if !hive_server::valid_web_pin(&first) {
            eprintln!("hive-server: fixed PIN must be 4-12 ASCII digits");
            anyhow::bail!("invalid fixed PIN");
        }
        let second = Zeroizing::new(rpassword::prompt_password("Confirm web fixed PIN: ")?);
        if first != second {
            eprintln!("hive-server: fixed PINs do not match");
            anyhow::bail!("fixed PIN mismatch");
        }
        Ok(first)
    } else {
        let mut stdin = io::stdin().lock();
        read_pin_from_reader(&mut stdin)
    }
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
        Command::WebPin { action } => match action {
            WebPinCommand::Set { config } => {
                let config = Config::load(&config)?;
                let pin = read_web_pin()?;
                hive_server::set_web_pin(config, pin).await?;
                println!("web fixed PIN set");
            }
            WebPinCommand::Clear { config } => {
                hive_server::clear_web_pin(Config::load(&config)?).await?;
                println!("web fixed PIN cleared");
            }
            WebPinCommand::Status { config } => {
                let is_set = hive_server::web_pin_status(Config::load(&config)?).await?;
                println!("web fixed PIN: {}", if is_set { "set" } else { "not set" });
            }
        },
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn web_pin_cli_parses_without_pin_arg() {
        assert!(matches!(
            Command::try_parse_from(["hive-server", "web-pin", "set", "--config", "c.toml"]),
            Ok(Command::WebPin {
                action: WebPinCommand::Set { .. }
            })
        ));
        assert!(matches!(
            Command::try_parse_from(["hive-server", "web-pin", "clear", "--config", "c.toml"]),
            Ok(Command::WebPin {
                action: WebPinCommand::Clear { .. }
            })
        ));
        assert!(matches!(
            Command::try_parse_from(["hive-server", "web-pin", "status", "--config", "c.toml"]),
            Ok(Command::WebPin {
                action: WebPinCommand::Status { .. }
            })
        ));
        assert!(
            Command::try_parse_from([
                "hive-server",
                "web-pin",
                "set",
                "--config",
                "c.toml",
                "--pin",
                "1234"
            ])
            .is_err()
        );
    }

    #[test]
    fn read_pin_from_stdin_line_validates_digits() {
        let mut r = Cursor::new(b"123456\r\n");
        assert_eq!(read_pin_from_reader(&mut r).unwrap().as_str(), "123456");

        let mut r = Cursor::new(b"0000\n9999\n");
        assert_eq!(read_pin_from_reader(&mut r).unwrap().as_str(), "0000");

        for bad in ["", "123\n", "1234567890123\n", "12a4\n", " 1234\n"] {
            let mut r = Cursor::new(bad.as_bytes());
            assert!(read_pin_from_reader(&mut r).is_err(), "accepted {bad:?}");
        }
    }
}
