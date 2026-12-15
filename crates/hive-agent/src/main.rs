//! `hive-agent` — the Hive housekeeper service.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use hive_agent::agent::Agent;
use hive_agent::config::AgentConfig;

#[derive(Parser)]
#[command(
    name = "hive-agent",
    version,
    about = "Hive agent: keeps this device on your private network"
)]
struct Cli {
    /// Path to agent.toml (default per OS).
    #[arg(long, global = true, env = "HIVE_AGENT_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run in the foreground (what the service manager starts).
    Run,
    /// Windows service entry point (used by the service control manager).
    #[command(hide = true)]
    ServiceRun,
    /// Register and start the system service.
    Install,
    /// Stop and remove the system service.
    Uninstall,
    /// Join with a code (HIVE1-…, HIVEC1-… or HIVEBADGE1-…).
    Enroll { code: String },
    /// Prepare to become a chief agent: prints a code for the owner's root tool.
    AppointRequest {
        #[arg(long)]
        name: String,
    },
    /// Show this device's identity and connection state.
    Status,
}

fn log_filter(level: &str) -> tracing_subscriber::EnvFilter {
    tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new(format!(
            "{level},hyper=warn,rustls=warn,tungstenite=warn"
        ))
    })
}

fn init_logging(level: &str) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(log_filter(level))
        .with_target(false)
        .try_init();
}

/// The Windows service has no console: log to `<state>/logs/agent.log` instead.
#[cfg(windows)]
fn init_service_logging(config_path: &std::path::Path) {
    let cfg = AgentConfig::load(config_path).unwrap_or_default();
    let dir = hive_agent::paths::Paths::resolve(&cfg).state.join("logs");
    match hive_agent::logfile::CappedLog::open(&dir, hive_agent::logfile::MAX_BYTES) {
        Ok(log) => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(log_filter(&cfg.log_level))
                .with_target(false)
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(log))
                .try_init();
        }
        Err(_) => init_logging(&cfg.log_level),
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let config_path = cli.config.clone().unwrap_or_else(AgentConfig::default_path);
    if let Cmd::ServiceRun = cli.cmd {
        #[cfg(windows)]
        {
            init_service_logging(&config_path);
            return hive_agent::service::win::start(config_path);
        }
        #[cfg(not(windows))]
        {
            anyhow::bail!("service-run is only for Windows; use `run`");
        }
    }

    let trial = if matches!(cli.cmd, Cmd::Run) {
        hive_agent::startup::begin()?
    } else {
        None
    };
    let cfg = AgentConfig::load(&config_path)?;
    init_logging(&cfg.log_level);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        match cli.cmd {
            Cmd::Run => {
                let agent = Agent::open_service(cfg).await?;
                tokio::select! {
                    _ = hive_agent::run_service(agent, trial) => {}
                    _ = tokio::signal::ctrl_c() => tracing::info!("stopping"),
                }
                Ok(())
            }
            Cmd::Install => {
                let exe = std::env::current_exe()?;
                if !config_path.exists() {
                    if let Some(dir) = config_path.parent() {
                        std::fs::create_dir_all(dir)?;
                    }
                    std::fs::write(&config_path, toml::to_string_pretty(&cfg)?)?;
                }
                hive_agent::service::install(&exe, &config_path)?;
                hive_agent::service::wait_until_ready(
                    &cfg,
                    hive_agent::service::INSTALL_READY_TIMEOUT,
                )
                .await?;
                println!("Hive agent installed and started.");
                Ok(())
            }
            Cmd::Uninstall => {
                hive_agent::service::uninstall()?;
                println!("Hive agent removed (your files and keys were kept).");
                Ok(())
            }
            Cmd::Enroll { code } => {
                println!("Joining…");
                let (outcome, live) = hive_agent::enroll::standalone(cfg, code).await?;
                match outcome {
                    hive_agent::enroll::EnrollOutcome::Done => {
                        println!("Done: this device is now a member.")
                    }
                    hive_agent::enroll::EnrollOutcome::Pending => {
                        println!("Request sent. Waiting for the issuing machine.");
                        if live {
                            println!("The service keeps waiting in the background.");
                        }
                    }
                }
                if !live {
                    println!("Provisioned offline. Start the service to continue.");
                }
                Ok(())
            }
            Cmd::AppointRequest { name } => {
                let code = hive_agent::enroll::standalone_appoint(cfg, name).await?;
                println!(
                    "Give this code to the owner (they sign it with the root key):\n\n{code}\n"
                );
                Ok(())
            }
            Cmd::Status => {
                // Only reads: next to the running service, and without it (review Q-06).
                let paths = hive_agent::paths::Paths::resolve(&cfg);
                match hive_agent::identity::Identity::peek(&paths)? {
                    None => println!("Not set up. Use `hive-agent enroll <code>`."),
                    Some(id) => {
                        println!("device:  {}", id.device_id);
                        println!("name:    {}", id.name);
                        println!("badge:   {}", if id.is_ready() { "yes" } else { "waiting" });
                        if let Some(s) = &id.server {
                            println!("desk:    {s}");
                        }
                        if let Some(l) = &id.manager_link {
                            println!("managed by: {}", l.b);
                        }
                        println!("state:   {}", paths.state.display());
                    }
                }
                Ok(())
            }
            Cmd::ServiceRun => unreachable!(),
        }
    })
}
