//! Running as an OS service (plan §8.1): systemd on Linux, a Windows service (registered
//! with the service control manager, auto start, restart on failure), launchd on macOS.
//! Containers without systemd start `hive-agent run` from the platform's startup script.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use tokio::time::Instant;
use zeroize::Zeroizing;

pub const SERVICE_NAME: &str = "HiveAgent";
pub const INSTALL_READY_TIMEOUT: Duration = Duration::from_secs(30);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(200);
const PROBE_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// Wait until the installed service has written its local API token and answers
/// authenticated requests on its configured loopback port.
pub async fn wait_until_ready(
    cfg: &crate::config::AgentConfig,
    timeout: Duration,
) -> anyhow::Result<()> {
    let token_path = crate::paths::Paths::resolve(cfg).local_token();
    let addr = SocketAddr::from(([127, 0, 0, 1], cfg.local_port));
    wait_for_local_api(&token_path, addr, timeout, READY_POLL_INTERVAL).await
}

async fn wait_for_local_api(
    token_path: &Path,
    addr: SocketAddr,
    timeout: Duration,
    poll_interval: Duration,
) -> anyhow::Result<()> {
    crate::tls::install_provider();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let deadline = Instant::now() + timeout;
    let mut last_err = String::from("timed out");
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let req_timeout = remaining.min(PROBE_REQUEST_TIMEOUT);
        match probe_local_api(&client, token_path, addr, req_timeout).await {
            Ok(()) => return Ok(()),
            Err(reason) => last_err = reason,
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::time::sleep(remaining.min(poll_interval)).await;
    }
    anyhow::bail!(
        "Hive agent service was registered, but is not ready yet (waited {timeout:?}: {last_err}). Please wait a moment and run `hive enroll` again."
    );
}

async fn probe_local_api(
    client: &reqwest::Client,
    token_path: &Path,
    addr: SocketAddr,
    request_timeout: Duration,
) -> Result<(), String> {
    let raw = match tokio::fs::read_to_string(token_path).await {
        Ok(s) => Zeroizing::new(s),
        Err(e) => {
            return Err(match e.kind() {
                std::io::ErrorKind::NotFound => "token file not created yet".into(),
                kind => format!("token file not readable yet ({kind})"),
            });
        }
    };
    let token = raw.trim();
    if token.is_empty() {
        return Err("token file is empty".into());
    }
    let bearer = Zeroizing::new(format!("Bearer {token}"));
    let mut auth = reqwest::header::HeaderValue::from_str(&bearer)
        .map_err(|_| "token file is not valid yet".to_string())?;
    auth.set_sensitive(true);

    let url = format!("http://{addr}/ui/v1/local");
    let resp = client
        .get(&url)
        .header(reqwest::header::AUTHORIZATION, auth)
        .timeout(request_timeout)
        .send()
        .await
        .map_err(|_| format!("local API on {addr} not responding yet"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "local API returned HTTP {}",
            resp.status().as_u16()
        ));
    }
    resp.json::<hive_proto::ui::LocalStatus>()
        .await
        .map(|_| ())
        .map_err(|_| "local API returned unexpected response".into())
}

#[cfg(target_os = "linux")]
pub fn install(exe: &Path, config: &Path) -> anyhow::Result<()> {
    let unit = format!(
        "[Unit]\nDescription=Hive agent\nAfter=network-online.target\nWants=network-online.target\n\n\
         [Service]\nExecStart={} run --config {}\nRestart=always\nRestartSec=3\nLimitNOFILE=65536\n\n\
         [Install]\nWantedBy=multi-user.target\n",
        exe.display(),
        config.display()
    );
    std::fs::write("/etc/systemd/system/hive-agent.service", unit)?;
    run("systemctl", &["daemon-reload"])?;
    run("systemctl", &["enable", "hive-agent"])?;
    // `restart`, not `enable --now`: re-running the installer over a running agent must
    // start the program it just copied (on the real servers the old one kept running).
    run("systemctl", &["restart", "hive-agent"])?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn uninstall() -> anyhow::Result<()> {
    let _ = run("systemctl", &["disable", "--now", "hive-agent"]);
    let _ = std::fs::remove_file("/etc/systemd/system/hive-agent.service");
    run("systemctl", &["daemon-reload"])
}

#[cfg(target_os = "macos")]
pub fn install(exe: &Path, config: &Path) -> anyhow::Result<()> {
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.hive.agent</string>
  <key>ProgramArguments</key><array><string>{}</string><string>run</string><string>--config</string><string>{}</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
"#,
        exe.display(),
        config.display()
    );
    let path = "/Library/LaunchDaemons/com.hive.agent.plist";
    // Installing again (an upgrade by hand): stop the running copy first.
    let _ = run("launchctl", &["unload", path]);
    std::fs::write(path, plist)?;
    run("launchctl", &["load", "-w", path])
}

#[cfg(target_os = "macos")]
pub fn uninstall() -> anyhow::Result<()> {
    let path = "/Library/LaunchDaemons/com.hive.agent.plist";
    let _ = run("launchctl", &["unload", "-w", path]);
    let _ = std::fs::remove_file(path);
    Ok(())
}

#[cfg(windows)]
pub fn install(exe: &Path, config: &Path) -> anyhow::Result<()> {
    use std::ffi::OsString;
    use windows_service::service::ServiceState;
    use windows_service::service::{
        ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("Hive Agent"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        launch_arguments: vec![
            OsString::from("service-run"),
            OsString::from("--config"),
            config.as_os_str().to_owned(),
        ],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    // Installing again (an upgrade or repair by hand) updates the existing service instead
    // of failing on "already exists"; install.ps1 has stopped it before copying files.
    let access = ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::QUERY_STATUS;
    let service = match manager.open_service(SERVICE_NAME, access) {
        Ok(existing) => {
            if existing.query_status()?.current_state != ServiceState::Stopped {
                let _ = existing.stop();
                for _ in 0..50 {
                    if existing.query_status()?.current_state == ServiceState::Stopped {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
            existing.change_config(&info)?;
            existing
        }
        Err(_) => manager.create_service(&info, access)?,
    };
    service.set_description(
        "Hive: keeps this computer connected to your private network and serves allowed requests.",
    )?;
    // Restart on failure (also covers a failed update's rollback exit).
    let _ = run(
        "sc.exe",
        &[
            "failure",
            SERVICE_NAME,
            "reset=",
            "86400",
            "actions=",
            "restart/5000/restart/5000/restart/10000",
        ],
    );
    service.start::<&str>(&[])?;
    Ok(())
}

#[cfg(windows)]
pub fn uninstall() -> anyhow::Result<()> {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
    )?;
    let _ = service.stop();
    service.delete()?;
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn install(_exe: &Path, _config: &Path) -> anyhow::Result<()> {
    anyhow::bail!("start `hive-agent run` from your platform's startup script")
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn uninstall() -> anyhow::Result<()> {
    Ok(())
}

#[allow(dead_code)]
fn run(cmd: &str, args: &[&str]) -> anyhow::Result<()> {
    let st = std::process::Command::new(cmd).args(args).status()?;
    anyhow::ensure!(st.success(), "{cmd} {} failed", args.join(" "));
    Ok(())
}

/// Windows: entry point when started by the service control manager.
#[cfg(windows)]
pub mod win {
    use std::ffi::OsString;
    use std::sync::OnceLock;
    use std::time::Duration;

    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    static CONFIG: OnceLock<std::path::PathBuf> = OnceLock::new();

    define_windows_service!(ffi_service_main, service_main);

    pub fn start(config: std::path::PathBuf) -> anyhow::Result<()> {
        let _ = CONFIG.set(config);
        service_dispatcher::start(super::SERVICE_NAME, ffi_service_main)?;
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        let Ok(trial) = crate::startup::begin() else {
            std::process::exit(1);
        };
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let stop_tx = std::sync::Mutex::new(Some(stop_tx));
        let handler = move |event| match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(tx) = stop_tx.lock().ok().and_then(|mut g| g.take()) {
                    let _ = tx.send(());
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let Ok(status) = service_control_handler::register(super::SERVICE_NAME, handler) else {
            return;
        };
        let set = |state, accept| {
            let _ = status.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accept,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            });
        };
        set(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        );
        let config = CONFIG
            .get()
            .cloned()
            .unwrap_or_else(crate::config::AgentConfig::default_path);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(async move {
                match crate::config::AgentConfig::load(&config).and_then(crate::agent::Agent::open)
                {
                    Ok(agent) => {
                        tokio::select! {
                            _ = crate::run_service(agent, trial) => {}
                            _ = stop_rx => {}
                        }
                    }
                    Err(_) => {
                        tracing::error!("agent failed to start");
                        std::process::exit(1);
                    }
                }
            });
        } else {
            std::process::exit(1);
        }
        set(ServiceState::Stopped, ServiceControlAccept::empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::Agent;
    use crate::config::AgentConfig;

    #[tokio::test]
    async fn wait_ready_uses_config_state_dir_and_local_port() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = AgentConfig {
            state_dir: Some(dir.path().into()),
            local_port: port,
            ..Default::default()
        };
        let agent = Agent::open(cfg.clone()).unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::local_api::router(agent)).await;
        });

        let result = wait_until_ready(&cfg, Duration::from_secs(5)).await;
        server.abort();
        assert!(result.is_ok(), "expected ready, got: {result:?}");
    }

    #[tokio::test]
    async fn wait_ready_succeeds_after_token_appears_and_matches() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let agent = Agent::open(AgentConfig {
            state_dir: Some(dir.path().join("agent")),
            ..Default::default()
        })
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_token = agent.local_token.clone();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::local_api::router(agent)).await;
        });

        let token_path = dir.path().join("delayed-local-api.token");
        let writer_path = token_path.clone();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            std::fs::write(&writer_path, "wrong-token").unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            std::fs::write(&writer_path, expected_token).unwrap();
        });

        let result = wait_for_local_api(
            &token_path,
            addr,
            Duration::from_secs(5),
            Duration::from_millis(25),
        )
        .await;
        writer.await.unwrap();
        server.abort();
        assert!(result.is_ok(), "expected ready, got: {result:?}");
    }

    #[tokio::test]
    async fn wait_ready_times_out_when_token_missing() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let token_path = dir.path().join("missing.token");
        let addr = SocketAddr::from(([127, 0, 0, 1], 1));

        let err = wait_for_local_api(
            &token_path,
            addr,
            Duration::from_millis(120),
            Duration::from_millis(25),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("registered"), "unexpected error: {err}");
        assert!(err.contains("not ready"), "unexpected error: {err}");
        assert!(err.contains("hive enroll"), "unexpected error: {err}");
        assert!(
            err.contains("token file not created yet"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn wait_ready_times_out_without_leaking_token_on_unauthorized() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let agent = Agent::open(AgentConfig {
            state_dir: Some(dir.path().join("agent")),
            ..Default::default()
        })
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::local_api::router(agent)).await;
        });

        let secret = "never-leak-this-secret-token-value-987654";
        let token_path = dir.path().join("wrong.token");
        std::fs::write(&token_path, secret).unwrap();

        let err = wait_for_local_api(
            &token_path,
            addr,
            Duration::from_millis(150),
            Duration::from_millis(25),
        )
        .await
        .unwrap_err()
        .to_string();
        server.abort();
        assert!(err.contains("HTTP 401"), "unexpected error: {err}");
        assert!(err.contains("hive enroll"), "unexpected error: {err}");
        assert!(!err.contains(secret), "error leaked token: {err}");
    }

    #[tokio::test]
    async fn wait_ready_rejects_unrelated_http_server() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let token_path = dir.path().join("local-api.token");
        std::fs::write(&token_path, "dummy-token").unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route("/ui/v1/local", axum::routing::get(|| async { "ok" }));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let err = wait_for_local_api(
            &token_path,
            addr,
            Duration::from_millis(150),
            Duration::from_millis(25),
        )
        .await
        .unwrap_err()
        .to_string();
        server.abort();
        assert!(
            err.contains("unexpected response"),
            "unexpected error: {err}"
        );
    }
}
