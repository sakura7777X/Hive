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
#[cfg(windows)]
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_STOP_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_STOP_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Platform-independent view of a Windows service's state during reinstall.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WinServiceState {
    Stopped,
    StopPending,
    Running,
    Other,
}

/// Platform-independent view of opening an existing Windows service.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum WinOpenOutcome {
    Opened,
    DoesNotExist,
    Error(String),
}

/// Next step decided by [`prepare_windows_service`].
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum WinInstallAction {
    /// Service does not exist yet: safe to create a new service.
    Create,
    /// Existing service is confirmed stopped: safe to update config and start.
    UpdateExisting,
}

/// Decide how Windows `install` should proceed before modifying or starting the service:
/// - Only an explicit `DoesNotExist` from `open_service` creates a new service.
/// - Any other open error aborts immediately.
/// - An existing service must be confirmed `Stopped` (within `timeout`, including one final
///   status read after the deadline); otherwise abort without calling `change_config`/`start`.
#[cfg_attr(not(windows), allow(dead_code))]
fn prepare_windows_service(
    open: WinOpenOutcome,
    timeout: Duration,
    poll_interval: Duration,
    mut query_status: impl FnMut() -> Result<WinServiceState, String>,
    mut stop_service: impl FnMut() -> Result<(), String>,
    mut sleep_and_elapsed: impl FnMut(Duration) -> Duration,
) -> anyhow::Result<WinInstallAction> {
    match open {
        WinOpenOutcome::DoesNotExist => return Ok(WinInstallAction::Create),
        WinOpenOutcome::Error(err) => {
            anyhow::bail!(
                "failed to open existing {SERVICE_NAME} service ({err}); configuration was not updated"
            );
        }
        WinOpenOutcome::Opened => {}
    }

    let initial = query_status().map_err(|err| {
        anyhow::anyhow!(
            "failed to query existing {SERVICE_NAME} service status ({err}); configuration was not updated"
        )
    })?;
    if initial == WinServiceState::Stopped {
        return Ok(WinInstallAction::UpdateExisting);
    }

    if initial != WinServiceState::StopPending
        && let Err(stop_err) = stop_service()
    {
        // A racing stop can leave the service already stopped when `stop()` fails.
        if matches!(query_status(), Ok(WinServiceState::Stopped)) {
            return Ok(WinInstallAction::UpdateExisting);
        }
        anyhow::bail!(
            "failed to stop existing {SERVICE_NAME} service ({stop_err}); old service has not stopped, configuration was not updated"
        );
    }

    let mut elapsed = Duration::ZERO;
    while elapsed < timeout {
        let state = query_status().map_err(|err| {
            anyhow::anyhow!(
                "failed to query existing {SERVICE_NAME} service status while stopping ({err}); configuration was not updated"
            )
        })?;
        if state == WinServiceState::Stopped {
            return Ok(WinInstallAction::UpdateExisting);
        }
        let remaining = timeout.saturating_sub(elapsed);
        elapsed = sleep_and_elapsed(remaining.min(poll_interval));
    }

    // Re-read once more after the deadline before deciding.
    let final_state = query_status().map_err(|err| {
        anyhow::anyhow!(
            "failed to query existing {SERVICE_NAME} service status after stop deadline ({err}); configuration was not updated"
        )
    })?;
    if final_state == WinServiceState::Stopped {
        return Ok(WinInstallAction::UpdateExisting);
    }
    anyhow::bail!(
        "existing {SERVICE_NAME} service did not stop within {timeout:?} (state: {final_state:?}); old service has not stopped, configuration was not updated"
    );
}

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

    let url = format!("http://{addr}/ui/v1/me");
    let resp = client
        .get(&url)
        .header(reqwest::header::AUTHORIZATION, auth)
        .timeout(request_timeout)
        .send()
        .await
        .map_err(|_| format!("local API on {addr} not responding yet"))?;
    match resp.status() {
        reqwest::StatusCode::OK => resp
            .json::<hive_proto::ui::Viewer>()
            .await
            .map(|_| ())
            .map_err(|_| "local API returned unexpected response".into()),
        reqwest::StatusCode::CONFLICT => match resp.json::<hive_proto::envelope::ErrorBody>().await
        {
            Ok(body) if body.code == hive_proto::envelope::ErrorCode::Conflict => Ok(()),
            _ => Err("local API returned unexpected response".into()),
        },
        reqwest::StatusCode::UNAUTHORIZED => {
            Err("local API rejected token (HTTP 401: token not active yet)".into())
        }
        status => Err(format!("local API returned HTTP {}", status.as_u16())),
    }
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
fn format_win_service_error(err: &windows_service::Error) -> String {
    match err {
        windows_service::Error::Winapi(io_err) => format!("{err}: {io_err}"),
        _ => err.to_string(),
    }
}

#[cfg(windows)]
fn classify_open_error(err: &windows_service::Error) -> WinOpenOutcome {
    if let windows_service::Error::Winapi(io_err) = err
        && io_err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST)
    {
        return WinOpenOutcome::DoesNotExist;
    }
    WinOpenOutcome::Error(format_win_service_error(err))
}

#[cfg(windows)]
fn map_win_state(state: windows_service::service::ServiceState) -> WinServiceState {
    use windows_service::service::ServiceState;
    match state {
        ServiceState::Stopped => WinServiceState::Stopped,
        ServiceState::StopPending => WinServiceState::StopPending,
        ServiceState::Running => WinServiceState::Running,
        _ => WinServiceState::Other,
    }
}

#[cfg(windows)]
pub fn install(exe: &Path, config: &Path) -> anyhow::Result<()> {
    use std::ffi::OsString;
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
    // of failing on "already exists"; only create when SCM explicitly reports DoesNotExist,
    // and never change_config/start until the old service is confirmed Stopped.
    let access = ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::QUERY_STATUS;
    let (open_outcome, mut existing) = match manager.open_service(SERVICE_NAME, access) {
        Ok(svc) => (WinOpenOutcome::Opened, Some(svc)),
        Err(err) => (classify_open_error(&err), None),
    };
    let wait_started = std::time::Instant::now();
    let action = prepare_windows_service(
        open_outcome,
        WINDOWS_STOP_TIMEOUT,
        WINDOWS_STOP_POLL_INTERVAL,
        || {
            let svc = existing
                .as_ref()
                .ok_or_else(|| "service handle missing".to_string())?;
            svc.query_status()
                .map(|s| map_win_state(s.current_state))
                .map_err(|e| format_win_service_error(&e))
        },
        || {
            let svc = existing
                .as_ref()
                .ok_or_else(|| "service handle missing".to_string())?;
            svc.stop()
                .map(|_| ())
                .map_err(|e| format_win_service_error(&e))
        },
        |step| {
            std::thread::sleep(step);
            wait_started.elapsed()
        },
    )?;
    let service = match action {
        WinInstallAction::Create => manager.create_service(&info, access)?,
        WinInstallAction::UpdateExisting => {
            let svc = existing.take().expect("existing service must be open");
            svc.change_config(&info)?;
            svc
        }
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
                // A stop is honoured also while the service still waits for the state to
                // be released (review S-02).
                let serve = async {
                    let agent = match crate::config::AgentConfig::load(&config) {
                        Ok(cfg) => crate::agent::Agent::open_service(cfg).await,
                        Err(e) => Err(e),
                    };
                    match agent {
                        Ok(agent) => crate::run_service(agent, trial).await,
                        Err(_) => {
                            tracing::error!("agent failed to start");
                            std::process::exit(1);
                        }
                    }
                };
                tokio::select! {
                    _ = serve => {}
                    _ = stop_rx => {}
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
        assert!(err.contains("rejected token"), "unexpected error: {err}");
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
        let app = axum::Router::new().route("/ui/v1/me", axum::routing::get(|| async { "ok" }));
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

    #[tokio::test]
    async fn wait_ready_probes_me_quickly_even_when_local_status_is_slow() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let token_path = dir.path().join("local-api.token");
        std::fs::write(&token_path, "valid-token").unwrap();

        let local_hits = Arc::new(AtomicUsize::new(0));
        let local_hits_route = local_hits.clone();
        let app = axum::Router::new()
            .route(
                "/ui/v1/me",
                axum::routing::get(|| async {
                    (
                        axum::http::StatusCode::CONFLICT,
                        axum::Json(hive_proto::envelope::ErrorBody {
                            code: hive_proto::envelope::ErrorCode::Conflict,
                            message: "not set up".into(),
                        }),
                    )
                }),
            )
            .route(
                "/ui/v1/local",
                axum::routing::get(move || {
                    let hits = local_hits_route.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        "slow"
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let started = Instant::now();
        let result = wait_for_local_api(
            &token_path,
            addr,
            Duration::from_secs(3),
            Duration::from_millis(25),
        )
        .await;
        let elapsed = started.elapsed();
        server.abort();

        assert!(result.is_ok(), "expected ready, got: {result:?}");
        assert!(
            elapsed < Duration::from_secs(1),
            "readiness probe took too long: {elapsed:?}"
        );
        assert_eq!(
            local_hits.load(Ordering::SeqCst),
            0,
            "/ui/v1/local must not be called by readiness probe"
        );
    }

    #[tokio::test]
    async fn wait_ready_accepts_enrolled_me_200_and_reports_distinct_failures() {
        // 1) Enrolled agent returning 200 Viewer is ready.
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let [agent, _] = crate::agent::test_pair(dir.path());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token_path = agent.paths.local_token();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::local_api::router(agent)).await;
        });
        wait_for_local_api(
            &token_path,
            addr,
            Duration::from_secs(5),
            Duration::from_millis(25),
        )
        .await
        .unwrap();
        server.abort();

        // 2) Service not responding reports connection failure.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let err = wait_for_local_api(
            &token_path,
            closed_addr,
            Duration::from_millis(120),
            Duration::from_millis(25),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("not responding yet"),
            "unexpected error: {err}"
        );

        // 3) Other HTTP status (e.g. 503) is reported distinctly.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err_addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/ui/v1/me",
            axum::routing::get(|| async { axum::http::StatusCode::SERVICE_UNAVAILABLE }),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let err = wait_for_local_api(
            &token_path,
            err_addr,
            Duration::from_millis(120),
            Duration::from_millis(25),
        )
        .await
        .unwrap_err()
        .to_string();
        server.abort();
        assert!(err.contains("HTTP 503"), "unexpected error: {err}");
    }

    #[test]
    fn win_prepare_creates_only_when_service_does_not_exist() {
        let mut queried = 0;
        let mut stopped = 0;
        let action = prepare_windows_service(
            WinOpenOutcome::DoesNotExist,
            WINDOWS_STOP_TIMEOUT,
            WINDOWS_STOP_POLL_INTERVAL,
            || {
                queried += 1;
                Ok(WinServiceState::Stopped)
            },
            || {
                stopped += 1;
                Ok(())
            },
            |_| unreachable!("no sleep expected when creating"),
        )
        .unwrap();
        assert_eq!(action, WinInstallAction::Create);
        assert_eq!(queried, 0);
        assert_eq!(stopped, 0);
    }

    #[test]
    fn win_prepare_fails_on_other_open_errors() {
        let err = prepare_windows_service(
            WinOpenOutcome::Error("access denied".into()),
            WINDOWS_STOP_TIMEOUT,
            WINDOWS_STOP_POLL_INTERVAL,
            || unreachable!("no query expected on open failure"),
            || unreachable!("no stop expected on open failure"),
            |_| unreachable!("no sleep expected on open failure"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("access denied"), "unexpected error: {err}");
        assert!(
            err.contains("configuration was not updated"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn win_prepare_normal_stop_and_already_stopped() {
        // Already stopped: skips stop() and updates directly.
        let mut stop_calls = 0;
        let action = prepare_windows_service(
            WinOpenOutcome::Opened,
            WINDOWS_STOP_TIMEOUT,
            WINDOWS_STOP_POLL_INTERVAL,
            || Ok(WinServiceState::Stopped),
            || {
                stop_calls += 1;
                Ok(())
            },
            |_| unreachable!("no sleep expected when already stopped"),
        )
        .unwrap();
        assert_eq!(action, WinInstallAction::UpdateExisting);
        assert_eq!(stop_calls, 0);

        // Normal stop: Running -> stop() -> Stopped on first poll.
        let mut states = [WinServiceState::Running, WinServiceState::Stopped].into_iter();
        let mut stop_calls = 0;
        let action = prepare_windows_service(
            WinOpenOutcome::Opened,
            WINDOWS_STOP_TIMEOUT,
            WINDOWS_STOP_POLL_INTERVAL,
            || Ok(states.next().unwrap()),
            || {
                stop_calls += 1;
                Ok(())
            },
            |_| unreachable!("no sleep needed if stopped immediately after stop()"),
        )
        .unwrap();
        assert_eq!(action, WinInstallAction::UpdateExisting);
        assert_eq!(stop_calls, 1);
    }

    #[test]
    fn win_prepare_slow_stop_waits_through_stop_pending_until_stopped() {
        let mut states = [
            WinServiceState::Running,
            WinServiceState::StopPending,
            WinServiceState::StopPending,
            WinServiceState::StopPending,
            WinServiceState::Stopped,
        ]
        .into_iter();
        let mut stop_calls = 0;
        let mut elapsed = Duration::ZERO;
        let mut sleeps = 0;
        let action = prepare_windows_service(
            WinOpenOutcome::Opened,
            Duration::from_secs(30),
            Duration::from_millis(200),
            || Ok(states.next().unwrap()),
            || {
                stop_calls += 1;
                Ok(())
            },
            |step| {
                sleeps += 1;
                elapsed += step;
                elapsed
            },
        )
        .unwrap();
        assert_eq!(action, WinInstallAction::UpdateExisting);
        assert_eq!(stop_calls, 1);
        assert_eq!(sleeps, 3);

        // Also succeeds when the service reaches Stopped on the final post-deadline check.
        let mut states = [
            WinServiceState::StopPending,
            WinServiceState::StopPending,
            WinServiceState::StopPending,
            WinServiceState::Stopped,
        ]
        .into_iter();
        let mut elapsed = Duration::ZERO;
        let action = prepare_windows_service(
            WinOpenOutcome::Opened,
            Duration::from_millis(400),
            Duration::from_millis(200),
            || Ok(states.next().unwrap()),
            || unreachable!("should not re-send stop when already StopPending"),
            |step| {
                elapsed += step;
                elapsed
            },
        )
        .unwrap();
        assert_eq!(action, WinInstallAction::UpdateExisting);
        assert_eq!(elapsed, Duration::from_millis(400));
    }

    #[test]
    fn win_prepare_times_out_when_stuck_in_stop_pending() {
        let mut queries = 0;
        let mut stop_calls = 0;
        let mut elapsed = Duration::ZERO;
        let err = prepare_windows_service(
            WinOpenOutcome::Opened,
            Duration::from_secs(30),
            Duration::from_secs(10),
            || {
                queries += 1;
                Ok(if queries == 1 {
                    WinServiceState::Running
                } else {
                    WinServiceState::StopPending
                })
            },
            || {
                stop_calls += 1;
                Ok(())
            },
            |step| {
                elapsed += step;
                elapsed
            },
        )
        .unwrap_err()
        .to_string();
        assert_eq!(stop_calls, 1);
        assert_eq!(elapsed, Duration::from_secs(30));
        // 1 initial + 3 loop polls (0s, 10s, 20s) + 1 post-deadline final check = 5 queries.
        assert_eq!(queries, 5);
        assert!(err.contains("did not stop"), "unexpected error: {err}");
        assert!(
            err.contains("configuration was not updated"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn win_prepare_errors_when_stop_fails_and_service_still_active() {
        let mut states = [WinServiceState::Running, WinServiceState::Running].into_iter();
        let err = prepare_windows_service(
            WinOpenOutcome::Opened,
            WINDOWS_STOP_TIMEOUT,
            WINDOWS_STOP_POLL_INTERVAL,
            || Ok(states.next().unwrap()),
            || Err("control rejected".into()),
            |_| unreachable!("no sleep expected when stop fails"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("control rejected"), "unexpected error: {err}");
        assert!(
            err.contains("configuration was not updated"),
            "unexpected error: {err}"
        );

        // If the service had already stopped when stop() returned an error, proceed safely.
        let mut states = [WinServiceState::Running, WinServiceState::Stopped].into_iter();
        let action = prepare_windows_service(
            WinOpenOutcome::Opened,
            WINDOWS_STOP_TIMEOUT,
            WINDOWS_STOP_POLL_INTERVAL,
            || Ok(states.next().unwrap()),
            || Err("service not active".into()),
            |_| unreachable!("no sleep expected when already stopped"),
        )
        .unwrap();
        assert_eq!(action, WinInstallAction::UpdateExisting);
    }

    #[cfg(windows)]
    #[test]
    fn win_classify_open_error_distinguishes_missing_service_from_other_errors() {
        let missing = windows_service::Error::Winapi(std::io::Error::from_raw_os_error(
            ERROR_SERVICE_DOES_NOT_EXIST,
        ));
        assert_eq!(classify_open_error(&missing), WinOpenOutcome::DoesNotExist);

        let denied = windows_service::Error::Winapi(std::io::Error::from_raw_os_error(5));
        assert!(matches!(
            classify_open_error(&denied),
            WinOpenOutcome::Error(_)
        ));
    }
}
