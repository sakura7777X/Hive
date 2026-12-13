//! Running as an OS service (plan §8.1): systemd on Linux, a Windows service (registered
//! with the service control manager, auto start, restart on failure), launchd on macOS.
//! Containers without systemd start `hive-agent run` from the platform's startup script.

use std::path::Path;

pub const SERVICE_NAME: &str = "HiveAgent";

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
    run("systemctl", &["enable", "--now", "hive-agent"])?;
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
    let service =
        manager.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)?;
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
