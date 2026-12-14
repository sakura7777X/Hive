//! Hive desktop app (plan §14, decision D-17): a window around the shared interface
//! (`apps/ui`) that talks to this computer's Hive agent on 127.0.0.1.
//!
//! It holds no keys and no secrets of its own — the agent signs everything. The only thing
//! it reads is the local API token the agent shares with the logged-in user, and it hands
//! that to its own window only. Closing the window keeps the app in the tray; it starts at
//! login (plan §8.1) and only one copy runs at a time.

// No console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};

/// Passed by the login item: start in the tray, without opening the window.
const HIDDEN_ARG: &str = "--hidden";
/// The agent's local API port (`hive_proto::limits::LOCAL_API_PORT`; the CSP allows it).
const LOCAL_API_PORT: u16 = 7480;

#[derive(serde::Serialize)]
struct LocalApi {
    base: String,
    token: String,
}

/// The agent's state directory. Mirrors `hive-agent`'s `paths::default_state_dir` for the
/// desktop systems (the agent runs as a system service there).
fn agent_state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("HIVE_STATE_DIR") {
        return PathBuf::from(dir);
    }
    if cfg!(windows) {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
            .join("Hive")
    } else if cfg!(target_os = "macos") {
        let system = PathBuf::from("/Library/Application Support/Hive");
        if system.join("local-api.token").exists() {
            system
        } else {
            PathBuf::from(std::env::var("HOME").unwrap_or_default())
                .join("Library/Application Support/Hive")
        }
    } else {
        PathBuf::from("/var/lib/hive")
    }
}

/// Where the agent listens and its token. Errors are shown in the window as they are.
#[tauri::command]
fn local_api() -> Result<LocalApi, String> {
    let path = agent_state_dir().join("local-api.token");
    let token = std::fs::read_to_string(&path)
        .map_err(|e| format!("读不到 {}：{e}", path.display()))?
        .trim()
        .to_string();
    if token.len() < 32 {
        return Err(format!("{} 里的口令不完整", path.display()));
    }
    Ok(LocalApi {
        base: format!("http://127.0.0.1:{LOCAL_API_PORT}"),
        token,
    })
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// Turn on "start at login" once, on the first run; afterwards the user's choice in the
/// system settings stands.
fn autostart_once(app: &AppHandle) {
    let Ok(dir) = app.path().app_config_dir() else {
        return;
    };
    let marker = dir.join("autostart-set");
    if marker.exists() {
        return;
    }
    if app.autolaunch().enable().is_ok() {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(marker, b"1");
    }
}

fn main() {
    tauri::Builder::default()
        // A second launch (e.g. from the start menu) just brings the window up.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app)
        }))
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec![HIDDEN_ARG]),
        ))
        .invoke_handler(tauri::generate_handler![local_api])
        .setup(|app| {
            let open = MenuItem::with_id(app, "open", "打开 Hive", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "退出 Hive 窗口", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            let mut tray = TrayIconBuilder::with_id("main")
                .tooltip("Hive")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_main(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;
            autostart_once(app.handle());
            if std::env::args().any(|a| a == HIDDEN_ARG)
                && let Some(w) = app.get_webview_window("main")
            {
                let _ = w.hide();
            }
            Ok(())
        })
        // Closing the window keeps Hive in the tray; "退出" in the tray menu really quits.
        // (The agent is a separate system service and keeps running either way.)
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .run(tauri::generate_context!())
        .expect("Hive desktop app failed to start");
}
