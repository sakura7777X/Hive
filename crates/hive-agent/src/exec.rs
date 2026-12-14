//! Running commands for authorized callers (plan §11.4).
//!
//! Output is streamed as `ExecEvent`s and also collected (capped) for the final
//! `ExecResult`. Dangerous commands are not blocked here (a blocklist is easy to bypass);
//! protection comes from the policy table, grants and the audit log.

use std::ffi::OsString;
use std::process::Stdio;
use std::time::{Duration, Instant};

use hive_proto::exec::{ExecEvent, ExecParams, ExecResult, ProcessInfo};
use hive_proto::limits::{EXEC_DEFAULT_TIMEOUT_SECS, EXEC_OUTPUT_CAP};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Build the OS command for these parameters.
fn build(params: &ExecParams, run_as: Option<&str>) -> Result<Command, String> {
    let mut cmd = match (&params.script, params.argv.is_empty()) {
        (Some(script), true) => {
            if cfg!(windows) {
                let mut c = Command::new("powershell.exe");
                c.args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                ]);
                // Make PowerShell emit UTF-8 so Chinese output survives.
                c.arg(format!(
                    "[Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}"
                ));
                c
            } else {
                let mut c = Command::new("sh");
                c.arg("-c").arg(script);
                c
            }
        }
        (None, false) => {
            let mut c = Command::new(&params.argv[0]);
            c.args(&params.argv[1..]);
            c
        }
        _ => return Err("set exactly one of argv or script".into()),
    };
    if let Some(cwd) = &params.cwd {
        cmd.current_dir(cwd);
    }
    for (k, v) in &params.env {
        cmd.env(k, v);
    }
    #[cfg(unix)]
    if let Some(user) = run_as {
        let (uid, gid) = lookup_user(user).ok_or_else(|| format!("unknown user {user}"))?;
        cmd.uid(uid).gid(gid);
    }
    #[cfg(not(unix))]
    let _ = run_as;
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd.stdin(if params.stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    Ok(cmd)
}

#[cfg(unix)]
fn lookup_user(user: &str) -> Option<(u32, u32)> {
    let out = std::process::Command::new("id")
        .arg("-u")
        .arg(user)
        .output()
        .ok()?;
    let uid = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    let out = std::process::Command::new("id")
        .arg("-g")
        .arg(user)
        .output()
        .ok()?;
    let gid = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    Some((uid, gid))
}

struct Collect {
    buf: Vec<u8>,
    total: u64,
}

impl Collect {
    fn push(&mut self, data: &[u8]) -> bool {
        self.total += data.len() as u64;
        let room = EXEC_OUTPUT_CAP.saturating_sub(self.buf.len());
        self.buf.extend_from_slice(&data[..data.len().min(room)]);
        data.len() > room
    }
}

/// Run a command. `events` (if given) receives streamed output; the final result is returned.
pub async fn run(
    params: &ExecParams,
    run_as: Option<&str>,
    cancel: CancellationToken,
    events: Option<mpsc::Sender<ExecEvent>>,
) -> ExecResult {
    let result = run_inner(params, run_as, cancel, events.as_ref()).await;
    if let Some(tx) = events {
        let _ = tx
            .send(ExecEvent::Exit {
                result: result.clone(),
            })
            .await;
    }
    result
}

async fn run_inner(
    params: &ExecParams,
    run_as: Option<&str>,
    cancel: CancellationToken,
    events: Option<&mpsc::Sender<ExecEvent>>,
) -> ExecResult {
    let started = Instant::now();
    let fail = |msg: String, started: Instant| ExecResult {
        exit_code: None,
        timed_out: false,
        cancelled: false,
        duration_ms: started.elapsed().as_millis() as u64,
        stdout: String::new(),
        stderr: msg,
        truncated: false,
        stdout_bytes: 0,
        stderr_bytes: 0,
        output_sha256: hex::encode(Sha256::digest(b"")),
    };
    let mut cmd = match build(params, run_as) {
        Ok(c) => c,
        Err(e) => return fail(e, started),
    };
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return fail(format!("could not start: {e}"), started),
    };
    if let Some(tx) = events {
        let _ = tx.send(ExecEvent::Started { pid: child.id() }).await;
    }
    if let (Some(input), Some(mut stdin)) = (params.stdin.clone(), child.stdin.take()) {
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(input.as_bytes()).await;
        });
    }
    let mut out = child.stdout.take().expect("piped");
    let mut err = child.stderr.take().expect("piped");
    let timeout = Duration::from_secs(
        params
            .timeout_secs
            .unwrap_or(EXEC_DEFAULT_TIMEOUT_SECS)
            .max(1),
    );
    let mut so = Collect {
        buf: Vec::new(),
        total: 0,
    };
    let mut se = Collect {
        buf: Vec::new(),
        total: 0,
    };
    let mut hasher = Sha256::new();
    let mut truncated = false;
    let (mut out_open, mut err_open) = (true, true);
    let (mut bo, mut be) = (vec![0u8; 16 * 1024], vec![0u8; 16 * 1024]);
    let drain = async {
        while out_open || err_open {
            tokio::select! {
                n = out.read(&mut bo), if out_open => match n {
                    Ok(0) | Err(_) => out_open = false,
                    Ok(n) => {
                        hasher.update(&bo[..n]);
                        truncated |= so.push(&bo[..n]);
                        if let Some(tx) = events {
                            let _ = tx.send(ExecEvent::Stdout { data: String::from_utf8_lossy(&bo[..n]).into_owned() }).await;
                        }
                    }
                },
                n = err.read(&mut be), if err_open => match n {
                    Ok(0) | Err(_) => err_open = false,
                    Ok(n) => {
                        hasher.update(&be[..n]);
                        truncated |= se.push(&be[..n]);
                        if let Some(tx) = events {
                            let _ = tx.send(ExecEvent::Stderr { data: String::from_utf8_lossy(&be[..n]).into_owned() }).await;
                        }
                    }
                },
            }
        }
    };
    let (exit_code, timed_out, cancelled) = supervise(&mut child, drain, timeout, cancel).await;
    ExecResult {
        exit_code,
        timed_out,
        cancelled,
        duration_ms: started.elapsed().as_millis() as u64,
        stdout: String::from_utf8_lossy(&so.buf).into_owned(),
        stderr: String::from_utf8_lossy(&se.buf).into_owned(),
        truncated,
        stdout_bytes: so.total,
        stderr_bytes: se.total,
        output_sha256: hex::encode(hasher.finalize()),
    }
}

async fn supervise(
    child: &mut Child,
    drain: impl Future<Output = ()>,
    timeout: Duration,
    cancel: CancellationToken,
) -> (Option<i32>, bool, bool) {
    // EOF and child exit can arrive in either order. One deadline covers both.
    let (timed_out, cancelled) = tokio::select! {
        ((), status) = async { tokio::join!(drain, child.wait()) } => {
            return (status.ok().and_then(|st| st.code()), false, false);
        }
        _ = tokio::time::sleep(timeout) => (true, false),
        _ = cancel.cancelled() => (false, true),
    };
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    (None, timed_out, cancelled)
}

/// Redact before truncating. A shell can also put an entire command in one argument.
fn masked_command(args: &[OsString]) -> Option<String> {
    if args.is_empty() {
        return None;
    }
    let mut hide_next = false;
    let mut parts = Vec::new();
    for arg in args {
        let arg = arg.to_string_lossy();
        let hide = hide_next;
        hide_next = matches!(
            arg.as_ref(),
            "--network-name" | "--network-secret" | "--credential"
        );
        if hide || arg.contains("HIVEC1-") {
            parts.push("<redacted>".to_owned());
        } else if hide_next {
            parts.push(arg.into_owned());
        } else if let Some((before, _)) = arg.split_once("--network-name") {
            parts.push(format!("{before}--network-name=<redacted>"));
        } else {
            parts.push(arg.into_owned());
        }
    }
    Some(
        hive_et::scrub(&parts.join(" "))
            .trim_end()
            .chars()
            .take(300)
            .collect(),
    )
}

/// Top processes by CPU (the read-only task manager, plan §12.2).
pub fn process_list(limit: usize) -> Vec<ProcessInfo> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind, Users};
    let Ok(mut sys) = System::new() else {
        return Vec::new();
    };
    let kind = ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_user(UpdateKind::Always)
        .with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let users = Users::new_with_refreshed_list().ok();
    let mut list: Vec<ProcessInfo> = sys
        .processes()
        .values()
        .map(|p| ProcessInfo {
            pid: p.pid().as_u32(),
            name: p.name().to_string_lossy().into_owned(),
            cpu_pct: p.cpu_usage(),
            mem_bytes: p.memory(),
            user: p
                .user_id()
                .and_then(|u| users.as_ref().and_then(|us| us.get_user_by_id(u)))
                .map(|u| u.name().to_string()),
            cmd: masked_command(p.cmd()),
        })
        .collect();
    list.sort_by(|a, b| {
        b.cpu_pct
            .partial_cmp(&a.cpu_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.mem_bytes.cmp(&a.mem_bytes))
    });
    list.truncate(limit);
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_commands_never_show_network_names_or_line_invites() {
        let cmd = masked_command(
            &[
                "core",
                "--network-name",
                "first",
                "--network-name=second",
                "shell --network-name third",
                "list:hv-Fourth, hv-Fifth_2",
                "HIVEC1-sixth",
                "--ok",
            ]
            .map(OsString::from),
        )
        .unwrap();
        assert!(cmd.contains("core") && cmd.contains("--ok"));
        for value in ["first", "second", "third", "Fourth", "Fifth", "sixth"] {
            assert!(!cmd.contains(value));
        }
        assert!(masked_command(&[]).is_none());
    }

    fn script(s: &str) -> ExecParams {
        ExecParams {
            argv: vec![],
            script: Some(s.into()),
            cwd: None,
            env: vec![],
            timeout_secs: Some(20),
            stdin: None,
        }
    }

    #[tokio::test]
    async fn runs_and_streams() {
        let (tx, mut rx) = mpsc::channel(64);
        let r = run(
            &script("echo hive"),
            None,
            CancellationToken::new(),
            Some(tx),
        )
        .await;
        assert_eq!(r.exit_code, Some(0), "{r:?}");
        assert!(r.stdout.contains("hive"));
        let mut exits = 0;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, ExecEvent::Exit { .. }) {
                exits += 1;
            }
        }
        assert_eq!(exits, 1);
    }

    #[tokio::test]
    async fn deadline_and_cancel_survive_pipe_eof() {
        for cancel_first in [false, true] {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "exec::tests::sleeping_child"])
                .env("HIVE_TEST_SLEEP", "1")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let cancel = CancellationToken::new();
            let signal = cancel.clone();
            let eof = async move {
                if cancel_first {
                    tokio::spawn(async move {
                        tokio::task::yield_now().await;
                        signal.cancel();
                    });
                }
            };
            let outcome = supervise(&mut child, eof, Duration::from_millis(100), cancel).await;
            assert_eq!(outcome, (None, !cancel_first, cancel_first));
            assert!(child.try_wait().unwrap().is_some());
        }
    }

    #[test]
    fn sleeping_child() {
        if std::env::var_os("HIVE_TEST_SLEEP").is_some() {
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    #[tokio::test]
    async fn timeout_and_cancel() {
        let mut p = script(if cfg!(windows) {
            "Start-Sleep -Seconds 30"
        } else {
            "sleep 30"
        });
        p.timeout_secs = Some(1);
        let r = run(&p, None, CancellationToken::new(), None).await;
        assert!(r.timed_out);
        assert_eq!(r.exit_code, None);

        p.timeout_secs = Some(60);
        let token = CancellationToken::new();
        let t2 = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            t2.cancel();
        });
        let r = run(&p, None, token, None).await;
        assert!(r.cancelled);
    }

    #[tokio::test]
    async fn bad_params() {
        let p = ExecParams {
            argv: vec![],
            script: None,
            cwd: None,
            env: vec![],
            timeout_secs: None,
            stdin: None,
        };
        let r = run(&p, None, CancellationToken::new(), None).await;
        assert_eq!(r.exit_code, None);
        assert!(!r.stderr.is_empty());
    }

    #[test]
    fn lists_processes() {
        let l = process_list(5);
        assert!(!l.is_empty());
        assert!(l.len() <= 5);
    }
}
