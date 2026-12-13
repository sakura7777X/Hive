//! Command execution and process lists (plan §11.4, §12.2).

use serde::{Deserialize, Serialize};

use crate::ids::Nonce;

/// `exec.run` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecParams {
    /// Program and arguments, run without a shell. Exactly one of `argv` / `script` is set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<String>,
    /// A script run by the platform shell (`sh -c` on Unix, `powershell -NoProfile -Command`
    /// on Windows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<(String, String)>,
    /// Kill after this many seconds (default `limits::EXEC_DEFAULT_TIMEOUT_SECS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// Text fed to stdin, then stdin is closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
}

impl ExecParams {
    /// Result tracking starts at the latest possible launch, not at submission.
    /// Include time for termination, signing and return delivery.
    pub fn reply_window_secs(&self) -> u64 {
        self.timeout_secs
            .unwrap_or(crate::limits::EXEC_DEFAULT_TIMEOUT_SECS)
            .max(1)
            .saturating_add(60)
    }
}

/// `exec.cancel` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecCancelParams {
    /// The `id` of the `exec.run` letter.
    pub exec_id: Nonce,
}

/// `exec.result` looks up the same execution ID, without reissuing `exec.run`.
pub type ExecResultParams = ExecCancelParams;

/// Streamed by the peer API as NDJSON lines while a command runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ExecEvent {
    Started {
        pid: Option<u32>,
    },
    /// UTF-8 (lossy) chunk of standard output.
    Stdout {
        data: String,
    },
    Stderr {
        data: String,
    },
    Exit {
        result: ExecResult,
    },
}

/// Final outcome of a command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecResult {
    /// `None` when killed by a signal / timeout / cancel.
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: u64,
    /// Collected output (for relayed exec, or the tail for streamed exec), capped at
    /// `limits::EXEC_OUTPUT_CAP` bytes each.
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    /// Total bytes produced and hex SHA-256 of the full streams (for the audit log).
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub output_sha256: String,
}

/// `shell.open` parameters (the peer API upgrades to a WebSocket carrying raw terminal bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellParams {
    pub cols: u16,
    pub rows: u16,
    #[serde(default)]
    pub shell: Option<String>,
}

/// Control messages inside a shell WebSocket (text frames); binary frames are terminal bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ShellControl {
    Resize { cols: u16, rows: u16 },
    Exit { code: Option<i32> },
}

/// One row of the task manager (只看).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f32,
    pub mem_bytes: u64,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub cmd: Option<String>,
}

/// `ps.list` parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsParams {
    /// Top N by CPU (default 50).
    #[serde(default)]
    pub limit: Option<u32>,
}
