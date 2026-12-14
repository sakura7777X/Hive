//! A size-capped log file for the Windows service, whose standard output goes nowhere (found
//! on the real network: a failing download or a lost road left no trace at all). systemd
//! and launchd keep the agent's output themselves, so only the Windows service uses this.
//!
//! `<state>/logs/agent.log`, at most [`MAX_BYTES`]; when full it becomes `agent.log.1`
//! (replacing the previous one) and a new file starts. The folder sits inside the state
//! directory, so it is readable by the agent and administrators only. What gets logged is
//! the same as on the console: never keys, secrets, codes or file contents.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: u64 = 5 * 1024 * 1024;

pub struct CappedLog {
    path: PathBuf,
    max: u64,
    file: File,
    written: u64,
}

impl CappedLog {
    /// Open (or create) `<dir>/agent.log` for appending.
    pub fn open(dir: &Path, max: u64) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("agent.log");
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let written = file.metadata()?.len();
        Ok(Self {
            path,
            max,
            file,
            written,
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        let old = self.path.with_extension("log.1");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(&self.path, &old)?;
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.written = 0;
        Ok(())
    }
}

impl Write for CappedLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.written > 0 && self.written + buf.len() as u64 > self.max {
            // Keep logging even if the old file cannot be moved (e.g. held open elsewhere).
            let _ = self.rotate();
        }
        let n = self.file.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_log_moves_aside_and_a_new_one_starts() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let logs = dir.path().join("logs");
        let mut log = CappedLog::open(&logs, 20).unwrap();
        log.write_all(b"first line 0123\n").unwrap();
        log.write_all(b"second line\n").unwrap();
        log.write_all(b"third\n").unwrap();
        log.flush().unwrap();
        let read = |name: &str| std::fs::read_to_string(logs.join(name)).unwrap();
        assert_eq!(read("agent.log.1"), "first line 0123\n");
        assert_eq!(read("agent.log"), "second line\nthird\n");
        // Reopening appends and keeps counting what is already there.
        drop(log);
        let mut log = CappedLog::open(&logs, 20).unwrap();
        log.write_all(b"fourth\n").unwrap();
        log.flush().unwrap();
        assert_eq!(read("agent.log.1"), "second line\nthird\n");
        assert_eq!(read("agent.log"), "fourth\n");
    }
}
