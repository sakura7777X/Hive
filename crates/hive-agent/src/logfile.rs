//! A size-capped log file for the Windows service, whose standard output goes nowhere (found
//! on the real network: a failing download or a lost road left no trace at all). systemd
//! and launchd keep the agent's output themselves, so only the Windows service uses this.
//!
//! `<state>/logs/agent.log`, at most [`MAX_BYTES`]; when full it becomes `agent.log.1`
//! (replacing the previous one) and a new file starts. The folder sits inside the state
//! directory, so it is readable by the agent and administrators only. What gets logged is
//! the same as on the console: never keys, secrets, codes or file contents.

use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: u64 = 5 * 1024 * 1024;

type RenameFn = fn(&Path, &Path) -> io::Result<()>;

fn open_log(path: &Path) -> io::Result<(File, u64)> {
    // Open with write (not append-only) so in-place truncation (`set_len(0)`) works on
    // Windows if the file cannot be renamed during rotation.
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    let written = file.seek(SeekFrom::End(0))?;
    Ok((file, written))
}

pub struct CappedLog {
    path: PathBuf,
    max: u64,
    file: File,
    written: u64,
    rename: RenameFn,
}

impl CappedLog {
    /// Open (or create) `<dir>/agent.log` for appending.
    pub fn open(dir: &Path, max: u64) -> io::Result<Self> {
        Self::open_with_rename(dir, max, |from, to| std::fs::rename(from, to))
    }

    fn open_with_rename(dir: &Path, max: u64, rename: RenameFn) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("agent.log");
        let (file, written) = open_log(&path)?;
        Ok(Self {
            path,
            max,
            file,
            written,
            rename,
        })
    }

    fn rotate_or_truncate(&mut self) {
        let _ = self.file.flush();
        let tmp = self.path.with_extension("log.tmp");
        let old = self.path.with_extension("log.1");
        let _ = std::fs::remove_file(&tmp);
        // Move the current log to a staging name first so a failed rename never deletes
        // the previous agent.log.1 backup.
        if (self.rename)(&self.path, &tmp).is_err() {
            // Current file cannot be renamed (e.g. held open elsewhere on Windows): keep
            // agent.log.1 intact and truncate agent.log in place so its size stays bounded.
            if self.file.set_len(0).is_ok() && self.file.seek(SeekFrom::Start(0)).is_ok() {
                self.written = 0;
            }
            return;
        }
        // Open the fresh agent.log before finalizing the backup so our old handle is closed.
        if let Ok((file, written)) = open_log(&self.path) {
            self.file = file;
            self.written = written;
        }
        // Replace agent.log.1 from the staging file; if rename fails because the target
        // already exists on Windows, remove old now that the new backup is safely staged.
        if (self.rename)(&tmp, &old).is_err() {
            let _ = std::fs::remove_file(&old);
            let _ = (self.rename)(&tmp, &old);
        }
    }
}

impl Write for CappedLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // A single entry larger than `self.max` is still written once as-is (after rotating
        // any prior content out) so a long log line is never dropped or split mid-line; the
        // next write will rotate it aside.
        if self.written > 0 && self.written.saturating_add(buf.len() as u64) > self.max {
            self.rotate_or_truncate();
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

    #[test]
    fn failed_rename_preserves_old_backup_and_truncates_current_log() {
        fn fail_rename(_: &Path, _: &Path) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked"))
        }

        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let logs = dir.path().join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(logs.join("agent.log.1"), "previous backup\n").unwrap();

        let mut log = CappedLog::open_with_rename(&logs, 20, fail_rename).unwrap();
        log.write_all(b"first line 0123\n").unwrap();
        // Exceeds 20 bytes: rename fails, so agent.log.1 stays intact and agent.log truncates.
        log.write_all(b"second line\n").unwrap();
        log.write_all(b"third line 999\n").unwrap();
        log.flush().unwrap();

        let read = |name: &str| std::fs::read_to_string(logs.join(name)).unwrap();
        assert_eq!(read("agent.log.1"), "previous backup\n");
        assert_eq!(read("agent.log"), "third line 999\n");
        assert!(logs.join("agent.log").metadata().unwrap().len() <= 20);
    }

    #[cfg(windows)]
    #[test]
    fn windows_locked_current_log_preserves_backup_and_stays_bounded() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let logs = dir.path().join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(logs.join("agent.log.1"), "saved backup\n").unwrap();

        let mut log = CappedLog::open(&logs, 20).unwrap();
        log.write_all(b"first line 0123\n").unwrap();
        log.flush().unwrap();

        // Hold agent.log open without FILE_SHARE_DELETE (READ | WRITE = 0x3) so Windows
        // rejects renaming it while still allowing in-place truncation.
        let _blocker = OpenOptions::new()
            .read(true)
            .share_mode(0x3)
            .open(logs.join("agent.log"))
            .unwrap();

        log.write_all(b"second line\n").unwrap();
        log.flush().unwrap();

        let read = |name: &str| std::fs::read_to_string(logs.join(name)).unwrap();
        assert_eq!(read("agent.log.1"), "saved backup\n");
        assert_eq!(read("agent.log"), "second line\n");
        assert!(logs.join("agent.log").metadata().unwrap().len() <= 20);
    }

    #[test]
    fn single_oversized_entry_is_written_once_then_rotated_on_next_write() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let logs = dir.path().join("logs");
        let mut log = CappedLog::open(&logs, 20).unwrap();
        let big = "0123456789abcdefghijk\n"; // 22 bytes > 20
        log.write_all(big.as_bytes()).unwrap();
        log.flush().unwrap();

        let read = |name: &str| std::fs::read_to_string(logs.join(name)).unwrap();
        assert_eq!(read("agent.log"), big);
        assert!(!logs.join("agent.log.1").exists());

        log.write_all(b"small\n").unwrap();
        log.flush().unwrap();
        assert_eq!(read("agent.log.1"), big);
        assert_eq!(read("agent.log"), "small\n");
    }
}
