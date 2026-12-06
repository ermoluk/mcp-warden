//! The kill switch. `mcp-warden lock` writes a lock file in two places:
//! `<config dir>/lock`, and `lock` in the account's own config dir
//! (`osenv::account_config_dir`), which comes from the OS account and not
//! from the environment. Every tool call checks both first and is refused
//! while either exists.
//!
//! The config dir is whoever starts the process's choice
//! (`MCP_WARDEN_CONFIG_DIR`, `HOME`), so a lock in it alone stopped only
//! the servers on that dir: an agent that started its own `mcp-warden mcp`
//! on a throwaway dir kept working while the user believed mcp-warden was
//! locked. The account's lock reaches servers on every config dir (audit
//! 2026-12, X8).
//!
//! A running server *latches* the lock: once it has seen either file it
//! refuses every call until it restarts, even if the file is deleted by
//! hand (e.g. by an agent running `rm`). `mcp-warden unlock` asks a human
//! before it removes the files, and servers that saw the lock stay locked
//! until they restart.

use chrono::{DateTime, SecondsFormat, Utc};
use mcp_warden_core::error::{Result, WardenError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Name of the lock file inside the config directory.
pub const LOCK_FILE: &str = "lock";

/// The lock files a process honours: its config dir's and, when there is
/// one, the account's (`cli::account_dir_for_env`), once if they are the
/// same dir.
pub fn paths(config_dir: &Path, account_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut paths = vec![config_dir.join(LOCK_FILE)];
    if let Some(account) = account_dir.filter(|a| *a != config_dir) {
        paths.push(account.join(LOCK_FILE));
    }
    paths
}

/// What `mcp-warden lock` records.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockInfo {
    pub since: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl LockInfo {
    /// One line for humans: when, and why if a reason was given.
    pub fn describe(&self) -> String {
        let since = self.since.to_rfc3339_opts(SecondsFormat::Secs, true);
        match &self.reason {
            Some(r) => format!("locked since {since}: {r}"),
            None => format!("locked since {since}"),
        }
    }
}

/// True if a lock file (of any content, even unreadable) is present.
pub fn is_present(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

/// The lock's details. A file that exists but cannot be parsed still locks;
/// it only loses its description.
pub fn read(path: &Path) -> Option<LockInfo> {
    is_present(path).then(|| {
        // Never follow a symlink or wait on a FIFO planted in its place.
        crate::fsutil::read_small_nofollow(path, 4096)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(LockInfo {
                since: DateTime::<Utc>::UNIX_EPOCH,
                reason: Some("lock file unreadable".into()),
            })
    })
}

/// True if any of `paths` holds a lock.
pub fn any_present(paths: &[PathBuf]) -> bool {
    paths.iter().any(|p| is_present(p))
}

/// The details of the first lock among `paths`.
pub fn read_any(paths: &[PathBuf]) -> Option<LockInfo> {
    paths.iter().find_map(|p| read(p))
}

/// Write the lock file atomically, readable by the owner only.
pub fn write(path: &Path, info: &LockInfo) -> Result<()> {
    let json = serde_json::to_string(info).map_err(|e| WardenError::Executor(e.to_string()))?;
    crate::fsutil::replace_atomic(path, json.as_bytes(), None).map_err(WardenError::Io)
}

/// What `engage` did.
#[derive(Debug, Default)]
pub struct Engaged {
    /// Lock files written.
    pub written: usize,
    /// Lock files that could not be written, each with why.
    pub failed: Vec<String>,
}

/// Write `info` to every lock file in `paths` that does not exist yet,
/// creating a missing directory private to the user. Every path is tried,
/// even after one fails: a lock that reaches some servers beats none.
pub fn engage(paths: &[PathBuf], info: &LockInfo) -> Engaged {
    let mut done = Engaged::default();
    for path in paths.iter().filter(|p| !is_present(p)) {
        let written = match path.parent() {
            Some(dir) => crate::fsutil::ensure_private_dir(dir).map_err(WardenError::Io),
            None => Ok(()),
        }
        .and_then(|()| write(path, info));
        match written {
            Ok(()) => done.written += 1,
            Err(e) => done.failed.push(format!("{}: {e}", path.display())),
        }
    }
    done
}

/// Remove every lock file in `paths`. Every path is tried; the first
/// failure (other than a file that is already gone) is returned.
pub fn disengage(paths: &[PathBuf]) -> Result<()> {
    let mut first = None;
    for path in paths {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                first.get_or_insert(WardenError::Io(e));
            }
        }
    }
    first.map_or(Ok(()), Err)
}

/// The executor's view of the lock: the files to watch and a latch.
pub struct LockState {
    paths: Vec<PathBuf>,
    latched: AtomicBool,
}

impl LockState {
    /// Watch `paths` (`paths()`): any one of them locks.
    pub fn at(paths: Vec<PathBuf>) -> Self {
        Self {
            paths,
            latched: AtomicBool::new(false),
        }
    }

    /// No lock file to watch (tests and in-process tools).
    pub fn none() -> Self {
        Self::at(Vec::new())
    }

    /// True when calls must be refused. Once a lock file has been seen,
    /// this stays true for the life of the process.
    pub fn is_locked(&self) -> bool {
        if self.latched.load(Ordering::SeqCst) {
            return true;
        }
        let present = any_present(&self.paths);
        if present {
            self.latched.store(true, Ordering::SeqCst);
        }
        present
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lock file replaced by a symlink to /dev/zero still locks, and
    /// reading its description neither hangs nor fills memory.
    #[cfg(unix)]
    #[test]
    fn a_hostile_lock_file_still_locks_and_reads_quickly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOCK_FILE);
        std::os::unix::fs::symlink("/dev/zero", &path).unwrap();
        assert!(LockState::at(vec![path.clone()]).is_locked());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read(&path));
        });
        let info = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("reading the lock file never ended")
            .expect("a present lock file locks");
        assert_eq!(info.reason.as_deref(), Some("lock file unreadable"));
    }

    #[test]
    fn latch_survives_deleting_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOCK_FILE);
        let state = LockState::at(vec![path.clone()]);
        assert!(!state.is_locked());

        write(
            &path,
            &LockInfo {
                since: Utc::now(),
                reason: None,
            },
        )
        .unwrap();
        assert!(state.is_locked());

        std::fs::remove_file(&path).unwrap();
        assert!(state.is_locked(), "a seen lock must hold until restart");
        assert!(
            !LockState::at(vec![path]).is_locked(),
            "a fresh process starts unlocked"
        );
    }

    #[test]
    fn unreadable_lock_file_still_locks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOCK_FILE);
        std::fs::write(&path, "not json").unwrap();
        assert!(LockState::at(vec![path.clone()]).is_locked());
        assert!(read(&path).unwrap().describe().contains("unreadable"));
    }

    #[test]
    fn write_round_trips_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOCK_FILE);
        let info = LockInfo {
            since: Utc::now(),
            reason: Some("agent went rogue".into()),
        };
        write(&path, &info).unwrap();
        let back = read(&path).unwrap();
        assert_eq!(back.reason.as_deref(), Some("agent went rogue"));
        assert!(back.describe().contains("agent went rogue"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn no_path_never_locks() {
        assert!(!LockState::none().is_locked());
    }

    fn info() -> LockInfo {
        LockInfo {
            since: Utc::now(),
            reason: Some("panic button".into()),
        }
    }

    /// Audit 2026-12, X8: a lock in either file — the server's own config
    /// dir or the account's — stops the server, and latches.
    #[test]
    fn either_lock_file_locks_and_latches() {
        let config = tempfile::tempdir().unwrap();
        let account = tempfile::tempdir().unwrap();
        let paths = paths(config.path(), Some(account.path()));
        assert_eq!(
            paths,
            vec![
                config.path().join(LOCK_FILE),
                account.path().join(LOCK_FILE)
            ]
        );
        let state = LockState::at(paths.clone());
        assert!(!state.is_locked());
        write(&paths[1], &info()).unwrap();
        assert!(state.is_locked(), "the account's lock must stop the server");
        std::fs::remove_file(&paths[1]).unwrap();
        assert!(state.is_locked(), "a seen lock must hold until restart");
        assert!(!LockState::at(paths).is_locked());
    }

    #[test]
    fn the_same_dir_is_watched_once() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            paths(dir.path(), Some(dir.path())),
            vec![dir.path().join(LOCK_FILE)]
        );
        assert_eq!(paths(dir.path(), None), vec![dir.path().join(LOCK_FILE)]);
    }

    /// `engage` writes every missing lock file, creating the account dir
    /// private to the user, and leaves an existing lock as it is.
    #[test]
    fn engage_writes_every_missing_lock_and_creates_the_dir_private() {
        let config = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let account = home.path().join("Library").join("mcp-warden");
        let paths = paths(config.path(), Some(&account));
        let first = LockInfo {
            since: DateTime::<Utc>::UNIX_EPOCH,
            reason: Some("first".into()),
        };
        write(&paths[0], &first).unwrap();

        let done = engage(&paths, &info());
        assert_eq!((done.written, done.failed.len()), (1, 0), "{done:?}");
        assert_eq!(read(&paths[0]).unwrap().reason.as_deref(), Some("first"));
        assert_eq!(
            read(&paths[1]).unwrap().reason.as_deref(),
            Some("panic button")
        );
        assert_eq!(
            read_any(&paths).unwrap().reason.as_deref(),
            Some("first"),
            "the config dir's lock is described first"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&account).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        assert_eq!(engage(&paths, &info()).written, 0, "already locked");
    }

    /// A lock file that cannot be written does not stop the others.
    #[cfg(unix)]
    #[test]
    fn engage_writes_what_it_can() {
        let config = tempfile::tempdir().unwrap();
        let blocker = tempfile::NamedTempFile::new().unwrap();
        // A dir that cannot exist: its parent is a regular file.
        let account = blocker.path().join("account");
        let paths = paths(config.path(), Some(&account));
        let done = engage(&paths, &info());
        assert_eq!(done.written, 1);
        assert_eq!(done.failed.len(), 1, "{done:?}");
        assert!(done.failed[0].contains("account"), "{done:?}");
        assert!(is_present(&paths[0]));
    }

    #[test]
    fn disengage_removes_every_lock_and_tolerates_missing_ones() {
        let config = tempfile::tempdir().unwrap();
        let account = tempfile::tempdir().unwrap();
        let paths = paths(config.path(), Some(account.path()));
        write(&paths[1], &info()).unwrap();
        assert!(any_present(&paths));
        disengage(&paths).unwrap();
        assert!(!any_present(&paths));
        assert!(read_any(&paths).is_none());
    }
}
