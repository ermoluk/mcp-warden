use crate::executor::ActionExecutor;
use crate::executor::lock::{self, LockInfo};
use chrono::SubsecRound;
use mcp_warden_core::audit::{AuditDecision, AuditOutcome, AuditSink, sqlite_sink::LocalSqlite};
use mcp_warden_core::config::{Config, Preset};
use mcp_warden_core::error::{Result, WardenError};
use mcp_warden_core::keychain::KeychainStore;
use std::path::Path;
use std::sync::Arc;

/// `mcp-warden lock`: write the lock file. Every MCP server refuses every
/// call from its next one on and drops its approval windows.
pub fn lock(
    config_dir: &Path,
    reason: Option<String>,
    audit: &dyn AuditSink,
    kc: &dyn KeychainStore,
) -> Result<()> {
    std::fs::create_dir_all(config_dir).map_err(WardenError::Io)?;
    let path = config_dir.join(lock::LOCK_FILE);
    if let Some(existing) = lock::read(&path) {
        eprintln!("mcp-warden is already {}.", existing.describe());
        return Ok(());
    }
    let info = LockInfo {
        since: chrono::Utc::now().trunc_subsecs(0),
        reason,
    };
    lock::write(&path, &info)?;
    let id = audit.record_pending("*", "lock", &info.describe())?;
    audit.record_decision(id, AuditDecision::Auto)?;
    // A lock is when the log matters most: anchor it (best effort; a log
    // that no longer matches its anchor is reported on stderr).
    let _ = mcp_warden_core::audit::anchor::advance(
        kc,
        audit,
        &config_dir.join("audit.db"),
        Some(&config_dir.join("locks")),
    );
    eprintln!(
        "mcp-warden is {}. Every MCP server refuses every call from its next one on.\n\
         Undo with `mcp-warden unlock` (it asks for approval); servers that saw the lock \
         stay locked until they restart.",
        info.describe()
    );
    Ok(())
}

/// `mcp-warden unlock` as the CLI runs it: ask through the configured
/// approval transports (never the TUI), then remove the lock file.
pub async fn unlock_cmd(
    config_dir: &Path,
    kc: Arc<dyn KeychainStore>,
    audit_db: &Path,
) -> Result<()> {
    let config_path = config_dir.join("config.toml");
    let cfg: Config = match std::fs::read_to_string(&config_path) {
        Ok(raw) => toml::from_str(&raw).map_err(|e| WardenError::Config(e.to_string()))?,
        Err(_) => Config::default(),
    };
    let transports = crate::cli::mcp::build_confirmation_approval(&cfg, kc.as_ref(), config_dir)
        .inspect_err(|_| {
            if lock::is_present(&config_dir.join(lock::LOCK_FILE)) {
                eprintln!("Still locked.");
            }
        })?;
    std::fs::create_dir_all(config_dir).map_err(WardenError::Io)?;
    let audit = Arc::new(LocalSqlite::open(audit_db)?);
    // No lock state on this executor: unlocking must not be refused by the
    // very lock it removes.
    let exec = ActionExecutor::new(kc, transports.primary, transports.fallback, audit);
    unlock(config_dir, &exec).await
}

/// Ask through `exec`'s transports, then remove the lock file. Denied,
/// timed out or failed: stay locked. `unlock_cmd` never asks in the
/// terminal: whatever holds it answers, and an agent can hand mcp-warden
/// one (`script -q /dev/null …`) and type `y`. What is left is as safe as
/// the prompt the user set up: a local dialog can be clicked by an agent
/// that drives the screen, and the Linux notification goes to the session
/// bus the caller names (threat model, R1).
pub async fn unlock(config_dir: &Path, exec: &ActionExecutor) -> Result<()> {
    let path = config_dir.join(lock::LOCK_FILE);
    let Some(info) = lock::read(&path) else {
        eprintln!("mcp-warden is not locked.");
        return Ok(());
    };
    let summary = unlock_summary(&info);
    let event_id = exec
        .authorise(&unlock_preset(), "unlock", &summary, true)
        .await
        .inspect_err(|_| eprintln!("Still locked."))?;
    std::fs::remove_file(&path).map_err(WardenError::Io)?;
    exec.audit
        .record_outcome(event_id, AuditOutcome::Ok { status: 200 })?;
    let _ = mcp_warden_core::audit::anchor::advance(
        exec.keychain.as_ref(),
        exec.audit.as_ref(),
        &config_dir.join("audit.db"),
        Some(&config_dir.join("locks")),
    );
    eprintln!("Unlocked. MCP servers that saw the lock stay locked until they restart.");
    Ok(())
}

/// Most characters of the lock's reason the unlock prompt shows.
const SHOWN_REASON_CHARS: usize = 100;

/// `Unlock mcp-warden (locked since …: reason)`. The reason is whatever
/// `lock --reason` was given, or whoever wrote the lock file wrote — up to
/// 4 KiB. A prompt too long to show in full is refused unasked (audit
/// 2026-12, C1), so a long reason would keep every unlock from asking; it is
/// cut instead, with a visible `…`. Unlocking does the same whatever the
/// reason says, so nothing the human approves is hidden.
fn unlock_summary(info: &LockInfo) -> String {
    use mcp_warden_core::approval::sanitise_for_prompt;
    let shown = LockInfo {
        since: info.since,
        reason: info.reason.as_deref().map(|r| {
            mcp_warden_core::audit::clip(&sanitise_for_prompt(r, usize::MAX), SHOWN_REASON_CHARS)
        }),
    };
    format!("Unlock mcp-warden ({})", shown.describe())
}

/// The prompt shown for `unlock` reads "unlock → mcp-warden".
fn unlock_preset() -> Preset {
    toml::from_str(
        r#"
        name = "mcp-warden"
        type = "http"
        description = "kill switch"
        approval = "prompt"
        "#,
    )
    .expect("static preset parses")
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use mcp_warden_core::approval::{ApprovalDecision, ApprovalRequest, ApprovalTransport};
    use mcp_warden_core::keychain::memory::InMemoryKeychain;

    struct Answer(Result<ApprovalDecision>);

    #[async_trait]
    impl ApprovalTransport for Answer {
        async fn request(&self, _r: ApprovalRequest) -> Result<ApprovalDecision> {
            match &self.0 {
                Ok(d) => Ok(*d),
                Err(e) => Err(WardenError::Executor(e.to_string())),
            }
        }
    }

    fn exec(dir: &Path, answer: Result<ApprovalDecision>) -> ActionExecutor {
        ActionExecutor::new(
            Arc::new(InMemoryKeychain::new()),
            Arc::new(Answer(answer)),
            None,
            Arc::new(LocalSqlite::open(&dir.join("audit.db")).unwrap()),
        )
    }

    fn locked_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let audit = LocalSqlite::open(&dir.path().join("audit.db")).unwrap();
        lock(
            dir.path(),
            Some("test".into()),
            &audit,
            &InMemoryKeychain::new(),
        )
        .unwrap();
        dir
    }

    /// A lock anchors the audit log in the keychain.
    #[test]
    fn lock_anchors_the_audit_log() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.db");
        let audit = LocalSqlite::open(&db).unwrap();
        let kc = InMemoryKeychain::new();
        lock(dir.path(), None, &audit, &kc).unwrap();
        let anchor = mcp_warden_core::audit::anchor::read(&kc, &db)
            .unwrap()
            .unwrap();
        assert_eq!(Some((anchor.seq, anchor.hash)), audit.chain_tip().unwrap());
    }

    #[test]
    fn lock_writes_the_file_and_audits() {
        let dir = locked_dir();
        let info = lock::read(&dir.path().join(lock::LOCK_FILE)).unwrap();
        assert_eq!(info.reason.as_deref(), Some("test"));
        let audit = LocalSqlite::open(&dir.path().join("audit.db")).unwrap();
        let e = &audit.recent(1).unwrap()[0];
        assert_eq!((e.preset.as_str(), e.action.as_str()), ("*", "lock"));
        assert_eq!(e.decision, Some(AuditDecision::Auto));
    }

    #[tokio::test]
    async fn approved_unlock_removes_the_lock() {
        let dir = locked_dir();
        let exec = exec(dir.path(), Ok(ApprovalDecision::Approved));
        unlock(dir.path(), &exec).await.unwrap();
        assert!(!lock::is_present(&dir.path().join(lock::LOCK_FILE)));
        let e = &exec.audit.recent(1).unwrap()[0];
        assert_eq!(e.action, "unlock");
        assert_eq!(e.decision, Some(AuditDecision::Approved));
    }

    #[tokio::test]
    async fn denied_timed_out_or_failed_unlock_keeps_the_lock() {
        let answers: [Result<ApprovalDecision>; 3] = [
            Ok(ApprovalDecision::Denied),
            Ok(ApprovalDecision::Timeout),
            Err(WardenError::Executor("no display".into())),
        ];
        for answer in answers {
            let dir = locked_dir();
            let exec = exec(dir.path(), answer);
            assert!(unlock(dir.path(), &exec).await.is_err());
            assert!(lock::is_present(&dir.path().join(lock::LOCK_FILE)));
        }
    }

    /// However long the lock's reason, the unlock prompt can show all of
    /// its summary, so the unlock is asked rather than refused as too long.
    #[tokio::test]
    async fn a_long_lock_reason_does_not_keep_unlock_from_asking() {
        let dir = tempfile::tempdir().unwrap();
        let audit = LocalSqlite::open(&dir.path().join("audit.db")).unwrap();
        let reason = format!("{}\u{202E}{}", "r".repeat(3000), "\u{200B}".repeat(100));
        lock(dir.path(), Some(reason), &audit, &InMemoryKeychain::new()).unwrap();
        let approval = crate::testutil::CountingApproval::new(ApprovalDecision::Approved);
        let exec = ActionExecutor::new(
            Arc::new(InMemoryKeychain::new()),
            approval.clone(),
            None,
            Arc::new(audit),
        );
        unlock(dir.path(), &exec).await.unwrap();
        assert!(!lock::is_present(&dir.path().join(lock::LOCK_FILE)));
        let shown = approval.shown.lock().unwrap();
        assert_eq!(shown.len(), 1);
        let summary = &shown[0].summary;
        assert!(
            summary.starts_with("Unlock mcp-warden (locked since "),
            "{summary}"
        );
        assert!(summary.ends_with("rrr…)"), "{summary}");
        assert!(
            mcp_warden_core::approval::shown_in_full(
                summary,
                mcp_warden_core::approval::DEFAULT_MAX_SUMMARY_CHARS
            ),
            "{summary}"
        );
    }

    /// A short reason is shown as given.
    #[test]
    fn the_unlock_prompt_shows_a_short_reason_whole() {
        let info = LockInfo {
            since: chrono::DateTime::parse_from_rfc3339("2026-12-07T10:00:00Z")
                .unwrap()
                .to_utc(),
            reason: Some("agent went rogue".into()),
        };
        assert_eq!(
            unlock_summary(&info),
            "Unlock mcp-warden (locked since 2026-12-07T10:00:00Z: agent went rogue)"
        );
    }

    #[tokio::test]
    async fn unlock_without_a_lock_is_a_no_op() {
        let dir = tempfile::tempdir().unwrap();
        let exec = exec(dir.path(), Ok(ApprovalDecision::Denied));
        unlock(dir.path(), &exec).await.unwrap();
    }
}
