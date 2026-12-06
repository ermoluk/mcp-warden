use crate::executor::ActionExecutor;
use clap::Subcommand;
use is_terminal::IsTerminal;
use mcp_warden_core::config::Config;
use mcp_warden_core::error::{Result, WardenError};
use mcp_warden_core::keychain::KeychainStore;
use mcp_warden_core::secret::Secret;
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Subcommand)]
pub enum SecretCmd {
    /// Add a secret, or replace one after a human approves it in the
    /// approval prompt. Value is read from stdin (TTY-safe).
    Add { name: String },
    /// List secret names (never values).
    List,
    /// Remove a secret, after a human approves it in the approval prompt.
    Remove { name: String },
}

/// `mcp-warden secret …`. The CLI cannot tell a human from an agent with a
/// shell, so a new entry is stored as asked, but replacing or removing one
/// that exists — a preset's token, a wrapped server's key, the Telegram
/// bot's token — asks a human first through the approval prompt (never the
/// terminal), and is audited (audit 2026-12, X9). `config_dir` is only for
/// what the prompt says uses the entry, and for the audit log.
pub async fn run(
    cmd: SecretCmd,
    config_dir: &Path,
    account_dir: Option<&Path>,
    store: Arc<dyn KeychainStore>,
) -> Result<()> {
    // `stamp/…` entries record what a human confirmed in an approval
    // prompt, `audit/…` how far the audit log reached, and the index lists
    // what the keychain holds. The CLI never writes or removes them.
    if let SecretCmd::Add { name } | SecretCmd::Remove { name } = &cmd
        && mcp_warden_core::stamp::is_reserved_name(name)
    {
        return Err(WardenError::Validation(format!(
            "'{name}' is reserved for mcp-warden's own records (confirmations, the audit \
             anchor, the index of names); use `mcp-warden preset confirm` to confirm a preset"
        )));
    }
    // What uses the entry, for the prompt: the config is the agent's to
    // edit, so this informs the human and decides nothing.
    let cfg = match std::fs::read_to_string(config_dir.join("config.toml")) {
        Ok(raw) => toml::from_str::<Config>(&raw).ok(),
        Err(_) => Some(Config::default()),
    };
    let exec = || {
        crate::cli::confirm::executor(
            config_dir,
            account_dir,
            &cfg.clone().unwrap_or_default(),
            store.clone(),
        )
    };
    match cmd {
        SecretCmd::Add { name } => {
            let value = read_value(&name)?;
            let users = used_by(cfg.as_ref(), &name, config_dir);
            add(&name, value, store.as_ref(), &users, exec).await
        }
        SecretCmd::List => list(store.as_ref()),
        SecretCmd::Remove { name } => {
            let users = used_by(cfg.as_ref(), &name, config_dir);
            remove(&name, store.as_ref(), &users, exec).await
        }
    }
}

/// Store `value` under `name`. A new entry is stored unasked; one that
/// exists is replaced only after a human approves it through `exec()`'s
/// transport — denied, timed out or failed, it keeps its old value.
/// `users` says in the prompt what uses the entry (`used_by`).
pub(crate) async fn add(
    name: &str,
    value: Secret,
    store: &dyn KeychainStore,
    users: &str,
    exec: impl FnOnce() -> Result<ActionExecutor>,
) -> Result<()> {
    // Read the entry itself, not the index of names, which can miss one.
    if store.get(name)?.is_none() {
        store.set(name, value)?;
        eprintln!("Stored '{name}'.");
        return Ok(());
    }
    let exec = exec()?;
    let summary = format!("Replace the keychain entry '{name}' ({users})");
    let call = exec
        .authorise(
            &crate::cli::confirm::prompt_preset(),
            "replace_secret",
            &summary,
            true,
        )
        .await
        .inspect_err(|_| eprintln!("Not replaced: '{name}' keeps its old value."))?;
    call.finish(store.set(name, value), |_| 200)?;
    eprintln!("Replaced '{name}'.");
    Ok(())
}

/// What a prompt about the entry `name` says uses it, from the config in
/// `config_dir` (`None`: it does not parse).
fn used_by(cfg: Option<&Config>, name: &str, config_dir: &Path) -> String {
    /// The most users named; the rest are counted.
    const SHOWN: usize = 5;
    let Some(cfg) = cfg else {
        return format!(
            "the config in {} does not parse, so what uses it is unknown",
            config_dir.display()
        );
    };
    let mut users: Vec<String> = cfg
        .preset
        .iter()
        .filter(|p| p.secret_names().contains(&name))
        .map(|p| format!("preset {}", p.name))
        .collect();
    users.extend(
        cfg.server
            .iter()
            .filter(|s| s.env.iter().any(|var| s.secret_name(var) == name))
            .map(|s| format!("wrapped server {}", s.name)),
    );
    if cfg
        .approval
        .as_ref()
        .and_then(|a| a.telegram.as_ref())
        .is_some_and(|t| t.bot_token_secret == name)
    {
        users.push("approval.telegram".into());
    }
    match users.len() {
        0 => format!("not used by the config in {}", config_dir.display()),
        n if n > SHOWN => format!(
            "used by: {}, and {} more",
            users[..SHOWN].join(", "),
            n - SHOWN
        ),
        _ => format!("used by: {}", users.join(", ")),
    }
}

/// Read one secret value from stdin — prompting on a terminal — so it never
/// appears in shell history or the process list.
pub(crate) fn read_value(label: &str) -> Result<Secret> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprint!("Value for '{}': ", label);
        std::io::stderr().flush().ok();
    }
    let mut buf = String::new();
    stdin.lock().read_line(&mut buf)?;
    let value = buf.trim_end_matches(['\r', '\n']).to_string();
    if value.is_empty() {
        return Err(WardenError::Validation("empty secret".into()));
    }
    Ok(Secret::new(value))
}

fn list(store: &dyn KeychainStore) -> Result<()> {
    // Confirmation stamps live in the keychain too, but are not secrets.
    let names: Vec<String> = store
        .list_names()?
        .into_iter()
        .filter(|n| !mcp_warden_core::stamp::is_reserved_name(n))
        .collect();
    if names.is_empty() {
        println!("(no secrets)");
    } else {
        for n in names {
            println!("{n}");
        }
    }
    Ok(())
}

/// Delete `name` from the keychain, after a human approves it through
/// `exec()`'s transport; denied, timed out or failed, it stays. An entry
/// that does not exist is nothing to lose: no prompt (its name is still
/// dropped from the index).
pub(crate) async fn remove(
    name: &str,
    store: &dyn KeychainStore,
    users: &str,
    exec: impl FnOnce() -> Result<ActionExecutor>,
) -> Result<()> {
    if store.get(name)?.is_none() {
        store.delete(name)?;
        eprintln!("'{name}' is not in the keychain.");
        return Ok(());
    }
    let exec = exec()?;
    let summary = format!("Remove the keychain entry '{name}' ({users})");
    let call = exec
        .authorise(
            &crate::cli::confirm::prompt_preset(),
            "remove_secret",
            &summary,
            true,
        )
        .await
        .inspect_err(|_| eprintln!("Not removed: '{name}' stays."))?;
    call.finish(store.delete(name), |_| 200)?;
    eprintln!("Removed '{name}'.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::CountingApproval;
    use mcp_warden_core::approval::ApprovalDecision;
    use mcp_warden_core::audit::{AuditDecision, AuditSink, sqlite_sink::LocalSqlite};
    use mcp_warden_core::keychain::memory::InMemoryKeychain;

    /// The CLI cannot tell a human from an agent with a shell, so it must
    /// not write or remove confirmation stamps, the audit anchor or the
    /// keychain's index of names: only an approved prompt may write a stamp.
    #[tokio::test]
    async fn reserved_entries_cannot_be_written_or_removed_from_the_cli() {
        let kc: Arc<dyn KeychainStore> = Arc::new(InMemoryKeychain::new());
        let dir = tempfile::tempdir().unwrap();
        for cmd in [
            SecretCmd::Add {
                name: "stamp/preset/gh".into(),
            },
            SecretCmd::Add {
                name: "stamp/key".into(),
            },
            SecretCmd::Remove {
                name: "stamp/key".into(),
            },
            SecretCmd::Add {
                name: "stamp/telegram".into(),
            },
            SecretCmd::Add {
                name: "audit/anchor/0123456789abcdef".into(),
            },
            SecretCmd::Remove {
                name: "audit/anchor/0123456789abcdef".into(),
            },
            SecretCmd::Add {
                name: "__mcp_warden_index__".into(),
            },
            SecretCmd::Remove {
                name: "__mcp_warden_index__".into(),
            },
        ] {
            let err = run(cmd, dir.path(), None, kc.clone())
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("reserved"), "{err}");
        }
    }

    /// A keychain holding `entries`, an executor on it answering every
    /// prompt with `decision`, and the dir of its audit log.
    fn setup(
        entries: &[(&str, &str)],
        decision: ApprovalDecision,
    ) -> (
        Arc<dyn KeychainStore>,
        ActionExecutor,
        Arc<CountingApproval>,
        tempfile::TempDir,
    ) {
        let kc: Arc<dyn KeychainStore> = Arc::new(InMemoryKeychain::new());
        for (name, value) in entries {
            kc.set(name, Secret::new(value.to_string())).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let approval = CountingApproval::new(decision);
        let exec = ActionExecutor::new(
            kc.clone(),
            approval.clone(),
            None,
            Arc::new(LocalSqlite::open(&dir.path().join("audit.db")).unwrap()),
        );
        (kc, exec, approval, dir)
    }

    fn value(kc: &dyn KeychainStore, name: &str) -> Option<String> {
        kc.get(name).unwrap().map(|s| s.expose().to_string())
    }

    fn last_event(dir: &tempfile::TempDir) -> mcp_warden_core::audit::AuditEvent {
        let audit = LocalSqlite::open(&dir.path().join("audit.db")).unwrap();
        audit.recent(1).unwrap().remove(0)
    }

    /// Audit 2026-12, X9: the agent swaps a preset's token (or a wrapped
    /// server's key, or the Telegram bot token) with `secret add`. The
    /// entry exists, so replacing it asks; denied, the old value stays.
    #[tokio::test]
    async fn audit_2026_12_x9_replacing_an_entry_asks_and_a_denial_keeps_the_old_value() {
        let (kc, exec, approval, dir) =
            setup(&[("gh_pat", "the user's")], ApprovalDecision::Denied);
        let users = "used by: preset gh";
        let err = add(
            "gh_pat",
            Secret::new("the agent's".into()),
            kc.as_ref(),
            users,
            || Ok(exec),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, WardenError::ApprovalDenied), "{err}");
        assert_eq!(value(kc.as_ref(), "gh_pat").as_deref(), Some("the user's"));
        assert_eq!(
            approval.shown.lock().unwrap()[0].summary,
            "Replace the keychain entry 'gh_pat' (used by: preset gh)"
        );
        let e = last_event(&dir);
        assert_eq!(e.action, "replace_secret");
        assert_eq!(e.decision, Some(AuditDecision::Denied));

        let (kc, exec, approval, dir) =
            setup(&[("gh_pat", "the user's")], ApprovalDecision::Approved);
        let replacement = "s3cr3t-replacement";
        add(
            "gh_pat",
            Secret::new(replacement.into()),
            kc.as_ref(),
            users,
            || Ok(exec),
        )
        .await
        .unwrap();
        assert_eq!(value(kc.as_ref(), "gh_pat").as_deref(), Some(replacement));
        assert_eq!(approval.calls(), 1);
        assert_eq!(last_event(&dir).decision, Some(AuditDecision::Approved));
        crate::testutil::assert_no_secret(
            "the audit log",
            &crate::testutil::audit_text(&dir.path().join("audit.db")),
            replacement,
        );
    }

    #[tokio::test]
    async fn adding_a_new_entry_does_not_ask() {
        let kc: Arc<dyn KeychainStore> = Arc::new(InMemoryKeychain::new());
        add(
            "gh_pat",
            Secret::new("v".into()),
            kc.as_ref(),
            "used by: preset gh",
            || -> Result<ActionExecutor> { unreachable!("a new entry is stored unasked") },
        )
        .await
        .unwrap();
        assert_eq!(value(kc.as_ref(), "gh_pat").as_deref(), Some("v"));
    }

    /// Removing an entry that exists asks too; one that does not exist is
    /// nothing to lose.
    #[tokio::test]
    async fn audit_2026_12_x9_removing_an_entry_asks() {
        for (decision, kept) in [
            (ApprovalDecision::Denied, true),
            (ApprovalDecision::Timeout, true),
            (ApprovalDecision::Approved, false),
        ] {
            let (kc, exec, approval, dir) = setup(&[("server/gh/TOKEN", "live")], decision);
            let removed = remove(
                "server/gh/TOKEN",
                kc.as_ref(),
                "used by: wrapped server gh",
                || Ok(exec),
            )
            .await;
            assert_eq!(removed.is_err(), kept, "{decision:?}");
            assert_eq!(value(kc.as_ref(), "server/gh/TOKEN").is_some(), kept);
            assert_eq!(
                approval.shown.lock().unwrap()[0].summary,
                "Remove the keychain entry 'server/gh/TOKEN' (used by: wrapped server gh)"
            );
            assert_eq!(last_event(&dir).action, "remove_secret");
        }
        let kc: Arc<dyn KeychainStore> = Arc::new(InMemoryKeychain::new());
        remove("absent", kc.as_ref(), "", || -> Result<ActionExecutor> {
            unreachable!("nothing to remove, nobody to ask")
        })
        .await
        .unwrap();
    }

    #[test]
    fn the_prompt_names_what_uses_the_entry() {
        let cfg: Config = toml::from_str(
            r#"
            [[preset]]
            name = "gh"
            type = "http"
            description = "x"
            auth = { type = "bearer", secret = "shared" }
            approval = "prompt"

            [[server]]
            name = "github"
            command = "npx"
            env = ["TOKEN"]

            [approval.telegram]
            bot_token_secret = "shared"
            chat_id = 1
            "#,
        )
        .unwrap();
        let dir = Path::new("/cfg");
        assert_eq!(
            used_by(Some(&cfg), "shared", dir),
            "used by: preset gh, approval.telegram"
        );
        assert_eq!(
            used_by(Some(&cfg), "server/github/TOKEN", dir),
            "used by: wrapped server github"
        );
        assert_eq!(
            used_by(Some(&cfg), "other", dir),
            format!("not used by the config in {}", dir.display())
        );
        assert!(used_by(None, "other", dir).contains("does not parse"));
        let many: Config = toml::from_str(
            &(0..9)
                .map(|i| {
                    format!(
                        "[[preset]]\nname = \"p{i}\"\ntype = \"http\"\ndescription = \"x\"\n\
                         secret = \"k\"\napproval = \"prompt\"\n"
                    )
                })
                .collect::<String>(),
        )
        .unwrap();
        assert_eq!(
            used_by(Some(&many), "k", dir),
            "used by: preset p0, preset p1, preset p2, preset p3, preset p4, and 4 more"
        );
    }
}
