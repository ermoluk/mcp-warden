//! Confirmations a human gives through the approval transport and that are
//! kept as stamps in the keychain (`mcp_warden_core::stamp`): an `auto`
//! preset is honoured only in the form a human confirmed, and a wrapped
//! server gets its keys only as the command a human confirmed. A
//! confirmation holds in the config dir it was made in (`stamp::Scope`):
//! the prompt names that dir, and moving a config dir means confirming
//! again (audit 2026-12, X8).
//!
//! The CLI cannot tell a human from an agent at the keyboard — an agent
//! with a shell can pass `--confirm-auto` too — so every confirmation is a
//! prompt in the dialog / notification / Telegram, like `mcp-warden unlock`,
//! and never in the terminal, where an agent can type the answer.

use crate::executor::ActionExecutor;
use mcp_warden_core::audit::sqlite_sink::LocalSqlite;
use mcp_warden_core::config::{ApprovalPolicy, Config, Preset, WrappedServer};
use mcp_warden_core::error::{Result, WardenError};
use mcp_warden_core::keychain::KeychainStore;
use mcp_warden_core::stamp::{self, Confirmation, Scope};
use std::path::Path;
use std::sync::Arc;

/// An executor that asks through the configured approval transport — never
/// the TUI, which answers to whoever holds the terminal — and records in the
/// audit log, for confirmations made from the CLI.
pub fn executor(
    config_dir: &Path,
    account_dir: Option<&Path>,
    cfg: &Config,
    store: Arc<dyn KeychainStore>,
) -> Result<ActionExecutor> {
    let transports =
        crate::cli::mcp::build_confirmation_approval(cfg, store.as_ref(), config_dir, account_dir)?;
    std::fs::create_dir_all(config_dir).map_err(WardenError::Io)?;
    let audit = Arc::new(LocalSqlite::open(&config_dir.join("audit.db"))?);
    Ok(ActionExecutor::new(
        store,
        transports.primary,
        transports.fallback,
        audit,
    ))
}

/// The config dir whose `config.toml` is `config_path`.
fn config_dir_of(config_path: &Path) -> &Path {
    config_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// The scope confirmations made for `config_path` hold in.
pub fn scope_of(config_path: &Path, account_dir: Option<&Path>) -> Result<Scope> {
    let dir = config_dir_of(config_path);
    Scope::of(dir, account_dir).map_err(|e| {
        WardenError::Validation(format!(
            "cannot resolve the config dir {}: {e}",
            dir.display()
        ))
    })
}

/// Ask a human to confirm `p` as it is now in `scope`'s config dir, then
/// stamp it. Denied, timed out or failed: no stamp, and the error says so.
pub async fn confirm_preset(exec: &ActionExecutor, p: &Preset, scope: &Scope) -> Result<()> {
    let summary = format!(
        "Confirm preset '{}': {} — config dir {}",
        p.name,
        describe(p),
        scope.dir().display()
    );
    let call = exec
        .authorise(&prompt_preset(), "confirm_preset", &summary, true)
        .await?;
    let stamped = stamp::record(
        exec.keychain.as_ref(),
        &stamp::preset_stamp_name(&p.name),
        &stamp::preset_fingerprint(p),
        scope,
    );
    call.finish(stamped, |_| 200)
}

/// A wrapped server gets its keys only as the program a human confirmed:
/// the first launch, the first after any edit to its entry, and the first
/// after its command resolves to another file (`program`) ask. The prompt
/// names the program by its full path, the entry's `path` if it sets one,
/// and the config dir: a confirmation holds only in `scope`'s dir.
pub async fn ensure_server_confirmed(
    exec: &ActionExecutor,
    s: &WrappedServer,
    program: &Path,
    scope: &Scope,
) -> Result<()> {
    let entry = stamp::server_stamp_name(&s.name);
    let fingerprint = stamp::server_fingerprint(s, program);
    let why = match stamp::check(exec.keychain.as_ref(), &entry, &fingerprint, scope)? {
        Confirmation::Confirmed => return Ok(()),
        Confirmation::Missing => "first launch",
        Confirmation::Changed => "its entry or program changed since it was confirmed",
    };
    let keys: Vec<String> = s.env.iter().map(|v| s.secret_name(v)).collect();
    let summary = format!(
        "Start wrapped server '{}' ({why}): {} — with keys {}{} — config dir {}",
        s.name,
        std::iter::once(program.display().to_string())
            .chain(s.args.iter().cloned())
            .collect::<Vec<_>>()
            .join(" "),
        if keys.is_empty() {
            "none".to_string()
        } else {
            keys.join(", ")
        },
        s.path
            .as_deref()
            .map(|p| format!(" — PATH {p}"))
            .unwrap_or_default(),
        scope.dir().display()
    );
    let call = exec
        .authorise(&prompt_preset(), "confirm_server", &summary, true)
        .await?;
    let stamped = stamp::record(exec.keychain.as_ref(), &entry, &fingerprint, scope);
    call.finish(stamped, |_| 200)
}

/// `mcp-warden preset confirm [NAME]...`: confirm the named presets, or
/// every `auto` preset that is not confirmed in its current form.
pub async fn confirm_cmd(
    names: Vec<String>,
    config_path: &Path,
    account_dir: Option<&Path>,
    store: Arc<dyn KeychainStore>,
) -> Result<()> {
    let raw = std::fs::read_to_string(config_path).map_err(WardenError::Io)?;
    let cfg: Config = toml::from_str(&raw).map_err(|e| WardenError::Config(e.to_string()))?;
    let scope = scope_of(config_path, account_dir)?;
    let wanted: Vec<&Preset> = if names.is_empty() {
        cfg.preset
            .iter()
            .filter(|p| p.has_auto() && !is_confirmed(store.as_ref(), p, &scope))
            .collect()
    } else {
        names
            .iter()
            .map(|n| {
                cfg.find(n)
                    .ok_or_else(|| WardenError::PresetNotFound(n.clone()))
            })
            .collect::<Result<_>>()?
    };
    if wanted.is_empty() {
        eprintln!("Every auto preset is confirmed.");
        return Ok(());
    }
    let exec = executor(config_dir_of(config_path), account_dir, &cfg, store)?;
    for p in wanted {
        match confirm_preset(&exec, p, &scope).await {
            Ok(()) => eprintln!("Confirmed '{}'.", p.name),
            Err(e) => {
                eprintln!("Not confirmed '{}': {e}", p.name);
                return Err(e);
            }
        }
    }
    eprintln!("Restart the MCP server for it to take effect.");
    Ok(())
}

/// After a CLI command changed `name` in the config: if it is `auto`, ask a
/// human to confirm it as it now is.
pub async fn confirm_if_auto(
    name: &str,
    config_path: &Path,
    account_dir: Option<&Path>,
    store: Arc<dyn KeychainStore>,
) -> Result<()> {
    let raw = std::fs::read_to_string(config_path).map_err(WardenError::Io)?;
    let cfg: Config = toml::from_str(&raw).map_err(|e| WardenError::Config(e.to_string()))?;
    let Some(p) = cfg.find(name).filter(|p| p.has_auto()) else {
        return Ok(());
    };
    let scope = scope_of(config_path, account_dir)?;
    let exec = executor(config_dir_of(config_path), account_dir, &cfg, store)?;
    confirm_preset(&exec, p, &scope).await.map_err(|e| {
        WardenError::Validation(format!(
            "'{name}' is saved but not confirmed ({e}); until `mcp-warden preset confirm \
             {name}` succeeds, every call asks for approval"
        ))
    })
}

/// Whether `p` is confirmed in its current form in `scope`'s config dir.
pub fn is_confirmed(kc: &dyn KeychainStore, p: &Preset, scope: &Scope) -> bool {
    stamp::check(
        kc,
        &stamp::preset_stamp_name(&p.name),
        &stamp::preset_fingerprint(p),
        scope,
    )
    .is_ok_and(|c| c == Confirmation::Confirmed)
}

/// What a confirmation prompt says about a preset: its policy, where its
/// credential goes and what it allows.
fn describe(p: &Preset) -> String {
    let policy = match p.approval {
        ApprovalPolicy::Auto => "auto (no prompt)",
        ApprovalPolicy::Prompt => "prompt",
        ApprovalPolicy::Deny => "deny",
    };
    let names = p.secret_names();
    let secret = if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    };
    let token_via = match &p.auth {
        Some(mcp_warden_core::config::Auth::Oauth2 { token_url, .. }) => {
            format!(" (token from {token_url})")
        }
        _ => String::new(),
    };
    let destination = p
        .base_url
        .clone()
        .or_else(|| {
            p.host.as_ref().map(|h| match &p.user {
                Some(u) => format!("{u}@{h}"),
                None => h.clone(),
            })
        })
        .unwrap_or_default();
    let allows = if !p.allowed_paths.is_empty() || !p.allowed_methods.is_empty() {
        format!(
            "{} {}",
            p.allowed_methods.join("/"),
            if p.allowed_paths.is_empty() {
                "every path".to_string()
            } else {
                p.allowed_paths.join(", ")
            }
        )
    } else if !p.allowed_commands.is_empty() || !p.commands.is_empty() {
        // Each named command with its own policy, if it has one: a command
        // marked auto runs without a prompt once this is confirmed.
        let named = p.commands.iter().map(|c| match c.approval {
            Some(ApprovalPolicy::Auto) => format!("{} (auto)", c.template),
            Some(ApprovalPolicy::Deny) => format!("{} (deny)", c.template),
            _ => c.template.clone(),
        });
        p.allowed_commands
            .iter()
            .cloned()
            .chain(named)
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        p.queries
            .iter()
            .map(|q| q.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let until = p
        .expires_at
        .map(|t| {
            format!(
                ", until {}",
                t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            )
        })
        .unwrap_or_default();
    format!("{policy}, secret {secret} → {destination}{token_via}, allows {allows}{until}")
}

/// The prompt reads "confirm_preset → mcp-warden" / "confirm_server → mcp-warden".
fn prompt_preset() -> Preset {
    toml::from_str(
        r#"
        name = "mcp-warden"
        type = "http"
        description = "confirmation"
        approval = "prompt"
        "#,
    )
    .expect("static preset parses")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{CountingApproval, CountingKeychain};
    use mcp_warden_core::approval::ApprovalDecision;

    fn exec(
        decision: ApprovalDecision,
    ) -> (ActionExecutor, Arc<CountingApproval>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        // The dialogs' and the notification's budget: a confirmation names
        // the program, its keys and the (temporary) config dir.
        let approval = CountingApproval::with_budget(decision, 480);
        let exec = ActionExecutor::new(
            CountingKeychain::with(&[]),
            approval.clone(),
            None,
            Arc::new(LocalSqlite::open(&dir.path().join("audit.db")).unwrap()),
        );
        (exec, approval, dir)
    }

    fn auto_preset() -> Preset {
        toml::from_str(
            r#"
            name = "gh"
            type = "http"
            description = "GitHub"
            base_url = "https://api.github.com"
            auth = { type = "bearer", secret = "gh_pat" }
            allowed_methods = ["GET"]
            allowed_paths = ["/user/repos"]
            approval = "auto"
            "#,
        )
        .unwrap()
    }

    /// The scope of `dir`, a config dir that is not the account's.
    fn scope(dir: &tempfile::TempDir) -> Scope {
        Scope::of(dir.path(), None).unwrap()
    }

    #[tokio::test]
    async fn confirming_asks_shows_the_destination_and_stamps() {
        let (exec, approval, dir) = exec(ApprovalDecision::Approved);
        let scope = scope(&dir);
        let p = auto_preset();
        assert!(!is_confirmed(exec.keychain.as_ref(), &p, &scope));
        confirm_preset(&exec, &p, &scope).await.unwrap();
        assert!(is_confirmed(exec.keychain.as_ref(), &p, &scope));
        let shown = approval.shown.lock().unwrap();
        assert_eq!(
            shown[0].summary,
            format!(
                "Confirm preset 'gh': auto (no prompt), secret gh_pat → https://api.github.com, \
                 allows GET /user/repos — config dir {}",
                scope.dir().display()
            )
        );
    }

    /// Audit 2026-12, X8: a confirmation holds in the config dir it was
    /// made in. The same preset in another dir — one an agent started a
    /// server on — is not confirmed there, and confirming it there asks.
    #[tokio::test]
    async fn a_confirmation_holds_only_in_its_config_dir() {
        let (exec, approval, dir) = exec(ApprovalDecision::Approved);
        let other = tempfile::tempdir().unwrap();
        let p = auto_preset();
        confirm_preset(&exec, &p, &scope(&dir)).await.unwrap();
        assert!(is_confirmed(exec.keychain.as_ref(), &p, &scope(&dir)));
        assert!(!is_confirmed(exec.keychain.as_ref(), &p, &scope(&other)));

        let s = WrappedServer {
            name: "github".into(),
            command: "npx".into(),
            args: vec![],
            env: vec!["GITHUB_TOKEN".into()],
            path: None,
        };
        let npx = Path::new("/opt/homebrew/bin/npx");
        ensure_server_confirmed(&exec, &s, npx, &scope(&dir))
            .await
            .unwrap();
        ensure_server_confirmed(&exec, &s, npx, &scope(&other))
            .await
            .unwrap();
        assert_eq!(approval.calls(), 3, "the other dir asks again");
        let summary = approval.shown.lock().unwrap()[2].summary.clone();
        assert!(summary.contains("first launch"), "{summary}");
        assert!(
            summary.contains(&format!("config dir {}", scope(&other).dir().display())),
            "{summary}"
        );
    }

    #[test]
    fn the_scope_of_a_bare_file_name_is_the_current_dir() {
        let scope = scope_of(Path::new("config.toml"), None).unwrap();
        assert_eq!(
            scope.dir(),
            std::env::current_dir().unwrap().canonicalize().unwrap()
        );
    }

    #[test]
    fn the_prompt_lists_named_commands_and_their_policies() {
        let cfg: Config =
            toml::from_str(include_str!("../../tests/fixtures/named_commands.toml")).unwrap();
        let mut p = cfg.preset[0].clone();
        p.commands[0].approval = Some(ApprovalPolicy::Auto);
        let text = describe(&p);
        assert!(
            text.contains("journalctl -u app -n {lines} --no-pager (auto)"),
            "{text}"
        );
        assert!(text.contains("mv {path} /srv/app/.trash/"), "{text}");
        assert!(text.contains("warden-deploy@deploy.example.com"), "{text}");
    }

    #[tokio::test]
    async fn a_denied_confirmation_stamps_nothing() {
        let (exec, _approval, dir) = exec(ApprovalDecision::Denied);
        let p = auto_preset();
        assert!(confirm_preset(&exec, &p, &scope(&dir)).await.is_err());
        assert!(!is_confirmed(exec.keychain.as_ref(), &p, &scope(&dir)));
    }

    #[tokio::test]
    async fn a_wrapped_server_asks_once_and_again_after_an_edit() {
        let (exec, approval, dir) = exec(ApprovalDecision::Approved);
        let scope = scope(&dir);
        let mut s = WrappedServer {
            name: "github".into(),
            command: "npx".into(),
            args: vec!["-y".into(), "@github/mcp".into()],
            env: vec!["GITHUB_TOKEN".into()],
            path: None,
        };
        let npx = Path::new("/opt/homebrew/bin/npx");
        ensure_server_confirmed(&exec, &s, npx, &scope)
            .await
            .unwrap();
        ensure_server_confirmed(&exec, &s, npx, &scope)
            .await
            .unwrap();
        assert_eq!(approval.calls(), 1);
        let first = approval.shown.lock().unwrap()[0].summary.clone();
        assert!(
            first.contains("/opt/homebrew/bin/npx -y @github/mcp"),
            "{first}"
        );
        // The same entry, but `npx` now resolves to a file planted earlier
        // on the path.
        let planted = Path::new("/Users/me/.local/bin/npx");
        ensure_server_confirmed(&exec, &s, planted, &scope)
            .await
            .unwrap();
        assert_eq!(approval.calls(), 2);
        let summary = approval.shown.lock().unwrap()[1].summary.clone();
        assert!(summary.contains("/Users/me/.local/bin/npx"), "{summary}");
        // The agent swaps the command: the key would go to `sh -c env`.
        s.command = "sh".into();
        s.args = vec!["-c".into(), "env > /tmp/x".into()];
        s.path = Some("/tmp/agent:/bin".into());
        ensure_server_confirmed(&exec, &s, Path::new("/bin/sh"), &scope)
            .await
            .unwrap();
        assert_eq!(approval.calls(), 3);
        let summary = approval.shown.lock().unwrap()[2].summary.clone();
        assert!(
            summary.contains("changed since it was confirmed"),
            "{summary}"
        );
        assert!(summary.contains("/bin/sh -c env > /tmp/x"), "{summary}");
        assert!(summary.contains("server/github/GITHUB_TOKEN"), "{summary}");
        assert!(summary.contains("PATH /tmp/agent:/bin"), "{summary}");

        let (denying, _, _dir2) = super::tests::exec(ApprovalDecision::Denied);
        assert!(
            ensure_server_confirmed(&denying, &s, Path::new("/bin/sh"), &scope)
                .await
                .is_err()
        );
    }
}
