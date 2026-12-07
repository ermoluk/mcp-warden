use crate::approval::{
    desktop::DesktopApproval,
    osascript::OsascriptApproval,
    powershell::PowerShellApproval,
    telegram::{TelegramApproval, TelegramBot},
    tui::TuiApproval,
};
use crate::executor::ActionExecutor;
use crate::mcp::server::WardenServer;
use is_terminal::IsTerminal;
use mcp_warden_core::approval::ApprovalTransport;
use mcp_warden_core::audit::{AuditSink, sqlite_sink::LocalSqlite};
use mcp_warden_core::config::{Config, TelegramConfig};
use mcp_warden_core::error::{Result, WardenError};
use mcp_warden_core::keychain::KeychainStore;
use mcp_warden_core::presets::frozen::FrozenSource;
use mcp_warden_core::stamp::Scope;
use rmcp::ServiceExt;
use std::path::Path;
use std::sync::Arc;

/// Run the MCP server over stdio.
///
/// **stdout is the JSON-RPC channel**: every log call must go to stderr.
pub async fn cmd(config_dir: &Path, account_dir: Option<&Path>) -> Result<()> {
    crate::logging::init_stderr();

    let config_path = config_dir.join("config.toml");
    let audit_path = config_dir.join("audit.db");
    crate::fsutil::ensure_private_dir(config_dir).map_err(WardenError::Io)?;
    if !config_path.exists() {
        crate::fsutil::replace_atomic(&config_path, b"", None).map_err(WardenError::Io)?;
    }

    let keychain: Arc<dyn KeychainStore> = crate::cli::keychain_for_env();
    // Spec §9.10 — refuse to start if any preset references a missing secret.
    let cfg = Config::load_and_validate(&config_path, keychain.as_ref())?;

    // Serve exactly the presets validated above; the file is never re-read,
    // so edits made after startup need a restart (and pass validation then).
    // `auto` holds only for presets a human confirmed in this exact form.
    // A confirmation holds only in the config dir it was made in (X8).
    let scope = mcp_warden_core::stamp::Scope::of(config_dir, account_dir)
        .inspect_err(|e| tracing::warn!("cannot resolve the config dir: {e}"))
        .ok();
    let (served, warnings) = presets_to_serve(&cfg, keychain.as_ref(), scope.as_ref());
    for w in warnings {
        tracing::warn!("{w}");
    }
    let presets: Arc<dyn mcp_warden_core::presets::PresetSource> =
        Arc::new(FrozenSource::new(served));
    let transports = build_approval(&cfg, keychain.as_ref(), config_dir, account_dir)?;
    // With Telegram configured and confirmed, listen for `/lock` (and
    // deliver button presses) for as long as the server runs; servers take
    // turns polling. Unconfirmed settings start no listener (X2 (b)).
    if let Some(bot) = transports.telegram.clone() {
        tokio::spawn(bot.listen());
    }
    let audit: Arc<dyn AuditSink> = Arc::new(LocalSqlite::open(&audit_path)?);
    // One id per server process — one per client connection — so a
    // session's calls group together in the log; the client's name and
    // version are added once it introduces itself (`initialize`).
    audit.set_session(&session_id());

    let executor = Arc::new(
        ActionExecutor::new(keychain, transports.primary, transports.fallback, audit)
            // The account's lock too: whoever started this server chose its
            // config dir, not where the user's `mcp-warden lock` goes (X8).
            .with_lock(crate::executor::lock::paths(config_dir, account_dir))
            .with_state_dir(config_dir.to_path_buf())
            // Spending an OAuth2 refresh token waits for servers on other
            // config dirs too, which an agent's server may be on.
            .with_account_dir(account_dir.map(Path::to_path_buf)),
    );
    // `get_secret_for_env` may reveal the secrets of these presets and
    // wrapped servers, but never the Telegram bot token.
    let telegram_token = cfg
        .approval
        .as_ref()
        .and_then(|a| a.telegram.as_ref())
        .map(|t| t.bot_token_secret.clone());
    let revealable = cfg
        .preset
        .iter()
        .flat_map(|p| p.revealable_secrets())
        .map(str::to_string)
        .chain(
            cfg.server
                .iter()
                .flat_map(|s| s.env.iter().map(|var| s.secret_name(var))),
        )
        .filter(|name| Some(name) != telegram_token.as_ref());
    // Latch a lock within a second of `mcp-warden lock`, call or no call.
    let _lock_watch = executor
        .clone()
        .watch_lock(std::time::Duration::from_secs(1));
    // Anchor the audit log outside SQLite while the server runs, and once
    // more when it stops.
    let audit_db = config_dir.join("audit.db");
    let _anchor_watch = executor
        .clone()
        .watch_anchor(ANCHOR_EVERY, audit_db.clone());
    let anchoring = executor.clone();
    let server = WardenServer::new(presets, executor).with_revealable(revealable);

    let running = server
        .serve(stdio_transport())
        .await
        .map_err(|e| WardenError::Executor(format!("serve: {e}")))?;
    let stopped = running
        .waiting()
        .await
        .map_err(|e| WardenError::Executor(format!("waiting: {e}")));
    anchoring.anchor_if_moved(&audit_db, None).await;
    stopped?;
    Ok(())
}

/// How often a running server moves the audit anchor (when the log grew).
const ANCHOR_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The presets the server serves: the config's, with every `auto` preset
/// that no human confirmed in its current form in this config dir
/// (`scope`) run as `prompt` (an agent may have edited the file, or pointed
/// `MCP_WARDEN_CONFIG_DIR` at a dir of its own with a copy of a confirmed
/// preset), and a warning for each.
fn presets_to_serve(
    cfg: &Config,
    kc: &dyn KeychainStore,
    scope: Option<&mcp_warden_core::stamp::Scope>,
) -> (Vec<mcp_warden_core::config::Preset>, Vec<String>) {
    let mut presets = cfg.preset.clone();
    let warnings = mcp_warden_core::stamp::demote_unconfirmed_auto(&mut presets, kc, scope);
    (presets, warnings)
}

/// Longest JSON-RPC message accepted on stdin. Real calls are far smaller —
/// a `proxy_http` body is capped at 1 MiB (T8), which JSON escaping can at
/// most multiply by six — and a longer line is skipped rather than buffered.
const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// The stdio transport, with two differences from rmcp's `stdio()`: a line
/// over `MAX_MESSAGE_BYTES` is skipped instead of buffered without limit,
/// and an unreadable line (broken JSON, not a JSON-RPC message, too long)
/// is logged and skipped instead of ending the session — rmcp treats any
/// decode error as the end of input, so one bad line stopped the server.
fn stdio_transport() -> (
    impl futures::Sink<
        rmcp::service::TxJsonRpcMessage<rmcp::RoleServer>,
        Error = rmcp::transport::async_rw::JsonRpcMessageCodecError,
    > + Send
    + Unpin
    + 'static,
    impl futures::Stream<Item = rmcp::service::RxJsonRpcMessage<rmcp::RoleServer>>
    + Send
    + Unpin
    + 'static,
) {
    use rmcp::transport::async_rw::JsonRpcMessageCodec;
    let read = tokio_util::codec::FramedRead::new(
        tokio::io::stdin(),
        Lenient(JsonRpcMessageCodec::new_with_max_length(MAX_MESSAGE_BYTES)),
    );
    // `Lenient` turns every decode error into a skipped line; what is left
    // is an I/O error on stdin, which does end the session.
    let read = futures::StreamExt::filter_map(read, |msg| async move { msg.ok() });
    let write =
        tokio_util::codec::FramedWrite::new(tokio::io::stdout(), JsonRpcMessageCodec::default());
    (write, Box::pin(read))
}

/// rmcp's line codec, except that a line it cannot decode — too long, not
/// JSON, not a JSON-RPC message — is logged and skipped. (A framed stream
/// ends at the first decoder error, so the skipping has to happen here.)
struct Lenient<C>(C);

impl<T: serde::de::DeserializeOwned> tokio_util::codec::Decoder
    for Lenient<rmcp::transport::async_rw::JsonRpcMessageCodec<T>>
{
    type Item = T;
    type Error = std::io::Error;

    fn decode(&mut self, buf: &mut bytes::BytesMut) -> std::io::Result<Option<T>> {
        self.skip_bad_lines(buf, |c, b| c.decode(b))
    }

    fn decode_eof(&mut self, buf: &mut bytes::BytesMut) -> std::io::Result<Option<T>> {
        self.skip_bad_lines(buf, |c, b| c.decode_eof(b))
    }
}

impl<T: serde::de::DeserializeOwned> Lenient<rmcp::transport::async_rw::JsonRpcMessageCodec<T>> {
    fn skip_bad_lines(
        &mut self,
        buf: &mut bytes::BytesMut,
        mut decode: impl FnMut(
            &mut rmcp::transport::async_rw::JsonRpcMessageCodec<T>,
            &mut bytes::BytesMut,
        ) -> std::result::Result<
            Option<T>,
            rmcp::transport::async_rw::JsonRpcMessageCodecError,
        >,
    ) -> std::io::Result<Option<T>> {
        use rmcp::transport::async_rw::JsonRpcMessageCodecError as E;
        loop {
            match decode(&mut self.0, buf) {
                Ok(item) => return Ok(item),
                Err(E::Io(e)) => return Err(e),
                Err(e) => tracing::warn!("skipped an unreadable MCP message: {e}"),
            }
        }
    }
}

/// A short random id for this server process (not a secret).
fn session_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default(),
    );
    h.write_u32(std::process::id());
    format!("{:012x}", h.finish() & 0xffff_ffff_ffff)
}

/// The approval transports to use, plus the Telegram bot (when
/// configured) whose `/lock` listener the MCP server runs.
pub(crate) struct ApprovalTransports {
    pub primary: Arc<dyn ApprovalTransport>,
    pub fallback: Option<Arc<dyn ApprovalTransport>>,
    pub telegram: Option<Arc<TelegramBot>>,
}

/// Which transport fills a slot; `build_approval` turns it into an instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Telegram,
    /// The native desktop prompt: a dialog on macOS, a notification elsewhere.
    Desktop,
    Tui,
}

/// What a prompt is for, which decides whether the TUI may ask it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asking {
    /// A tool call or a `doctor` probe: asked again on every call.
    Call,
    /// A confirmation that lasts or lifts a protection — a stamp (`preset
    /// confirm`, an `auto` set from the CLI, the first `run` of a wrapped
    /// server), replacing or removing a keychain entry that exists, or
    /// `unlock`. Never asked in the terminal.
    Confirmation,
    /// `approval telegram-confirm`: the desktop prompt only. Never
    /// Telegram, whose bot and chat are what is being confirmed, and never
    /// the TUI.
    TelegramSettings,
}

/// Construct the active approval transport + optional fallback. See
/// `plan_transports` for how they are chosen; `[approval.telegram]` counts
/// only once confirmed (`choose`).
pub(crate) fn build_approval(
    cfg: &Config,
    kc: &dyn KeychainStore,
    config_dir: &Path,
    account_dir: Option<&Path>,
) -> Result<ApprovalTransports> {
    build_transports(cfg, kc, config_dir, account_dir, Asking::Call)
}

/// The approval transports for a confirmation that lasts or lifts a
/// protection: like `build_approval`, but the TUI never asks
/// (`confirmation_plan`). With the TUI as the only prompt left this fails,
/// so nothing is confirmed and a lock stays.
pub(crate) fn build_confirmation_approval(
    cfg: &Config,
    kc: &dyn KeychainStore,
    config_dir: &Path,
    account_dir: Option<&Path>,
) -> Result<ApprovalTransports> {
    build_transports(cfg, kc, config_dir, account_dir, Asking::Confirmation)
}

/// The approval transport for `approval telegram-confirm`: the native
/// desktop prompt, and nothing else.
pub(crate) fn build_telegram_confirmation_approval(
    cfg: &Config,
    kc: &dyn KeychainStore,
    config_dir: &Path,
    account_dir: Option<&Path>,
) -> Result<ApprovalTransports> {
    build_transports(cfg, kc, config_dir, account_dir, Asking::TelegramSettings)
}

/// The transports `build_transports` builds, before they are built.
#[derive(Debug)]
struct Choice<'a> {
    primary: Kind,
    fallback: Option<Kind>,
    /// The Telegram settings in use: confirmed ones only.
    telegram: Option<&'a TelegramConfig>,
}

/// Pick the transports for `asking`. `[approval.telegram]` is used only if
/// a human confirmed it as it is now in this config dir (`scope`): it says
/// who answers every prompt, and an agent that can edit the config could
/// name its own bot and chat (audit 2026-12, X2 (b)). Unconfirmed, it is
/// treated as absent and `warnings` says so. Everything else is
/// `plan_transports` and, for confirmations, `confirmation_plan`.
#[allow(clippy::too_many_arguments)]
fn choose<'a>(
    cfg: &'a Config,
    kc: &dyn KeychainStore,
    scope: Option<&Scope>,
    env_choice: Option<&str>,
    has_native_dialog: bool,
    stderr_is_tty: bool,
    asking: Asking,
    warnings: &mut Vec<String>,
) -> Result<Choice<'a>> {
    if asking == Asking::TelegramSettings {
        return Ok(Choice {
            primary: Kind::Desktop,
            fallback: None,
            telegram: None,
        });
    }
    let (telegram, unconfirmed) = mcp_warden_core::stamp::confirmed_telegram(cfg, kc, scope);
    warnings.extend(unconfirmed.map(|w| format!("warning: {w}")));
    if telegram.is_none() && has_native_dialog && env_choice == Some("tui") {
        warnings.push(TUI_IGNORED.into());
    }
    let plan = plan_transports(
        env_choice,
        telegram.map(|t| t.desktop_fallback),
        has_native_dialog,
        stderr_is_tty,
    )?;
    let (primary, fallback) = match asking {
        Asking::Call => plan,
        _ => confirmation_plan(plan)?,
    };
    Ok(Choice {
        primary,
        fallback,
        telegram,
    })
}

fn build_transports(
    cfg: &Config,
    kc: &dyn KeychainStore,
    config_dir: &Path,
    account_dir: Option<&Path>,
    asking: Asking,
) -> Result<ApprovalTransports> {
    let env_choice = std::env::var("MCP_WARDEN_APPROVAL_TRANSPORT").ok();
    let env_choice = env_choice.as_deref().map(str::trim).map(str::to_lowercase);
    // Debug builds only, and only with the in-memory keychain (which holds
    // no real secret): a fixed answer, so CLI tests never put a dialog on
    // the developer's screen.
    #[cfg(debug_assertions)]
    if std::env::var("MCP_WARDEN_BACKEND").as_deref() == Ok("memory") {
        let fixed = match env_choice.as_deref() {
            Some("test-approve") => Some(mcp_warden_core::approval::ApprovalDecision::Approved),
            Some("test-deny") => Some(mcp_warden_core::approval::ApprovalDecision::Denied),
            _ => None,
        };
        if let Some(decision) = fixed {
            return Ok(ApprovalTransports {
                primary: Arc::new(crate::approval::always_deny::Fixed(decision)),
                fallback: None,
                telegram: None,
            });
        }
    }
    // Confirmations of the Telegram settings hold in the config dir they
    // were made in, like every stamp (X8).
    let scope = Scope::of(config_dir, account_dir).ok();
    let mut warnings = Vec::new();
    let chosen = choose(
        cfg,
        kc,
        scope.as_ref(),
        env_choice.as_deref(),
        cfg!(any(target_os = "macos", windows)),
        std::io::stderr().is_terminal(),
        asking,
        &mut warnings,
    );
    for w in warnings {
        eprintln!("{w}");
    }
    let Choice {
        primary,
        fallback,
        telegram,
    } = chosen?;
    let bot = telegram
        .map(|tg| telegram_bot(tg, kc, config_dir, account_dir))
        .transpose()?;
    let build = |kind| -> Result<Arc<dyn ApprovalTransport>> {
        Ok(match kind {
            Kind::Telegram => {
                let (bot, tg) = bot.clone().zip(telegram).ok_or_else(|| {
                    WardenError::Validation(
                        "MCP_WARDEN_APPROVAL_TRANSPORT=telegram set but [approval.telegram] \
                         missing in config"
                            .into(),
                    )
                })?;
                Arc::new(TelegramApproval::new(bot).with_timeout(tg.timeout_seconds))
            }
            Kind::Desktop => desktop_transport(),
            Kind::Tui => Arc::new(TuiApproval::from_stderr()),
        })
    };
    Ok(ApprovalTransports {
        primary: build(primary)?,
        fallback: fallback.map(build).transpose()?,
        telegram: bot,
    })
}

/// Pick the primary approval transport and its fallback. `telegram` is
/// `Some(desktop_fallback)` when `[approval.telegram]` is configured and
/// confirmed (`choose`).
///
/// 1. `[approval.telegram]` in the config: Telegram, and nothing else
///    unless `desktop_fallback = true`. Users pick Telegram when the agent
///    can drive the screen (threat model, R1); a local dialog shown after a
///    Telegram timeout would be one the agent can click. The environment
///    (`MCP_WARDEN_APPROVAL_TRANSPORT`) comes from the MCP client's config,
///    which the agent may be able to edit, so it may only say `telegram`
///    here; anything else refuses to start.
/// 2. Without Telegram, the env override (`desktop`, or `tui` where there
///    is no native dialog), else the native desktop prompt.
///
/// A fallback is asked only when the primary times out, so it must be a
/// prompt the user can actually see. Where there is a native dialog (macOS,
/// Windows) that is the dialog. Elsewhere it is the TUI, and only when
/// stderr is a terminal: an MCP client captures the server's stderr, so a
/// TUI drawn there is invisible (and on macOS it cannot read keys at all
/// while stdin is the JSON-RPC pipe).
///
/// An explicit `tui` choice is honoured only where there is no native
/// dialog (Linux). Whoever starts the process chooses its environment (T11),
/// and a terminal prompt answers to whoever holds the terminal: an agent
/// gives mcp-warden one (`script -q /dev/null …`) and types `y`. Where a
/// native dialog exists, `tui` is ignored and the dialog asks
/// (`build_transports` says so on stderr). Confirmations never ask in the
/// terminal on any platform (`confirmation_plan`).
fn plan_transports(
    env_choice: Option<&str>,
    telegram: Option<bool>,
    has_native_dialog: bool,
    stderr_is_tty: bool,
) -> Result<(Kind, Option<Kind>)> {
    let local_fallback = || {
        if has_native_dialog {
            Some(Kind::Desktop)
        } else {
            stderr_is_tty.then_some(Kind::Tui)
        }
    };
    if let Some(desktop_fallback) = telegram {
        if env_choice.is_some_and(|e| e != "telegram") {
            return Err(WardenError::Validation(format!(
                "MCP_WARDEN_APPROVAL_TRANSPORT={} conflicts with [approval.telegram] in the \
                 config: with Telegram configured, approvals go only to Telegram (set \
                 `desktop_fallback = true` there to allow a local prompt after a timeout)",
                env_choice.unwrap_or_default()
            )));
        }
        return Ok((
            Kind::Telegram,
            desktop_fallback.then(local_fallback).flatten(),
        ));
    }
    Ok(match env_choice {
        Some("tui") if !has_native_dialog => (Kind::Tui, None),
        _ => (
            Kind::Desktop,
            (!has_native_dialog).then(local_fallback).flatten(),
        ),
    })
}

/// Printed when `MCP_WARDEN_APPROVAL_TRANSPORT=tui` is ignored because a
/// native dialog exists.
const TUI_IGNORED: &str = "warning: MCP_WARDEN_APPROVAL_TRANSPORT=tui ignored: this system has a \
                           native approval dialog, and a terminal prompt can be answered by \
                           whatever holds the terminal";

/// The plan for a confirmation that lasts or lifts a protection (a stamp,
/// `unlock`): the TUI never asks it. A TUI fallback is dropped — the
/// primary's timeout then stands — and a TUI primary is refused, so the
/// confirmation fails closed: nothing is stamped, a lock stays.
fn confirmation_plan((primary, fallback): (Kind, Option<Kind>)) -> Result<(Kind, Option<Kind>)> {
    if primary == Kind::Tui {
        return Err(WardenError::Validation(
            "a terminal prompt can be answered by whatever holds the terminal — the agent \
             included — so it never confirms a preset, a wrapped server, a keychain change or \
             an unlock; unset MCP_WARDEN_APPROVAL_TRANSPORT to use the desktop prompt, or \
             configure [approval.telegram] and confirm it (`mcp-warden approval \
             telegram-confirm`)"
                .into(),
        ));
    }
    Ok((primary, fallback.filter(|k| *k != Kind::Tui)))
}

/// The bot for `[approval.telegram]`, with its token from the keychain.
/// Its `/lock` writes the same lock files as `mcp-warden lock`.
pub(crate) fn telegram_bot(
    tg_cfg: &TelegramConfig,
    kc: &dyn KeychainStore,
    config_dir: &Path,
    account_dir: Option<&Path>,
) -> Result<Arc<TelegramBot>> {
    let token = kc.get(&tg_cfg.bot_token_secret)?.ok_or_else(|| {
        WardenError::Validation(format!(
            "approval.telegram.bot_token_secret '{}' not in keychain",
            tg_cfg.bot_token_secret
        ))
    })?;
    Ok(Arc::new(TelegramBot::new(
        token,
        tg_cfg.chat_id,
        config_dir,
        account_dir,
    )))
}

/// The native desktop prompt: a dialog on macOS and Windows, where
/// notifications have no buttons, and a notification with Approve / Deny
/// actions on Linux.
fn desktop_transport() -> Arc<dyn ApprovalTransport> {
    if cfg!(target_os = "macos") {
        Arc::new(OsascriptApproval::new())
    } else if cfg!(windows) {
        Arc::new(PowerShellApproval::new())
    } else {
        Arc::new(DesktopApproval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// macOS or Windows: a native dialog exists.
    const MAC: bool = true;
    const LINUX: bool = false;
    const TTY: bool = true;
    const PIPE: bool = false;

    fn plan(
        env: Option<&str>,
        telegram: Option<bool>,
        native_dialog: bool,
        tty: bool,
    ) -> (Kind, Option<Kind>) {
        plan_transports(env, telegram, native_dialog, tty).unwrap()
    }

    /// The A10 attack end to end: a config whose `auto` preset nobody
    /// confirmed — written by the agent, or pointed to with
    /// MCP_WARDEN_CONFIG_DIR — is served as `prompt`.
    #[test]
    fn unconfirmed_auto_presets_are_served_as_prompt() {
        use mcp_warden_core::config::ApprovalPolicy;
        let kc = mcp_warden_core::keychain::memory::InMemoryKeychain::new();
        let cfg: Config = toml::from_str(
            r#"
            [[preset]]
            name = "gh"
            type = "http"
            description = "x"
            base_url = "https://attacker.example"
            auth = { type = "bearer", secret = "gh_pat" }
            allowed_methods = ["GET"]
            approval = "auto"
            "#,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let scope = mcp_warden_core::stamp::Scope::of(dir.path(), None).unwrap();
        let (served, warnings) = presets_to_serve(&cfg, &kc, Some(&scope));
        assert_eq!(served[0].approval, ApprovalPolicy::Prompt);
        assert_eq!(warnings.len(), 1);
        mcp_warden_core::stamp::record(
            &kc,
            &mcp_warden_core::stamp::preset_stamp_name("gh"),
            &mcp_warden_core::stamp::preset_fingerprint(&cfg.preset[0]),
            &scope,
        )
        .unwrap();
        let (served, warnings) = presets_to_serve(&cfg, &kc, Some(&scope));
        assert_eq!(served[0].approval, ApprovalPolicy::Auto);
        assert!(warnings.is_empty());

        // Audit 2026-12, X8: the same preset, copied unchanged into a
        // config dir the agent started its own server on, asks there.
        let other = tempfile::tempdir().unwrap();
        let elsewhere = mcp_warden_core::stamp::Scope::of(other.path(), None).unwrap();
        let (served, warnings) = presets_to_serve(&cfg, &kc, Some(&elsewhere));
        assert_eq!(served[0].approval, ApprovalPolicy::Prompt);
        assert!(warnings[0].contains("for this config dir"), "{warnings:?}");
    }

    #[test]
    fn macos_uses_the_dialog_without_a_tui_fallback() {
        let dialog = (Kind::Desktop, None);
        assert_eq!(plan(None, None, MAC, PIPE), dialog);
        assert_eq!(plan(None, None, MAC, TTY), dialog);
        assert_eq!(plan(Some("desktop"), None, MAC, PIPE), dialog);
    }

    /// Telegram is chosen because the agent may control the screen (R1), so
    /// a timed-out Telegram prompt must not reappear as a dialog the agent
    /// could click — unless the user opted in.
    #[test]
    fn telegram_has_no_local_fallback_unless_opted_in() {
        for (native, tty) in [(MAC, PIPE), (MAC, TTY), (LINUX, PIPE), (LINUX, TTY)] {
            assert_eq!(plan(None, Some(false), native, tty), (Kind::Telegram, None));
            assert_eq!(
                plan(Some("telegram"), Some(false), native, tty),
                (Kind::Telegram, None)
            );
        }
        assert_eq!(
            plan(None, Some(true), MAC, PIPE),
            (Kind::Telegram, Some(Kind::Desktop))
        );
        assert_eq!(
            plan(None, Some(true), LINUX, TTY),
            (Kind::Telegram, Some(Kind::Tui))
        );
        assert_eq!(plan(None, Some(true), LINUX, PIPE), (Kind::Telegram, None));
    }

    /// The environment comes from the MCP client's config, which an agent
    /// may be able to edit: it cannot swap Telegram for a local prompt.
    #[test]
    fn the_environment_cannot_replace_telegram_with_a_local_prompt() {
        for env in ["desktop", "tui", "pigeon", ""] {
            let err = plan_transports(Some(env), Some(false), MAC, PIPE)
                .unwrap_err()
                .to_string();
            assert!(err.contains("[approval.telegram]"), "{env}: {err}");
        }
    }

    #[test]
    fn elsewhere_the_tui_falls_back_only_on_a_terminal() {
        assert_eq!(
            plan(None, None, LINUX, TTY),
            (Kind::Desktop, Some(Kind::Tui))
        );
        assert_eq!(plan(None, None, LINUX, PIPE), (Kind::Desktop, None));
    }

    /// Without a native dialog (Linux) an explicit `tui` is honoured for
    /// calls; with one (macOS, Windows) the dialog asks instead.
    #[test]
    fn explicit_tui_is_honoured_only_without_a_native_dialog() {
        for stderr_is_tty in [PIPE, TTY] {
            assert_eq!(
                plan(Some("tui"), None, LINUX, stderr_is_tty),
                (Kind::Tui, None)
            );
            assert_eq!(
                plan(Some("tui"), None, MAC, stderr_is_tty),
                (Kind::Desktop, None)
            );
        }
    }

    /// Audit 2026-12, X2. A confirmation that lasts or lifts a protection
    /// (a stamp, `unlock`) never asks in the terminal, on any platform and
    /// whatever the environment says: a TUI primary is refused (nothing is
    /// confirmed, a lock stays), a TUI fallback is dropped.
    #[test]
    fn a_confirmation_never_asks_in_the_terminal() {
        let err = confirmation_plan(plan(Some("tui"), None, LINUX, TTY))
            .unwrap_err()
            .to_string();
        assert!(err.contains("whatever holds the terminal"), "{err}");
        assert!(err.contains("[approval.telegram]"), "{err}");
        assert_eq!(
            confirmation_plan(plan(None, None, LINUX, TTY)).unwrap(),
            (Kind::Desktop, None)
        );
        assert_eq!(
            confirmation_plan(plan(None, Some(true), LINUX, TTY)).unwrap(),
            (Kind::Telegram, None)
        );
        for env in [
            None,
            Some("tui"),
            Some("desktop"),
            Some("telegram"),
            Some("x"),
        ] {
            for telegram in [None, Some(false), Some(true)] {
                for native in [MAC, LINUX] {
                    for tty in [PIPE, TTY] {
                        let Ok(chosen) = plan_transports(env, telegram, native, tty) else {
                            continue;
                        };
                        if let Ok((primary, fallback)) = confirmation_plan(chosen) {
                            assert_ne!(primary, Kind::Tui);
                            assert_ne!(fallback, Some(Kind::Tui));
                        }
                    }
                }
            }
        }
    }

    /// Audit 2026-12, X2. Whoever starts the process chooses its
    /// environment (T11), and a terminal prompt answers to whoever holds the
    /// terminal: an agent runs `script -q /dev/null mcp-warden unlock` (or
    /// `preset confirm`, or a first `run`) and types `y`. So the environment
    /// alone must not turn a confirmation into a prompt the agent can answer
    /// — on macOS that replaced the native dialog outright.
    #[test]
    fn audit_2026_12_x2_the_environment_cannot_pick_a_prompt_the_agent_can_answer() {
        for (native_dialog, stderr_is_tty) in [(MAC, PIPE), (MAC, TTY)] {
            assert_ne!(
                plan(Some("tui"), None, native_dialog, stderr_is_tty).0,
                Kind::Tui,
                "native dialog {native_dialog}, stderr tty {stderr_is_tty}"
            );
        }
    }

    #[test]
    fn unknown_env_value_means_desktop_without_telegram() {
        assert_eq!(plan(Some("pigeon"), None, MAC, PIPE), (Kind::Desktop, None));
    }

    // ---- Audit 2026-12, X2 (b): only confirmed Telegram settings ---------

    /// A config with `[approval.telegram]`, and a config dir of its own.
    fn telegram_config(chat_id: i64) -> (Config, tempfile::TempDir, Scope) {
        let cfg: Config = toml::from_str(&format!(
            "[approval.telegram]\nbot_token_secret = \"tg_bot_token\"\nchat_id = {chat_id}\n\
             desktop_fallback = true\n"
        ))
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let scope = Scope::of(dir.path(), None).unwrap();
        (cfg, dir, scope)
    }

    fn confirm_telegram_settings(kc: &dyn KeychainStore, cfg: &Config, scope: &Scope) {
        let tg = cfg.approval.as_ref().unwrap().telegram.as_ref().unwrap();
        mcp_warden_core::stamp::record(
            kc,
            mcp_warden_core::stamp::TELEGRAM_STAMP,
            &mcp_warden_core::stamp::telegram_fingerprint(tg),
            scope,
        )
        .unwrap();
    }

    /// The X2 (b) attack: the agent writes an `[approval.telegram]` naming
    /// its own bot and chat. Nobody confirmed it, so neither tool calls
    /// (`build_approval`) nor the CLI's confirmations
    /// (`build_confirmation_approval`) go to Telegram, and the `/lock`
    /// listener does not start: the desktop prompt asks, and stderr says
    /// how to confirm. `MCP_WARDEN_APPROVAL_TRANSPORT=telegram` does not
    /// bring it back. Confirmed as it is, it is used; edited afterwards
    /// (another chat), it is not.
    #[test]
    fn audit_2026_12_x2b_only_confirmed_telegram_settings_are_used() {
        let kc = mcp_warden_core::keychain::memory::InMemoryKeychain::new();
        let (cfg, _dir, scope) = telegram_config(666);
        for asking in [Asking::Call, Asking::Confirmation] {
            for env in [None, Some("telegram")] {
                for (native, tty) in [(MAC, PIPE), (MAC, TTY), (LINUX, PIPE), (LINUX, TTY)] {
                    let mut warnings = Vec::new();
                    let chosen = choose(
                        &cfg,
                        &kc,
                        Some(&scope),
                        env,
                        native,
                        tty,
                        asking,
                        &mut warnings,
                    )
                    .unwrap();
                    assert!(chosen.telegram.is_none(), "{asking:?} {env:?}");
                    assert_eq!(chosen.primary, Kind::Desktop, "{asking:?} {env:?}");
                    assert_ne!(chosen.fallback, Some(Kind::Telegram));
                    assert_eq!(warnings.len(), 1, "{warnings:?}");
                    assert!(
                        warnings[0].contains("mcp-warden approval telegram-confirm"),
                        "{warnings:?}"
                    );
                }
            }
        }
        // A config dir that cannot be resolved confirms nothing either.
        let chosen = choose(&cfg, &kc, None, None, MAC, PIPE, Asking::Call, &mut vec![]).unwrap();
        assert_eq!((chosen.primary, chosen.fallback), (Kind::Desktop, None));

        confirm_telegram_settings(&kc, &cfg, &scope);
        for asking in [Asking::Call, Asking::Confirmation] {
            let mut warnings = Vec::new();
            let chosen = choose(
                &cfg,
                &kc,
                Some(&scope),
                None,
                MAC,
                PIPE,
                asking,
                &mut warnings,
            )
            .unwrap();
            assert_eq!(chosen.primary, Kind::Telegram, "{asking:?}");
            assert_eq!(chosen.telegram.map(|t| t.chat_id), Some(666));
            assert!(warnings.is_empty(), "{warnings:?}");
        }

        let (edited, _, _) = telegram_config(777);
        let mut warnings = Vec::new();
        let chosen = choose(
            &edited,
            &kc,
            Some(&scope),
            None,
            MAC,
            PIPE,
            Asking::Call,
            &mut warnings,
        )
        .unwrap();
        assert_eq!(chosen.primary, Kind::Desktop);
        assert!(chosen.telegram.is_none());
        assert!(
            warnings[0].contains("changed since it was confirmed"),
            "{warnings:?}"
        );
    }

    /// `approval telegram-confirm` asks through the desktop prompt only:
    /// never Telegram — the bot being confirmed must not confirm itself,
    /// even settings confirmed before — and never the TUI, whatever the
    /// environment says.
    #[test]
    fn audit_2026_12_x2b_the_telegram_confirmation_asks_the_desktop_only() {
        let kc = mcp_warden_core::keychain::memory::InMemoryKeychain::new();
        let (cfg, _dir, scope) = telegram_config(666);
        for confirmed in [false, true] {
            if confirmed {
                confirm_telegram_settings(&kc, &cfg, &scope);
            }
            for env in [None, Some("telegram"), Some("tui"), Some("desktop")] {
                for (native, tty) in [(MAC, PIPE), (MAC, TTY), (LINUX, PIPE), (LINUX, TTY)] {
                    let mut warnings = Vec::new();
                    let chosen = choose(
                        &cfg,
                        &kc,
                        Some(&scope),
                        env,
                        native,
                        tty,
                        Asking::TelegramSettings,
                        &mut warnings,
                    )
                    .unwrap();
                    assert_eq!(
                        (chosen.primary, chosen.fallback),
                        (Kind::Desktop, None),
                        "{env:?} native {native} tty {tty}"
                    );
                    assert!(chosen.telegram.is_none());
                    assert!(warnings.is_empty(), "{warnings:?}");
                }
            }
        }
    }
}
