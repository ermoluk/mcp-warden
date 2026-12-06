use crate::approval::telegram::{TelegramApproval, TelegramBot};
use crate::cli::confirm::TelegramConfirmed;
use clap::Args;
use mcp_warden_core::approval::{ApprovalDecision, ApprovalRequest, ApprovalTransport};
use mcp_warden_core::config::{
    ApprovalPolicy, Config, MAX_APPROVAL_WINDOW_SECONDS, TelegramConfig,
};
use mcp_warden_core::error::{Result, WardenError};
use mcp_warden_core::keychain::KeychainStore;
use mcp_warden_core::stamp::{self, Confirmation};
use std::fs;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Args)]
pub struct ApprovalArgs {
    /// Preset name — or `telegram-test` (check the Telegram setup) or
    /// `telegram-confirm` (confirm `[approval.telegram]` through the desktop
    /// prompt; until then Telegram is not used).
    pub preset: String,
    /// New approval policy. Omit it in `approval telegram-test` and
    /// `approval telegram-confirm`.
    #[arg(value_parser = ["auto", "prompt", "deny"])]
    pub policy: Option<String>,
    /// Required when setting `auto` (spec §9.4).
    #[arg(long)]
    pub confirm_auto: bool,
    /// Time-boxed approval window for `policy=prompt`.
    ///
    /// When set to a positive value, the approval prompt offers an
    /// "Approve for N seconds" choice that suppresses re-prompting for
    /// subsequent calls to the same preset+action within the window.
    /// At most 86400 (24 hours). `--window 0` removes any
    /// previously-configured window. Has no effect when policy is `auto` or
    /// `deny`.
    #[arg(long)]
    pub window: Option<u64>,
    /// Set the policy of this named command (SSH presets) instead of the
    /// preset's. A command's `auto` still counts only once a human confirms
    /// the preset; a preset set to `deny` refuses every command.
    #[arg(long, value_name = "NAME", conflicts_with = "window")]
    pub command: Option<String>,
    /// Only with `approval telegram-confirm`, on Linux without a desktop
    /// session: if the desktop notification cannot be shown, confirm the
    /// Telegram settings without a prompt (trust on first use).
    #[cfg_attr(any(target_os = "macos", windows), arg(hide = true))]
    #[arg(long)]
    pub without_desktop: bool,
}

impl ApprovalArgs {
    /// `mcp-warden approval telegram-test` (no policy).
    pub fn is_telegram_test(&self) -> bool {
        self.preset == "telegram-test" && self.policy.is_none()
    }

    /// `mcp-warden approval telegram-confirm` (no policy).
    pub fn is_telegram_confirm(&self) -> bool {
        self.preset == "telegram-confirm" && self.policy.is_none()
    }

    /// Refuse a flag given to a form of the command it does not belong to.
    pub fn check_flags(&self) -> Result<()> {
        if self.without_desktop && !self.is_telegram_confirm() {
            return Err(WardenError::Validation(
                "--without-desktop belongs to `mcp-warden approval telegram-confirm` only".into(),
            ));
        }
        Ok(())
    }
}

pub fn run(args: ApprovalArgs, config_path: &Path) -> Result<()> {
    args.check_flags()?;
    let policy = args.policy.clone().ok_or_else(|| {
        WardenError::Validation(
            "missing policy: auto, prompt or deny (or `approval telegram-test` to check Telegram)"
                .into(),
        )
    })?;
    if policy == "auto" && !args.confirm_auto {
        return Err(WardenError::Validation(
            "setting policy=auto requires --confirm-auto (spec §9.4)".into(),
        ));
    }
    if let Some(w) = args.window
        && w > MAX_APPROVAL_WINDOW_SECONDS
    {
        return Err(WardenError::Validation(format!(
            "--window {w} is longer than the maximum of {MAX_APPROVAL_WINDOW_SECONDS} seconds \
             (24 hours)"
        )));
    }
    let raw = fs::read_to_string(config_path).map_err(WardenError::Io)?;
    let mut cfg: Config = toml::from_str(&raw).map_err(|e| WardenError::Config(e.to_string()))?;
    let p = cfg
        .preset
        .iter_mut()
        .find(|p| p.name == args.preset)
        .ok_or_else(|| WardenError::PresetNotFound(args.preset.clone()))?;
    let new = match policy.as_str() {
        "auto" => ApprovalPolicy::Auto,
        "deny" => ApprovalPolicy::Deny,
        _ => ApprovalPolicy::Prompt,
    };
    if let Some(name) = &args.command {
        mcp_warden_core::commands::find(p, name)?;
        let c = p
            .commands
            .iter_mut()
            .find(|c| &c.name == name)
            .expect("found above");
        c.approval = Some(new);
        let toml_str =
            toml::to_string_pretty(&cfg).map_err(|e| WardenError::Config(e.to_string()))?;
        fs::write(config_path, toml_str).map_err(WardenError::Io)?;
        eprintln!(
            "Set approval policy for command '{name}' of '{}' to {policy}.",
            args.preset
        );
        return Ok(());
    }
    p.approval = new;
    // Window only makes sense for prompt; clear it otherwise so an
    // operator switching auto→prompt→auto doesn't carry a stale value.
    if p.approval != ApprovalPolicy::Prompt {
        p.approval_window_seconds = None;
    } else if let Some(w) = args.window {
        p.approval_window_seconds = if w == 0 { None } else { Some(w) };
    }
    let window_summary = match p.approval_window_seconds {
        Some(n) => format!(" (window: {n}s)"),
        None => String::new(),
    };
    let toml_str = toml::to_string_pretty(&cfg).map_err(|e| WardenError::Config(e.to_string()))?;
    fs::write(config_path, toml_str).map_err(WardenError::Io)?;
    eprintln!(
        "Set approval policy for '{}' to {}{}.",
        args.preset, policy, window_summary
    );
    Ok(())
}

/// `mcp-warden approval telegram-test`: check `[approval.telegram]` end to
/// end — the token works, the chat gets a prompt, a press comes back.
pub async fn telegram_test(
    config_dir: &Path,
    account_dir: Option<&Path>,
    kc: Arc<dyn KeychainStore>,
) -> Result<()> {
    let cfg = load(config_dir)?;
    let tg = telegram_section(&cfg)?;
    let bot = crate::cli::mcp::telegram_bot(tg, kc.as_ref(), config_dir, account_dir)?;
    let transport = TelegramApproval::new(bot.clone()).with_timeout(tg.timeout_seconds);
    let pressed = check_telegram(&bot, &transport, tg.chat_id).await?;
    eprintln!(
        "✓ Telegram approvals work: you pressed {pressed}.\n\
         Send /lock in that chat to lock mcp-warden while an MCP server runs."
    );
    let confirmed = crate::cli::confirm::scope_of(&config_dir.join("config.toml"), account_dir)
        .ok()
        .and_then(|scope| stamp::telegram_state(kc.as_ref(), tg, &scope).ok())
        == Some(Confirmation::Confirmed);
    if !confirmed {
        eprintln!(
            "These settings are not confirmed for this config dir yet, so nothing uses them: \
             prompts go to the desktop prompt and /lock does nothing until you run \
             `mcp-warden approval telegram-confirm`."
        );
    }
    Ok(())
}

/// `mcp-warden approval telegram-confirm [--without-desktop]`: confirm
/// `[approval.telegram]` as it is now, in this config dir, through the
/// desktop prompt only. Until it is confirmed nothing uses it, and any edit
/// to it needs a new confirmation: whoever can edit the config — the agent
/// included — could otherwise send every prompt to a bot and chat of its
/// choosing (audit 2026-12, X2 (b)).
pub async fn telegram_confirm(
    config_dir: &Path,
    account_dir: Option<&Path>,
    kc: Arc<dyn KeychainStore>,
    without_desktop: bool,
) -> Result<()> {
    let has_native_dialog = cfg!(any(target_os = "macos", windows));
    let on_trust = on_trust_without_desktop(without_desktop, has_native_dialog)?;
    let cfg = load(config_dir)?;
    let tg = telegram_section(&cfg)?;
    tg.validate(kc.as_ref())?;
    let scope = crate::cli::confirm::scope_of(&config_dir.join("config.toml"), account_dir)?;
    if stamp::telegram_state(kc.as_ref(), tg, &scope)? == Confirmation::Confirmed {
        eprintln!(
            "[approval.telegram] is already confirmed for {} as it is.",
            scope.dir().display()
        );
        return Ok(());
    }
    let exec = crate::cli::confirm::telegram_executor(config_dir, account_dir, &cfg, kc)?;
    match crate::cli::confirm::confirm_telegram(&exec, tg, &scope, on_trust).await {
        Ok(TelegramConfirmed::Approved) => eprintln!(
            "Confirmed: approvals for {} go to Telegram chat {}. Restart the MCP server for it \
             to take effect.",
            scope.dir().display(),
            tg.chat_id
        ),
        Ok(TelegramConfirmed::OnTrust) => eprintln!(
            "warning: the desktop prompt could not be shown, so [approval.telegram] was \
             confirmed WITHOUT asking anyone (--without-desktop): trust on first use. That is \
             only as strong as the Linux notification, which whoever starts mcp-warden can \
             already redirect through its environment (threat model R1, H3). Check that chat \
             {} is your own chat and that keychain entry '{}' holds your own bot's token: from \
             now on every approval goes there. Restart the MCP server for it to take effect.",
            tg.chat_id, tg.bot_token_secret
        ),
        Err(e) => {
            eprintln!("Not confirmed: {e}");
            if !has_native_dialog && !on_trust && crate::executor::prompt_not_shown(&e) {
                eprintln!(
                    "No desktop session? Re-run with --without-desktop to confirm these settings \
                     without a prompt (see docs/approval-transports.md)."
                );
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Whether `telegram-confirm` may stamp without a prompt when the desktop
/// prompt cannot be shown (`--without-desktop`). Only where there is no
/// native dialog: the Linux notification needs a desktop session, so a
/// headless box could never confirm Telegram and would lose every prompt.
/// macOS and Windows always have their dialog, so the flag is refused there.
fn on_trust_without_desktop(asked: bool, has_native_dialog: bool) -> Result<bool> {
    if asked && has_native_dialog {
        return Err(WardenError::Validation(
            "--without-desktop is there only on Linux, for a box without a desktop session; \
             here the native dialog confirms the Telegram settings"
                .into(),
        ));
    }
    Ok(asked)
}

fn load(config_dir: &Path) -> Result<Config> {
    let raw = fs::read_to_string(config_dir.join("config.toml")).unwrap_or_default();
    toml::from_str(&raw).map_err(|e| WardenError::Config(e.to_string()))
}

fn telegram_section(cfg: &Config) -> Result<&TelegramConfig> {
    cfg.approval
        .as_ref()
        .and_then(|a| a.telegram.as_ref())
        .ok_or_else(|| {
            WardenError::Validation(
                "no [approval.telegram] in the config — see docs/approval-transports.md".into(),
            )
        })
}

/// The token works (`getMe`), and a test prompt in `chat_id` gets a press
/// back within the prompt timeout. Returns which button was pressed.
async fn check_telegram(
    bot: &TelegramBot,
    transport: &TelegramApproval,
    chat_id: i64,
) -> Result<&'static str> {
    let name = bot
        .username()
        .await
        .map_err(|e| WardenError::Validation(format!("the bot token doesn't work (getMe: {e})")))?;
    eprintln!(
        "Bot @{name} answers. Sent a test prompt to chat {chat_id} — press a button in Telegram \
         (nothing runs)…"
    );
    let req = ApprovalRequest::new(
        "mcp-warden".into(),
        "telegram-test".into(),
        "Test prompt from `mcp-warden approval telegram-test`. Press any button — nothing runs."
            .into(),
    );
    match transport.request(req).await? {
        ApprovalDecision::Approved | ApprovalDecision::ApprovedForWindow => Ok("Approve"),
        ApprovalDecision::Denied => Ok("Deny"),
        ApprovalDecision::Timeout => Err(WardenError::Validation(format!(
            "no button was pressed within {} s. Check that chat_id {chat_id} is your chat with \
             @{name} and that you sent the bot a message first",
            transport.timeout().as_secs()
        ))),
    }
}

#[cfg(test)]
mod telegram_confirm_tests {
    use super::*;

    /// macOS or Windows: a native dialog exists.
    const MAC: bool = true;
    const LINUX: bool = false;

    /// Audit 2026-12, X2 (b). `--without-desktop` stamps the Telegram
    /// settings on trust when the desktop prompt cannot be shown. Only
    /// where there is no native dialog (Linux), whose notification needs a
    /// desktop session a headless box does not have; macOS and Windows
    /// always have their dialog, so the flag is refused there.
    #[test]
    fn audit_2026_12_x2b_without_desktop_is_for_linux_only() {
        let err = on_trust_without_desktop(true, MAC).unwrap_err().to_string();
        assert!(err.contains("only on Linux"), "{err}");
        assert!(on_trust_without_desktop(true, LINUX).unwrap());
        for native in [MAC, LINUX] {
            assert!(!on_trust_without_desktop(false, native).unwrap());
        }
    }

    fn args(line: &[&str]) -> ApprovalArgs {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: ApprovalArgs,
        }
        <Cli as clap::Parser>::try_parse_from(
            std::iter::once("approval").chain(line.iter().copied()),
        )
        .unwrap()
        .args
    }

    #[test]
    fn telegram_confirm_is_parsed_like_telegram_test() {
        assert!(args(&["telegram-confirm"]).is_telegram_confirm());
        assert!(args(&["telegram-confirm", "--without-desktop"]).is_telegram_confirm());
        assert!(!args(&["telegram-confirm"]).is_telegram_test());
        // A preset that happens to be called so still gets its policy set.
        assert!(!args(&["telegram-confirm", "prompt"]).is_telegram_confirm());
        // The flag belongs to `telegram-confirm` alone.
        for line in [
            &["gh", "prompt", "--without-desktop"][..],
            &["telegram-test", "--without-desktop"][..],
        ] {
            let err = args(line).check_flags().unwrap_err().to_string();
            assert!(err.contains("telegram-confirm"), "{err}");
        }
        args(&["telegram-confirm", "--without-desktop"])
            .check_flags()
            .unwrap();
    }
}

#[cfg(test)]
mod telegram_test_tests {
    use super::*;
    use mcp_warden_core::secret::Secret;
    use serde_json::json;
    use std::sync::Arc;
    use std::time::Duration;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn telegram(get_me: serde_json::Value) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex("/getMe$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(get_me))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path_regex("/sendMessage$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"ok": true, "result": {"message_id": 7}})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path_regex(
                "/(getUpdates|editMessageText|answerCallbackQuery)$",
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"ok": true, "result": []})),
            )
            .mount(&server)
            .await;
        server
    }

    fn test_bot(server: &MockServer, dir: &Path) -> Arc<TelegramBot> {
        Arc::new(
            TelegramBot::new(Secret::new("TESTTOKEN".into()), 42, dir, None)
                .with_api_base(&server.uri(), 0),
        )
    }

    #[tokio::test]
    async fn reports_the_pressed_button() {
        let dir = tempfile::tempdir().unwrap();
        let server = telegram(json!({"ok": true, "result": {"username": "warden_bot"}})).await;
        let bot = test_bot(&server, dir.path());
        let transport = TelegramApproval::new(bot.clone()).with_timeout(Some(5));
        let presser = {
            let bot = bot.clone();
            tokio::spawn(async move {
                let token = loop {
                    if let Some(t) = bot.pending_token(ApprovalDecision::Denied) {
                        break t;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                };
                let update = json!({ "update_id": 1, "callback_query": { "id": "cb", "data": token,
                    "message": { "message_id": 7, "chat": { "id": 42 } } } });
                bot.dispatch(serde_json::from_value(update).unwrap()).await;
            })
        };
        assert_eq!(check_telegram(&bot, &transport, 42).await.unwrap(), "Deny");
        presser.await.unwrap();
    }

    #[tokio::test]
    async fn a_bad_token_and_no_press_are_explained() {
        let dir = tempfile::tempdir().unwrap();
        let server = telegram(json!({"ok": false, "description": "Unauthorized"})).await;
        let bot = test_bot(&server, dir.path());
        let transport = TelegramApproval::new(bot.clone()).with_timeout(Some(1));
        let err = check_telegram(&bot, &transport, 42)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("token doesn't work") && err.contains("Unauthorized"),
            "{err}"
        );
        assert!(!err.contains("TESTTOKEN"));

        let server = telegram(json!({"ok": true, "result": {"username": "warden_bot"}})).await;
        let bot = test_bot(&server, dir.path());
        let transport = TelegramApproval::new(bot.clone()).with_timeout(Some(1));
        let err = check_telegram(&bot, &transport, 42)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no button was pressed within 1 s"), "{err}");
    }
}
