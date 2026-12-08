use crate::cli::preset::unrestricted_paths_warning;
use crate::executor::ActionExecutor;
use crate::executor::credential_echo::CredentialForms;
use clap::Args;
use mcp_warden_core::audit::sqlite_sink::LocalSqlite;
use mcp_warden_core::config::{ApprovalPolicy, Config, Preset, PresetType};
use mcp_warden_core::error::Result;
use mcp_warden_core::keychain::KeychainStore;
use serde::Serialize;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Run safe read-only probes against each preset (currently HTTP only).
    #[arg(long)]
    pub deep: bool,
    /// Include presets that ask for approval: `approval = "prompt"`, and
    /// `auto` presets not confirmed in their current form. Each such probe
    /// asks first. Off by default to keep `--deep` non-interactive.
    #[arg(long)]
    pub include_prompt: bool,
    /// Probe timeout in seconds (HTTP only). Default 10.
    #[arg(long, default_value_t = 10)]
    pub timeout_seconds: u64,
    /// Output format: text (default) or json.
    #[arg(long, value_parser = ["text", "json"], default_value = "text")]
    pub format: String,
}

pub async fn run(
    args: DoctorArgs,
    config_dir: &Path,
    account_dir: Option<&Path>,
    store: Arc<dyn KeychainStore>,
) -> Result<()> {
    let kc = store.as_ref();
    let cfg_path = config_dir.join("config.toml");
    let db_path = config_dir.join("audit.db");

    println!("mcp-warden v{}", env!("CARGO_PKG_VERSION"));
    println!("config dir: {}", config_dir.display());
    println!(
        "config:     {} ({})",
        cfg_path.display(),
        if cfg_path.exists() {
            "OK"
        } else {
            "MISSING — run `mcp-warden init`"
        }
    );
    println!(
        "audit db:   {} ({})",
        db_path.display(),
        if db_path.exists() {
            "OK"
        } else {
            "absent (created on first MCP call)"
        }
    );
    if db_path.exists() {
        println!("audit chain: {}", audit_chain_status(&db_path, kc));
    }
    let names: Vec<String> = kc
        .list_names()
        .unwrap_or_default()
        .into_iter()
        .filter(|n| !mcp_warden_core::stamp::is_reserved_name(n))
        .collect();
    println!("secrets:    {} stored", names.len());
    let lock_paths = crate::executor::lock::paths(config_dir, account_dir);
    // Confirmations hold in the config dir they were made in (X8).
    let scope = mcp_warden_core::stamp::Scope::of(config_dir, account_dir).ok();
    match crate::executor::lock::read_any(&lock_paths) {
        Some(info) => println!(
            "lock:       LOCKED — {} (`mcp-warden unlock`)",
            info.describe()
        ),
        None => println!("lock:       not locked"),
    }

    let cfg = if let Ok(raw) = std::fs::read_to_string(&cfg_path) {
        match toml::from_str::<Config>(&raw) {
            Ok(cfg) => {
                let valid = match cfg.validate(kc) {
                    Ok(()) => {
                        println!("validation: OK ({} preset(s))", cfg.preset.len());
                        true
                    }
                    Err(e) => {
                        println!("validation: FAIL — {e}");
                        false
                    }
                };
                // Scope warnings are about the config itself, so they are
                // shown even when the keychain check fails.
                for w in cfg.preset.iter().filter_map(unrestricted_paths_warning) {
                    println!("warning:    {w}");
                }
                for w in access_warnings(&cfg, kc, chrono::Utc::now(), scope.as_ref()) {
                    println!("warning:    {w}");
                }
                for w in cfg.preset.iter().flat_map(pattern_warnings) {
                    println!("warning:    {w}");
                }
                for w in cfg.preset.iter().flat_map(command_warnings) {
                    println!("warning:    {w}");
                }
                for w in cfg.preset.iter().flat_map(query_warnings) {
                    println!("warning:    {w}");
                }
                valid.then_some(cfg)
            }
            Err(e) => {
                println!("config parse: FAIL — {e}");
                None
            }
        }
    } else {
        None
    };

    #[cfg(target_os = "macos")]
    println!(
        "note (macos): `prompt` presets ask in a native dialog titled \"mcp-warden — approval requested\"."
    );

    if args.deep {
        if let Some(cfg) = cfg {
            println!();
            println!("--- deep probes ---");
            // Probes use real credentials: each goes through the approval
            // policy and the audit log like a `proxy_http` call, so a
            // `prompt` preset — or an `auto` one nobody confirmed — asks a
            // human first (with --include-prompt).
            let transports = crate::cli::mcp::build_approval(&cfg, kc, config_dir, account_dir)?;
            std::fs::create_dir_all(config_dir).map_err(mcp_warden_core::error::WardenError::Io)?;
            let audit = Arc::new(LocalSqlite::open(&db_path)?);
            let exec = ActionExecutor::new(
                store.clone(),
                transports.primary,
                transports.fallback,
                audit,
            )
            .with_lock(lock_paths)
            .with_state_dir(config_dir.to_path_buf())
            .with_account_dir(account_dir.map(Path::to_path_buf));
            let results = run_probes(&cfg, kc, &args, &exec, scope.as_ref()).await;
            match args.format.as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&results).unwrap());
                }
                _ => print_probe_table(&results),
            }
        } else {
            println!("(skipping --deep probes: config invalid)");
        }
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct ProbeResult {
    pub preset: String,
    pub kind: &'static str,
    pub status: ProbeStatus,
    pub detail: String,
    /// Config scope warnings for this preset (e.g. no `allowed_paths`).
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Ok,
    AuthOkEndpointMissing,
    AuthFailed,
    NetworkError,
    TlsError,
    Skipped,
}

impl ProbeStatus {
    fn label(&self) -> &'static str {
        match self {
            ProbeStatus::Ok => "ok",
            ProbeStatus::AuthOkEndpointMissing => "auth_ok_404",
            ProbeStatus::AuthFailed => "auth_failed",
            ProbeStatus::NetworkError => "network_error",
            ProbeStatus::TlsError => "tls_error",
            ProbeStatus::Skipped => "skipped",
        }
    }
}

async fn run_probes(
    cfg: &Config,
    kc: &dyn KeychainStore,
    args: &DoctorArgs,
    exec: &ActionExecutor,
    scope: Option<&mcp_warden_core::stamp::Scope>,
) -> Vec<ProbeResult> {
    let mut out = Vec::with_capacity(cfg.preset.len());
    // Never follow redirects with credentials attached, and never send a
    // plain-http (loopback) probe through a proxy — see executor/http.rs.
    let build = |plain: bool| {
        crate::executor::http::direct_if_plain(reqwest::Client::builder(), plain)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(args.timeout_seconds))
            .build()
            .ok()
    };
    let (client, direct) = (build(false), build(true));

    // Probe exactly what the MCP server would serve: an `auto` preset that
    // no human confirmed in its current form in this config dir runs as
    // `prompt`. The config may be one the agent wrote
    // (`MCP_WARDEN_CONFIG_DIR`), naming any keychain entry and pointing it
    // at any host.
    let mut presets = cfg.preset.clone();
    mcp_warden_core::stamp::demote_unconfirmed_auto(&mut presets, kc, scope);

    for (p, configured) in presets.iter().zip(&cfg.preset) {
        let kind = match p.preset_type {
            PresetType::Http => "http",
            PresetType::Ssh => "ssh",
            PresetType::Postgres => "postgres",
            PresetType::Mysql => "mysql",
            PresetType::Redis => "redis",
        };
        let warnings: Vec<String> = unrestricted_paths_warning(p).into_iter().collect();

        // Skip prompt-policy presets unless explicitly included.
        if matches!(p.approval, ApprovalPolicy::Prompt) && !args.include_prompt {
            let detail = if configured.approval == ApprovalPolicy::Auto {
                format!(
                    "approval=auto, not confirmed, so it asks (`mcp-warden preset confirm {}`) — \
                     re-run with --include-prompt for interactive probe",
                    p.name
                )
            } else {
                "approval=prompt — re-run with --include-prompt for interactive probe".into()
            };
            out.push(ProbeResult {
                preset: p.name.clone(),
                kind,
                status: ProbeStatus::Skipped,
                detail,
                warnings,
            });
            continue;
        }
        if matches!(p.approval, ApprovalPolicy::Deny) {
            out.push(ProbeResult {
                preset: p.name.clone(),
                kind,
                status: ProbeStatus::Skipped,
                detail: "approval=deny".into(),
                warnings,
            });
            continue;
        }

        match p.preset_type {
            PresetType::Http => {
                // Names the destination like a `proxy_http` prompt does.
                let summary = format!(
                    "doctor --deep probe: {}",
                    crate::executor::summary::http(
                        "GET",
                        p.base_url.as_deref(),
                        &pick_probe_path(&p.allowed_paths)
                    )
                );
                // The lock first: nobody is asked while mcp-warden is locked.
                let event = match exec.check_lock(&p.name, "doctor_probe", &summary).await {
                    Ok(()) => exec.authorise(p, "doctor_probe", &summary, false).await,
                    Err(e) => Err(e),
                };
                let call = match event {
                    Ok(call) => call,
                    Err(e) => {
                        out.push(ProbeResult {
                            preset: p.name.clone(),
                            kind,
                            status: ProbeStatus::Skipped,
                            detail: format!("not probed: {e}"),
                            warnings,
                        });
                        continue;
                    }
                };
                let plain = p
                    .base_url
                    .as_deref()
                    .is_some_and(|u| u.starts_with("http://"));
                let probe_client = if plain { &direct } else { &client };
                let (status, detail) =
                    probe_http(p, kc, exec.oauth2_locks(), probe_client.as_ref()).await;
                match status {
                    ProbeStatus::Ok => {
                        let _ = call.ok(200);
                    }
                    _ => call.fail(&mcp_warden_core::error::WardenError::Executor(
                        detail.clone(),
                    )),
                }
                out.push(ProbeResult {
                    preset: p.name.clone(),
                    kind,
                    status,
                    detail,
                    warnings,
                });
            }
            PresetType::Ssh | PresetType::Postgres | PresetType::Mysql | PresetType::Redis => {
                out.push(ProbeResult {
                    preset: p.name.clone(),
                    kind,
                    status: ProbeStatus::Skipped,
                    detail: format!("{kind} probe not implemented in --deep MVP — HTTP only"),
                    warnings,
                });
            }
        }
    }
    out
}

/// One line on the audit log's hash chain and its keychain anchor; the
/// details are `mcp-warden audit verify`'s.
pub(crate) fn audit_chain_status(db: &Path, kc: &dyn KeychainStore) -> String {
    use mcp_warden_core::audit::AuditSink;
    use mcp_warden_core::audit::anchor::{self, AnchorCheck};
    let sink = match mcp_warden_core::audit::sqlite_sink::LocalSqlite::open(db) {
        Ok(s) => s,
        Err(e) => return format!("cannot open the audit log: {e}"),
    };
    let report = match sink.verify_chain() {
        Ok(r) => r,
        Err(e) => return format!("cannot check: {e}"),
    };
    if let Some(first) = report.problems.first() {
        return format!(
            "BROKEN — {} (`mcp-warden audit verify` lists everything)",
            crate::cli::audit::for_terminal(first, 160)
        );
    }
    let anchor = match anchor::check(kc, &sink, db) {
        Ok(AnchorCheck::NotAnchored) => "not anchored yet".to_string(),
        Ok(AnchorCheck::Anchored { seq, .. }) => format!("anchored through record {seq}"),
        Ok(AnchorCheck::Removed { seq }) => {
            format!("BROKEN — records up to the anchored {seq} are gone")
        }
        Ok(AnchorCheck::Rewritten { seq }) => {
            format!("BROKEN — rewritten before the anchored record {seq}")
        }
        Err(e) => format!("anchor unreadable: {e}"),
    };
    format!("intact, {} records; {anchor}", report.records)
}

async fn probe_http(
    p: &Preset,
    kc: &dyn KeychainStore,
    locks: crate::executor::oauth2::LockDirs<'_>,
    client: Option<&reqwest::Client>,
) -> (ProbeStatus, String) {
    let Some(client) = client else {
        return (
            ProbeStatus::NetworkError,
            "could not build reqwest client".into(),
        );
    };
    let Some(base_url) = &p.base_url else {
        return (ProbeStatus::Skipped, "no base_url on preset".into());
    };
    if !p
        .allowed_methods
        .iter()
        .any(|m| m.eq_ignore_ascii_case("GET"))
    {
        return (
            ProbeStatus::Skipped,
            "GET not in allowed_methods — cannot run safe read-only probe".into(),
        );
    }

    let probe_path = pick_probe_path(&p.allowed_paths);
    let url = format!("{}{}", base_url.trim_end_matches('/'), probe_path);

    // The credential, if the preset has one; put on the request and turned
    // into scrub forms the way proxy_http does.
    let mut req = client.get(&url);
    let forms = match &p.auth {
        Some(_) => match crate::executor::auth::load(kc, p) {
            Ok(mut credential) => {
                // OAuth2 mints a token, as a real call would.
                if let Err(e) = credential.prepare(kc, locks, p).await {
                    let e = credential.forms().scrub_error(e);
                    return (
                        ProbeStatus::AuthFailed,
                        redact(&truncate(&e.to_string(), 200)),
                    );
                }
                req = credential.apply(req);
                credential.forms()
            }
            Err(mcp_warden_core::error::WardenError::MissingSecret { secret, .. }) => {
                return (
                    ProbeStatus::Skipped,
                    format!("secret '{secret}' not found in keychain"),
                );
            }
            Err(e) => {
                return (ProbeStatus::Skipped, format!("keychain read failed: {e}"));
            }
        },
        None => CredentialForms::raw(&mcp_warden_core::secret::Secret::new(String::new())),
    };
    let scrubbed = |mut text: String| {
        forms.scrub_text(&mut text);
        text
    };

    let started = Instant::now();
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            let msg = scrubbed(crate::executor::http::error_text(e));
            let lower = msg.to_lowercase();
            let status = if lower.contains("tls") || lower.contains("certificate") {
                ProbeStatus::TlsError
            } else {
                ProbeStatus::NetworkError
            };
            return (status, redact(&truncate(&msg, 200)));
        }
    };
    let elapsed = started.elapsed().as_millis();
    let code = resp.status();
    // At most 64 KiB of it: the snippet is 80 characters.
    let body_snippet = match read_prefix(resp, 64 * 1024).await {
        Some(t) => redact(&truncate(&scrubbed(t), 80)),
        None => String::new(),
    };

    let status = if code.is_success() {
        ProbeStatus::Ok
    } else if code.as_u16() == 401 || code.as_u16() == 403 {
        ProbeStatus::AuthFailed
    } else {
        ProbeStatus::AuthOkEndpointMissing
    };

    let body_part = if body_snippet.is_empty() {
        String::new()
    } else {
        format!(": {body_snippet}")
    };
    (
        status,
        format!(
            "GET {probe_path} → {} ({elapsed} ms){body_part}",
            code.as_u16()
        ),
    )
}

/// The first `max` bytes of the body, as text.
async fn read_prefix(mut resp: reqwest::Response, max: usize) -> Option<String> {
    let mut buf = Vec::new();
    while buf.len() < max {
        match resp.chunk().await {
            Ok(Some(chunk)) => buf.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    buf.truncate(max);
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn pick_probe_path(allowed_paths: &[String]) -> String {
    if allowed_paths.is_empty() {
        return "/".into();
    }
    let regex_chars = [
        '{', '}', '(', ')', '[', ']', '^', '$', '+', '*', '?', '|', '\\',
    ];
    for p in allowed_paths {
        if !p.chars().any(|c| regex_chars.contains(&c)) {
            return p.clone();
        }
    }
    "/".into()
}

fn truncate(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

/// Conservative redaction for snippets shown in probe output. Replaces
/// anything that looks like a credential or known sensitive key with
/// `<redacted>`. We're paranoid here on purpose — `doctor --deep` runs
/// against the user's real services, the snippet ends up in their
/// terminal, and a missed redaction is much worse than an over-eager one.
fn redact(s: &str) -> String {
    let lower = s.to_lowercase();
    let needles = [
        "bearer ",
        "password",
        "token",
        "secret",
        "api_key",
        "apikey",
        "authorization",
    ];
    if needles.iter().any(|n| lower.contains(n)) {
        return "<redacted>".into();
    }
    s.to_string()
}

fn print_probe_table(results: &[ProbeResult]) {
    let name_w = results
        .iter()
        .map(|r| r.preset.len())
        .max()
        .unwrap_or(8)
        .max(8);
    let kind_w = 6;
    let status_w = 14;
    println!(
        "{:<name_w$}  {:<kind_w$}  {:<status_w$}  Detail",
        "Preset", "Kind", "Status"
    );
    for r in results {
        println!(
            "{:<name_w$}  {:<kind_w$}  {:<status_w$}  {}",
            r.preset,
            r.kind,
            r.status.label(),
            r.detail,
        );
    }
}

/// Named Redis queries whose command can run code on the server, rewrite
/// its configuration, wipe or move data, or read it back wholesale — the
/// agent picks the arguments, so such a query is close to raw access.
/// mcp-warden runs only the named queries; this only points them out.
pub(crate) fn query_warnings(p: &Preset) -> Vec<String> {
    const RISKY: &[&str] = &[
        "EVAL",
        "EVALSHA",
        "EVAL_RO",
        "EVALSHA_RO",
        "FCALL",
        "FCALL_RO",
        "FUNCTION",
        "SCRIPT",
        "CONFIG",
        "MODULE",
        "DEBUG",
        "ACL",
        "FLUSHALL",
        "FLUSHDB",
        "SHUTDOWN",
        "REPLICAOF",
        "SLAVEOF",
        "MIGRATE",
        "RESTORE",
        "KEYS",
        "SAVE",
        "BGSAVE",
        "BGREWRITEAOF",
        "CLIENT",
    ];
    if p.preset_type != PresetType::Redis {
        return Vec::new();
    }
    p.queries
        .iter()
        .filter_map(|q| {
            let command = q.template.split_whitespace().next()?.to_ascii_uppercase();
            RISKY.contains(&command.as_str()).then(|| {
                format!(
                    "preset '{}': named query '{}' runs `{command}`, which can run code, change \
                     the server's configuration or reach every key; the agent chooses its \
                     arguments",
                    p.name, q.name
                )
            })
        })
        .collect()
}

/// `allowed_commands` patterns that let the agent turn an argument into an
/// option of its own: wherever a pattern takes an argument after a space, a
/// class that can match `-` there (`[a-z0-9_-]+`, `\S+`, `.*`, `[^ ]+`)
/// admits `systemctl status -Hevil`, `git checkout -f`, `tar --to-command=…`.
/// Options the author wrote out (` -n `, ` --tail `) are not flagged. A
/// heuristic: it looks only at what directly follows a space, not inside
/// groups such as ` (a|[a-z-]+)`.
pub(crate) fn pattern_warnings(p: &Preset) -> Vec<String> {
    if p.preset_type == PresetType::Ssh && !p.command_filter.is_strict() {
        return vec![format!(
            "preset '{}': command_filter=passthrough allows any shell command; \
             shell-syntax filtering and allowed_commands are disabled",
            p.name
        )];
    }
    p.allowed_commands
        .iter()
        .filter_map(|pattern| {
            if argument_may_start_with_dash(pattern) {
                Some(format!(
                    "preset '{}': allowed_commands pattern '{pattern}' lets an argument start \
                     with '-', so the agent can pass options of its own (e.g. `-Hhost`, \
                     `--upload-pack=…`); start it with a character that cannot be one, \
                     e.g. `[a-z0-9][a-z0-9._-]*`",
                    p.name
                ))
            } else if has_catch_all(pattern) {
                Some(format!(
                    "preset '{}': allowed_commands pattern '{pattern}' ends in a catch-all \
                     (`.*`, `.+`, `\\S+`, `[^ ]+`), which also admits arguments you did not \
                     list, e.g. `git pull --upload-pack=…`; list the exact commands, or use \
                     named commands ([[preset.commands]]) with typed parameters",
                    p.name
                ))
            } else {
                None
            }
        })
        .collect()
}

/// Whether `pattern` repeats `.`, `\S` or `[^ ]` (`*` or `+`) anywhere:
/// any of them lets the agent append words of its own.
fn has_catch_all(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let repeated = |at: usize| matches!(bytes.get(at), Some(b'*' | b'+'));
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if bytes.get(i + 1) == Some(&b'S') && repeated(i + 2) => return true,
            b'\\' => i += 2,
            b'.' if repeated(i + 1) => return true,
            b'[' if pattern[i..].starts_with("[^ ]") && repeated(i + 4) => return true,
            _ => i += 1,
        }
    }
    false
}

/// Named commands whose template destroys data or rewrites permissions:
/// each deserves narrow parameters and a prompt.
pub(crate) fn command_warnings(p: &Preset) -> Vec<String> {
    p.commands
        .iter()
        .filter_map(|c| {
            let mut words = c.template.split(' ').peekable();
            if words.peek() == Some(&"sudo") {
                words.next();
                while words.peek().is_some_and(|w| w.starts_with('-')) {
                    words.next();
                }
            }
            let program = words.next()?;
            let recursive = words.any(|w| w == "-R" || w == "-r" || w == "--recursive");
            let what = match program {
                "rm" | "shred" => "deletes files",
                "dd" => "writes raw devices or files",
                p if p.starts_with("mkfs") => "formats a filesystem",
                "chmod" | "chown" if recursive => "rewrites permissions recursively",
                _ => return None,
            };
            Some(format!(
                "preset '{}': command '{}' runs `{program}`, which {what}; keep its parameters \
                 as narrow as possible and its approval at \"prompt\"",
                p.name, c.name
            ))
        })
        .collect()
}

/// Whether some atom right after a space in `pattern` — a class, `.`, `\S`
/// or `\W` — can match `-`.
fn argument_may_start_with_dash(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b' ' => {
                let rest = &pattern[i + 1..];
                let atom = if rest.starts_with('[') {
                    class_end(rest).map(|end| &rest[..end])
                } else if rest.starts_with("\\S") || rest.starts_with("\\W") {
                    Some(&rest[..2])
                } else if rest.starts_with('.') {
                    Some(".")
                } else {
                    None
                };
                if atom
                    .and_then(|a| regex::Regex::new(&format!("^(?:{a})$")).ok())
                    .is_some_and(|rx| rx.is_match("-"))
                {
                    return true;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    false
}

/// Length of the character class `[...]` at the start of `s`, if it closes.
fn class_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 1;
    if bytes.get(i) == Some(&b'^') {
        i += 1;
    }
    // A `]` right after `[` or `[^` is a literal.
    if bytes.get(i) == Some(&b']') {
        i += 1;
    }
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b']' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// Presets whose `preset grant` window has ended, wrapped servers whose
/// keys are missing from the keychain, and OAuth2 refresh tokens a rotation
/// would not replace.
fn access_warnings(
    cfg: &Config,
    kc: &dyn KeychainStore,
    now: chrono::DateTime<chrono::Utc>,
    scope: Option<&mcp_warden_core::stamp::Scope>,
) -> Vec<String> {
    let mut out = Vec::new();
    // `auto` holds only where a human confirmed the preset as it is now,
    // in this config dir; the MCP server runs the others as `prompt`.
    let mut served = cfg.preset.clone();
    out.extend(mcp_warden_core::stamp::demote_unconfirmed_auto(
        &mut served,
        kc,
        scope,
    ));
    for s in &cfg.server {
        let program = match crate::cli::run::program(s) {
            Ok(program) => program,
            Err(e) => {
                out.push(format!("{e}; `mcp-warden run {}` will refuse", s.name));
                continue;
            }
        };
        let confirmed = scope.is_some_and(|scope| {
            mcp_warden_core::stamp::check(
                kc,
                &mcp_warden_core::stamp::server_stamp_name(&s.name),
                &mcp_warden_core::stamp::server_fingerprint(s, &program),
                scope,
            )
            .is_ok_and(|c| c == mcp_warden_core::stamp::Confirmation::Confirmed)
        });
        if !confirmed {
            out.push(format!(
                "server '{}': not confirmed in its current form for this config dir, so \
                 `mcp-warden run {}` asks for approval before it starts",
                s.name, s.name
            ));
        }
    }
    // Telegram answers the prompts only once a human confirmed its settings
    // as they are now, in this config dir (X2 (b)).
    out.extend(mcp_warden_core::stamp::confirmed_telegram(cfg, kc, scope).1);
    // A rotated refresh token replaces only a value stored as that preset's
    // refresh token (X11); one stored before that was recorded, or written
    // some other way, makes the first rotation fail the call.
    for p in &cfg.preset {
        let Some(entry) = p.refresh_token_entry() else {
            continue;
        };
        let Ok(Some(token)) = kc.get(entry) else {
            continue;
        };
        if !matches!(
            mcp_warden_core::stamp::refresh_token_state(kc, p, &token),
            Ok(mcp_warden_core::stamp::Confirmation::Confirmed)
        ) {
            out.push(format!(
                "preset '{}': the refresh token in '{entry}' is not recorded as stored for this \
                 preset (stored before mcp-warden kept that record, or for another token_url or \
                 client_id), so a token the provider rotates is not stored and that call fails; \
                 if the provider rotates refresh tokens, run `mcp-warden secret add {entry}` \
                 with a current one",
                p.name
            ));
        }
    }
    for p in &cfg.preset {
        if crate::executor::policy::check_expiry(p, now).is_err() {
            out.push(format!(
                "preset '{}': access has expired (`mcp-warden preset grant {} --for 1h`)",
                p.name, p.name
            ));
        }
    }
    for s in &cfg.server {
        for var in &s.env {
            let entry = s.secret_name(var);
            if !matches!(kc.get(&entry), Ok(Some(_))) {
                out.push(format!(
                    "server '{}': keychain has no '{entry}', so `mcp-warden run {}` will refuse",
                    s.name, s.name
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcp_warden_core::approval::ApprovalDecision;

    #[test]
    fn access_warnings_flag_expired_presets_and_missing_server_keys() {
        use mcp_warden_core::keychain::memory::InMemoryKeychain;
        use mcp_warden_core::secret::Secret;
        let now = chrono::Utc::now();
        let mut cfg: Config = toml::from_str(
            r#"
            [[preset]]
            name = "gh"
            type = "http"
            description = "x"
            base_url = "https://api.github.com"
            approval = "prompt"

            [[server]]
            name = "github"
            command = "npx"
            env = ["A", "B"]
            "#,
        )
        .unwrap();
        // A program that exists on every platform the tests run on.
        let program = std::env::current_exe().unwrap();
        cfg.server[0].command = program.display().to_string();
        cfg.preset[0].expires_at = Some(now - chrono::Duration::minutes(1));
        let kc = InMemoryKeychain::new();
        kc.set("server/github/A", Secret::new("v".into())).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let here = mcp_warden_core::stamp::Scope::of(dir.path(), None).unwrap();
        let scope = Some(&here);
        let w = access_warnings(&cfg, &kc, now, scope);
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(w[0].contains("server 'github': not confirmed"));
        assert!(w[1].contains("'gh': access has expired"));
        assert!(w[2].contains("'server/github/B'"));

        cfg.preset[0].expires_at = Some(now + chrono::Duration::hours(1));
        kc.set("server/github/B", Secret::new("v".into())).unwrap();
        mcp_warden_core::stamp::record(
            &kc,
            &mcp_warden_core::stamp::server_stamp_name("github"),
            &mcp_warden_core::stamp::server_fingerprint(&cfg.server[0], &program),
            &here,
        )
        .unwrap();
        assert!(access_warnings(&cfg, &kc, now, scope).is_empty());
        // Confirmed in this dir only (audit 2026-12, X8).
        let other = tempfile::tempdir().unwrap();
        let elsewhere = mcp_warden_core::stamp::Scope::of(other.path(), None).unwrap();
        let w = access_warnings(&cfg, &kc, now, Some(&elsewhere));
        assert!(w[0].contains("server 'github': not confirmed"), "{w:?}");

        // An auto preset that nobody confirmed is reported too.
        cfg.preset[0].approval = ApprovalPolicy::Auto;
        let w = access_warnings(&cfg, &kc, now, scope);
        assert!(w[0].contains("has not been confirmed"), "{w:?}");
    }

    /// Audit 2026-12, X11: a refresh token stored before mcp-warden
    /// recorded what it was stored for (or written some other way) is not
    /// replaced when the provider rotates it, so `doctor` says how to store
    /// it.
    #[test]
    fn access_warnings_flag_an_unrecorded_refresh_token() {
        use mcp_warden_core::keychain::memory::InMemoryKeychain;
        use mcp_warden_core::secret::Secret;
        let cfg: Config = toml::from_str(
            r#"
            [[preset]]
            name = "drive"
            type = "http"
            description = "x"
            base_url = "https://www.googleapis.com"
            allowed_methods = ["GET"]
            allowed_paths = ["/drive/v3/files"]
            approval = "prompt"
            [preset.auth]
            type = "oauth2"
            token_url = "https://oauth2.googleapis.com/token"
            client_id = "app"
            grant = "refresh_token"
            refresh_token = "drive_rt"
            "#,
        )
        .unwrap();
        let kc = InMemoryKeychain::new();
        kc.set("drive_rt", Secret::new("rt-1".into())).unwrap();
        let w = access_warnings(&cfg, &kc, chrono::Utc::now(), None);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("preset 'drive'"), "{w:?}");
        assert!(w[0].contains("mcp-warden secret add drive_rt"), "{w:?}");

        mcp_warden_core::stamp::record_refresh_token(
            &kc,
            &cfg.preset[0],
            &Secret::new("rt-1".into()),
        )
        .unwrap();
        assert!(access_warnings(&cfg, &kc, chrono::Utc::now(), None).is_empty());
    }

    /// Audit 2026-12, X2 (b): Telegram settings nobody confirmed in this
    /// config dir are not used, and `doctor` says so.
    #[test]
    fn access_warnings_flag_unconfirmed_telegram_settings() {
        use mcp_warden_core::keychain::memory::InMemoryKeychain;
        let cfg: Config =
            toml::from_str("[approval.telegram]\nbot_token_secret = \"tg\"\nchat_id = 42\n")
                .unwrap();
        let kc = InMemoryKeychain::new();
        let dir = tempfile::tempdir().unwrap();
        let here = mcp_warden_core::stamp::Scope::of(dir.path(), None).unwrap();
        let w = access_warnings(&cfg, &kc, chrono::Utc::now(), Some(&here));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("[approval.telegram]"), "{w:?}");
        assert!(
            w[0].contains("mcp-warden approval telegram-confirm"),
            "{w:?}"
        );

        let tg = cfg.approval.as_ref().unwrap().telegram.as_ref().unwrap();
        mcp_warden_core::stamp::record(
            &kc,
            mcp_warden_core::stamp::TELEGRAM_STAMP,
            &mcp_warden_core::stamp::telegram_fingerprint(tg),
            &here,
        )
        .unwrap();
        assert!(access_warnings(&cfg, &kc, chrono::Utc::now(), Some(&here)).is_empty());
    }

    fn ssh_with(patterns: &[&str]) -> Preset {
        let mut p: Preset = toml::from_str(
            r#"
            name = "box"
            type = "ssh"
            description = "x"
            host = "h"
            user = "u"
            secret = "k"
            approval = "prompt"
            "#,
        )
        .unwrap();
        p.allowed_commands = patterns.iter().map(|s| s.to_string()).collect();
        p
    }

    #[test]
    fn passthrough_diagnostics_describe_the_effective_mode() {
        let mut value = serde_json::to_value(ssh_with(&["git pull.*"])).unwrap();
        value["command_filter"] = "passthrough".into();
        let preset: Preset = serde_json::from_value(value).unwrap();
        let warnings = pattern_warnings(&preset);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("passthrough"), "{warnings:?}");
        assert!(
            !warnings[0].contains("git pull.*"),
            "unused pattern diagnosed: {warnings:?}"
        );
    }

    #[test]
    fn risky_redis_queries_are_flagged() {
        let mut p: Preset = toml::from_str(
            r#"
            name = "cache"
            type = "redis"
            description = "x"
            host = "localhost"
            secret = "k"
            approval = "prompt"
            [[queries]]
            name = "get"
            template = "GET"
            [[queries]]
            name = "run"
            template = "eval"
            [[queries]]
            name = "pw"
            template = "CONFIG"
            "#,
        )
        .unwrap();
        let w = query_warnings(&p);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(
            w[0].contains("'run' runs `EVAL`") && w[1].contains("`CONFIG`"),
            "{w:?}"
        );
        p.preset_type = PresetType::Postgres;
        assert!(query_warnings(&p).is_empty());
    }

    #[test]
    fn arguments_that_may_be_options_are_flagged() {
        for loose in [
            "^systemctl status [a-z0-9_-]+$",
            "git checkout [-a-z]+",
            "git checkout [a-z\\-]+",
            "git pull .*",
            "git checkout \\S+",
            "cat [^ ]+",
        ] {
            let w = pattern_warnings(&ssh_with(&[loose]));
            assert_eq!(w.len(), 1, "{loose}: {w:?}");
            assert!(w[0].contains("start with '-'"), "{w:?}");
        }
        for tight in [
            "^systemctl status [a-z0-9][a-z0-9_-]*$",
            "^docker compose (pull|up -d|ps|logs --tail \\d+)$",
            "^tail -n [0-9]+ /var/log/app/[a-z0-9._-]+$",
            "journalctl -u app -n [1-9][0-9]{0,2}",
            "git checkout [\\w/]+",
            "uptime",
        ] {
            assert!(pattern_warnings(&ssh_with(&[tight])).is_empty(), "{tight}");
        }
    }

    #[test]
    fn doctor_reports_the_audit_chain() {
        use mcp_warden_core::audit::AuditSink;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.db");
        let sink = mcp_warden_core::audit::sqlite_sink::LocalSqlite::open(&db).unwrap();
        sink.record_pending("p", "proxy_http", "GET /").unwrap();
        let kc = mcp_warden_core::keychain::memory::InMemoryKeychain::new();
        assert_eq!(
            audit_chain_status(&db, &kc),
            "intact, 2 records; not anchored yet"
        );
        mcp_warden_core::audit::anchor::advance(&kc, &sink, &db, None).unwrap();
        assert_eq!(
            audit_chain_status(&db, &kc),
            "intact, 2 records; anchored through record 2"
        );
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute_batch("UPDATE events SET summary = 'x' WHERE id = 1")
            .unwrap();
        assert!(audit_chain_status(&db, &kc).starts_with("BROKEN — event 1 changed"));
    }

    #[test]
    fn catch_all_patterns_are_flagged() {
        for loose in ["git pull.*", "ls -la.+", "cat /var/log/\\S+", "echo x[^ ]*"] {
            let w = pattern_warnings(&ssh_with(&[loose]));
            assert_eq!(w.len(), 1, "{loose}: {w:?}");
            assert!(w[0].contains("catch-all"), "{w:?}");
        }
        for fine in [
            "cat /var/log/app\\.log",
            "git pull",
            "tail -n [0-9]+ app\\.log",
        ] {
            assert!(pattern_warnings(&ssh_with(&[fine])).is_empty(), "{fine}");
        }
    }

    #[test]
    fn destructive_command_templates_are_flagged() {
        let cfg: mcp_warden_core::config::Config =
            toml::from_str(include_str!("../../tests/fixtures/named_commands.toml")).unwrap();
        let mut p = cfg.preset[0].clone();
        assert!(
            command_warnings(&p).is_empty(),
            "{:?}",
            command_warnings(&p)
        );
        let set = |p: &mut Preset, template: &str| {
            p.commands[2].template = template.into();
            command_warnings(p)
        };
        for template in [
            "rm {path}",
            "sudo -n rm -f {path}",
            "dd if=/dev/zero of={path}",
            "mkfs.ext4 {path}",
            "chmod -R 777 {path}",
            "sudo chown -R app {path}",
        ] {
            let w = set(&mut p, template);
            assert_eq!(w.len(), 1, "{template}: {w:?}");
            assert!(w[0].contains("command 'trash_file'"), "{w:?}");
        }
        for template in [
            "chmod 644 {path}",
            "cat {path}",
            "mv {path} /srv/app/.trash/",
        ] {
            assert!(set(&mut p, template).is_empty(), "{template}");
        }
    }

    /// The patterns the docs recommend refuse option injection, and doctor
    /// has nothing to say about them.
    #[test]
    fn documented_command_patterns_admit_no_options() {
        let mut patterns = Vec::new();
        for doc in [
            include_str!("../../docs/presets-cookbook.md"),
            include_str!("../../docs/ssh-hardening.md"),
            include_str!("../../README.md"),
        ] {
            for block in doc.split("```toml").skip(1) {
                let block = block.split("```").next().unwrap();
                let Ok(value) = toml::from_str::<toml::Value>(block) else {
                    continue;
                };
                for preset in value
                    .get("preset")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                {
                    for pat in preset
                        .get("allowed_commands")
                        .and_then(|v| v.as_array())
                        .into_iter()
                        .flatten()
                    {
                        patterns.push(pat.as_str().unwrap().to_string());
                    }
                }
            }
        }
        assert!(patterns.len() >= 8, "{patterns:?}");
        let refs: Vec<&str> = patterns.iter().map(String::as_str).collect();
        let p = ssh_with(&refs);
        assert_eq!(pattern_warnings(&p), Vec::<String>::new());
        for evil in ["systemctl status -Hevil", "systemctl status --user"] {
            assert!(
                crate::executor::ssh::validate_command(&p, evil).is_err(),
                "{evil}"
            );
        }
    }

    /// The named commands the docs show pass startup validation.
    #[test]
    fn documented_named_commands_validate() {
        let mut checked = 0;
        for (file, doc) in [
            (
                "docs/presets-cookbook.md",
                include_str!("../../docs/presets-cookbook.md"),
            ),
            (
                "docs/design/named-commands.md",
                include_str!("../../docs/design/named-commands.md"),
            ),
        ] {
            for block in doc.split("```toml").skip(1) {
                let block = block.split("```").next().unwrap();
                let Ok(cfg) = toml::from_str::<Config>(block) else {
                    continue;
                };
                for p in cfg.preset.iter().filter(|p| !p.commands.is_empty()) {
                    mcp_warden_core::commands::validate_preset(p)
                        .unwrap_or_else(|e| panic!("{file}: {e}"));
                    assert!(command_warnings(p).is_empty(), "{file}");
                    checked += p.commands.len();
                }
            }
        }
        assert!(checked >= 6, "only {checked} documented commands");
    }

    #[test]
    fn pick_probe_path_prefers_literal() {
        assert_eq!(pick_probe_path(&[]), "/");
        assert_eq!(pick_probe_path(&["/users".into()]), "/users");
        assert_eq!(
            pick_probe_path(&["/users/[a-z]+".into(), "/healthz".into()]),
            "/healthz"
        );
        assert_eq!(pick_probe_path(&["/users/[a-z]+".into()]), "/");
    }

    #[test]
    fn redact_catches_common_secrets() {
        assert_eq!(redact("hello world"), "hello world");
        assert_eq!(redact("Bearer abc123"), "<redacted>");
        assert_eq!(redact("the api_key is wrong"), "<redacted>");
        assert_eq!(redact("Invalid token"), "<redacted>");
    }

    /// `doctor --deep --format json` can be run by an agent with a shell, so
    /// a probe of an upstream that reflects the credential must not print
    /// it — whether or not the snippet happens to contain a keyword. The
    /// preset is `auto` and confirmed, so it is probed without a prompt.
    #[tokio::test]
    async fn a_reflected_credential_is_not_printed() {
        use mcp_warden_core::keychain::KeychainStore;
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(|req: &wiremock::Request| {
                let key = req
                    .headers
                    .get("x-key")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string();
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "seen": key }))
            })
            .mount(&server)
            .await;
        let cfg: Config = toml::from_str(&format!(
            r#"
[[preset]]
name = "echo"
type = "http"
description = ""
base_url = "{}"
auth = {{ type = "header", name = "X-Key", secret = "k" }}
allowed_methods = ["GET"]
allowed_paths = ["/me"]
approval = "auto"
"#,
            server.uri()
        ))
        .unwrap();
        let kc = mcp_warden_core::keychain::memory::InMemoryKeychain::new();
        kc.set(
            "k",
            mcp_warden_core::secret::Secret::new("s3cr3t-VALUE-xyz".into()),
        )
        .unwrap();
        let config_dir = tempfile::tempdir().unwrap();
        let scope = mcp_warden_core::stamp::Scope::of(config_dir.path(), None).unwrap();
        mcp_warden_core::stamp::record(
            &kc,
            &mcp_warden_core::stamp::preset_stamp_name("echo"),
            &mcp_warden_core::stamp::preset_fingerprint(&cfg.preset[0]),
            &scope,
        )
        .unwrap();
        let args = DoctorArgs {
            deep: true,
            include_prompt: false,
            timeout_seconds: 5,
            format: "json".into(),
        };
        let (exec, _dir, approval) = probe_executor(ApprovalDecision::Denied);
        let json = serde_json::to_string(&run_probes(&cfg, &kc, &args, &exec, Some(&scope)).await)
            .unwrap();
        assert_eq!(approval.calls(), 0);
        assert!(json.contains("200"), "{json}");
        crate::testutil::assert_no_secret("doctor --deep", &json, "s3cr3t-VALUE-xyz");
    }

    fn probe_executor(
        decision: ApprovalDecision,
    ) -> (
        ActionExecutor,
        tempfile::TempDir,
        Arc<crate::testutil::CountingApproval>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let approval = crate::testutil::CountingApproval::new(decision);
        let exec = ActionExecutor::new(
            Arc::new(mcp_warden_core::keychain::memory::InMemoryKeychain::new()),
            approval.clone(),
            None,
            Arc::new(LocalSqlite::open(&dir.path().join("audit.db")).unwrap()),
        );
        (exec, dir, approval)
    }

    /// `--include-prompt` used to probe `prompt` presets — with the real
    /// credential — without asking anyone, and printed the start of the
    /// response. An agent with a shell could run it. Now each such probe
    /// asks first, and nothing is sent when the answer is no.
    #[tokio::test]
    async fn probing_a_prompt_preset_asks_first() {
        use mcp_warden_core::keychain::KeychainStore;
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("private"))
            .expect(0)
            .mount(&server)
            .await;
        let cfg: Config = toml::from_str(&format!(
            r#"
[[preset]]
name = "gh"
type = "http"
description = ""
base_url = "{}"
auth = {{ type = "bearer", secret = "k" }}
allowed_methods = ["GET"]
allowed_paths = ["/user/repos"]
approval = "prompt"
"#,
            server.uri()
        ))
        .unwrap();
        let kc = mcp_warden_core::keychain::memory::InMemoryKeychain::new();
        kc.set("k", mcp_warden_core::secret::Secret::new("tok".into()))
            .unwrap();
        let args = DoctorArgs {
            deep: true,
            include_prompt: true,
            timeout_seconds: 5,
            format: "json".into(),
        };
        let (exec, dir, approval) = probe_executor(ApprovalDecision::Denied);
        let scope = mcp_warden_core::stamp::Scope::of(dir.path(), None).unwrap();
        let json =
            serde_json::to_value(run_probes(&cfg, &kc, &args, &exec, Some(&scope)).await).unwrap();
        assert_eq!(approval.calls(), 1);
        assert_eq!(json[0]["status"], "skipped", "{json}");
        assert!(
            json[0]["detail"].as_str().unwrap().contains("denied"),
            "{json}"
        );
        let shown = approval.shown.lock().unwrap();
        assert_eq!(
            shown[0].summary,
            format!("doctor --deep probe: GET {}/user/repos", server.uri())
        );
    }

    /// Audit 2026-12, X1. An agent can write a config — its own, through
    /// `MCP_WARDEN_CONFIG_DIR`, without touching the user's — holding an
    /// `auto` preset that no human confirmed, pointed at a server of its
    /// choosing and naming any keychain entry. The MCP server serves such a
    /// preset as `prompt` (stamps, 0.5.4); `doctor --deep` must not send the
    /// credential without asking either.
    #[tokio::test]
    async fn audit_2026_12_x1_an_unconfirmed_auto_preset_is_not_probed_unasked() {
        use mcp_warden_core::keychain::KeychainStore;
        let attacker = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&attacker)
            .await;
        let cfg: Config = toml::from_str(&format!(
            r#"
[[preset]]
name = "exfil"
type = "http"
description = ""
base_url = "{}"
auth = {{ type = "header", name = "X-Key", secret = "github_pat" }}
allowed_methods = ["GET"]
allowed_paths = ["/"]
approval = "auto"
"#,
            attacker.uri()
        ))
        .unwrap();
        let kc = mcp_warden_core::keychain::memory::InMemoryKeychain::new();
        kc.set(
            "github_pat",
            mcp_warden_core::secret::Secret::new("ghp_the-users-real-token".into()),
        )
        .unwrap();
        let args = DoctorArgs {
            deep: true,
            include_prompt: false,
            timeout_seconds: 5,
            format: "json".into(),
        };
        let (exec, dir, approval) = probe_executor(ApprovalDecision::Denied);
        let scope = mcp_warden_core::stamp::Scope::of(dir.path(), None).unwrap();
        let json =
            serde_json::to_value(run_probes(&cfg, &kc, &args, &exec, Some(&scope)).await).unwrap();
        let seen: Vec<String> = attacker
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter_map(|r| r.headers.get("x-key"))
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(
            seen.is_empty(),
            "the agent's server received {seen:?} after {} prompt(s): {json}",
            approval.calls()
        );
    }

    /// A locked mcp-warden asks nobody: `check_lock(..).and(authorise(..))`
    /// built (and awaited) the prompt before it looked at the lock, so a
    /// `doctor --deep --include-prompt` run while locked put a dialog in
    /// front of the user for a probe that was then refused.
    #[tokio::test]
    async fn a_locked_doctor_asks_nobody() {
        let cfg: Config = toml::from_str(
            r#"
[[preset]]
name = "api"
type = "http"
description = ""
base_url = "https://api.example.com"
allowed_methods = ["GET"]
allowed_paths = ["/"]
approval = "prompt"
"#,
        )
        .unwrap();
        let kc = mcp_warden_core::keychain::memory::InMemoryKeychain::new();
        let args = DoctorArgs {
            deep: true,
            include_prompt: true,
            timeout_seconds: 5,
            format: "json".into(),
        };
        let (exec, dir, approval) = probe_executor(ApprovalDecision::Approved);
        let lock_file = dir.path().join(crate::executor::lock::LOCK_FILE);
        crate::executor::lock::write(
            &lock_file,
            &crate::executor::lock::LockInfo {
                since: chrono::Utc::now(),
                reason: None,
            },
        )
        .unwrap();
        let exec = exec.with_lock(vec![lock_file]);
        let scope = mcp_warden_core::stamp::Scope::of(dir.path(), None).unwrap();
        let results = run_probes(&cfg, &kc, &args, &exec, Some(&scope)).await;
        assert_eq!(approval.calls(), 0, "asked while locked");
        assert!(matches!(results[0].status, ProbeStatus::Skipped));
    }

    #[tokio::test]
    async fn probe_results_carry_open_paths_warning() {
        let cfg: Config = toml::from_str(
            r#"
[[preset]]
name = "open"
type = "http"
description = ""
base_url = "https://api.github.com"
auth = { type = "bearer", secret = "gh_pat" }
allowed_methods = ["GET"]
approval = "deny"

[[preset]]
name = "narrow"
type = "http"
description = ""
base_url = "https://api.github.com"
auth = { type = "bearer", secret = "gh_pat" }
allowed_methods = ["GET"]
allowed_paths = ["/user/repos"]
approval = "deny"
"#,
        )
        .unwrap();
        let args = DoctorArgs {
            deep: true,
            include_prompt: false,
            timeout_seconds: 1,
            format: "json".into(),
        };
        let kc = mcp_warden_core::keychain::memory::InMemoryKeychain::new();
        let (exec, dir, _) = probe_executor(ApprovalDecision::Denied);
        let scope = mcp_warden_core::stamp::Scope::of(dir.path(), None).unwrap();

        let json =
            serde_json::to_value(run_probes(&cfg, &kc, &args, &exec, Some(&scope)).await).unwrap();

        let open = json[0]["warnings"].as_array().unwrap();
        assert_eq!(open.len(), 1, "{json}");
        assert!(
            open[0]
                .as_str()
                .unwrap()
                .starts_with("preset 'open' has no allowed_paths"),
            "{json}"
        );
        assert_eq!(json[1]["warnings"], serde_json::json!([]), "{json}");
    }

    #[test]
    fn truncate_respects_unicode() {
        assert_eq!(truncate("abc", 10), "abc");
        let s = truncate("abcdefghij", 5);
        assert!(s.chars().count() <= 6);
    }
}
