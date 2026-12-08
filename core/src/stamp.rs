//! Human confirmations bound to the exact config they confirmed.
//!
//! The config file is not trusted to say what a human agreed to: an agent
//! with file access can rewrite `config.toml`, or point
//! `MCP_WARDEN_CONFIG_DIR` at a config of its own, and the next server
//! start would load it. So the decisions that let a credential be used
//! without a prompt — an `auto` preset, a wrapped server launched with its
//! keys — and the one that says who answers the prompts — the Telegram bot
//! and chat — count only when a human confirmed that very entry. The
//! confirmation is a keychain entry holding the SHA-256 of the entry's
//! canonical form (`stamp/preset/<name>`, `stamp/server/<name>`,
//! `stamp/telegram`); any edit to the entry changes the hash and voids it.
//!
//! The keychain is the one store the agent cannot write without going
//! through the OS (threat model, N2), and the CLI writes a stamp only after
//! a human approves it in the approval prompt: `secret add` refuses
//! `stamp/` names and no preset may use one as its secret. Because the
//! fingerprint itself is public (anyone can hash the config), a stamp is
//! not the fingerprint but its HMAC-SHA256 under a random key that lives
//! only in the keychain (`stamp/key`) and is never shown, so a stamp
//! written by any other route does not verify.
//!
//! A stamp also names the config dir it was made in (`Scope`): the
//! canonical path goes into the HMAC. The config dir is the caller's
//! choice (`MCP_WARDEN_CONFIG_DIR`), so without it a copy of a confirmed
//! `auto` preset ran unasked from a throwaway dir an agent started a server
//! on (audit 2026-12, X8). One keychain entry holds the stamps of every
//! dir the preset or server was confirmed in, as `<dir tag>:<hmac>` tokens.
//! A stamp from before (a bare HMAC, no dir) still counts in the account's
//! own config dir — found from the OS account, never the environment — and
//! nowhere else; the next confirmation there replaces it.
//!
//! The same key signs the record of what an OAuth2 refresh token was stored
//! for (`stamp/oauth2/<entry>`): the token endpoint, the client id and the
//! value itself. `secret add` writes it when the config names the entry as
//! a preset's refresh token, and a rotated token is written back to the
//! entry only if the record matches the value it replaces and the preset
//! asking (audit 2026-12, X11). It is no human confirmation — storing a new
//! entry asks nobody — but replacing a value asks (X9), so a record never
//! makes an existing entry writable without that ask.

use crate::config::{ApprovalPolicy, Auth, Config, Preset, TelegramConfig, WrappedServer};
use crate::error::Result;
use crate::keychain::KeychainStore;
use crate::secret::Secret;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The keychain entry with the key that signs stamps.
const KEY_ENTRY: &str = "stamp/key";

/// The most config dirs one entry keeps stamps for; confirming in one more
/// drops the oldest.
const MAX_DIRS: usize = 16;

/// The config dir a confirmation holds in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    /// The canonical config dir.
    dir: PathBuf,
    /// Whether stamps from before confirmations named their dir count here.
    legacy: bool,
}

impl Scope {
    /// The scope of `config_dir`, resolved to its canonical path (symlinks
    /// followed; the dir must exist). `account_dir` is the account's own
    /// config dir, which must come from the OS account and not from the
    /// environment: the old stamps, which name no dir, count only when
    /// `config_dir` is that dir — an agent's `HOME` cannot make its dir
    /// "the default".
    pub fn of(config_dir: &Path, account_dir: Option<&Path>) -> std::io::Result<Self> {
        let dir = std::fs::canonicalize(config_dir)?;
        let legacy = account_dir
            .and_then(|a| std::fs::canonicalize(a).ok())
            .is_some_and(|a| a == dir);
        Ok(Self { dir, legacy })
    }

    /// The canonical config dir, as the confirmation prompt names it.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn dir_bytes(&self) -> &[u8] {
        self.dir.as_os_str().as_encoded_bytes()
    }

    /// Whether stamps from before confirmations named their dir count here.
    pub fn accepts_old_stamps(&self) -> bool {
        self.legacy
    }

    /// What marks this dir's token in an entry: 16 hex digits of the
    /// SHA-256 of its path. Only a lookup key; the HMAC covers the path.
    fn tag(&self) -> String {
        hash(self.dir_bytes())[..16].to_string()
    }
}

/// One stamp in an entry's value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// From before stamps named their dir: a bare HMAC.
    Old(String),
    /// `<dir tag>:<hmac>`.
    Dir { tag: String, mac: String },
}

impl Token {
    fn parse(t: &str) -> Option<Self> {
        let hex = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
        match t.split_once(':') {
            None if hex(t, 64) => Some(Self::Old(t.to_string())),
            Some((tag, mac)) if hex(tag, 16) && hex(mac, 64) => Some(Self::Dir {
                tag: tag.to_string(),
                mac: mac.to_string(),
            }),
            _ => None,
        }
    }

    fn render(&self) -> String {
        match self {
            Self::Old(mac) => mac.clone(),
            Self::Dir { tag, mac } => format!("{tag}:{mac}"),
        }
    }
}

/// The well-formed stamps in an entry's value; anything else is dropped.
fn tokens(value: &str) -> Vec<Token> {
    value
        .split_ascii_whitespace()
        .filter_map(Token::parse)
        .collect()
}

/// Whether an entry's stamp matches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    /// A human confirmed exactly this entry.
    Confirmed,
    /// Nobody has confirmed it.
    Missing,
    /// It was confirmed, then changed.
    Changed,
}

/// SHA-256, hex, of the preset as JSON: every field, so any change — the
/// destination, the credential, the allow-lists, the policy, the access
/// window — voids a stamp.
pub fn preset_fingerprint(p: &Preset) -> String {
    hash(&serde_json::to_vec(p).unwrap_or_default())
}

/// SHA-256, hex, of the server entry as JSON — name, command, arguments,
/// the variables it receives and its `path` — and of `program`, the file
/// the command resolved to. A program planted earlier on the search path
/// changes the fingerprint, so the launch asks again and names it.
pub fn server_fingerprint(s: &WrappedServer, program: &std::path::Path) -> String {
    let mut bytes = serde_json::to_vec(s).unwrap_or_default();
    bytes.push(b'\n');
    bytes.extend_from_slice(program.as_os_str().as_encoded_bytes());
    hash(&bytes)
}

fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// SHA-256, hex, of the `[approval.telegram]` table as JSON: every field —
/// the chat, the keychain entry the bot token comes from, the timeout, the
/// desktop fallback, and any field added later — so any edit voids a stamp.
pub fn telegram_fingerprint(t: &TelegramConfig) -> String {
    hash(&serde_json::to_vec(t).unwrap_or_default())
}

/// The keychain entry that holds the stamp of `[approval.telegram]`.
pub const TELEGRAM_STAMP: &str = "stamp/telegram";

/// Whether `[approval.telegram]` as configured (`t`) was confirmed in
/// `scope`'s config dir.
pub fn telegram_state(
    kc: &dyn KeychainStore,
    t: &TelegramConfig,
    scope: &Scope,
) -> Result<Confirmation> {
    check(kc, TELEGRAM_STAMP, &telegram_fingerprint(t), scope)
}

/// The config's `[approval.telegram]`, if a human confirmed it as it is now
/// in this config dir (`mcp-warden approval telegram-confirm`); otherwise
/// `None`, and a warning saying why when the config has one. Nothing uses
/// unconfirmed settings — not the prompts, not the CLI's confirmations, not
/// the `/lock` listener — because an agent that can edit config.toml (or
/// choose `MCP_WARDEN_CONFIG_DIR`) could otherwise send every prompt to its
/// own bot and chat and approve it there (audit 2026-12, X2 (b)). Without a
/// scope — the config dir could not be resolved — nothing is confirmed.
pub fn confirmed_telegram<'a>(
    cfg: &'a Config,
    kc: &dyn KeychainStore,
    scope: Option<&Scope>,
) -> (Option<&'a TelegramConfig>, Option<String>) {
    let Some(t) = cfg.approval.as_ref().and_then(|a| a.telegram.as_ref()) else {
        return (None, None);
    };
    let state = scope
        .and_then(|scope| telegram_state(kc, t, scope).ok())
        .unwrap_or(Confirmation::Missing);
    let why = match state {
        Confirmation::Confirmed => return (Some(t), None),
        Confirmation::Missing => "has not been confirmed for this config dir",
        Confirmation::Changed => "changed since it was confirmed",
    };
    (
        None,
        Some(format!(
            "[approval.telegram] {why}, so it is not used: prompts go to the desktop prompt \
             instead and `/lock` in Telegram does nothing, until you run `mcp-warden approval \
             telegram-confirm`"
        )),
    )
}

/// The keychain entry that holds a preset's stamp.
pub fn preset_stamp_name(name: &str) -> String {
    format!("stamp/preset/{name}")
}

/// The keychain entry that holds a wrapped server's stamp.
pub fn server_stamp_name(name: &str) -> String {
    format!("stamp/server/{name}")
}

/// The keychain entry that records what the refresh token in `entry` was
/// stored for.
pub fn refresh_token_stamp_name(entry: &str) -> String {
    format!("stamp/oauth2/{entry}")
}

/// The entry of `p`'s refresh token, and what a record of `token` in it
/// binds: SHA-256, hex, of the token endpoint, the client id and the
/// token's own SHA-256. `None` for a preset without a refresh token.
fn refresh_token_fingerprint<'p>(p: &'p Preset, token: &Secret) -> Option<(&'p str, String)> {
    let entry = p.refresh_token_entry()?;
    let Some(Auth::Oauth2 {
        token_url,
        client_id,
        ..
    }) = &p.auth
    else {
        return None;
    };
    let token = hash(token.expose().as_bytes());
    let bound = serde_json::to_vec(&[token_url.as_str(), client_id.as_str(), token.as_str()])
        .unwrap_or_default();
    Some((entry, hash(&bound)))
}

/// HMAC-SHA256 of a refresh token's record, hex. The leading label keeps
/// it apart from the stamps of confirmations.
fn sign_refresh_token(key: &Secret, entry: &str, fingerprint: &str) -> String {
    mac(
        key,
        &[
            b"mcp-warden oauth2 refresh token v1\n",
            entry.as_bytes(),
            b"\n",
            fingerprint.as_bytes(),
        ],
    )
}

/// Whether `token`, read from `p`'s refresh-token entry, is the value
/// `secret add` stored there as the refresh token of a preset with this
/// token endpoint and client id, or the one a rotation from it wrote. A
/// rotated token is written back only then: any preset — one an agent
/// wrote into a config dir of its own — may name any entry as its refresh
/// token, and its token endpoint would otherwise replace that entry's
/// value with one of its choosing (audit 2026-12, X11).
pub fn refresh_token_state(
    kc: &dyn KeychainStore,
    p: &Preset,
    token: &Secret,
) -> Result<Confirmation> {
    let Some((entry, fingerprint)) = refresh_token_fingerprint(p, token) else {
        return Ok(Confirmation::Missing);
    };
    let stamp_name = refresh_token_stamp_name(entry);
    let Some(stored) = kc.get(&stamp_name)? else {
        return Ok(Confirmation::Missing);
    };
    let Some(key) = kc.get(KEY_ENTRY)? else {
        return Ok(Confirmation::Changed);
    };
    Ok(
        if sign_refresh_token(&key, &stamp_name, &fingerprint) == stored.expose() {
            Confirmation::Confirmed
        } else {
            Confirmation::Changed
        },
    )
}

/// Record that `token` is now the value of `p`'s refresh-token entry,
/// stored for this token endpoint and client id; it replaces the record of
/// the value before. Only `secret add`, right after storing the value, and
/// a rotation that [`refresh_token_state`] allowed may call this.
pub fn record_refresh_token(kc: &dyn KeychainStore, p: &Preset, token: &Secret) -> Result<()> {
    let Some((entry, fingerprint)) = refresh_token_fingerprint(p, token) else {
        return Err(crate::error::WardenError::Validation(format!(
            "preset '{}' has no OAuth2 refresh token",
            p.name
        )));
    };
    let key = signing_key(kc)?;
    let stamp_name = refresh_token_stamp_name(entry);
    let stamp = sign_refresh_token(&key, &stamp_name, &fingerprint);
    kc.set(&stamp_name, Secret::new(stamp))
}

/// Whether the stamp under `entry` matches `fingerprint` in `scope`'s
/// config dir. A stamp made in another dir does not count here.
pub fn check(
    kc: &dyn KeychainStore,
    entry: &str,
    fingerprint: &str,
    scope: &Scope,
) -> Result<Confirmation> {
    let Some(stored) = kc.get(entry)? else {
        return Ok(Confirmation::Missing);
    };
    let tokens = tokens(stored.expose());
    let tag = scope.tag();
    let mine = tokens.iter().find_map(|t| match t {
        Token::Dir { tag: t, mac } if *t == tag => Some(mac.as_str()),
        _ => None,
    });
    let old = tokens.iter().find_map(|t| match t {
        Token::Old(mac) if scope.legacy => Some(mac.as_str()),
        _ => None,
    });
    // This dir's own stamp decides; an old one only where old ones count.
    let (stamp, is_old) = match (mine, old) {
        (Some(mac), _) => (mac, false),
        (None, Some(mac)) => (mac, true),
        (None, None) => return Ok(Confirmation::Missing),
    };
    let Some(key) = kc.get(KEY_ENTRY)? else {
        return Ok(Confirmation::Changed);
    };
    let expected = if is_old {
        sign_old(&key, entry, fingerprint)
    } else {
        sign(&key, entry, fingerprint, scope)
    };
    Ok(if expected == stamp {
        Confirmation::Confirmed
    } else {
        Confirmation::Changed
    })
}

/// Record that a human confirmed the entry with this fingerprint in
/// `scope`'s config dir. Callers must have asked through the approval
/// transport first. Creates the signing key on first use. Stamps for other
/// dirs stay; in the account's own dir, a stamp from before dirs were named
/// is replaced, so it cannot bring back what it confirmed.
pub fn record(kc: &dyn KeychainStore, entry: &str, fingerprint: &str, scope: &Scope) -> Result<()> {
    let key = signing_key(kc)?;
    let tag = scope.tag();
    let mut kept: Vec<Token> = kc
        .get(entry)?
        .map(|stored| tokens(stored.expose()))
        .unwrap_or_default()
        .into_iter()
        .filter(|t| match t {
            Token::Old(_) => !scope.legacy,
            Token::Dir { tag: t, .. } => *t != tag,
        })
        .collect();
    kept.push(Token::Dir {
        tag,
        mac: sign(&key, entry, fingerprint, scope),
    });
    let excess = kept.len().saturating_sub(MAX_DIRS);
    let value: Vec<String> = kept[excess..].iter().map(Token::render).collect();
    kc.set(entry, Secret::new(value.join(" ")))
}

/// The key that signs stamps, created on first use.
fn signing_key(kc: &dyn KeychainStore) -> Result<Secret> {
    if let Some(key) = kc.get(KEY_ENTRY)? {
        return Ok(key);
    }
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| {
        crate::error::WardenError::Executor(format!("no randomness for the stamp key: {e}"))
    })?;
    let key = Secret::new(bytes.iter().map(|b| format!("{b:02x}")).collect());
    kc.set(KEY_ENTRY, Secret::new(key.expose().to_string()))?;
    Ok(key)
}

/// HMAC-SHA256 over the entry name, the fingerprint and the config dir,
/// hex. The leading label keeps it apart from `sign_old`, whose input
/// starts with the entry name (`stamp/…`).
fn sign(key: &Secret, entry: &str, fingerprint: &str, scope: &Scope) -> String {
    mac(
        key,
        &[
            b"mcp-warden stamp v2\n",
            entry.as_bytes(),
            b"\n",
            fingerprint.as_bytes(),
            b"\n",
            scope.dir_bytes(),
        ],
    )
}

/// The stamp before stamps named their dir (0.6.1 and earlier):
/// HMAC-SHA256 over the entry name and the fingerprint, hex.
fn sign_old(key: &Secret, entry: &str, fingerprint: &str) -> String {
    mac(key, &[entry.as_bytes(), b"\n", fingerprint.as_bytes()])
}

fn mac(key: &Secret, parts: &[&[u8]]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.expose().as_bytes())
        .expect("HMAC takes a key of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Keychain names that are stamps, not secrets.
pub fn is_stamp_name(name: &str) -> bool {
    name.starts_with("stamp/")
}

/// Keychain names mcp-warden keeps for itself: stamps (`stamp/`), the
/// audit anchor (`audit/`) and the index of names. They are not secrets,
/// the CLI never writes or removes them, and no preset, server or transport
/// may use one: a preset naming one could send it upstream or reveal it to
/// the agent, overwriting one would forge a confirmation or move the
/// anchor, and a rewritten index would hide which entries exist.
pub fn is_reserved_name(name: &str) -> bool {
    is_stamp_name(name) || name.starts_with("audit/") || name == crate::keychain::system::INDEX_KEY
}

/// Run every `auto` preset, and every `auto` named command, that no human
/// confirmed in this exact form in this config dir (`scope`) as `prompt`
/// instead, and say why for each. Without a scope — the config dir could
/// not be resolved — nothing counts as confirmed.
pub fn demote_unconfirmed_auto(
    presets: &mut [Preset],
    kc: &dyn KeychainStore,
    scope: Option<&Scope>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    for p in presets.iter_mut().filter(|p| p.has_auto()) {
        let state = scope
            .and_then(|scope| {
                check(
                    kc,
                    &preset_stamp_name(&p.name),
                    &preset_fingerprint(p),
                    scope,
                )
                .ok()
            })
            .unwrap_or(Confirmation::Missing);
        let why = match state {
            Confirmation::Confirmed => continue,
            Confirmation::Missing => "has not been confirmed for this config dir",
            Confirmation::Changed => "changed since it was confirmed",
        };
        let auto_commands: Vec<&str> = p
            .commands
            .iter()
            .filter(|c| c.approval == Some(ApprovalPolicy::Auto))
            .map(|c| c.name.as_str())
            .collect();
        let what = match (p.approval == ApprovalPolicy::Auto, auto_commands.as_slice()) {
            (true, []) => "is approval = \"auto\"".to_string(),
            (true, names) => format!(
                "is approval = \"auto\" (and so are its commands {})",
                names.join(", ")
            ),
            (false, names) => format!(
                "has commands with approval = \"auto\" ({})",
                names.join(", ")
            ),
        };
        warnings.push(format!(
            "preset '{}' {what} but {why}; every call asks for approval until you run \
             `mcp-warden preset confirm {}`",
            p.name, p.name
        ));
        if p.approval == ApprovalPolicy::Auto {
            p.approval = ApprovalPolicy::Prompt;
        }
        for c in &mut p.commands {
            if c.approval == Some(ApprovalPolicy::Auto) {
                c.approval = Some(ApprovalPolicy::Prompt);
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::memory::InMemoryKeychain;

    /// A config dir of its own (alive as long as the `TempDir`) and its
    /// scope, which is not the account's.
    fn dir() -> (tempfile::TempDir, Scope) {
        let dir = tempfile::tempdir().unwrap();
        let scope = Scope::of(dir.path(), None).unwrap();
        (dir, scope)
    }

    fn preset(extra: &str) -> Preset {
        toml::from_str(&format!(
            r#"
            name = "gh"
            type = "http"
            description = "GitHub"
            base_url = "https://api.github.com"
            auth = {{ type = "bearer", secret = "gh_pat" }}
            allowed_methods = ["GET"]
            allowed_paths = ["/user/repos"]
            approval = "auto"
            {extra}
            "#
        ))
        .unwrap()
    }

    /// Presets in the form 0.5.4 confirmed them. A new `Preset` field must
    /// stay out of the JSON while it is unset (`skip_serializing_if`), or
    /// every confirmed `auto` preset turns back into `prompt` on upgrade.
    /// If this test fails, an upgrade would void the users' stamps.
    #[test]
    fn fingerprints_of_existing_presets_do_not_change() {
        let golden = [
            (
                r#"
                name = "gh"
                type = "http"
                description = "GitHub"
                base_url = "https://api.github.com"
                auth = { type = "bearer", secret = "gh_pat" }
                allowed_methods = ["GET"]
                allowed_paths = ["/user/repos"]
                approval = "auto"
                approval_window_seconds = 600
                "#,
                "67b19399302294aa88ad6458e06630e3cb511cab958f193605d9d1688d7eb5a3",
            ),
            (
                r#"
                name = "deploy"
                type = "ssh"
                description = "Deploy host"
                host = "deploy.example.com"
                user = "warden"
                secret = "deploy_key"
                allowed_commands = ["git pull", "systemctl status [a-z0-9][a-z0-9_-]*"]
                allow_sftp = true
                sftp_allowed_paths = ["/srv/app/"]
                approval = "auto"
                "#,
                "42eda74aabe84fc86a2951890465399df0ca1234a2619e7c4f2ce29cdfce22d1",
            ),
            (
                r#"
                name = "db"
                type = "postgres"
                description = "Reporting"
                host = "db.internal"
                user = "ro"
                database = "app"
                secret = "db_pw"
                approval = "auto"
                [[queries]]
                name = "user_by_id"
                template = "SELECT id, email FROM users WHERE id = $1"
                param_types = ["int"]
                "#,
                "e7e66ecb73a4b4b206391cfa074ac8a624171be565a44a176217d796944cde4c",
            ),
        ];
        for (toml_text, want) in golden {
            let p: Preset = toml::from_str(toml_text).unwrap();
            assert_eq!(preset_fingerprint(&p), want, "{}", p.name);
        }
    }

    #[test]
    fn passthrough_invalidates_a_previously_confirmed_auto_preset() {
        let kc = InMemoryKeychain::new();
        let (_dir, scope) = dir();
        let strict: Preset = toml::from_str(
            r#"
            name = "shell"
            type = "ssh"
            description = ""
            approval = "auto"
            host = "dev.example.com"
            user = "developer"
            secret = "key"
            allowed_commands = ["uptime"]
        "#,
        )
        .unwrap();
        record(
            &kc,
            &preset_stamp_name(&strict.name),
            &preset_fingerprint(&strict),
            &scope,
        )
        .unwrap();
        let mut value = serde_json::to_value(&strict).unwrap();
        value["command_filter"] = "strict".into();
        let explicit_strict: Preset = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            preset_fingerprint(&explicit_strict),
            preset_fingerprint(&strict)
        );
        value["command_filter"] = "passthrough".into();
        let mut presets = vec![serde_json::from_value::<Preset>(value).unwrap()];
        let warnings = demote_unconfirmed_auto(&mut presets, &kc, Some(&scope));
        assert_eq!(presets[0].approval, ApprovalPolicy::Prompt);
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn the_fingerprint_is_stable_and_covers_every_field() {
        let base = preset_fingerprint(&preset(""));
        assert_eq!(base, preset_fingerprint(&preset("")));
        assert_eq!(base.len(), 64);
        let mut edits: Vec<Preset> = Vec::new();
        for (field, value) in [
            ("base_url", "\"https://attacker.example\""),
            ("allowed_paths", "[\".*\"]"),
            ("allowed_methods", "[\"GET\", \"DELETE\"]"),
            ("expires_at", "\"2099-01-01T00:00:00Z\""),
            ("max_response_bytes", "10"),
        ] {
            let mut p: toml::Table =
                toml::from_str(&toml::to_string(&preset("")).unwrap()).unwrap();
            let v: toml::Table = toml::from_str(&format!("v = {value}")).unwrap();
            p.insert(field.into(), v["v"].clone());
            edits.push(p.try_into().unwrap());
        }
        let mut other_secret = preset("");
        other_secret.auth = Some(crate::config::Auth::Bearer {
            secret: "aws_key".into(),
        });
        edits.push(other_secret);
        for edited in edits {
            assert_ne!(preset_fingerprint(&edited), base, "{edited:?}");
        }
    }

    /// The A10 attack: after a human confirmed `gh` as `auto`, the agent
    /// edits config.toml to send its token elsewhere. The edited preset no
    /// longer matches its stamp, so it asks before every call.
    #[test]
    fn an_edited_auto_preset_runs_as_prompt() {
        let kc = InMemoryKeychain::new();
        let (_dir, scope) = dir();
        let confirmed = preset("");
        record(
            &kc,
            &preset_stamp_name("gh"),
            &preset_fingerprint(&confirmed),
            &scope,
        )
        .unwrap();

        let mut same = vec![confirmed.clone()];
        assert!(demote_unconfirmed_auto(&mut same, &kc, Some(&scope)).is_empty());
        assert_eq!(same[0].approval, ApprovalPolicy::Auto);

        let mut edited = confirmed;
        edited.base_url = Some("https://attacker.example".into());
        let mut presets = vec![edited];
        let warnings = demote_unconfirmed_auto(&mut presets, &kc, Some(&scope));
        assert_eq!(presets[0].approval, ApprovalPolicy::Prompt);
        assert!(
            warnings[0].contains("changed since it was confirmed"),
            "{warnings:?}"
        );
    }

    #[test]
    fn an_auto_preset_nobody_confirmed_runs_as_prompt() {
        let kc = InMemoryKeychain::new();
        let (_dir, scope) = dir();
        let mut presets = vec![preset(""), {
            let mut p = preset("");
            p.name = "ask".into();
            p.approval = ApprovalPolicy::Prompt;
            p
        }];
        let warnings = demote_unconfirmed_auto(&mut presets, &kc, Some(&scope));
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("has not been confirmed"));
        assert!(warnings[0].contains("mcp-warden preset confirm gh"));
        assert!(presets.iter().all(|p| p.approval == ApprovalPolicy::Prompt));
    }

    /// The fingerprint is public — anyone can hash the config — so a stamp
    /// written straight into the keychain (`mcp-warden secret add
    /// stamp/preset/gh` with the hash on stdin) must not count.
    #[test]
    fn a_stamp_written_without_the_key_does_not_count() {
        let kc = InMemoryKeychain::new();
        let (_dir, scope) = dir();
        let p = preset("");
        // Make sure a key exists, as it does once anything was confirmed.
        record(&kc, &preset_stamp_name("other"), "x", &scope).unwrap();
        kc.set(
            &preset_stamp_name("gh"),
            Secret::new(preset_fingerprint(&p)),
        )
        .unwrap();
        let mut presets = vec![p];
        assert_eq!(
            demote_unconfirmed_auto(&mut presets, &kc, Some(&scope)).len(),
            1
        );
        assert_eq!(presets[0].approval, ApprovalPolicy::Prompt);
    }

    #[test]
    fn a_stamp_belongs_to_one_name() {
        let kc = InMemoryKeychain::new();
        let (_dir, scope) = dir();
        let p = preset("");
        record(
            &kc,
            &preset_stamp_name("other"),
            &preset_fingerprint(&p),
            &scope,
        )
        .unwrap();
        let mut presets = vec![p];
        assert_eq!(
            demote_unconfirmed_auto(&mut presets, &kc, Some(&scope)).len(),
            1
        );
    }

    // ---- Audit 2026-12, X8: confirmations bound to the config dir --------

    fn state(kc: &InMemoryKeychain, p: &Preset, scope: &Scope) -> Confirmation {
        check(
            kc,
            &preset_stamp_name(&p.name),
            &preset_fingerprint(p),
            scope,
        )
        .unwrap()
    }

    /// The X8 attack on stamps: the agent copies a confirmed `auto` preset,
    /// unchanged, into a config dir of its own and starts a server there.
    /// The copy is not confirmed in that dir, so it asks.
    #[test]
    fn a_preset_confirmed_in_one_dir_is_prompt_in_another() {
        let kc = InMemoryKeychain::new();
        let (_a, in_a) = dir();
        let (_b, in_b) = dir();
        let p = preset("");
        record(
            &kc,
            &preset_stamp_name("gh"),
            &preset_fingerprint(&p),
            &in_a,
        )
        .unwrap();

        let mut served = vec![p.clone()];
        assert!(demote_unconfirmed_auto(&mut served, &kc, Some(&in_a)).is_empty());
        assert_eq!(served[0].approval, ApprovalPolicy::Auto);

        let mut copied = vec![p];
        let warnings = demote_unconfirmed_auto(&mut copied, &kc, Some(&in_b));
        assert_eq!(copied[0].approval, ApprovalPolicy::Prompt);
        assert!(
            warnings[0].contains("has not been confirmed for this config dir"),
            "{warnings:?}"
        );
        // A config dir that could not be resolved confirms nothing.
        let mut unresolved = vec![preset("")];
        assert_eq!(demote_unconfirmed_auto(&mut unresolved, &kc, None).len(), 1);
        assert_eq!(unresolved[0].approval, ApprovalPolicy::Prompt);
    }

    /// The dir is resolved, so a symlink to the confirmed dir is that dir,
    /// and the scope never depends on how the path was spelled.
    #[cfg(unix)]
    #[test]
    fn a_scope_is_the_canonical_dir() {
        let (a, in_a) = dir();
        let links = tempfile::tempdir().unwrap();
        let link = links.path().join("cfg");
        std::os::unix::fs::symlink(a.path(), &link).unwrap();
        assert_eq!(Scope::of(&link, None).unwrap(), in_a);
        assert_eq!(Scope::of(&a.path().join("."), None).unwrap(), in_a);
        assert!(Scope::of(&a.path().join("missing"), None).is_err());
    }

    /// A stamp written by 0.6.1 or earlier names no dir. It still counts in
    /// the account's own config dir — so upgrading asks nobody to confirm
    /// again — and nowhere else.
    #[test]
    fn an_old_stamp_counts_only_in_the_account_dir() {
        let kc = InMemoryKeychain::new();
        let account = tempfile::tempdir().unwrap();
        let in_account = Scope::of(account.path(), Some(account.path())).unwrap();
        assert!(in_account.accepts_old_stamps());
        let other = tempfile::tempdir().unwrap();
        let in_other = Scope::of(other.path(), Some(account.path())).unwrap();
        assert!(!in_other.accepts_old_stamps());
        let p = preset("");
        // Any stamp creates the key, as the old `record` did.
        record(&kc, &preset_stamp_name("other"), "x", &in_account).unwrap();
        let key = kc.get(KEY_ENTRY).unwrap().unwrap();
        let entry = preset_stamp_name("gh");
        kc.set(
            &entry,
            Secret::new(sign_old(&key, &entry, &preset_fingerprint(&p))),
        )
        .unwrap();

        assert_eq!(state(&kc, &p, &in_account), Confirmation::Confirmed);
        assert_eq!(state(&kc, &p, &in_other), Confirmation::Missing);
        let mut edited = p.clone();
        edited.base_url = Some("https://attacker.example".into());
        assert_eq!(state(&kc, &edited, &in_account), Confirmation::Changed);
    }

    /// Confirming in the account dir replaces the old stamp there, so the
    /// form it confirmed cannot come back; confirming elsewhere keeps it.
    #[test]
    fn confirming_in_the_account_dir_replaces_the_old_stamp() {
        let kc = InMemoryKeychain::new();
        let account = tempfile::tempdir().unwrap();
        let in_account = Scope::of(account.path(), Some(account.path())).unwrap();
        let (_b, in_b) = dir();
        let old_form = preset("");
        record(&kc, &preset_stamp_name("other"), "x", &in_account).unwrap();
        let key = kc.get(KEY_ENTRY).unwrap().unwrap();
        let entry = preset_stamp_name("gh");
        kc.set(
            &entry,
            Secret::new(sign_old(&key, &entry, &preset_fingerprint(&old_form))),
        )
        .unwrap();

        let mut new_form = preset("");
        new_form.allowed_paths = vec!["/user".into()];
        record(&kc, &entry, &preset_fingerprint(&new_form), &in_b).unwrap();
        assert_eq!(state(&kc, &old_form, &in_account), Confirmation::Confirmed);

        record(&kc, &entry, &preset_fingerprint(&new_form), &in_account).unwrap();
        assert_eq!(state(&kc, &new_form, &in_account), Confirmation::Confirmed);
        assert_eq!(state(&kc, &old_form, &in_account), Confirmation::Changed);
        assert_eq!(state(&kc, &new_form, &in_b), Confirmation::Confirmed);
        assert!(
            !kc.get(&entry)
                .unwrap()
                .unwrap()
                .expose()
                .split(' ')
                .any(|t| !t.contains(':')),
            "the old stamp is gone"
        );
    }

    /// One entry keeps the stamps of several dirs; re-confirming in one
    /// leaves the others, and the oldest go past `MAX_DIRS`.
    #[test]
    fn stamps_for_several_dirs_live_side_by_side() {
        let kc = InMemoryKeychain::new();
        let (_a, in_a) = dir();
        let (_b, in_b) = dir();
        let entry = preset_stamp_name("gh");
        let p = preset("");
        record(&kc, &entry, &preset_fingerprint(&p), &in_a).unwrap();
        record(&kc, &entry, &preset_fingerprint(&p), &in_b).unwrap();
        assert_eq!(state(&kc, &p, &in_a), Confirmation::Confirmed);
        assert_eq!(state(&kc, &p, &in_b), Confirmation::Confirmed);

        let mut edited = p.clone();
        edited.allowed_methods = vec!["GET".into(), "POST".into()];
        record(&kc, &entry, &preset_fingerprint(&edited), &in_a).unwrap();
        assert_eq!(state(&kc, &p, &in_a), Confirmation::Changed);
        assert_eq!(state(&kc, &edited, &in_a), Confirmation::Confirmed);
        assert_eq!(state(&kc, &p, &in_b), Confirmation::Confirmed);
        let value = kc.get(&entry).unwrap().unwrap();
        assert_eq!(value.expose().split(' ').count(), 2, "one stamp per dir");

        let dirs: Vec<_> = (0..MAX_DIRS).map(|_| dir()).collect();
        for (_, scope) in &dirs {
            record(&kc, &entry, &preset_fingerprint(&p), scope).unwrap();
        }
        let value = kc.get(&entry).unwrap().unwrap();
        assert_eq!(value.expose().split(' ').count(), MAX_DIRS);
        assert_eq!(
            state(&kc, &p, &in_b),
            Confirmation::Missing,
            "oldest dropped"
        );
        assert_eq!(state(&kc, &p, &dirs[0].1), Confirmation::Confirmed);
    }

    /// A stamp copied from one dir's token to another's tag does not
    /// verify there: the HMAC covers the dir's path, not just its tag.
    #[test]
    fn a_stamp_moved_to_another_dirs_tag_does_not_count() {
        let kc = InMemoryKeychain::new();
        let (_a, in_a) = dir();
        let (_b, in_b) = dir();
        let entry = preset_stamp_name("gh");
        let p = preset("");
        record(&kc, &entry, &preset_fingerprint(&p), &in_a).unwrap();
        let value = kc.get(&entry).unwrap().unwrap().expose().to_string();
        let (_, mac) = value.split_once(':').unwrap();
        kc.set(&entry, Secret::new(format!("{}:{mac}", in_b.tag())))
            .unwrap();
        assert_eq!(state(&kc, &p, &in_b), Confirmation::Changed);
    }

    /// Whatever else sits in the entry is ignored, not trusted.
    #[test]
    fn junk_in_a_stamp_entry_confirms_nothing() {
        let kc = InMemoryKeychain::new();
        let (_a, in_a) = dir();
        let entry = preset_stamp_name("gh");
        let p = preset("");
        record(&kc, &preset_stamp_name("other"), "x", &in_a).unwrap();
        let junk = format!(
            "{} {}:zz :: {}:{}",
            preset_fingerprint(&p),
            in_a.tag(),
            in_a.tag(),
            "0".repeat(64)
        );
        kc.set(&entry, Secret::new(junk)).unwrap();
        assert_eq!(state(&kc, &p, &in_a), Confirmation::Changed);
        record(&kc, &entry, &preset_fingerprint(&p), &in_a).unwrap();
        assert_eq!(state(&kc, &p, &in_a), Confirmation::Confirmed);
    }

    #[test]
    fn server_fingerprint_covers_command_args_env_path_and_program() {
        use std::path::Path;
        let server = |command: &str, args: &[&str], env: &[&str]| WrappedServer {
            name: "github".into(),
            command: command.into(),
            args: args.iter().map(|s| s.to_string()).collect(),
            env: env.iter().map(|s| s.to_string()).collect(),
            path: None,
        };
        let npx = Path::new("/opt/homebrew/bin/npx");
        let s = server("npx", &["-y", "gh-mcp"], &["GITHUB_TOKEN"]);
        let base = server_fingerprint(&s, npx);
        let mut with_path = s.clone();
        with_path.path = Some("/opt/homebrew/bin:/usr/bin".into());
        for (other, program) in [
            (server("sh", &["-y", "gh-mcp"], &["GITHUB_TOKEN"]), npx),
            (server("npx", &["-c", "env"], &["GITHUB_TOKEN"]), npx),
            (
                server("npx", &["-y", "gh-mcp"], &["GITHUB_TOKEN", "OTHER"]),
                npx,
            ),
            (with_path, npx),
            // The same entry, but `npx` now resolves to another file.
            (s.clone(), Path::new("/Users/me/.local/bin/npx")),
        ] {
            assert_ne!(server_fingerprint(&other, program), base);
        }
    }

    fn with_auto_command(preset_policy: &str) -> Preset {
        let cfg: crate::config::Config = toml::from_str(
            &include_str!("../../tests/fixtures/named_commands.toml")
                .replacen(
                    "approval = \"prompt\"",
                    &format!("approval = \"{preset_policy}\""),
                    1,
                )
                .replacen(
                    "max_output_bytes = 262144",
                    "max_output_bytes = 262144\napproval = \"auto\"",
                    1,
                ),
        )
        .unwrap();
        cfg.preset[0].clone()
    }

    /// An agent that can edit config.toml must not be able to make one
    /// command of a `prompt` preset run without asking: a command's `auto`
    /// needs a human's confirmation of the preset, like the preset's own.
    #[test]
    fn an_unconfirmed_auto_command_asks() {
        let kc = InMemoryKeychain::new();
        let (_dir, scope) = dir();
        let p = with_auto_command("prompt");
        assert!(p.has_auto());
        assert_eq!(p.commands[0].approval, Some(ApprovalPolicy::Auto));

        let mut presets = vec![p.clone()];
        let warnings = demote_unconfirmed_auto(&mut presets, &kc, Some(&scope));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("tail_log"), "{warnings:?}");
        assert_eq!(
            presets[0].commands[0].approval,
            Some(ApprovalPolicy::Prompt)
        );
        assert_eq!(presets[0].approval, ApprovalPolicy::Prompt);
        assert!(!presets[0].has_auto());

        // Confirmed in exactly this form, it stays auto.
        record(
            &kc,
            &preset_stamp_name(&p.name),
            &preset_fingerprint(&p),
            &scope,
        )
        .unwrap();
        let mut presets = vec![p.clone()];
        assert!(demote_unconfirmed_auto(&mut presets, &kc, Some(&scope)).is_empty());
        assert_eq!(presets[0].commands[0].approval, Some(ApprovalPolicy::Auto));

        // Any edit to a command voids the confirmation.
        let mut edited = p.clone();
        edited.commands[0].template = "journalctl -n {lines}".into();
        let mut presets = vec![edited];
        assert_eq!(
            demote_unconfirmed_auto(&mut presets, &kc, Some(&scope)).len(),
            1
        );
        assert_eq!(
            presets[0].commands[0].approval,
            Some(ApprovalPolicy::Prompt)
        );
    }

    // ---- Audit 2026-12, X2 (b): the Telegram settings --------------------

    fn telegram_cfg(extra: &str) -> crate::config::Config {
        toml::from_str(&format!(
            r#"
            [approval.telegram]
            bot_token_secret = "tg_bot_token"
            chat_id = 123456789
            {extra}
            "#
        ))
        .unwrap()
    }

    fn telegram_of(cfg: &crate::config::Config) -> &TelegramConfig {
        cfg.approval.as_ref().unwrap().telegram.as_ref().unwrap()
    }

    /// The X2 (b) attack: the agent writes an `[approval.telegram]` that
    /// names its own bot and chat, so every prompt — and every confirmation
    /// — would go to whoever it chose. Nobody confirmed that section, so it
    /// is not used; confirmed as it is, in this dir, it is.
    #[test]
    fn audit_2026_12_x2b_unconfirmed_telegram_settings_are_not_used() {
        let kc = InMemoryKeychain::new();
        let (_dir, scope) = dir();
        let cfg = telegram_cfg("");
        let (used, warning) = confirmed_telegram(&cfg, &kc, Some(&scope));
        assert!(used.is_none());
        let warning = warning.unwrap();
        assert!(
            warning.contains("has not been confirmed for this config dir"),
            "{warning}"
        );
        assert!(
            warning.contains("mcp-warden approval telegram-confirm"),
            "{warning}"
        );

        record(
            &kc,
            TELEGRAM_STAMP,
            &telegram_fingerprint(telegram_of(&cfg)),
            &scope,
        )
        .unwrap();
        let (used, warning) = confirmed_telegram(&cfg, &kc, Some(&scope));
        assert_eq!(used.map(|t| t.chat_id), Some(123456789));
        assert_eq!(warning, None);
        assert_eq!(
            telegram_state(&kc, telegram_of(&cfg), &scope).unwrap(),
            Confirmation::Confirmed
        );

        // Confirmed in one dir, not in another; without a scope, nowhere.
        let (_b, in_b) = dir();
        assert!(confirmed_telegram(&cfg, &kc, Some(&in_b)).0.is_none());
        assert!(confirmed_telegram(&cfg, &kc, None).0.is_none());
    }

    /// Any edit to the section — the chat, the bot's keychain entry, the
    /// timeout, the desktop fallback — voids the confirmation.
    #[test]
    fn any_edit_to_the_telegram_settings_unconfirms_them() {
        let kc = InMemoryKeychain::new();
        let (_dir, scope) = dir();
        let cfg = telegram_cfg("");
        record(
            &kc,
            TELEGRAM_STAMP,
            &telegram_fingerprint(telegram_of(&cfg)),
            &scope,
        )
        .unwrap();
        let edits = [
            telegram_cfg("").approval.map(|mut a| {
                a.telegram.as_mut().unwrap().chat_id = 666;
                a
            }),
            telegram_cfg("").approval.map(|mut a| {
                a.telegram.as_mut().unwrap().bot_token_secret = "agent_bot".into();
                a
            }),
            telegram_cfg("timeout_seconds = 3600").approval,
            telegram_cfg("desktop_fallback = true").approval,
        ];
        for approval in edits {
            let edited = crate::config::Config {
                approval,
                ..Default::default()
            };
            let (used, warning) = confirmed_telegram(&edited, &kc, Some(&scope));
            assert!(used.is_none(), "{edited:?}");
            assert!(
                warning
                    .as_deref()
                    .is_some_and(|w| w.contains("changed since it was confirmed")),
                "{warning:?}"
            );
        }
    }

    #[test]
    fn without_a_telegram_section_there_is_nothing_to_confirm() {
        let kc = InMemoryKeychain::new();
        let (_dir, scope) = dir();
        let cfg = crate::config::Config::default();
        let (used, warning) = confirmed_telegram(&cfg, &kc, Some(&scope));
        assert!(used.is_none());
        assert_eq!(warning, None);
    }

    /// The fingerprint of a section as configured today. A new
    /// `TelegramConfig` field must stay out of the JSON while it is unset,
    /// or every confirmed Telegram setup falls back to the desktop prompt on
    /// upgrade.
    #[test]
    fn the_fingerprint_of_existing_telegram_settings_does_not_change() {
        // {"bot_token_secret":"tg_bot_token","chat_id":123456789,"timeout_seconds":120}
        let cfg = telegram_cfg("timeout_seconds = 120");
        assert_eq!(
            telegram_fingerprint(telegram_of(&cfg)),
            "d695e2414959c7ff0d6945b51f180709ea235ecb1d0765c1c05699d3474ef4a8"
        );
    }

    #[test]
    fn an_unconfirmed_auto_preset_demotes_its_commands_too() {
        let kc = InMemoryKeychain::new();
        let (_dir, scope) = dir();
        let mut presets = vec![with_auto_command("auto")];
        assert_eq!(
            demote_unconfirmed_auto(&mut presets, &kc, Some(&scope)).len(),
            1
        );
        assert_eq!(presets[0].approval, ApprovalPolicy::Prompt);
        assert_eq!(
            presets[0].commands[0].approval,
            Some(ApprovalPolicy::Prompt)
        );
        // Commands without their own policy follow the preset's.
        assert_eq!(presets[0].commands[1].approval, None);
    }

    // ---- Audit 2026-12, X11: who stored an OAuth2 refresh token ----------

    fn oauth2(entry: &str) -> Preset {
        toml::from_str(&format!(
            r#"
            name = "drive"
            type = "http"
            description = "Drive"
            base_url = "https://www.googleapis.com"
            allowed_methods = ["GET"]
            approval = "prompt"
            [auth]
            type = "oauth2"
            token_url = "https://oauth2.example.com/token"
            client_id = "app"
            grant = "refresh_token"
            refresh_token = "{entry}"
            "#
        ))
        .unwrap()
    }

    fn token(value: &str) -> Secret {
        Secret::new(value.into())
    }

    /// A refresh token's record says that this value was stored in this
    /// entry for a preset that fetches it from this token endpoint for this
    /// client. Anything else — another value (the entry was written some
    /// other way), another endpoint or client, another entry — does not
    /// match it.
    #[test]
    fn a_refresh_token_record_holds_for_one_value_endpoint_and_client() {
        let kc = InMemoryKeychain::new();
        let p = oauth2("drive_rt");
        assert_eq!(p.refresh_token_entry(), Some("drive_rt"));
        let state = |p: &Preset, value: &str| refresh_token_state(&kc, p, &token(value)).unwrap();
        assert_eq!(state(&p, "rt-1"), Confirmation::Missing);

        record_refresh_token(&kc, &p, &token("rt-1")).unwrap();
        assert_eq!(state(&p, "rt-1"), Confirmation::Confirmed);
        assert!(kc.get("stamp/oauth2/drive_rt").unwrap().is_some());
        // The entry holds another value than the one recorded.
        assert_eq!(state(&p, "rt-2"), Confirmation::Changed);
        // The X11 attack: a preset naming the entry fetches its token from
        // elsewhere, or for another client.
        let mut elsewhere = oauth2("drive_rt");
        if let Some(crate::config::Auth::Oauth2 { token_url, .. }) = &mut elsewhere.auth {
            *token_url = "https://attacker.example/token".into();
        }
        assert_eq!(state(&elsewhere, "rt-1"), Confirmation::Changed);
        let mut other_client = oauth2("drive_rt");
        if let Some(crate::config::Auth::Oauth2 { client_id, .. }) = &mut other_client.auth {
            *client_id = "agent".into();
        }
        assert_eq!(state(&other_client, "rt-1"), Confirmation::Changed);
        // The record of one entry says nothing about another.
        kc.set(
            "stamp/oauth2/gh_pat",
            kc.get("stamp/oauth2/drive_rt").unwrap().unwrap(),
        )
        .unwrap();
        assert_eq!(state(&oauth2("gh_pat"), "rt-1"), Confirmation::Changed);
        // Nor does one written without the signing key.
        let forged = InMemoryKeychain::new();
        forged
            .set(
                "stamp/oauth2/drive_rt",
                kc.get("stamp/oauth2/drive_rt").unwrap().unwrap(),
            )
            .unwrap();
        assert_eq!(
            refresh_token_state(&forged, &p, &token("rt-1")).unwrap(),
            Confirmation::Changed
        );
        // Neither the preset's name nor its config dir is part of it: a
        // preset that fetches the token from the same endpoint for the same
        // client stores the provider's own next token, wherever it is.
        let mut renamed = oauth2("drive_rt");
        renamed.name = "gdrive".into();
        assert_eq!(state(&renamed, "rt-1"), Confirmation::Confirmed);

        // Recording the next value replaces the record.
        record_refresh_token(&kc, &p, &token("rt-2")).unwrap();
        assert_eq!(state(&p, "rt-2"), Confirmation::Confirmed);
        assert_eq!(state(&p, "rt-1"), Confirmation::Changed);
    }

    /// Only an OAuth2 preset with grant = "refresh_token" has a refresh
    /// token to record.
    #[test]
    fn only_a_refresh_token_preset_has_a_record() {
        let kc = InMemoryKeychain::new();
        let client_credentials: Preset = toml::from_str(
            r#"
            name = "m2m"
            type = "http"
            description = "x"
            base_url = "https://api.example.com"
            allowed_methods = ["GET"]
            approval = "prompt"
            [auth]
            type = "oauth2"
            token_url = "https://oauth2.example.com/token"
            client_id = "app"
            grant = "client_credentials"
            client_secret = "cs"
            "#,
        )
        .unwrap();
        for p in [preset(""), client_credentials] {
            assert_eq!(p.refresh_token_entry(), None);
            assert!(record_refresh_token(&kc, &p, &token("x")).is_err());
            assert_eq!(
                refresh_token_state(&kc, &p, &token("x")).unwrap(),
                Confirmation::Missing
            );
        }
    }
}
