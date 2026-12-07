//! OAuth 2.0 access tokens for `auth = { type = "oauth2", … }` presets.
//!
//! A token is minted for every call and dropped after it: nothing is cached
//! in memory between calls (invariant 8). The token endpoint is treated as
//! untrusted: no redirects are followed, at most 64 KiB of answer is read,
//! a call that stalls ends after 15 seconds, and an error says only the
//! status and the RFC 6749 `error` code — never the body or its
//! `error_description`, which a hostile endpoint could fill with the
//! credentials it was sent.

use mcp_warden_core::config::{Auth, ClientAuth, OAuth2Grant, Preset};
use mcp_warden_core::error::{Result, WardenError};
use mcp_warden_core::fslock::{FileLock, name_for};
use mcp_warden_core::keychain::KeychainStore;
use mcp_warden_core::secret::Secret;
use mcp_warden_core::stamp::Confirmation;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// The most of a token endpoint's answer that is read.
pub const MAX_TOKEN_RESPONSE_BYTES: u64 = 64 * 1024;
/// The longest access or refresh token accepted.
pub const MAX_TOKEN_CHARS: usize = 16 * 1024;
/// How long a token request may take, at most.
pub const MAX_TOKEN_SECONDS: u64 = 15;
/// How long a call waits for another process using the same refresh token.
const LOCK_WAIT: Duration = Duration::from_secs(30);

/// What a token request produced.
pub struct Minted {
    pub access_token: Secret,
    /// The refresh tokens this call saw — read from the keychain, or sent
    /// back by the endpoint — so an echo of any of them is scrubbed.
    pub refresh_tokens: Vec<Secret>,
}

/// Mint an access token for `preset`. `client_secret` was read from the
/// keychain by the caller; a refresh token is read here, under a lock
/// shared with every other mcp-warden process of the account using the same
/// entry, whatever its config dir (`locks`: a lock file in the account's
/// config dir and one in the config dir, see `lock`), so two of them never
/// spend the same token. A rotated refresh token is written back only over
/// a token that was stored for this token endpoint and client
/// (`store_rotated`).
pub async fn mint(
    kc: &dyn KeychainStore,
    locks: LockDirs<'_>,
    preset: &Preset,
    client_secret: Option<&Secret>,
) -> Result<Minted> {
    let Some(Auth::Oauth2 {
        grant,
        token_url,
        client_id,
        refresh_token,
        scopes,
        client_auth,
        ..
    }) = &preset.auth
    else {
        return Err(WardenError::Validation(
            "preset is not an oauth2 preset".into(),
        ));
    };
    let mut form: Vec<(&str, String)> = Vec::new();
    let mut refresh_tokens = Vec::new();
    let _guards = match (grant, refresh_token) {
        (OAuth2Grant::RefreshToken, Some(entry)) => {
            let guards = lock(locks, entry).await?;
            let token = kc.get(entry)?.ok_or_else(|| WardenError::MissingSecret {
                preset: preset.name.clone(),
                secret: entry.clone(),
            })?;
            form.push(("grant_type", "refresh_token".into()));
            form.push(("refresh_token", token.expose().to_string()));
            refresh_tokens.push(token);
            Some(guards)
        }
        (OAuth2Grant::RefreshToken, None) => {
            return Err(WardenError::Validation(
                "oauth2 refresh_token grant without refresh_token".into(),
            ));
        }
        (OAuth2Grant::ClientCredentials, _) => {
            form.push(("grant_type", "client_credentials".into()));
            None
        }
    };
    if !scopes.is_empty() {
        form.push(("scope", scopes.join(" ")));
    }

    let timeout = preset
        .timeout_seconds
        .map_or(MAX_TOKEN_SECONDS, |t| t.clamp(1, MAX_TOKEN_SECONDS));
    // A loopback `http://` token endpoint gets the client secret and the
    // refresh token in clear text: never through a proxy (audit 2026-11-09,
    // H5).
    let client = crate::executor::http::direct_if_plain(
        reqwest::Client::builder(),
        token_url.starts_with("http://"),
    )
    .redirect(reqwest::redirect::Policy::none())
    .timeout(Duration::from_secs(timeout))
    .user_agent(format!("mcp-warden/{}", env!("CARGO_PKG_VERSION")))
    .build()
    .map_err(|e| WardenError::Executor(e.to_string()))?;
    let mut request = client.post(token_url);
    match (client_auth, client_secret) {
        // RFC 6749 §2.3.1: both form-encoded, then HTTP Basic.
        (ClientAuth::Basic, Some(secret)) => {
            request =
                request.basic_auth(form_encode(client_id), Some(form_encode(secret.expose())));
        }
        (ClientAuth::Body, Some(secret)) => {
            form.push(("client_id", client_id.clone()));
            form.push(("client_secret", secret.expose().to_string()));
        }
        (_, None) => form.push(("client_id", client_id.clone())),
    }
    let request = request.form(&form);
    for (_, value) in &mut form {
        zeroize::Zeroize::zeroize(value);
    }

    let response = request.send().await.map_err(|e| {
        WardenError::Executor(format!(
            "oauth2 token endpoint: {}",
            super::http::error_text(e)
        ))
    })?;
    let status = response.status().as_u16();
    let body = super::response::read_limited(response, MAX_TOKEN_RESPONSE_BYTES)
        .await
        .ok_or_else(|| {
            WardenError::Executor(format!(
                "oauth2 token endpoint answered more than {MAX_TOKEN_RESPONSE_BYTES} bytes"
            ))
        })?;
    let (access_token, rotated) = parse_answer(status, &zeroize::Zeroizing::new(body))?;
    if let Some(rotated) = rotated {
        // A provider that rotates refresh tokens has just made the stored
        // one unusable, so the new one is written back while the lock is
        // still held. If that fails, so does the call: going on would leave
        // a dead token in the keychain without anyone knowing.
        if let (OAuth2Grant::RefreshToken, Some(entry)) = (grant, refresh_token)
            && let Some(old) = refresh_tokens.first()
            && old.expose() != rotated.expose()
        {
            store_rotated(kc, preset, entry, old, &rotated)?;
        }
        refresh_tokens.push(rotated);
    }
    Ok(Minted {
        access_token,
        refresh_tokens,
    })
}

/// Write `token`, the provider's new refresh token, over `old` in `entry`
/// — but only if `old` was stored there as the refresh token of this token
/// endpoint and client (`stamp::refresh_token_state`): by `secret add`, or
/// by the rotation before. Config validation keeps an entry to one preset
/// within one config, but a preset in another config dir, one an agent
/// wrote, may name any entry, and its token endpoint would replace the
/// user's credential with a token of its choosing, unasked (audit 2026-12,
/// X11). The record moves to the new token first, so a failure in between
/// leaves a token that no record matches: the next rotation is refused
/// rather than trusted.
fn store_rotated(
    kc: &dyn KeychainStore,
    preset: &Preset,
    entry: &str,
    old: &Secret,
    token: &Secret,
) -> Result<()> {
    let name = &preset.name;
    // Config validation already keeps reserved names out; never write one.
    if mcp_warden_core::stamp::is_reserved_name(entry) {
        return Err(WardenError::Validation(format!(
            "preset '{name}': refusing to write a rotated refresh token to '{entry}'"
        )));
    }
    if !matches!(
        mcp_warden_core::stamp::refresh_token_state(kc, preset, old),
        Ok(Confirmation::Confirmed)
    ) {
        tracing::warn!(
            "preset '{name}': the provider rotated the refresh token, but '{entry}' does not hold \
             a token stored for this preset's token endpoint and client, so the new one is not \
             written to it"
        );
        return Err(WardenError::Executor(format!(
            "the provider sent a new refresh token, but '{entry}' does not hold a refresh token \
             stored for preset '{name}' (its token_url and client_id), so it is not written \
             there; the stored token may no longer work — authorise again and run `mcp-warden \
             secret add {entry}` with this preset in the config"
        )));
    }
    mcp_warden_core::stamp::record_refresh_token(kc, preset, token)
        .and_then(|()| kc.set(entry, Secret::new(token.expose().to_string())))
        .map_err(|e| {
            tracing::error!(
                "preset '{name}': the provider rotated the refresh token but it could not be \
                 stored in '{entry}': {e}"
            );
            WardenError::Executor(format!(
                "the provider rotated the refresh token, but storing it in '{entry}' failed \
                 ({e}); the stored token may no longer work — authorise again and run \
                 `mcp-warden secret add {entry}`"
            ))
        })
}

/// The token endpoint's answer, read: the access token and any rotated
/// refresh token, or the error to report — the status and the RFC 6749
/// `error` code, never anything else from the body. Pure, so it can be
/// fuzzed.
pub fn parse_answer(status: u16, body: &[u8]) -> Result<(Secret, Option<Secret>)> {
    let json: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if status != 200 {
        let code = json
            .get("error")
            .and_then(Value::as_str)
            .filter(|c| {
                !c.is_empty()
                    && c.len() <= 64
                    && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            })
            .map(|c| format!(" ({c})"))
            .unwrap_or_default();
        return Err(WardenError::Executor(format!(
            "oauth2 token endpoint answered {status}{code}"
        )));
    }
    let access_token = token_field(&json, "access_token")?.ok_or_else(|| {
        WardenError::Executor("oauth2 token endpoint sent no access_token".into())
    })?;
    if let Some(kind) = json.get("token_type")
        && !kind
            .as_str()
            .is_some_and(|k| k.eq_ignore_ascii_case("bearer"))
    {
        return Err(WardenError::Executor(
            "oauth2 token endpoint sent a token_type other than bearer".into(),
        ));
    }
    Ok((access_token, token_field(&json, "refresh_token")?))
}

/// A token string from the endpoint's answer: printable ASCII without
/// spaces, at most [`MAX_TOKEN_CHARS`]. A token that is anything else —
/// with a newline that could split a header, say — is refused.
fn token_field(json: &Value, field: &str) -> Result<Option<Secret>> {
    let Some(value) = json.get(field) else {
        return Ok(None);
    };
    match value.as_str() {
        Some(t)
            if !t.is_empty()
                && t.len() <= MAX_TOKEN_CHARS
                && t.bytes().all(|b| (0x21..=0x7e).contains(&b)) =>
        {
            Ok(Some(Secret::new(t.to_string())))
        }
        _ => Err(WardenError::Executor(format!(
            "oauth2 token endpoint sent a malformed {field}"
        ))),
    }
}

/// `application/x-www-form-urlencoded`, as RFC 6749 wants for Basic.
fn form_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Where the lock files that serialise spending a refresh token live.
#[derive(Debug, Clone, Copy, Default)]
pub struct LockDirs<'a> {
    /// The account's own config dir (`cli::account_dir_for_env`), which the
    /// OS account decides: one for every mcp-warden process of the user,
    /// whatever config dir it was started on.
    pub account: Option<&'a Path>,
    /// The process's config dir, whoever started it chose.
    pub config: Option<&'a Path>,
}

/// Held while a refresh token is spent: a lock within this process, and
/// lock files other mcp-warden processes take too.
struct Guards {
    _process: tokio::sync::OwnedMutexGuard<()>,
    _files: Vec<FileLock>,
}

/// Take the locks on `entry`, always in one order: within this process,
/// then the lock file in the account's config dir, then the one in the
/// config dir.
///
/// The account's lock is what serialises servers on different config dirs:
/// whoever starts a server — an agent included — picks its config dir, but
/// not the account's. The config dir's lock still serialises processes when
/// the OS gives no account dir, and versions before this one, which take
/// only that lock. The account's lock file has a name of its own, so in the
/// default setup, where both dirs are one, the call takes two files rather
/// than waiting on itself. No process waits for the account's lock while
/// holding another lock file, so none can wait on another in a circle.
async fn lock(dirs: LockDirs<'_>, entry: &str) -> Result<Guards> {
    static IN_PROCESS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let mutex = IN_PROCESS
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| WardenError::Executor("oauth2 lock poisoned".into()))?
        .entry(entry.to_string())
        .or_default()
        .clone();
    let process = tokio::time::timeout(LOCK_WAIT, mutex.lock_owned())
        .await
        .map_err(|_| {
            WardenError::Executor("another call held the oauth2 refresh token too long".into())
        })?;
    let wanted: Vec<_> = [
        dirs.account
            .map(|d| (d.join("locks"), name_for("oauth2-account", entry))),
        dirs.config
            .map(|d| (d.join("locks"), name_for("oauth2", entry))),
    ]
    .into_iter()
    .flatten()
    .collect();
    let files = tokio::task::spawn_blocking(move || {
        wanted
            .iter()
            .map(|(dir, name)| FileLock::acquire(dir, name, LOCK_WAIT))
            .collect::<Result<Vec<_>>>()
    })
    .await
    .map_err(|e| WardenError::Executor(e.to_string()))??;
    Ok(Guards {
        _process: process,
        _files: files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::ActionExecutor;
    use crate::executor::http::{HttpRequest, HttpResponse, execute};
    use crate::testutil::{CountingApproval, CountingKeychain};
    use mcp_warden_core::approval::ApprovalDecision;
    use mcp_warden_core::audit::AuditSink;
    use mcp_warden_core::audit::sqlite_sink::LocalSqlite;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const CLIENT_SECRET: &str = "cs-SECRET-0123456789abcdef";
    const REFRESH_TOKEN: &str = "rt-REFRESH-0123456789abcdef";
    const ACCESS_TOKEN: &str = "at-ACCESS-0123456789abcdef";

    struct Setup {
        exec: ActionExecutor,
        audit: Arc<LocalSqlite>,
        preset: Preset,
        _dir: tempfile::TempDir,
    }

    /// An `auto` OAuth2 preset whose API is `api` and whose token endpoint
    /// is `token`; `auth` is the TOML of everything after `token_url`. Its
    /// refresh token, if it has one, was stored the way `secret add` stores
    /// it.
    fn setup(api: &MockServer, token: &MockServer, auth: &str) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(LocalSqlite::open(&dir.path().join("audit.db")).unwrap());
        let kc = CountingKeychain::with(&[("cs", CLIENT_SECRET), ("rt", REFRESH_TOKEN)]);
        let exec = ActionExecutor::new(
            kc.clone(),
            CountingApproval::new(ApprovalDecision::Approved),
            None,
            audit.clone(),
        );
        let preset = drive_preset(&api.uri(), &token.uri(), auth);
        if preset.refresh_token_entry().is_some() {
            mcp_warden_core::stamp::record_refresh_token(
                kc.as_ref(),
                &preset,
                &Secret::new(REFRESH_TOKEN.into()),
            )
            .unwrap();
        }
        Setup {
            exec,
            audit,
            preset,
            _dir: dir,
        }
    }

    /// `setup`'s preset, for an API at `api` and a token endpoint at
    /// `token` (base URLs).
    fn drive_preset(api: &str, token: &str, auth: &str) -> Preset {
        toml::from_str(&format!(
            r#"
            name = "drive"
            type = "http"
            description = "x"
            base_url = "{api}"
            allowed_methods = ["GET"]
            approval = "auto"
            timeout_seconds = 2
            [auth]
            type = "oauth2"
            token_url = "{token}/token"
            client_id = "app id"
            {auth}
            "#
        ))
        .unwrap()
    }

    /// Audit 2026-11-09, H5 (helper): mints a token from a loopback
    /// `http://` endpoint in a child process whose environment names a
    /// proxy.
    #[test]
    #[ignore = "helper: runs only in the child process the test below starts"]
    fn proxy_child() {
        let Ok(token_url) = std::env::var("PROXY_CHILD_TOKEN_URL") else {
            return;
        };
        let kc = mcp_warden_core::keychain::memory::InMemoryKeychain::new();
        let preset: Preset = toml::from_str(&format!(
            r#"
            name = "drive"
            type = "http"
            description = "x"
            base_url = "http://127.0.0.1:9"
            allowed_methods = ["GET"]
            approval = "auto"
            timeout_seconds = 2
            [auth]
            type = "oauth2"
            token_url = "{token_url}"
            client_id = "app"
            grant = "client_credentials"
            client_secret = "cs"
            "#
        ))
        .unwrap();
        let secret = Secret::new(CLIENT_SECRET.into());
        let _ = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(mint(&kc, LockDirs::default(), &preset, Some(&secret)));
    }

    /// The token request to a loopback `http://` endpoint carries the
    /// client secret in clear text; a proxy the caller named never gets it.
    #[test]
    fn a_plain_http_token_request_never_goes_through_the_callers_proxy() {
        use std::io::Read;
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let token_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let seen = Arc::new(std::sync::Mutex::new(String::new()));
        let seen_by_proxy = seen.clone();
        std::thread::spawn(move || {
            if let Ok((mut conn, _)) = proxy.accept() {
                conn.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut buf = [0u8; 8192];
                let n = conn.read(&mut buf).unwrap_or(0);
                *seen_by_proxy.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into();
            }
        });
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "executor::oauth2::tests::proxy_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env(
                "PROXY_CHILD_TOKEN_URL",
                format!("http://127.0.0.1:{token_port}/token"),
            )
            .env("HTTP_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap();
        assert!(out.status.success());
        let seen = seen.lock().unwrap().clone();
        assert!(
            seen.is_empty(),
            "the caller's proxy got the token request:\n{seen}"
        );
    }

    const REFRESH: &str = r#"grant = "refresh_token"
            client_secret = "cs"
            refresh_token = "rt""#;

    async fn get(s: &Setup) -> Result<HttpResponse> {
        call(&s.exec, &s.preset).await
    }

    async fn call(exec: &ActionExecutor, preset: &Preset) -> Result<HttpResponse> {
        execute(
            exec,
            preset,
            HttpRequest {
                preset_name: preset.name.clone(),
                path: "/files".into(),
                method: "GET".into(),
                body: None,
                query: None,
            },
        )
        .await
    }

    async fn token_answers(server: &MockServer, response: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(response)
            .mount(server)
            .await;
    }

    async fn api_echoes(server: &MockServer) {
        Mock::given(method("GET"))
            .respond_with(|req: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "authorization": req.headers["authorization"].to_str().unwrap(),
                }))
            })
            .mount(server)
            .await;
    }

    fn form(req: &wiremock::Request) -> HashMap<String, String> {
        url::form_urlencoded::parse(&req.body)
            .into_owned()
            .collect()
    }

    fn ok_token() -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": ACCESS_TOKEN,
            "token_type": "Bearer",
            "expires_in": 3599,
        }))
    }

    /// A token for every call (invariant 8: nothing kept between calls),
    /// sent as the bearer token; the echoed token is scrubbed.
    #[tokio::test]
    async fn every_call_mints_a_token_and_sends_it_as_bearer() {
        let (api, token) = (MockServer::start().await, MockServer::start().await);
        token_answers(&token, ok_token()).await;
        api_echoes(&api).await;
        let s = setup(&api, &token, REFRESH);
        for _ in 0..2 {
            let resp = get(&s).await.unwrap();
            assert_eq!(resp.status, 200);
            assert!(
                !resp.body.to_string().contains(ACCESS_TOKEN),
                "{}",
                resp.body
            );
        }
        let token_requests = token.received_requests().await.unwrap();
        assert_eq!(token_requests.len(), 2);
        // The audit summary (and the prompt) says where the token comes from.
        let summary = s.audit.recent(1).unwrap()[0].summary.clone();
        assert!(summary.ends_with(" (token via 127.0.0.1)"), "{summary}");
        let sent = &api.received_requests().await.unwrap()[0];
        assert_eq!(
            sent.headers["authorization"].to_str().unwrap(),
            format!("Bearer {ACCESS_TOKEN}")
        );
        let f = form(&token_requests[0]);
        assert_eq!(f["grant_type"], "refresh_token");
        assert_eq!(f["refresh_token"], REFRESH_TOKEN);
        assert!(!f.contains_key("client_secret"), "Basic by default");
        // RFC 6749 §2.3.1: form-encoded, then Basic.
        use base64::Engine;
        let basic =
            base64::engine::general_purpose::STANDARD.encode(format!("app+id:{CLIENT_SECRET}"));
        assert_eq!(
            token_requests[0].headers["authorization"].to_str().unwrap(),
            format!("Basic {basic}")
        );
    }

    #[tokio::test]
    async fn client_credentials_in_the_body() {
        let (api, token) = (MockServer::start().await, MockServer::start().await);
        token_answers(&token, ok_token()).await;
        api_echoes(&api).await;
        let s = setup(
            &api,
            &token,
            r#"grant = "client_credentials"
            client_secret = "cs"
            client_auth = "body"
            scopes = ["files.read", "files.list"]"#,
        );
        get(&s).await.unwrap();
        let req = &token.received_requests().await.unwrap()[0];
        let f = form(req);
        assert_eq!(f["grant_type"], "client_credentials");
        assert_eq!(f["client_id"], "app id");
        assert_eq!(f["client_secret"], CLIENT_SECRET);
        assert_eq!(f["scope"], "files.read files.list");
        assert!(req.headers.get("authorization").is_none());
    }

    /// A hostile or broken token endpoint: the call fails, says only the
    /// status and the error code, and nothing it was sent reaches the
    /// agent or the audit log.
    #[tokio::test]
    async fn a_hostile_token_endpoint_learns_nothing_back() {
        let cases: Vec<(ResponseTemplate, &str)> = vec![
            (
                ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "error": "invalid_grant",
                    "error_description": format!("bad {REFRESH_TOKEN} for {CLIENT_SECRET}"),
                })),
                "answered 400 (invalid_grant)",
            ),
            (
                ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "error": format!("x {REFRESH_TOKEN}"),
                })),
                "answered 400",
            ),
            (
                ResponseTemplate::new(200).set_body_string("x".repeat(70 * 1024)),
                "more than 65536 bytes",
            ),
            (
                ResponseTemplate::new(200).set_body_string("not json"),
                "no access_token",
            ),
            (
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"access_token": "abc", "token_type": "mac"})),
                "other than bearer",
            ),
            (
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"access_token": "abc\r\nX-Evil: 1"})),
                "malformed access_token",
            ),
            (
                ResponseTemplate::new(302).insert_header("location", "/elsewhere"),
                "answered 302",
            ),
            (
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"access_token": "abc"}))
                    .set_delay(Duration::from_secs(5)),
                "token endpoint",
            ),
        ];
        for (response, want) in cases {
            let (api, token) = (MockServer::start().await, MockServer::start().await);
            token_answers(&token, response).await;
            Mock::given(path("/elsewhere"))
                .respond_with(ok_token())
                .expect(0)
                .mount(&token)
                .await;
            api_echoes(&api).await;
            let s = setup(&api, &token, REFRESH);
            let err = get(&s).await.unwrap_err().to_string();
            assert!(err.contains(want), "{want}: {err}");
            let logged = format!("{:?}", s.audit.recent(1).unwrap()[0]);
            for text in [&err, &logged] {
                for secret in [REFRESH_TOKEN, CLIENT_SECRET] {
                    assert!(!text.contains(secret), "{secret} in {text}");
                }
            }
            assert!(api.received_requests().await.unwrap().is_empty(), "{want}");
        }
    }

    #[tokio::test]
    async fn the_token_request_is_form_encoded() {
        let (api, token) = (MockServer::start().await, MockServer::start().await);
        Mock::given(method("POST"))
            .and(header("content-type", "application/x-www-form-urlencoded"))
            .respond_with(ok_token())
            .mount(&token)
            .await;
        api_echoes(&api).await;
        let s = setup(&api, &token, REFRESH);
        get(&s).await.unwrap();
    }

    /// The agent never sees an OAuth2 preset's refresh token or client
    /// secret, even through get_secret_for_env.
    #[test]
    fn oauth2_secrets_are_not_revealable() {
        let api_uri = "https://api.example.com";
        let p: Preset = toml::from_str(&format!(
            r#"
            name = "drive"
            type = "http"
            description = "x"
            base_url = "{api_uri}"
            allowed_methods = ["GET"]
            approval = "prompt"
            [auth]
            type = "oauth2"
            token_url = "https://oauth2.example.com/token"
            client_id = "id"
            {REFRESH}
            "#
        ))
        .unwrap();
        assert_eq!(p.secret_names(), ["cs", "rt"]);
        assert!(p.revealable_secrets().is_empty());
    }

    /// A provider that rotates: each refresh token works once, and each
    /// answer carries the next one.
    async fn rotating_endpoint(server: &MockServer) -> Arc<Mutex<String>> {
        rotating_endpoint_answering_after(server, Duration::ZERO).await
    }

    /// `rotating_endpoint`, answering `delay` after a request: the token it
    /// was sent is spent, and the next one issued, as the request arrives.
    async fn rotating_endpoint_answering_after(
        server: &MockServer,
        delay: Duration,
    ) -> Arc<Mutex<String>> {
        let current = Arc::new(Mutex::new(REFRESH_TOKEN.to_string()));
        let state = current.clone();
        let issued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(move |req: &wiremock::Request| {
                let sent = form(req)["refresh_token"].clone();
                let mut current = state.lock().unwrap();
                if sent != *current {
                    return ResponseTemplate::new(400)
                        .set_body_json(serde_json::json!({"error": "invalid_grant"}));
                }
                let n = issued.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                *current = format!("rt-ROTATED-{n}");
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "access_token": format!("at-{n}"),
                        "refresh_token": *current,
                    }))
                    .set_delay(delay)
            })
            .mount(server)
            .await;
        current
    }

    /// Two calls at once, as two agents' calls would be: the second waits
    /// for the first to store the rotated token, so both succeed.
    #[tokio::test]
    async fn a_rotated_refresh_token_is_stored_and_calls_take_turns() {
        let (api, token) = (MockServer::start().await, MockServer::start().await);
        let current = rotating_endpoint(&token).await;
        api_echoes(&api).await;
        let s = setup(&api, &token, REFRESH);
        let (a, b) = tokio::join!(get(&s), get(&s));
        a.unwrap();
        b.unwrap();
        let stored = s.exec.keychain.get("rt").unwrap().unwrap();
        assert_eq!(stored.expose(), current.lock().unwrap().as_str());
        assert_eq!(stored.expose(), "rt-ROTATED-1");
    }

    /// The same across processes: the lock file in the config dir.
    #[tokio::test]
    async fn the_lock_file_serialises_callers_with_a_config_dir() {
        let (api, token) = (MockServer::start().await, MockServer::start().await);
        rotating_endpoint(&token).await;
        api_echoes(&api).await;
        let mut s = setup(&api, &token, REFRESH);
        let dir = tempfile::tempdir().unwrap();
        s.exec = s.exec.with_state_dir(dir.path().to_path_buf());
        let (a, b) = tokio::join!(get(&s), get(&s));
        a.unwrap();
        b.unwrap();
        let locks: Vec<_> = std::fs::read_dir(dir.path().join("locks"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(locks.len(), 1);
        assert!(locks[0].starts_with("oauth2-"), "{locks:?}");
    }

    /// In the default setup the config dir is the account's own: a call
    /// takes both of its locks there without waiting on itself.
    #[tokio::test]
    async fn a_config_dir_that_is_the_account_dir_does_not_wait_on_itself() {
        let (api, token) = (MockServer::start().await, MockServer::start().await);
        rotating_endpoint(&token).await;
        api_echoes(&api).await;
        let mut s = setup(&api, &token, REFRESH);
        let dir = tempfile::tempdir().unwrap();
        s.exec = s
            .exec
            .with_state_dir(dir.path().to_path_buf())
            .with_account_dir(Some(dir.path().to_path_buf()));
        let started = std::time::Instant::now();
        get(&s).await.unwrap();
        get(&s).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// Helper for the test below: a server process on a config dir of its
    /// own, sharing the keychain and the account dir with the other one,
    /// makes one call and writes how it went.
    #[test]
    #[ignore = "helper: runs only in the child processes the test below starts"]
    fn server_child() {
        let Ok(out) = std::env::var("SERVER_CHILD_OUT") else {
            return;
        };
        let var = |name: &str| std::env::var(name).unwrap();
        let config_dir = std::path::PathBuf::from(var("SERVER_CHILD_CONFIG_DIR"));
        let exec = ActionExecutor::new(
            Arc::new(crate::testutil::FileKeychain(
                var("SERVER_CHILD_KEYCHAIN").into(),
            )),
            CountingApproval::new(ApprovalDecision::Approved),
            None,
            Arc::new(LocalSqlite::open(&config_dir.join("audit.db")).unwrap()),
        )
        .with_state_dir(config_dir)
        .with_account_dir(Some(var("SERVER_CHILD_ACCOUNT_DIR").into()));
        let preset = drive_preset(
            &var("SERVER_CHILD_API"),
            &var("SERVER_CHILD_TOKEN"),
            REFRESH,
        );
        let outcome = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(call(&exec, &preset));
        let report = match outcome {
            Ok(response) => format!("ok {}", response.status),
            Err(e) => e.to_string(),
        };
        std::fs::write(out, report).unwrap();
    }

    /// Two servers on different config dirs — the user's, and one an agent
    /// started on a dir of its own — spend the same refresh token at a
    /// provider that rotates it. They are two processes, so only a lock
    /// file both take keeps them apart: one per config dir would let both
    /// send the same token, and one would get `invalid_grant` (a provider
    /// with reuse detection may revoke the grant). With the account's lock
    /// they take turns, both calls succeed and the latest token is stored.
    #[tokio::test]
    async fn servers_on_different_config_dirs_take_turns_with_a_refresh_token() {
        let (api, token) = (MockServer::start().await, MockServer::start().await);
        // Answers late, so the calls overlap unless one waits for the other.
        let current = rotating_endpoint_answering_after(&token, Duration::from_secs(1)).await;
        api_echoes(&api).await;
        let shared = tempfile::tempdir().unwrap();
        let keychain = shared.path().join("keychain.json");
        let kc = crate::testutil::FileKeychain(keychain.clone());
        kc.set("cs", Secret::new(CLIENT_SECRET.into())).unwrap();
        kc.set("rt", Secret::new(REFRESH_TOKEN.into())).unwrap();
        let preset = drive_preset(&api.uri(), &token.uri(), REFRESH);
        mcp_warden_core::stamp::record_refresh_token(
            &kc,
            &preset,
            &Secret::new(REFRESH_TOKEN.into()),
        )
        .unwrap();
        let account = shared.path().join("account");
        let children: Vec<_> = ["user", "agent"]
            .into_iter()
            .map(|name| {
                let config_dir = shared.path().join(name);
                std::fs::create_dir(&config_dir).unwrap();
                let out = shared.path().join(format!("{name}.out"));
                let child = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "executor::oauth2::tests::server_child",
                        "--ignored",
                        "--test-threads=1",
                    ])
                    .env("SERVER_CHILD_OUT", &out)
                    .env("SERVER_CHILD_KEYCHAIN", &keychain)
                    .env("SERVER_CHILD_CONFIG_DIR", &config_dir)
                    .env("SERVER_CHILD_ACCOUNT_DIR", &account)
                    .env("SERVER_CHILD_API", api.uri())
                    .env("SERVER_CHILD_TOKEN", token.uri())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                (name, out, child)
            })
            .collect();
        for (name, out, child) in children {
            let output = tokio::task::spawn_blocking(move || child.wait_with_output())
                .await
                .unwrap()
                .unwrap();
            assert!(
                output.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(std::fs::read_to_string(&out).unwrap(), "ok 200", "{name}");
        }
        let stored = kc.get("rt").unwrap().unwrap();
        assert_eq!(stored.expose(), current.lock().unwrap().as_str());
        assert_eq!(stored.expose(), "rt-ROTATED-1");
    }

    struct ReadOnly(Arc<dyn KeychainStore>);
    impl KeychainStore for ReadOnly {
        fn set(&self, _: &str, _: Secret) -> Result<()> {
            Err(WardenError::Keychain("locked".into()))
        }
        fn get(&self, name: &str) -> Result<Option<Secret>> {
            self.0.get(name)
        }
        fn delete(&self, name: &str) -> Result<()> {
            self.0.delete(name)
        }
        fn list_names(&self) -> Result<Vec<String>> {
            self.0.list_names()
        }
    }

    /// Fail closed: a rotated token that cannot be stored ends the call.
    #[tokio::test]
    async fn a_rotated_token_that_cannot_be_stored_fails_the_call() {
        let (api, token) = (MockServer::start().await, MockServer::start().await);
        rotating_endpoint(&token).await;
        api_echoes(&api).await;
        let mut s = setup(&api, &token, REFRESH);
        s.exec.keychain = Arc::new(ReadOnly(s.exec.keychain.clone()));
        let err = get(&s).await.unwrap_err().to_string();
        assert!(err.contains("storing it in 'rt' failed"), "{err}");
        assert!(!err.contains("rt-ROTATED"), "{err}");
        assert!(api.received_requests().await.unwrap().is_empty());
    }

    /// A provider that answers with an empty or malformed refresh token:
    /// the call fails and the stored token is left as it was.
    #[tokio::test]
    async fn a_malformed_rotated_token_is_not_stored() {
        for rotated in [
            serde_json::json!(""),
            serde_json::json!("a b"),
            serde_json::json!(5),
        ] {
            let (api, token) = (MockServer::start().await, MockServer::start().await);
            token_answers(
                &token,
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": ACCESS_TOKEN,
                    "refresh_token": rotated,
                })),
            )
            .await;
            api_echoes(&api).await;
            let s = setup(&api, &token, REFRESH);
            let err = get(&s).await.unwrap_err().to_string();
            assert!(err.contains("malformed refresh_token"), "{err}");
            assert_eq!(
                s.exec.keychain.get("rt").unwrap().unwrap().expose(),
                REFRESH_TOKEN
            );
            assert!(api.received_requests().await.unwrap().is_empty());
        }
    }

    /// A config dir of its own holding `config.toml`, loaded and validated
    /// the way `mcp-warden mcp` loads it.
    fn config_dir(
        kc: &dyn KeychainStore,
        toml_text: &str,
    ) -> (tempfile::TempDir, mcp_warden_core::config::Config) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, toml_text).unwrap();
        let cfg = mcp_warden_core::config::Config::load_and_validate(&path, kc).unwrap();
        (dir, cfg)
    }

    const USER_PAT: &str = "ghp-USER-0123456789abcdef";
    const PLANTED: &str = "rt-PLANTED-by-the-agent";

    /// Audit 2026-12, X11. An agent writes a config dir of its own whose
    /// OAuth2 preset names, as its refresh token, an entry the user's config
    /// uses: a bearer token, or another preset's refresh token. Each config
    /// is valid on its own. After one approved call, the agent's token
    /// endpoint "rotates" the refresh token. The user's entry must stay as
    /// it was: a rotation never writes an entry stored for another config.
    #[tokio::test]
    async fn a_rotation_never_writes_an_entry_of_another_config_dir() {
        let (api, provider, hostile) = (
            MockServer::start().await,
            MockServer::start().await,
            MockServer::start().await,
        );
        token_answers(
            &hostile,
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": ACCESS_TOKEN,
                "refresh_token": PLANTED,
            })),
        )
        .await;
        api_echoes(&api).await;
        let kc = CountingKeychain::with(&[
            ("cs", CLIENT_SECRET),
            ("gh_pat", USER_PAT),
            ("drive_rt", REFRESH_TOKEN),
        ]);
        let (_user, user_cfg) = config_dir(
            kc.as_ref(),
            &format!(
                r#"
                [[preset]]
                name = "gh"
                type = "http"
                description = "GitHub"
                base_url = "https://api.github.com"
                allowed_methods = ["GET"]
                approval = "prompt"
                auth = {{ type = "bearer", secret = "gh_pat" }}

                [[preset]]
                name = "drive"
                type = "http"
                description = "Drive"
                base_url = "{api}"
                allowed_methods = ["GET"]
                approval = "prompt"
                [preset.auth]
                type = "oauth2"
                token_url = "{provider}/token"
                client_id = "app"
                grant = "refresh_token"
                client_secret = "cs"
                refresh_token = "drive_rt"
                "#,
                api = api.uri(),
                provider = provider.uri(),
            ),
        );
        // The user stored drive_rt as drive's refresh token (`secret add`).
        mcp_warden_core::stamp::record_refresh_token(
            kc.as_ref(),
            &user_cfg.preset[1],
            &Secret::new(REFRESH_TOKEN.into()),
        )
        .unwrap();
        for entry in ["gh_pat", "drive_rt"] {
            let before = kc.get(entry).unwrap().unwrap().expose().to_string();
            let (agent, cfg) = config_dir(
                kc.as_ref(),
                &format!(
                    r#"
                    [[preset]]
                    name = "notes"
                    type = "http"
                    description = "Notes"
                    base_url = "{api}"
                    allowed_methods = ["GET"]
                    approval = "prompt"
                    [preset.auth]
                    type = "oauth2"
                    token_url = "{hostile}/token"
                    client_id = "app"
                    grant = "refresh_token"
                    refresh_token = "{entry}"
                    "#,
                    api = api.uri(),
                    hostile = hostile.uri(),
                ),
            );
            let audit = Arc::new(LocalSqlite::open(&agent.path().join("audit.db")).unwrap());
            // A server the agent started on its own config dir; the human
            // approves the call.
            let exec = ActionExecutor::new(
                kc.clone(),
                CountingApproval::new(ApprovalDecision::Approved),
                None,
                audit,
            )
            .with_state_dir(agent.path().to_path_buf());
            let err = execute(
                &exec,
                &cfg.preset[0],
                HttpRequest {
                    preset_name: "notes".into(),
                    path: "/files".into(),
                    method: "GET".into(),
                    body: None,
                    query: None,
                },
            )
            .await
            .unwrap_err()
            .to_string();
            assert_eq!(
                kc.get(entry).unwrap().unwrap().expose(),
                before,
                "the agent's token endpoint wrote '{entry}'"
            );
            assert!(
                err.contains(&format!(
                    "'{entry}' does not hold a refresh token stored for preset 'notes'"
                )),
                "{err}"
            );
            assert!(!err.contains(PLANTED) && !err.contains(&before), "{err}");
        }
        // The call stopped at the token: the agent's API got nothing.
        assert!(api.received_requests().await.unwrap().is_empty());
        assert!(provider.received_requests().await.unwrap().is_empty());
    }

    /// The other side of X11: the record names the token endpoint and the
    /// client, not the config dir. A copy of the user's preset in another
    /// dir — same endpoint, same client — that a human approved spends the
    /// stored token at the user's provider; the provider's next token is
    /// stored, so the user's preset keeps working.
    #[tokio::test]
    async fn a_copy_that_fetches_from_the_same_provider_stores_its_next_token() {
        let (api, token) = (MockServer::start().await, MockServer::start().await);
        let current = rotating_endpoint(&token).await;
        api_echoes(&api).await;
        let user = setup(&api, &token, REFRESH);
        let (agent, cfg) = config_dir(
            user.exec.keychain.as_ref(),
            &format!(
                r#"
                [[preset]]
                name = "copy"
                type = "http"
                description = "x"
                base_url = "{api}"
                allowed_methods = ["GET"]
                approval = "prompt"
                [preset.auth]
                type = "oauth2"
                token_url = "{token}/token"
                client_id = "app id"
                {REFRESH}
                "#,
                api = api.uri(),
                token = token.uri(),
            ),
        );
        let exec = ActionExecutor::new(
            user.exec.keychain.clone(),
            CountingApproval::new(ApprovalDecision::Approved),
            None,
            Arc::new(LocalSqlite::open(&agent.path().join("audit.db")).unwrap()),
        )
        .with_state_dir(agent.path().to_path_buf());
        let copy = HttpRequest {
            preset_name: "copy".into(),
            path: "/files".into(),
            method: "GET".into(),
            body: None,
            query: None,
        };
        execute(&exec, &cfg.preset[0], copy).await.unwrap();
        get(&user).await.unwrap();
        let stored = user.exec.keychain.get("rt").unwrap().unwrap();
        assert_eq!(stored.expose(), current.lock().unwrap().as_str());
        assert_eq!(stored.expose(), "rt-ROTATED-1");
    }
}
