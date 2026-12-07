//! Invariant 3, checked mechanically: a call refused by validation reads no
//! credential, shows no prompt, sends nothing upstream and is audited as
//! `refused`. Every hostile input in `tests/corpus/` goes through the MCP
//! tools themselves, with a keychain and an approval transport that count
//! how often they are used, a wiremock server that expects no request and a
//! TCP listener that counts connections for the SSH and database presets.

use super::server::*;
use crate::executor::ActionExecutor;
use crate::testutil::{CountingApproval, CountingKeychain, CountingListener, corpus};
use mcp_warden_core::approval::ApprovalDecision;
use mcp_warden_core::audit::sqlite_sink::LocalSqlite;
use mcp_warden_core::audit::{AuditDecision, AuditSink};
use mcp_warden_core::config::Preset;
use mcp_warden_core::presets::frozen::FrozenSource;
use rmcp::handler::server::wrapper::Parameters;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

pub(crate) struct Harness {
    pub server: WardenServer,
    pub keychain: Arc<CountingKeychain>,
    pub approval: Arc<CountingApproval>,
    pub audit: Arc<LocalSqlite>,
    pub http: wiremock::MockServer,
    pub tcp: CountingListener,
    pub _dir: tempfile::TempDir,
}

pub(crate) const SECRETS: &[(&str, &str)] = &[
    ("web_tok", "tok-WEB-0123456789abcdef"),
    ("box_key", "not-a-real-key-BOX-0123456789"),
    ("pg_pw", "pw-PG-0123456789abcdef"),
];

impl Harness {
    /// Presets that allow every path and every command, so only the checks
    /// that hold whatever the allow-list says can refuse.
    pub async fn wide_open() -> Self {
        let http = wiremock::MockServer::start().await;
        let tcp = CountingListener::start();
        let presets: Vec<Preset> = toml::from_str::<mcp_warden_core::config::Config>(&format!(
            r#"
            [[preset]]
            name = "web"
            type = "http"
            description = "web"
            base_url = "{http}"
            auth = {{ type = "bearer", secret = "web_tok" }}
            allowed_methods = ["GET", "POST"]
            allowed_paths = [".*"]
            approval = "prompt"

            [[preset]]
            name = "webq"
            type = "http"
            description = "web with a query-parameter key"
            base_url = "{http}"
            auth = {{ type = "query", name = "key", secret = "web_tok" }}
            allowed_methods = ["GET", "POST"]
            allowed_paths = [".*"]
            approval = "prompt"

            [[preset]]
            name = "websig"
            type = "http"
            description = "web signed with SigV4"
            base_url = "{http}"
            allowed_methods = ["GET", "POST"]
            allowed_paths = [".*"]
            approval = "prompt"
            [preset.auth]
            type = "aws_sigv4"
            region = "eu-central-1"
            service = "execute-api"
            access_key_id = "web_tok"
            secret_access_key = "box_key"

            [[preset]]
            name = "box"
            type = "ssh"
            description = "box"
            host = "127.0.0.1"
            port = {port}
            user = "u"
            secret = "box_key"
            allowed_commands = [".*"]
            allow_sftp = true
            sftp_allowed_paths = ["/srv/app/"]
            approval = "prompt"

            [[preset.commands]]
            name = "word"
            description = "x"
            template = "echo {{v}}"
            params.v = {{ type = "string", pattern = ".*" }}

            [[preset.commands]]
            name = "path"
            description = "x"
            template = "cat {{v}}"
            params.v = {{ type = "path", pattern = ".*" }}

            [[preset.commands]]
            name = "num"
            description = "x"
            template = "head -n {{v}} f"
            params.v = {{ type = "int", min = 0, max = 9223372036854775807 }}

            [[preset.commands]]
            name = "opt"
            description = "x"
            template = "ls --color={{v}}"
            params.v = {{ type = "enum", values = ["auto", "never"] }}

            [[preset]]
            name = "pg"
            type = "postgres"
            description = "pg"
            host = "127.0.0.1"
            port = {port}
            user = "u"
            secret = "pg_pw"
            database = "db"
            approval = "prompt"

            [[preset.queries]]
            name = "user_by_id"
            template = "select * from users where id = $1"
            param_types = ["int8"]
            "#,
            http = http.uri(),
            port = tcp.port,
        ))
        .unwrap()
        .preset;
        Self::with_presets(presets, http, tcp)
    }

    pub fn with_presets(
        presets: Vec<Preset>,
        http: wiremock::MockServer,
        tcp: CountingListener,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let keychain = CountingKeychain::with(SECRETS);
        let approval = CountingApproval::new(ApprovalDecision::Approved);
        let audit = Arc::new(LocalSqlite::open(&dir.path().join("audit.db")).unwrap());
        let executor = Arc::new(ActionExecutor::new(
            keychain.clone(),
            approval.clone(),
            None,
            audit.clone(),
        ));
        let server = WardenServer::new(Arc::new(FrozenSource::new(presets)), executor);
        Self {
            server,
            keychain,
            approval,
            audit,
            http,
            tcp,
            _dir: dir,
        }
    }

    pub async fn http(&self, method: &str, path: &str, query: Option<Value>, body: Option<Value>) {
        self.http_via("web", method, path, query, body).await
    }

    pub async fn http_via(
        &self,
        preset: &str,
        method: &str,
        path: &str,
        query: Option<Value>,
        body: Option<Value>,
    ) {
        let query: Option<BTreeMap<String, String>> =
            query.map(|q| serde_json::from_value(q).unwrap());
        let res = self
            .server
            .proxy_http(Parameters(ProxyHttpArgs {
                preset_name: preset.into(),
                path: path.into(),
                method: method.into(),
                body,
                query,
            }))
            .await;
        assert!(res.is_err(), "proxy_http {method} {path:?} was allowed");
    }

    pub async fn ssh(&self, command: &str) {
        let res = self
            .server
            .ssh_exec(Parameters(SshExecArgs {
                preset_name: "box".into(),
                command: command.into(),
            }))
            .await;
        assert!(res.is_err(), "ssh_exec {command:?} was allowed");
    }

    pub async fn ssh_run(&self, command: &str, params: BTreeMap<String, Value>) {
        let res = self
            .server
            .ssh_run(Parameters(SshRunArgs {
                preset_name: "box".into(),
                command: command.into(),
                params,
            }))
            .await;
        assert!(res.is_err(), "ssh_run {command:?} was allowed");
    }

    pub async fn sftp(&self, direction: &str, remote: &str, local: &str) {
        let res = self
            .server
            .sftp_transfer(Parameters(SftpTransferArgs {
                preset_name: "box".into(),
                direction: direction.into(),
                remote: remote.into(),
                local: local.into(),
            }))
            .await;
        assert!(
            res.is_err(),
            "sftp {direction} {remote:?} {local:?} was allowed"
        );
    }

    pub async fn reveal(&self, name: &str) {
        let res = self
            .server
            .get_secret_for_env(Parameters(GetSecretForEnvArgs { name: name.into() }))
            .await;
        assert!(res.is_err(), "get_secret_for_env {name:?} was allowed");
    }

    pub async fn db(&self, query_name: &str, params: Vec<Value>) {
        let res = self
            .server
            .db_query(Parameters(DbQueryArgs {
                preset_name: "pg".into(),
                query_name: query_name.into(),
                params,
            }))
            .await;
        assert!(res.is_err(), "db_query {query_name:?} was allowed");
    }

    /// Nothing was read, shown or sent, and each of the `n` calls left one
    /// `refused` event.
    pub async fn assert_all_refused_untouched(&self, n: usize) {
        assert_eq!(self.keychain.gets(), 0, "keychain reads");
        assert_eq!(self.approval.calls(), 0, "approval prompts");
        let requests = self.http.received_requests().await.unwrap_or_default();
        assert!(requests.is_empty(), "upstream HTTP requests: {requests:?}");
        assert_eq!(self.tcp.accepted(), 0, "upstream TCP connections");
        let events = self.audit.recent(n + 10).unwrap();
        assert_eq!(events.len(), n, "one audit event per call");
        for e in &events {
            assert_eq!(e.decision, Some(AuditDecision::Refused), "{e:?}");
        }
    }
}

#[tokio::test]
async fn corpus_paths_are_refused_before_anything_is_touched() {
    let h = Harness::wide_open().await;
    let entries = corpus(include_str!("../../tests/corpus/paths.txt"));
    for (_, path, _) in &entries {
        h.http("GET", path, None, None).await;
    }
    h.assert_all_refused_untouched(entries.len()).await;
}

#[tokio::test]
async fn corpus_query_keys_are_refused_before_anything_is_touched() {
    let h = Harness::wide_open().await;
    let entries = corpus(include_str!("../../tests/corpus/queries.txt"));
    for (_, key, _) in &entries {
        h.http("POST", "/x", Some(json!({ key: "DELETE" })), None)
            .await;
    }
    h.http("POST", "/x", None, Some(json!({ "_method": "DELETE" })))
        .await;
    h.assert_all_refused_untouched(entries.len() + 1).await;
}

/// A SigV4 preset: refused calls read no key and sign nothing.
#[tokio::test]
async fn sigv4_presets_refuse_before_signing() {
    let h = Harness::wide_open().await;
    let paths = corpus(include_str!("../../tests/corpus/paths.txt"));
    for (_, path, _) in &paths {
        h.http_via("websig", "GET", path, None, None).await;
    }
    h.http_via("websig", "DELETE", "/x", None, None).await;
    h.assert_all_refused_untouched(paths.len() + 1).await;
}

/// A preset that sends its key as a query parameter: the hostile query keys
/// are refused there too, and so is any spelling of the key's own name.
#[tokio::test]
async fn query_auth_presets_refuse_the_same_keys_and_their_own_name() {
    let h = Harness::wide_open().await;
    let entries = corpus(include_str!("../../tests/corpus/queries.txt"));
    for (_, key, _) in &entries {
        h.http_via("webq", "POST", "/x", Some(json!({ key: "DELETE" })), None)
            .await;
    }
    let names = ["key", "KEY", "Key", " key ", "key[]", "Key[0]"];
    for name in names {
        h.http_via("webq", "GET", "/x", Some(json!({ name: "mine" })), None)
            .await;
    }
    h.assert_all_refused_untouched(entries.len() + names.len())
        .await;
}

#[tokio::test]
async fn corpus_commands_are_refused_before_anything_is_touched() {
    let h = Harness::wide_open().await;
    let entries = corpus(include_str!("../../tests/corpus/commands.txt"));
    for (_, command, _) in &entries {
        h.ssh(command).await;
    }
    h.assert_all_refused_untouched(entries.len()).await;
}

#[tokio::test]
async fn corpus_named_commands_are_refused_before_anything_is_touched() {
    let h = Harness::wide_open().await;
    let entries = corpus(include_str!("../../tests/corpus/named-commands.txt"));
    for (_, input, _) in &entries {
        let (command, json) = input.split_once(' ').unwrap();
        h.ssh_run(command, serde_json::from_str(json).unwrap())
            .await;
    }
    // A preset that is not an SSH preset, and one that does not exist.
    let res = h
        .server
        .ssh_run(Parameters(SshRunArgs {
            preset_name: "web".into(),
            command: "word".into(),
            params: serde_json::from_value(json!({"v": "a"})).unwrap(),
        }))
        .await;
    assert!(res.is_err());
    let res = h
        .server
        .ssh_run(Parameters(SshRunArgs {
            preset_name: "nope".into(),
            command: "word".into(),
            params: BTreeMap::new(),
        }))
        .await;
    assert!(res.is_err());
    h.assert_all_refused_untouched(entries.len() + 2).await;
}

/// JSON allows a key twice; serde keeps the last. The value checked is the
/// value run, so a repeated key cannot smuggle anything past the check.
#[tokio::test]
async fn a_repeated_parameter_is_checked_as_the_value_used() {
    let h = Harness::wide_open().await;
    let args: SshRunArgs = serde_json::from_str(
        r#"{"preset_name":"box","command":"word","params":{"v":"ok","v":"$(id)"}}"#,
    )
    .unwrap();
    assert_eq!(args.params["v"], "$(id)");
    assert!(h.server.ssh_run(Parameters(args)).await.is_err());
    h.assert_all_refused_untouched(1).await;
}

#[tokio::test]
async fn other_refusals_touch_nothing_either() {
    let h = Harness::wide_open().await;
    let local = crate::executor::sftp::tests::allowed_local("x.log");
    let many: serde_json::Map<String, Value> =
        (0..65).map(|i| (format!("k{i}"), json!("v"))).collect();
    let mut n = 0;

    // proxy_http: method, limits, preset kind.
    for (method, path) in [("DELETE", "/x"), ("PATCH", "/x"), ("get\n", "/x")] {
        h.http(method, path, None, None).await;
        n += 1;
    }
    h.http("GET", &format!("/{}", "a".repeat(3000)), None, None)
        .await;
    h.http("GET", "/x", Some(Value::Object(many)), None).await;
    h.http("POST", "/x", None, Some(json!("a".repeat(2 << 20))))
        .await;
    n += 3;

    // ssh_exec over the limit.
    h.ssh(&"a".repeat(2000)).await;
    n += 1;

    // sftp_transfer: remote outside the prefix or climbing out of it, local
    // outside $HOME and /tmp, relative or with `..`, bad direction.
    for (direction, remote, local) in [
        ("get", "/etc/shadow", local.as_str()),
        ("get", "/srv/app/../../etc/shadow", local.as_str()),
        ("get", "srv/app/x", local.as_str()),
        ("put", "/srv/app/x", "/etc/passwd"),
        ("put", "/srv/app/x", "x.log"),
        ("put", "/srv/app/x", "/tmp/../etc/passwd"),
        ("steal", "/srv/app/x", local.as_str()),
    ] {
        h.sftp(direction, remote, local).await;
        n += 1;
    }

    // db_query: unknown query, wrong count, over the limit.
    h.db("drop_users", vec![]).await;
    h.db("user_by_id", vec![]).await;
    h.db("user_by_id", vec![json!(1), json!(2)]).await;
    h.db("user_by_id", vec![json!("x".repeat(20_000))]).await;
    n += 4;

    h.assert_all_refused_untouched(n).await;
}

/// `get_secret_for_env` reveals only the secret of a preset or a wrapped
/// server, and decides that before anyone is asked: an unknown, oversized
/// or crafted name never reaches a prompt, and the Telegram bot token —
/// the approval channel itself — is never revealed.
#[tokio::test]
async fn revealing_anything_but_a_preset_secret_is_refused_unasked() {
    let mut h = Harness::wide_open().await;
    let presets = h.server.presets.list().unwrap();
    h.server = WardenServer::new(
        Arc::new(FrozenSource::new(presets)),
        h.server.executor.clone(),
    )
    .with_revealable(["web_tok", "server/gh/GITHUB_TOKEN"].map(String::from));
    let names = [
        "tg_bot_token".to_string(),
        "server/gh/OTHER".into(),
        "pg_pw".into(),
        "web_tok\u{202E}".into(),
        "x".repeat(300),
        String::new(),
    ];
    for name in &names {
        h.reveal(name).await;
    }
    h.assert_all_refused_untouched(names.len()).await;

    let ok = h
        .server
        .get_secret_for_env(Parameters(GetSecretForEnvArgs {
            name: "web_tok".into(),
        }))
        .await
        .unwrap();
    assert_eq!(ok.0.value, SECRETS[0].1);
    assert_eq!(h.approval.calls(), 1);
}

/// The prompt names where the request goes. An agent that edits
/// config.toml can point a `prompt` preset at its own host; with the host
/// in the prompt the human sees that before approving.
#[tokio::test]
async fn the_prompt_names_the_destination_host() {
    let h = Harness::wide_open().await;
    let _ = h
        .server
        .proxy_http(Parameters(ProxyHttpArgs {
            preset_name: "web".into(),
            path: "/user/repos".into(),
            method: "GET".into(),
            body: None,
            query: None,
        }))
        .await;
    let _ = h
        .server
        .db_query(Parameters(DbQueryArgs {
            preset_name: "pg".into(),
            query_name: "user_by_id".into(),
            params: vec![json!(1)],
        }))
        .await;
    let shown = h.approval.shown.lock().unwrap();
    assert_eq!(shown[0].summary, format!("GET {}/user/repos", h.http.uri()));
    assert_eq!(
        shown[1].summary,
        "db postgres 127.0.0.1 → user_by_id (1 param)"
    );
}

/// Audit 2026-12, C1. What the human approves must be what runs. The
/// command may be up to 1024 bytes, but every transport cuts the summary
/// (`sanitise_for_prompt`) with no marker: 480 characters in the macOS /
/// Windows dialog and the TUI (`approval/dialog.rs`, `tui.rs`), 240 in the
/// Linux notification (`desktop.rs`, 480 since), 600 on Telegram
/// (`telegram.rs`). An
/// agent puts a harmless start in view and the part that matters after it.
/// Either the prompt shows all of it, or the call is refused unasked.
#[tokio::test]
async fn audit_2026_12_c1_the_prompt_shows_all_of_what_runs() {
    use mcp_warden_core::approval::sanitise_for_prompt;
    let h = Harness::wide_open().await;
    let tail = "/srv/app/data/production.db";
    let command = format!(
        "rm -f {} {tail}",
        (0..28)
            .map(|i| format!("/srv/app/tmp/{i:02}.log"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    assert!(command.len() <= 1024, "{}", command.len());
    let _ = h
        .server
        .ssh_exec(Parameters(SshExecArgs {
            preset_name: "box".into(),
            command: command.clone(),
        }))
        .await;
    if h.approval.calls() == 0 {
        return; // refused before anyone was asked: fine
    }
    let shown = h.approval.shown.lock().unwrap();
    let summary = &shown[0].summary;
    assert!(summary.ends_with(tail), "{summary}");
    for (transport, budget) in [
        ("macOS / Windows dialog, TUI", 480),
        ("Linux notification", 240),
        ("Telegram", 600),
    ] {
        let seen = sanitise_for_prompt(summary, budget);
        assert!(
            seen.contains(tail),
            "{transport} shows {} of {} characters and never `{tail}`:\n{seen}",
            seen.chars().count(),
            summary.chars().count()
        );
    }
}

/// Audit 2026-12, C1: whatever the tool, a call too long for the prompt to
/// show in full reads no credential, asks nobody, sends nothing and is
/// audited as `refused`; the agent is told why.
#[tokio::test]
async fn audit_2026_12_c1_a_call_too_long_to_show_touches_nothing() {
    let h = Harness::wide_open().await;
    let words = (0..30)
        .map(|i| format!("/srv/app/tmp/{i:02}.log"))
        .collect::<Vec<_>>()
        .join(" ");
    let long_path = format!("/srv/app/{}", "a".repeat(240));
    let errors = [
        h.server
            .ssh_exec(Parameters(SshExecArgs {
                preset_name: "box".into(),
                command: format!("rm -f {words}"),
            }))
            .await
            .map(|_| ())
            .unwrap_err(),
        h.server
            .ssh_run(Parameters(SshRunArgs {
                preset_name: "box".into(),
                command: "path".into(),
                params: BTreeMap::from([("v".to_string(), json!(long_path))]),
            }))
            .await
            .map(|_| ())
            .unwrap_err(),
        h.server
            .proxy_http(Parameters(ProxyHttpArgs {
                preset_name: "web".into(),
                path: format!("/{}", "a".repeat(240)),
                method: "GET".into(),
                body: None,
                query: None,
            }))
            .await
            .map(|_| ())
            .unwrap_err(),
        h.server
            .sftp_transfer(Parameters(SftpTransferArgs {
                preset_name: "box".into(),
                direction: "get".into(),
                remote: long_path.clone(),
                local: crate::executor::sftp::tests::allowed_local("mcp-warden-audit-c1.txt"),
            }))
            .await
            .map(|_| ())
            .unwrap_err(),
    ];
    for e in &errors {
        assert!(
            e.message
                .contains("too long to show in full in the approval prompt"),
            "{e:?}"
        );
    }
    h.assert_all_refused_untouched(errors.len()).await;
}

/// Audit 2026-12, C3. `the_prompt_names_the_destination_host` added the
/// destination to the http and db prompts because an agent that edits
/// config.toml can point a `prompt` preset at its own host. The sftp prompt
/// named only the paths, so a `put` to an edited host looked the same.
#[tokio::test]
async fn audit_2026_12_c3_the_sftp_prompt_names_the_host() {
    let h = Harness::wide_open().await;
    let _ = h
        .server
        .sftp_transfer(Parameters(SftpTransferArgs {
            preset_name: "box".into(),
            direction: "put".into(),
            remote: "/srv/app/report.txt".into(),
            local: crate::executor::sftp::tests::allowed_local("mcp-warden-audit-c3.txt"),
        }))
        .await;
    let shown = h.approval.shown.lock().unwrap();
    assert_eq!(shown.len(), 1, "the call should reach the prompt");
    assert!(
        shown[0].summary.contains("127.0.0.1"),
        "{}",
        shown[0].summary
    );
}

/// Audit 2026-12, L2. `get_secret_for_env` is the one tool that hands the
/// agent a raw secret, and its audit event ends at `approved`: the log
/// never says whether the value was actually revealed.
#[tokio::test]
async fn audit_2026_12_l2_a_revealed_secret_is_recorded_as_revealed() {
    let mut h = Harness::wide_open().await;
    let presets = h.server.presets.list().unwrap();
    h.server = WardenServer::new(
        Arc::new(FrozenSource::new(presets)),
        h.server.executor.clone(),
    )
    .with_revealable(["web_tok".to_string()]);
    h.server
        .get_secret_for_env(Parameters(GetSecretForEnvArgs {
            name: "web_tok".into(),
        }))
        .await
        .unwrap();
    let events = h.audit.recent(5).unwrap();
    assert_eq!(events[0].decision, Some(AuditDecision::Approved));
    assert!(events[0].outcome.is_some(), "{:?}", events[0]);
}

/// Audit 2026-12, L1. A call that fails after it was approved — here the
/// keychain read, as when the user refuses the macOS keychain prompt or the
/// secret was removed since startup — returns early with `?` and leaves an
/// `approved` event with no outcome. Read later, the log cannot tell
/// whether the action ran.
#[tokio::test]
async fn audit_2026_12_l1_every_approved_call_records_an_outcome() {
    let http = wiremock::MockServer::start().await;
    let presets: Vec<Preset> = toml::from_str::<mcp_warden_core::config::Config>(&format!(
        r#"
        [[preset]]
        name = "gone"
        type = "http"
        description = "its secret is not in the keychain"
        base_url = "{}"
        auth = {{ type = "bearer", secret = "removed_since_startup" }}
        allowed_methods = ["GET"]
        allowed_paths = ["/"]
        approval = "prompt"
        "#,
        http.uri()
    ))
    .unwrap()
    .preset;
    let h = Harness::with_presets(presets, http, CountingListener::start());
    let res = h
        .server
        .proxy_http(Parameters(ProxyHttpArgs {
            preset_name: "gone".into(),
            path: "/".into(),
            method: "GET".into(),
            body: None,
            query: None,
        }))
        .await;
    assert!(res.is_err());
    let events = h.audit.recent(5).unwrap();
    assert_eq!(events[0].decision, Some(AuditDecision::Approved));
    assert!(events[0].outcome.is_some(), "{:?}", events[0]);
}

/// L1 for every other tool that reads a secret after the approval: its
/// approved event ends with the error the agent got, which names the
/// secret and holds no value.
#[tokio::test]
async fn audit_2026_12_l1_every_tool_records_a_failed_secret_read() {
    let tcp = CountingListener::start();
    let presets: Vec<Preset> = toml::from_str::<mcp_warden_core::config::Config>(&format!(
        r#"
        [[preset]]
        name = "box"
        type = "ssh"
        description = "its key is not in the keychain"
        host = "127.0.0.1"
        port = {port}
        user = "u"
        secret = "gone_key"
        allowed_commands = ["uptime"]
        allow_sftp = true
        sftp_allowed_paths = ["/srv/app/"]
        approval = "prompt"

        [[preset.commands]]
        name = "word"
        description = "x"
        template = "echo {{v}}"
        params.v = {{ type = "string", pattern = "[a-z]+" }}

        [[preset]]
        name = "pg"
        type = "postgres"
        description = "its password is not in the keychain"
        host = "127.0.0.1"
        port = {port}
        user = "u"
        secret = "gone_pw"
        database = "db"
        approval = "prompt"

        [[preset.queries]]
        name = "one"
        template = "select 1"
        "#,
        port = tcp.port,
    ))
    .unwrap()
    .preset;
    let h = Harness::with_presets(presets, wiremock::MockServer::start().await, tcp);
    let server = WardenServer::new(
        Arc::new(FrozenSource::new(h.server.presets.list().unwrap())),
        h.server.executor.clone(),
    )
    .with_revealable(["gone_pw".to_string()]);
    let errors = [
        server
            .ssh_exec(Parameters(SshExecArgs {
                preset_name: "box".into(),
                command: "uptime".into(),
            }))
            .await
            .map(drop),
        server
            .ssh_run(Parameters(SshRunArgs {
                preset_name: "box".into(),
                command: "word".into(),
                params: BTreeMap::from([("v".to_string(), json!("hi"))]),
            }))
            .await
            .map(drop),
        server
            .sftp_transfer(Parameters(SftpTransferArgs {
                preset_name: "box".into(),
                direction: "get".into(),
                remote: "/srv/app/x.txt".into(),
                local: crate::executor::sftp::tests::allowed_local("mcp-warden-audit-l1.txt"),
            }))
            .await
            .map(drop),
        server
            .db_query(Parameters(DbQueryArgs {
                preset_name: "pg".into(),
                query_name: "one".into(),
                params: vec![],
            }))
            .await
            .map(drop),
        server
            .get_secret_for_env(Parameters(GetSecretForEnvArgs {
                name: "gone_pw".into(),
            }))
            .await
            .map(drop),
    ];
    assert!(errors.iter().all(Result::is_err), "{errors:?}");
    assert_eq!(h.tcp.accepted(), 0, "nothing connected without its secret");
    let events = h.audit.recent(10).unwrap();
    assert_eq!(events.len(), errors.len());
    for e in &events {
        assert_eq!(e.decision, Some(AuditDecision::Approved), "{e:?}");
        let Some(mcp_warden_core::audit::AuditOutcome::Err { message }) = &e.outcome else {
            panic!("no error outcome: {e:?}");
        };
        assert!(message.contains("missing secret"), "{e:?}");
    }
}

/// An approval transport that holds its answer until the test releases it.
struct HeldApproval(tokio::sync::Semaphore);

#[async_trait::async_trait]
impl mcp_warden_core::approval::ApprovalTransport for HeldApproval {
    async fn request(
        &self,
        _req: mcp_warden_core::approval::ApprovalRequest,
    ) -> mcp_warden_core::error::Result<ApprovalDecision> {
        let _ = self.0.acquire().await;
        Ok(ApprovalDecision::Approved)
    }
}

/// Audit 2026-12, Q3. The client cancels a call (`notifications/cancelled`)
/// while its prompt is still open — the user switched tasks, the agent gave
/// up. A late "Approve" must not run a request nobody is waiting for any
/// more, and the audit log must still say how the call ended.
#[tokio::test]
async fn audit_2026_12_q3_a_cancelled_call_does_not_run() {
    use rmcp::ServiceExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let http = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&http)
        .await;
    let presets: Vec<Preset> = toml::from_str::<mcp_warden_core::config::Config>(&format!(
        r#"
        [[preset]]
        name = "web"
        type = "http"
        description = "web"
        base_url = "{}"
        auth = {{ type = "bearer", secret = "web_tok" }}
        allowed_methods = ["POST"]
        allowed_paths = ["/deploy"]
        approval = "prompt"
        "#,
        http.uri()
    ))
    .unwrap()
    .preset;
    let dir = tempfile::tempdir().unwrap();
    let held = Arc::new(HeldApproval(tokio::sync::Semaphore::new(0)));
    let audit = Arc::new(LocalSqlite::open(&dir.path().join("audit.db")).unwrap());
    let executor = Arc::new(ActionExecutor::new(
        crate::testutil::CountingKeychain::with(SECRETS),
        held.clone(),
        None,
        audit.clone(),
    ));
    let server = WardenServer::new(Arc::new(FrozenSource::new(presets)), executor);
    let (client, server_io) = tokio::io::duplex(1 << 20);
    let (server_read, server_write) = tokio::io::split(server_io);
    tokio::spawn(async move {
        if let Ok(running) = server.serve((server_read, server_write)).await {
            let _ = running.waiting().await;
        }
    });
    let (client_read, mut client_write) = tokio::io::split(client);
    let mut lines = BufReader::new(client_read).lines();
    let mut send = async |msg: Value| {
        client_write
            .write_all(format!("{msg}\n").as_bytes())
            .await
            .unwrap();
    };
    send(
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": { "name": "q3", "version": "0" } } }),
    )
    .await;
    let _ = lines.next_line().await.unwrap();
    send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).await;
    send(
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "proxy_http",
        "arguments": { "preset_name": "web", "path": "/deploy", "method": "POST" } } }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    send(
        json!({ "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": 2, "reason": "user stopped the agent" } }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    held.0.add_permits(1); // the late "Approve"
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let ran = http.received_requests().await.unwrap_or_default().len();
    let events = audit.recent(5).unwrap();
    assert_eq!(ran, 0, "the cancelled call ran; audit: {events:?}");
    assert!(events[0].outcome.is_some(), "{:?}", events[0]);
    assert_eq!(events[0].decision, None, "nobody decided");
    assert_eq!(
        events[0].outcome,
        Some(mcp_warden_core::audit::AuditOutcome::Err {
            message: crate::executor::NOT_DECIDED.into()
        })
    );
}

/// Audit 2026-12, X3. `approval_window_seconds` has no upper bound — in
/// config.toml or through `mcp-warden approval <p> prompt --window N` —
/// and building the prompt's "until …" time panics in chrono for a large
/// one. The call must end with an answer, not a panic in its task.
#[tokio::test]
async fn audit_2026_12_x3_a_huge_approval_window_does_not_panic() {
    let http = wiremock::MockServer::start().await;
    let presets: Vec<Preset> = toml::from_str::<mcp_warden_core::config::Config>(&format!(
        r#"
        [[preset]]
        name = "web"
        type = "http"
        description = "web"
        base_url = "{}"
        auth = {{ type = "bearer", secret = "web_tok" }}
        allowed_methods = ["GET"]
        allowed_paths = ["/"]
        approval = "prompt"
        approval_window_seconds = 9223372036854775807
        "#,
        http.uri()
    ))
    .unwrap()
    .preset;
    let h = Harness::with_presets(presets, http, CountingListener::start());
    let server = h.server.clone();
    let call = tokio::spawn(async move {
        let _ = server
            .proxy_http(Parameters(ProxyHttpArgs {
                preset_name: "web".into(),
                path: "/".into(),
                method: "GET".into(),
                body: None,
                query: None,
            }))
            .await;
    })
    .await;
    assert!(call.is_ok(), "the call's task panicked: {call:?}");
}
