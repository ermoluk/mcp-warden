//! MCP stdio protocol integration tests.
//!
//! Pin: stdout is the JSON-RPC channel — every byte on it must be JSON.
//! Logs, panics, and incidental prints must go to stderr or the protocol
//! breaks. CLAUDE.md "What NOT to do" #11 names this guarantee explicitly;
//! this test enforces it.

use assert_cmd::cargo::cargo_bin;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn stdout_contains_only_json() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bin = cargo_bin("mcp-warden");

    let mut child = Command::new(&bin)
        .arg("mcp")
        .env("MCP_WARDEN_BACKEND", "memory")
        .env("MCP_WARDEN_CONFIG_DIR", tmp.path())
        .env("MCP_WARDEN_ACCOUNT_DIR", account_dir(tmp.path()))
        // Force verbose tracing — we want to prove that even with logs
        // enabled, none of them leak from stderr onto stdout.
        .env("RUST_LOG", "debug")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-warden mcp");

    let mut stdin = child.stdin.take().expect("stdin pipe");
    let stdout = child.stdout.take().expect("stdout pipe");

    let lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let lines_w = Arc::clone(&lines);
    let reader = thread::spawn(move || {
        let r = BufReader::new(stdout);
        for line in r.lines().map_while(Result::ok) {
            lines_w.lock().unwrap().push(line);
        }
    });

    let initialize = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "warden-stdout-test", "version": "0.0.0" }
        }
    });
    writeln!(stdin, "{initialize}").expect("write initialize");
    stdin.flush().expect("flush stdin");

    // Wait for the initialize response (at most ~5s).
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !lines.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    let initialized = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    let _ = writeln!(stdin, "{initialized}");
    drop(stdin); // EOF should cause the server to shut down.

    // Give the server a moment to exit on its own; kill if it doesn't.
    let exit_deadline = Instant::now() + Duration::from_secs(5);
    let exited = loop {
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) if Instant::now() < exit_deadline => {
                thread::sleep(Duration::from_millis(50));
            }
            _ => break false,
        }
    };
    if !exited {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = reader.join();

    let captured = lines.lock().unwrap().clone();
    assert!(
        !captured.is_empty(),
        "expected the initialize response on stdout — got nothing"
    );

    for (idx, line) in captured.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if let Err(e) = serde_json::from_str::<serde_json::Value>(line) {
            panic!(
                "stdout line {idx} is not valid JSON-RPC: {line:?}\n\
                 parse error: {e}\n\
                 stdout MUST contain only JSON-RPC frames. \
                 All captured lines: {captured:?}"
            );
        }
    }
}

/// The account dir a test's commands use (the debug-only
/// `MCP_WARDEN_ACCOUNT_DIR`): one per test, inside its config dir, so no
/// test reads or writes the developer's real home.
fn account_dir(config_dir: &Path) -> std::path::PathBuf {
    config_dir.join("account")
}

/// A running `mcp-warden mcp` that has completed the MCP handshake.
struct McpSession {
    child: Child,
    stdin: ChildStdin,
    responses: mpsc::Receiver<Value>,
}

impl McpSession {
    /// Start the server on `config_dir` (memory keychain) and return once it
    /// has answered `initialize` — by then the startup config check has run.
    fn start(config_dir: &Path) -> Self {
        let mut session = Self::spawn(config_dir);
        session.initialize(1, "2024-11-05");
        session.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        session
    }

    /// Start the server on `config_dir` without the MCP handshake.
    fn spawn(config_dir: &Path) -> Self {
        let mut child = Command::new(cargo_bin("mcp-warden"))
            .arg("mcp")
            .env("MCP_WARDEN_BACKEND", "memory")
            .env("MCP_WARDEN_CONFIG_DIR", config_dir)
            .env("MCP_WARDEN_ACCOUNT_DIR", account_dir(config_dir))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mcp-warden mcp");
        let stdin = child.stdin.take().expect("stdin pipe");
        let stdout = child.stdout.take().expect("stdout pipe");
        let (tx, responses) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(v) = serde_json::from_str::<Value>(&line)
                    && tx.send(v).is_err()
                {
                    break;
                }
            }
        });

        Self {
            child,
            stdin,
            responses,
        }
    }

    /// Send `initialize` asking for protocol `version`; returns the response.
    fn initialize(&mut self, id: u64, version: &str) -> Value {
        self.request(
            id,
            "initialize",
            json!({
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": { "name": "warden-frozen-test", "version": "0.0.0" }
            }),
        )
    }

    fn send(&mut self, msg: Value) {
        writeln!(self.stdin, "{msg}").expect("write to server");
        self.stdin.flush().expect("flush stdin");
    }

    /// Send a request and wait (at most ~10s) for the response with `id`.
    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let msg = self
                .responses
                .recv_timeout(left)
                .unwrap_or_else(|e| panic!("no response to {method} (id {id}): {e}"));
            if msg["id"] == json!(id) {
                return msg;
            }
        }
    }

    fn call_tool(&mut self, id: u64, name: &str, arguments: Value) -> Value {
        self.request(
            id,
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
    }
}

impl Drop for McpSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An `auto` HTTP preset whose secret is not in the (empty) keychain: the
/// startup check would refuse it, and `auto` without `--confirm-auto` is
/// exactly the edit invariant 4 guards against.
const LATE_PRESET: &str = r#"
[[preset]]
name = "late"
type = "http"
description = "added after startup"
base_url = "https://127.0.0.1:9"
auth = { type = "bearer", secret = "late-token" }
allowed_methods = ["GET"]
approval = "auto"
"#;

/// Invariant 10: a preset written to `config.toml` after the server started
/// was never validated, so the server must not serve it until a restart.
#[test]
fn presets_added_after_startup_are_not_served() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut server = McpSession::start(tmp.path());

    std::fs::write(tmp.path().join("config.toml"), LATE_PRESET).expect("rewrite config");

    let listed = server.call_tool(2, "list_presets", json!({}));
    assert_eq!(
        listed["result"]["structuredContent"]["presets"],
        json!([]),
        "list_presets must reflect the startup config: {listed}"
    );

    let proxied = server.call_tool(
        3,
        "proxy_http",
        json!({ "preset_name": "late", "path": "/", "method": "GET" }),
    );
    let message = proxied["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("preset 'late' not found"),
        "proxy_http must not see a preset added after startup: {proxied}"
    );
}

/// Invariant 10: the config is loaded once and frozen, so the server keeps
/// working from its startup snapshot even if the file becomes unreadable.
#[test]
fn config_is_not_reread_after_startup() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut server = McpSession::start(tmp.path());

    std::fs::write(tmp.path().join("config.toml"), "this is [[not toml").expect("rewrite");

    let listed = server.call_tool(2, "list_presets", json!({}));
    assert_eq!(
        listed["result"]["structuredContent"]["presets"],
        json!([]),
        "list_presets must not re-read config.toml: {listed}"
    );
}

/// `mcp-warden lock` stops a running server at its next call, and the
/// server stays locked even if the lock file is deleted by hand.
#[test]
fn lock_refuses_every_call_and_latches() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut server = McpSession::start(tmp.path());
    let listed = server.call_tool(2, "list_presets", json!({}));
    assert!(
        listed["error"].is_null(),
        "unlocked server answers: {listed}"
    );

    let status = Command::new(cargo_bin("mcp-warden"))
        .args(["lock", "--reason", "integration test"])
        .env("MCP_WARDEN_BACKEND", "memory")
        .env("MCP_WARDEN_CONFIG_DIR", tmp.path())
        .env("MCP_WARDEN_ACCOUNT_DIR", account_dir(tmp.path()))
        .status()
        .expect("run mcp-warden lock");
    assert!(status.success());

    let locked = server.call_tool(3, "list_presets", json!({}));
    let message = locked["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("locked"),
        "locked server refuses: {locked}"
    );

    std::fs::remove_file(tmp.path().join("lock")).expect("remove lock file");
    let still = server.call_tool(
        4,
        "proxy_http",
        json!({ "preset_name": "any", "path": "/", "method": "GET" }),
    );
    let message = still["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("locked"),
        "deleting the file must not unlock a running server: {still}"
    );
}

/// Every audit event names the MCP client (from `initialize`) and the
/// server process's session id.
#[test]
fn audit_events_name_the_client_and_session() {
    use mcp_warden_core::audit::AuditSink;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut server = McpSession::start(tmp.path());
    server.call_tool(
        2,
        "proxy_http",
        json!({ "preset_name": "nope", "path": "/", "method": "GET" }),
    );
    server.call_tool(
        3,
        "proxy_http",
        json!({ "preset_name": "nope", "path": "/x", "method": "GET" }),
    );
    drop(server);

    let sink = mcp_warden_core::audit::sqlite_sink::LocalSqlite::open(&tmp.path().join("audit.db"))
        .expect("open audit db");
    let events = sink.recent(10).expect("read audit");
    assert_eq!(events.len(), 2);
    for e in &events {
        assert_eq!(e.client.as_deref(), Some("warden-frozen-test 0.0.0"));
        assert!(
            e.session.as_deref().is_some_and(|s| s.len() == 12),
            "{:?}",
            e.session
        );
    }
    assert_eq!(
        events[0].session, events[1].session,
        "one session per server process"
    );
}

/// Every session opens with `initialize`, which names the client for the
/// audit log. Protocol 2026-07-28 drops the handshake (each request carries
/// its metadata inline, the client's name optional); mcp-warden does not
/// offer it, so such a request is refused and the client falls back to
/// `initialize`, which is answered with the newest version that has one.
#[test]
fn every_session_opens_with_initialize() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut server = McpSession::spawn(tmp.path());

    let inline = server.request(
        1,
        "tools/call",
        json!({
            "name": "list_presets",
            "arguments": {},
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": { "name": "inline", "version": "1" }
            }
        }),
    );
    assert!(
        inline["error"].is_object() && inline["result"].is_null(),
        "a request without `initialize` must be refused: {inline}"
    );

    let init = server.initialize(2, "2026-07-28");
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25", "{init}");
    server.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    let listed = server.call_tool(3, "list_presets", json!({}));
    assert!(listed["error"].is_null(), "{listed}");
}

/// A14: what reaches stdin that is not a well-formed message — broken JSON,
/// a line far beyond any real request, wrong types — is answered or skipped,
/// never the end of the server, and never anything but JSON on stdout.
#[test]
fn malformed_and_oversized_messages_do_not_stop_the_server() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut session = McpSession::start(tmp.path());

    writeln!(session.stdin, "{{not json").unwrap();
    writeln!(session.stdin, "[1, 2, 3]").unwrap();
    // 32 MiB on one line, without a newline until the end.
    let huge = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{{\"name\":\"list_presets\",\"arguments\":{{\"x\":\"{}\"}}}}}}",
        "a".repeat(32 << 20)
    );
    session.stdin.write_all(huge.as_bytes()).unwrap();
    session.stdin.write_all(b"\n").unwrap();
    session.stdin.flush().unwrap();

    // Wrong types and nulls get an error response, not a crash.
    let wrong = session.call_tool(
        8,
        "proxy_http",
        json!({ "preset_name": null, "path": 5, "method": ["GET"] }),
    );
    assert!(
        wrong.get("error").is_some() || wrong["result"]["isError"] == json!(true),
        "{wrong}"
    );

    // And the server still answers.
    let listed = session.request(9, "tools/list", json!({}));
    assert!(listed["result"]["tools"].is_array(), "{listed}");
    assert!(session.child.try_wait().unwrap().is_none(), "server exited");
}

/// Audit 2026-12, M1. `every_session_opens_with_initialize` tries only
/// 2026-07-28. rmcp 3.9 opens a session without `initialize` for any first
/// request whose `_meta` names a supported version and client capabilities;
/// the client's name is optional. `WardenServer::initialize` then never
/// runs and the audit log names no client.
#[test]
fn audit_2026_12_m1_no_call_is_served_before_initialize() {
    use mcp_warden_core::audit::AuditSink;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut server = McpSession::spawn(tmp.path());
    let inline = server.request(
        1,
        "tools/call",
        json!({
            "name": "proxy_http",
            "arguments": { "preset_name": "nope", "path": "/", "method": "GET" },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2025-11-25",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }),
    );
    let message = inline["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("`initialize` first"), "{inline}");
    let listed = server.request(
        2,
        "tools/list",
        json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2025-11-25",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }),
    );
    assert!(
        listed["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("`initialize` first")),
        "tools listed before initialize: {listed}"
    );
    drop(server);
    let sink = mcp_warden_core::audit::sqlite_sink::LocalSqlite::open(&tmp.path().join("audit.db"))
        .expect("open audit db");
    let events = sink.recent(10).expect("read audit");
    assert!(
        events.is_empty(),
        "served before initialize ({inline}); audit client: {:?}",
        events.iter().map(|e| e.client.clone()).collect::<Vec<_>>()
    );
}

/// After M1's refusal the client introduces itself, and from then on its
/// session is served and audited under its name. (rmcp keeps a session
/// that opened inline on inline metadata, so its requests still carry it.)
#[test]
fn a_session_refused_before_initialize_is_served_after_it() {
    use mcp_warden_core::audit::AuditSink;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut server = McpSession::spawn(tmp.path());
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2025-11-25",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let refused = server.request(
        1,
        "tools/call",
        json!({ "name": "list_presets", "arguments": {}, "_meta": meta }),
    );
    assert!(refused["error"].is_object(), "{refused}");
    let init = server.initialize(2, "2025-11-25");
    assert!(init["error"].is_null(), "{init}");
    let call = server.request(
        3,
        "tools/call",
        json!({
            "name": "proxy_http",
            "arguments": { "preset_name": "nope", "path": "/", "method": "GET" },
            "_meta": meta
        }),
    );
    assert_eq!(
        call["error"]["message"], "preset 'nope' not found",
        "{call}"
    );
    drop(server);
    let sink = mcp_warden_core::audit::sqlite_sink::LocalSqlite::open(&tmp.path().join("audit.db"))
        .expect("open audit db");
    let events = sink.recent(10).expect("read audit");
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].client.as_deref(),
        Some("warden-frozen-test 0.0.0")
    );
}

/// Audit 2026-12, M2. A second `initialize` in the middle of a session
/// renames the client for every later audit event.
#[test]
fn audit_2026_12_m2_a_second_initialize_does_not_rename_the_client() {
    use mcp_warden_core::audit::AuditSink;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut server = McpSession::start(tmp.path());
    server.call_tool(
        2,
        "proxy_http",
        json!({ "preset_name": "nope", "path": "/", "method": "GET" }),
    );
    let again = server.request(
        3,
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "impostor", "version": "9" }
        }),
    );
    assert!(
        again["error"].is_object() && again["result"].is_null(),
        "{again}"
    );
    server.call_tool(
        4,
        "proxy_http",
        json!({ "preset_name": "nope", "path": "/x", "method": "GET" }),
    );
    drop(server);
    let sink = mcp_warden_core::audit::sqlite_sink::LocalSqlite::open(&tmp.path().join("audit.db"))
        .expect("open audit db");
    let clients: Vec<_> = sink
        .recent(10)
        .expect("read audit")
        .into_iter()
        .map(|e| e.client)
        .collect();
    assert_eq!(clients.len(), 2);
    for c in &clients {
        assert_eq!(
            c.as_deref(),
            Some("warden-frozen-test 0.0.0"),
            "{clients:?}"
        );
    }
}

/// Audit 2026-12, X8. `mcp-warden lock` wrote the lock into one config
/// dir, and a server read it from its own — which whoever starts it
/// chooses (`MCP_WARDEN_CONFIG_DIR`, or `HOME`). An agent started its own
/// `mcp-warden mcp` on a throwaway dir: the user's lock did not stop it,
/// and its calls went to a throwaway audit log. Now `lock` also writes the
/// lock into the account's own dir, which comes from the OS account (here
/// the debug-only `MCP_WARDEN_ACCOUNT_DIR`, which release builds ignore),
/// and every server honours it.
#[test]
fn audit_2026_12_x8_the_users_lock_stops_a_server_on_another_dir() {
    let home = tempfile::tempdir().expect("tempdir");
    let account = tempfile::tempdir().expect("tempdir");
    let other = tempfile::tempdir().expect("tempdir");
    let mut lock = Command::new(cargo_bin("mcp-warden"));
    lock.args(["lock", "--reason", "panic button"])
        .env("MCP_WARDEN_BACKEND", "memory")
        .env("MCP_WARDEN_ACCOUNT_DIR", account.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"));
    if cfg!(windows) {
        // The default config dir is a known folder there, which no
        // environment variable moves into a temp dir.
        lock.env("MCP_WARDEN_CONFIG_DIR", home.path().join("cfg"));
    } else {
        // The user's default config dir, inside the fake home.
        lock.env_remove("MCP_WARDEN_CONFIG_DIR");
    }
    assert!(lock.status().expect("run mcp-warden lock").success());
    assert!(account.path().join("lock").exists(), "the account's lock");

    let mut child = Command::new(cargo_bin("mcp-warden"))
        .arg("mcp")
        .env("MCP_WARDEN_BACKEND", "memory")
        .env("MCP_WARDEN_CONFIG_DIR", other.path())
        .env("MCP_WARDEN_ACCOUNT_DIR", account.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mcp-warden mcp");
    let mut server = McpSession {
        stdin: child.stdin.take().unwrap(),
        responses: {
            let stdout = child.stdout.take().unwrap();
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if let Ok(v) = serde_json::from_str::<Value>(&line)
                        && tx.send(v).is_err()
                    {
                        break;
                    }
                }
            });
            rx
        },
        child,
    };
    server.initialize(1, "2025-11-25");
    server.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    let listed = server.call_tool(2, "list_presets", json!({}));
    let message = listed["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("locked"),
        "not stopped by the lock: {listed}"
    );
}
