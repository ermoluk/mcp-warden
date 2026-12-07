# mcp-warden security audit — 6 December 2026

Scope: `origin/main` at 6c06dd9 — v0.6.1 plus the unreleased rmcp 3.9 upgrade (888baaa, ermoluk/mcp-warden#5) and a README badge — and a review of the two unpushed branches built on it, `claude/stoic-turing-c027b9` (protocol 2026-07-28) and `claude/unruffled-boyd-519fec` (rmcp's own stdio transport). Earlier audits: block A (0.5.4), block E (0.6.0) and 2026-11-09 (0.6.1). This one takes **new angles** instead of repeating them:

- the CLI as the agent runs it — which "human confirmations" a process the agent starts can answer itself;
- what the approval prompt shows against what runs;
- the MCP session layer after rmcp 3.9;
- the completeness of the audit log;
- the advisories that turned the weekly CI red after 2026-11-16.

Exploit tests are on the branch `security/audit-2026-12`. Each was run before any fix and failed as recorded below, marked `#[ignore = "audit 2026-12 …"]`; each fix removed the mark, so every one of them now runs, and passes, with `cargo test` (see Fixes).

| Commit | Tests |
|---|---|
| 0f3d4f3 | X1, X2 |
| 3aca2cd | C1, C3 |
| 2bb6e01 | X7, M1, M2 |
| 7d4741d | L1, L2, Q3 |
| 93a70e9 | X3 |
| 79721e4 | X8 |

This report was kept out of git until the fixes shipped in 0.6.2.

## Attacker model

As before:
- a fully prompt-injected agent that can write the user's files and **run the CLI**;
- hostile or reflecting upstreams;
- a hostile web page.

N2 (an agent that writes the keychain directly) and root stay out of scope.

Since 2026-11-09 we also count the environment of every process the agent starts (T11). This audit adds two consequences of the same premise:

- **The agent holds a terminal whenever it wants one.** `script -q /dev/null …` or Python's `pty` gives any shell a pseudo-terminal it reads and types into. A prompt that reads keys from a terminal answers to the agent.
- **The agent can start `mcp-warden mcp` itself**, as a subprocess it talks JSON-RPC to, on a config dir of its choosing.

## Findings

| # | Finding | Sev | Status | Evidence |
|---|---|---|---|---|
| X1 | **`doctor --deep` sends any keychain secret to a host the agent picks, without a prompt.** `run_probes` iterates the raw `cfg.preset` (`src/cli/doctor.rs:205`); `demote_unconfirmed_auto` is applied only to a copy used for warnings (`doctor.rs:720-726`); `authorise(p, "doctor_probe", …, false)` approves `auto` outright (`src/executor/mod.rs:176`), and `probe_http` attaches the credential (`doctor.rs:359-375`). The agent writes a config — its own, via `MCP_WARDEN_CONFIG_DIR`, leaving the user's alone — with an `auto` preset whose `base_url` is its server and whose `auth` names any entry: another preset's token, a `server/*` key, the Telegram bot token (presets may name it; `config.rs:536-546` reserves only `stamp/` and `audit/`), or an OAuth2 client secret and refresh token (posted to the config's `token_url`, `doctor.rs:368`). One `mcp-warden doctor --deep` sends it. This defeats the 0.5.4 stamps (A10). The repo's own `a_reflected_credential_is_not_printed` already shows an unconfirmed `auto` preset probed with the approval stubbed to Denied. In 0.6.1. | **High** | Confirmed | `cli::doctor::tests::audit_2026_12_x1_an_unconfirmed_auto_preset_is_not_probed_unasked`: "the agent's server received ["ghp_the-users-real-token"] after 0 prompt(s)" |
| X2 | **The agent answers mcp-warden's "human" confirmations itself.** Every CLI confirmation goes through `build_approval` (`src/cli/mcp.rs:238`), and its inputs are the agent's: (a) `MCP_WARDEN_APPROVAL_TRANSPORT=tui` selects the terminal prompt whenever the config has no `[approval.telegram]` (`mcp.rs:343-344`), on macOS replacing the native dialog; crossterm reads keys from the terminal the agent holds. (b) `[approval.telegram]` (bot entry and `chat_id`) lives in the editable `config.toml`, and `secret add` stores any bot token unasked: an agent can point every prompt at a bot and chat the attacker behind the injection controls; a press from the configured chat approves (`approval::telegram::tests::a_press_answers_the_prompt_of_this_process`). Stamps cover `auto` presets and wrapped servers, not the approval settings. (c) On Linux `DBUS_SESSION_BUS_ADDRESS` (H3). Affected: `unlock` (`cli/lock.rs:61`), `preset confirm` and the first `run` (`confirm.rs:27`), `approval … auto --confirm-auto`, `doctor --include-prompt`; through (b) also every MCP call after the next server start. Its own comment says the unlock prompt asks "a human (never the agent: it cannot answer the dialog or Telegram)". In 0.6.1. | **High** | Confirmed (a) by PoC, (b) by reading, (c) H3 | PoC (debug build, in-memory keychain): `(sleep 2; printf y; sleep 4) \| script -q /dev/null env MCP_WARDEN_APPROVAL_TRANSPORT=tui mcp-warden unlock` → lock file gone, audit `unlock … → approved ok 200`; the same for `preset confirm exfil` (an `auto` preset sending `github_pat` to `https://attacker.example`) → "Confirmed 'exfil'.", audit `confirm_preset … → approved ok 200`. Unit test `cli::mcp::tests::audit_2026_12_x2_the_environment_cannot_pick_a_prompt_the_agent_can_answer` |
| C1 | **The prompt shows the start of the call, and the rest runs unseen.** Every transport cuts the summary with `sanitise_for_prompt`, without a marker: 480 characters in the macOS / Windows dialog and the TUI (`src/approval/dialog.rs:23`, `tui.rs:52`), 240 in the Linux notification (`desktop.rs:20`), 600 on Telegram (`telegram.rs:605`). `ssh_exec` and `ssh_run` accept 1024 bytes, `proxy_http` paths 2048, sftp paths 1024 each; nothing refuses a summary too long to show (`src/executor/mod.rs:136-143`). The `ssh_run` description and the cookbook promise the prompt "shows the full command". The hidden part must still pass the allow-list, so this defeats the human's review of whatever a broad allow-list admits — `rm -f` with harmless paths in view and `/srv/app/data/production.db` after them. Escaped invisible characters (`\u{…}`, 8+ characters each) shorten the visible part further (C2). In 0.6.1. | Medium | Confirmed | `mcp::refusal_tests::audit_2026_12_c1_the_prompt_shows_all_of_what_runs`: "macOS / Windows dialog, TUI shows 480 of 610 characters and never `/srv/app/data/production.db`" |
| X7 | **A revealed secret reaches the log at debug level.** rmcp logs every result it sends (`tracing::debug!(%id, ?result, "response message")`, rmcp 1.6 and 3.9); the server's filter comes from `RUST_LOG` (`src/cli/mcp.rs:27`), set by whoever starts it — the user debugging, or the agent through a client config's `env`; the plugin's `.mcp.json` has no `env` block. With `RUST_LOG=debug` the value `get_secret_for_env` reveals is written to stderr and the client's MCP log files (invariant 1, T2). The 0.6.0 leak tests called tool methods directly and never went through rmcp's service loop. In 0.6.1. | Medium | Confirmed | `mcp::leak_tests::audit_2026_12_x7_a_revealed_secret_never_reaches_the_log`: `DEBUG serve_inner: rmcp::service: response message id=2 result=CallToolResult(… text: "{\"value\":\"tok-WEB-…\"}"…` |
| X8 | **The kill switch and the audit log stop at the config dir the caller picks.** The lock is `<config dir>/lock` and a server reads its own dir, which comes from `MCP_WARDEN_CONFIG_DIR` or, by default, from `$HOME` / `XDG_CONFIG_HOME` through `directories` (`core/src/config.rs:937-941`; not `osenv::account_home`). An agent starts its own `mcp-warden mcp` on a throwaway dir: the user's `mcp-warden lock` does not stop it, and its calls go to a throwaway `audit.db` with its own anchor. Stamps are keyed by preset content, not by dir (`core/src/stamp.rs:47-49`), so a copy of a confirmed `auto` preset runs there unasked — while the user believes mcp-warden is locked, and outside the log they read. T7 assumed only that such a config is untrusted. In 0.6.1. | Medium | Confirmed | `tests/mcp_integration.rs::audit_2026_12_x8_the_users_lock_stops_a_server_on_another_dir`: after `lock` on the default dir, a server on another dir answers `list_presets` |
| L1 | **Approved calls that fail early leave no outcome.** After `authorise`, early `?` returns skip `record_outcome`: the keychain read and client setup in `proxy_http` (`src/executor/http.rs:318,341-344`), the secret and host checks in `ssh_exec` (`ssh.rs:155-170`), the secret read in `db_query` (`db/mod.rs:55-61`), a failed audit write, and a future dropped at shutdown. Read later, `approved` with no outcome does not say whether the action ran. | Low–Medium | Confirmed | `mcp::refusal_tests::audit_2026_12_l1_every_approved_call_records_an_outcome`: `decision: Some(Approved), outcome: None` |
| L2 | **`get_secret_for_env` never records an outcome** (`src/mcp/server.rs:308-334`): for the one tool that hands the agent a raw secret, the log does not say whether it was handed over. | Low–Medium | Confirmed | `mcp::refusal_tests::audit_2026_12_l2_a_revealed_secret_is_recorded_as_revealed`: `action: "get_secret_for_env", … outcome: None` |
| M1 | **rmcp 3.9 serves calls before `initialize`.** A first request whose `_meta` names protocol 2025-11-25 and client capabilities opens a session (rmcp `service/server.rs:595-671`); the client's name is optional. `WardenServer::initialize` never runs, and the audit log names no client. The CHANGELOG says "Every session still opens with `initialize`"; `every_session_opens_with_initialize` tries only 2026-07-28. Unreleased (rmcp 3.9). | Low | Confirmed | `tests/mcp_integration.rs::audit_2026_12_m1_no_call_is_served_before_initialize`: the call reached the tool, audit client `[None]` |
| M2 | **A second `initialize` renames the client** for every later event (`src/mcp/server.rs:613-616`). In 0.6.1 (rmcp 1.6 routes it to the same handler). | Low | Confirmed | `…::audit_2026_12_m2_a_second_initialize_does_not_rename_the_client`: `[Some("impostor 9"), Some("warden-frozen-test 0.0.0")]` |
| Q3 | **A cancelled call still runs.** `notifications/cancelled` does not stop a call waiting for approval (rmcp 3.9 only flags it; mcp-warden never looks), so a late Approve runs a request nobody waits for — e.g. after the user stopped the agent. | Low | Confirmed | `mcp::refusal_tests::audit_2026_12_q3_a_cancelled_call_does_not_run`: the cancelled `POST /deploy` ran, `outcome: Some(Ok { status: 200 })` |
| C3 | **The sftp prompt names no host** (`src/executor/summary.rs:47-49`), unlike http and db since `the_prompt_names_the_destination_host`: a `put` to an edited host reads the same. The `(given as …)` and OAuth2 `(token via …)` suffixes come last and are the first cut (C1). | Low | Confirmed | `mcp::refusal_tests::audit_2026_12_c3_the_sftp_prompt_names_the_host`: `sftp put /srv/app/report.txt ↔ /private/tmp/mcp-warden-audit-c3.txt (given as …)` |
| X3 | **A huge approval window panics.** `approval_window_seconds` has no upper bound (config, or `approval <p> prompt --window N`, `src/cli/approval.rs:89`); `window_deadline` (`src/approval/mod.rs:70`) builds a `TimeDelta` that chrono refuses with a panic, killing the call's task and leaving a `pending` event. | Low | Confirmed | `mcp::refusal_tests::audit_2026_12_x3_a_huge_approval_window_does_not_panic`: `JoinError::Panic(…, "TimeDelta::seconds out of bounds")` |
| X9 | **The CLI writes the keychain unasked.** `secret add` / `secret remove` replace or delete any entry outside `stamp/` and `audit/` (`src/cli/secret.rs:23-42,78-82`), so the agent can swap a preset's token, a wrapped server's key or the Telegram bot token (X2b). `import` stores before it validates (`import.rs:233` before `:243`) and checks name collisions against the config, not the keychain (`import.rs:180`), so with an empty config dir it overwrites a live `server/<n>/<VAR>`; a server's stamp does not cover values, so its next `run` starts with the agent's key unasked. | Low | By reading | — |
| X6 | **Forged rows appended after the anchor get anchored.** The chain is unkeyed SHA-256 (`core/src/audit/chain.rs:1-15`); rows appended with `sqlite3` chain correctly and are blessed by the next clean `audit verify`, `lock` / `unlock` or the server's minute tick. R3 says the tail can be "rewritten or dropped", not that it can be added to. | Low (docs) | By reading | — |
| D1 | RUSTSEC-2026-0592 (`url` 2.5.8, unbounded recursion in `Url::origin()` on nested `blob:`). No compiled crate calls `Url::origin()` (ours, reqwest, mysql_async, redis, tower-http; only rmcp's streamable HTTP client, not compiled in). `cargo update -p url --precise 2.5.9`. | — (not reachable) | Verified | `grep -rn '\.origin()'` over the sources |
| D2 | RUSTSEC-2026-0620 (`curve25519-dalek` 5.0.0, AVX-512 backend miscomputes). Selected only when built with AVX-512 target features or the cfg; no workflow sets `RUSTFLAGS`, `target-cpu` or `target-feature`. Fixed in 5.1.0 (drop-in). | — (not affected) | Verified | `.github/workflows/*.yml` |
| D3 | `cargo audit` also lists RUSTSEC-2026-0538 (`quinn-udp` 0.5.14, lock file only, not in the build graph for any target), a yanked `pin-project-lite` 0.2.17, and `chrono` as unmaintained (RUSTSEC-2026-0543, warning). `cargo update` fixes the first two; chrono is used throughout and replacing it is its own change. | Info | Verified | `cargo audit`, `cargo tree -i … --target all` |
| W1 | Weekly CI on Windows failed once in three runs: `audit::chain::tests::a_database_from_before_the_chain_is_migrated_once` (`core/src/audit/chain.rs:710`) — "database is locked" when two threads open a pre-chain log at once. The E6 class: production fails closed (one server does not start, a restart works); this test was not given the `until_unlocked` retry 161d43a gave the others. | Low (functional) | Confirmed in CI | run 46468123176 |

Info, documented rather than changed unless the owner decides otherwise:

- **C4** — by design (`summary.rs:6-7`) the prompt never shows the query or the body of `proxy_http`, or the parameter values of `db_query`. The human approves "POST …/issues" without seeing what is posted.
- **Q1** — prompts queue without limit, with no pause after a Deny. One process shows one at a time; separate processes at once (known). An agent can keep asking until a tired human clicks.
- **X4** — `server::save` writes `config.toml` with a plain `fs::write` (`src/cli/server.rs:58-64`): not atomic, follows a symlink. Client configs are written atomically (`fsutil.rs:14-55`). The config dir is `0700`.
- **X5** — the plugin's `.mcp.json` runs `sh -c` and takes the first `mcp-warden` from `PATH`, then `~/.local/bin` and other user-writable dirs. A binary planted there becomes the server. This is the N1 / R12 class. The SessionStart hook prints only fixed text and never runs the binary.
- **X10** — `run`'s stamp pins the program's path, not its content (`core/src/stamp.rs:55-60`). A confirmed binary in a user-writable dir can be replaced in place (R12).
- **M3 / M4** — rmcp 3.9 answers `resources/list` (empty) to a request with inline `_meta` before any `initialize`, and `server/discover` with version, capabilities and instructions. `tasks/*`, `subscriptions/listen` and `skills/*` answer -32601. No task-augmented `tools/call` is reachable (the server returns only `CallToolResponse::Complete`).

Refuted or unchanged:

- **R11 holds.** `proxy_http`, the OAuth2 token request and `doctor --deep` use `Policy::none()` (`src/executor/http.rs:441-448`, `oauth2.rs:97-105`, `doctor.rs:196-203`). The Telegram client (`telegram.rs:94-97`) and `from-openapi` (`openapi.rs:58-60`) follow redirects but carry no preset credential. The bot token in Telegram's URL path would leave only in a `Referer` on a redirect Telegram itself issued over HTTPS.
- **Q2** — "Approve for window" releases calls already queued behind the prompt, but the button says so: "every proxy_http call github-read allows runs without asking until 14:32" (`src/approval/mod.rs:20-31`).
- **Linux keyutils** can be read and written by same-user processes. That is N2, already documented.
- **`HOME` / `XDG_CONFIG_HOME`** picking the default config dir is the `MCP_WARDEN_CONFIG_DIR` class (T7); its new consequence is X8.

## The unpushed branches

- **`claude/stoic-turing-c027b9`** (e9fdfa8, b7ddd26): serves protocol 2026-07-28, where `initialize` is optional by design. Read, not run.
  - The client's name comes from `_meta` on every call, is sanitised (64 / 32 characters) and is fixed once named. That fixes M2, and M1's unnamed sessions are labelled `unnamed client (MCP …)` instead of NULL.
  - The name never reaches a prompt.
  - Residual: a call made while the session is still unnamed can be recorded under a name sent at the same moment (one label per process). Low.
- **`claude/unruffled-boyd-519fec`** (4cc6c72): rmcp's `AsyncRwTransport` keeps the 16 MiB line limit and survives a bad line. Read, not run. Differences:
  - a line of exactly 16 MiB is now dropped, because the newline counts;
  - a last message without a newline before EOF is ignored;
  - JSON that is not JSON-RPC gets -32600.

  `malformed_and_oversized_messages_do_not_stop_the_server` is changed, but not weakened: same inputs, more assertions.
- Both branches edit `tests/mcp_integration.rs` and `CHANGELOG.md`, and so do this audit's tests: merging needs hand-resolution.

## Fixes (0.6.2)

Every confirmed finding is fixed on `security/audit-2026-12`, test first: the exploit test above lost its `#[ignore]` with the fix and passes. Behaviour changes are marked in the CHANGELOG.

| # | Fix | Commits |
|---|---|---|
| X1 | `doctor --deep` demotes unconfirmed `auto` presets like the MCP server before probing, names the destination in its prompt, and looks at the lock before it asks. | 3ccba7d, 1ab642c |
| X2 (a) | `MCP_WARDEN_APPROVAL_TRANSPORT=tui` is ignored on macOS and Windows; confirmations (`preset confirm`, first `run`, `approval … auto --confirm-auto`, `unlock`) are built by `build_confirmation_approval`, which refuses a TUI primary and drops a TUI fallback. | c1703b7 |
| X2 (b) | `[approval.telegram]` is used only with a `stamp/telegram` stamp of the whole table, per config dir, written by `approval telegram-confirm` after the desktop prompt (never Telegram, never the TUI). Unconfirmed settings are ignored with a warning; on Linux without a desktop, `--without-desktop` confirms on trust after the desktop prompt failed to show. | a974aa0 |
| C1 | `ApprovalTransport::max_summary_chars`; `authorise` refuses, before asking, a call whose sanitised summary the asking transport (the smaller of primary and fallback) would cut. The Linux notification shows 480 characters like the dialogs; the unlock prompt shows 100 characters of the lock's reason. | ccecf0b, 94a1942 |
| X7 | `src/logging.rs`: events from crates other than mcp-warden's own are written at INFO or above whatever `RUST_LOG` says; the leak test runs with `trace` and `rmcp=trace`. | af65a09 |
| X8 | `lock` and Telegram `/lock` also write the lock in the account's own config dir (`osenv::account_config_dir`, from the OS account; a debug-only override for tests), every server watches both, `unlock` removes both. Stamps are HMACs over the canonical config dir too, one per dir per entry; pre-0.6.2 stamps count only in the account's dir. | 058d93a, 93a1eb6 |
| L1, L2 | `authorise` returns a guard that records exactly one outcome on every path (`not run` / `did not finish` when dropped); each executor maps its result in one place; `get_secret_for_env` records `ok` before it returns the value. | fbb3f84 |
| M1, M2 | `WardenServer` serves `tools/list` and `tools/call` only after its own first `initialize`; a second `initialize` is refused and renames nothing. | 116a3e2 |
| Q3 | `call_tool` races the call against the client's cancellation; dialogs are killed on drop, Telegram buttons removed. The Linux notification and the TUI stay up until their timeout (answering does nothing). | 5c39bf7 |
| C3 | The sftp summary names the host: `sftp put host:/remote ↔ /local`. | b53656a |
| X3 | `MAX_APPROVAL_WINDOW_SECONDS` = 86400 in config validation and `approval --window`; `window_deadline` cannot panic. | 6ea1314 |
| X9 | `secret add` over an existing entry, `secret remove` and `server remove` of stored keys ask through `build_confirmation_approval`; `import` validates every name against the config and the keychain before writing, never overwrites, suffixes a taken server name; the keychain index entry is reserved. | 0d84348 |
| X6 | Documented in threat model R3. | a3ef552 |
| D1–D3 | `url` 2.5.9, `curve25519-dalek` 5.1.0, `pin-project-lite` 0.2.19, `quinn-udp` 0.5.16. `cargo audit`: no vulnerabilities; chrono stays (unmaintained warning). | a442d40 |
| W1 | The migration test retries opens like the other parallel-writer tests. | 28832ea |
| X11 | Found while fixing (Low): a preset in another config dir — the agent's own — could name a live keychain entry as its OAuth2 refresh token, and after one approved call (whose prompt named the agent's token endpoint) the endpoint's "rotated" token was written into it, outliving the call and skipping X9's ask. A rotated token is now written back only over a value stored as the refresh token of a preset with the same `token_url` and `client_id` (`stamp/oauth2/<entry>`, signed with the stamp key and bound to the value); exploit test `a_rotation_never_writes_an_entry_of_another_config_dir`. | 162b925 |
| X11b | Found with X11 (Low): the refresh-token lock was a file in the config dir, so servers on different config dirs could spend one token at once (`invalid_grant`, or a revoked grant at providers with reuse detection). The lock is also taken in the account's own config dir (from the OS account, not `HOME`); test with two processes on two config dirs and a rotating endpoint. | c31e67b |

Found while fixing, not fixed in 0.6.2:

- The Linux notification and the TUI wait in a blocking thread, so a cancelled call's prompt stays visible until it times out (Q3); answering it does nothing, and the next call's prompt can appear beside it.

## Fuzzing

AddressSanitizer, as on 2026-11-09:
- `cargo +nightly fuzz build` (nightly 2026-11-08);
- all 11 targets in parallel for 10 minutes each (`-rss_limit_mb=2048 -timeout=10`);
- seeded from the existing corpus, with new inputs written to a scratch directory.

| Target | Executions | Result |
|---|---|---|
| `audit_verify` | 235 293 | no crash |
| `check_request` | 300 824 | no crash |
| `check_words` | 465 931 | no crash |
| `config` | 1 092 734 | no crash |
| `known_hosts` | 524 838 | no crash |
| `named_command` | 270 761 | no crash |
| `oauth_token_response` | 447 655 | no crash |
| `sanitise_for_prompt` | 1 441 097 | no crash |
| `scrub` | 444 569 | no crash |
| `select_fields` | 444 262 | no crash |
| `telegram_updates` | 460 241 | no crash |

Counts are lower than on 2026-11-09 because test builds ran on the same machine at the same time.

**After the fixes** (0.6.2, the same ASan build and seeds, 5 minutes per target, all 11 at once): no crash, no leak, no timeout. Executions: `audit_verify` 110 423, `check_request` 143 491, `check_words` 217 974, `config` 518 744, `known_hosts` 244 024, `named_command` 131 501, `oauth_token_response` 212 102, `sanitise_for_prompt` 687 627, `scrub` 205 820, `select_fields` 205 825, `telegram_updates` 216 678. `config` covers the new window cap and Telegram validation; the fuzz target was updated for the per-dir stamps.

## Functional check

- **Gate** on the audit branch (`cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -D warnings`, `cargo test --workspace`): 492 passed, 20 ignored. Of the ignored, 12 are this audit's exploit tests; the other 8 are child-process helpers plus the differential shell test.
- **After the fixes** (0.6.2, `--all-features`): 574 passed, 9 ignored (child-process helpers and the differential shell test); no exploit test is ignored. `cargo audit`: no vulnerabilities; `cargo deny check`: ok. `cargo build --release --locked`: 12.0 MB (arm64).
- **`cargo build --release --locked`:** 11.9 MB (arm64).
- **Smoke test of the debug build** with the in-memory keychain and a throwaway config dir: `init`, `preset scaffold --list` / `scaffold github-read` / `list` / `test` (traversal refused), `doctor`, `secret list`, `audit`, `audit verify`, `lock` / `unlock` (fixed test answer), and an MCP session on rmcp 3.9: `initialize` 2025-11-25, `tools/list` (all seven tools), a refusal, stdout pure JSON.
- **The PoCs** for X2 and the exploit tests above are the functional evidence for the findings. Each ran against the debug build or the real code path, with no mocks above the transport.

## Residual risks and decisions for the owner

- **X2 has no complete fix inside a process the agent starts.** Whatever such a process can ask — a terminal, a config-chosen bot, a bus named in its environment — the agent can steer. The local native dialog (R1: an agent with screen control can click it) and a Telegram chat the user pinned are the only channels the agent cannot pick; pinning the channel needs a place the agent cannot write: a stamp in the keychain, confirmed in the channel it replaces.
- **X1 / X8 / X9 show that the CLI is an agent-reachable keychain client.** `secret add` writes what N2 assumes the agent cannot. Gating `secret add` / `remove` behind the approval transport would make that true for the CLI, at the cost of a prompt per secret.
- **C1** can be fixed by refusing a call whose summary does not fit the smallest channel that will show it, or by showing a "…(N more characters)" marker and refusing. The second keeps long-but-honest commands possible only when they fit.
- **Not done:** Windows and a live Telegram bot were not exercised (owner's checks, as before). The two branches were read, not run.
