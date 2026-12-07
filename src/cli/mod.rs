use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;

pub mod approval;
pub mod audit;
pub mod confirm;
pub mod doctor;
pub mod import;
pub mod init;
pub mod lock;
pub mod mcp;
pub mod openapi;
pub mod preset;
pub mod preset_templates;
pub mod run;
pub mod scan;
pub mod secret;
pub mod server;
pub mod web;

#[derive(Debug, Parser)]
#[command(
    name = "mcp-warden",
    version,
    about = "Local-first credential broker for AI agents."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// First-run setup — create the config directory and a template config file.
    Init,
    /// Manage secrets stored in the OS keychain. Replacing or removing one
    /// that exists asks a human in the approval prompt first.
    Secret {
        #[command(subcommand)]
        cmd: secret::SecretCmd,
    },
    /// Define and inspect presets (named, scoped actions).
    Preset {
        #[command(subcommand)]
        cmd: preset::PresetCmd,
    },
    /// Show recent audit log entries (read-only — append-only by design).
    Audit(audit::AuditArgs),
    /// Set the approval policy for a preset; `approval telegram-test` checks
    /// the Telegram setup and `approval telegram-confirm` confirms it (until
    /// then, Telegram is not used).
    Approval(approval::ApprovalArgs),
    /// Run the MCP server over stdio (consumed by the AI agent).
    Mcp,
    /// Print a diagnostic summary of the current configuration. Pass
    /// `--deep` to additionally run safe read-only probes for each preset.
    Doctor(doctor::DoctorArgs),
    /// Launch a wrapped MCP server (`[[server]]` in the config) with its keys
    /// injected from the keychain. Use it as the server's command in your
    /// MCP client config instead of writing the key there.
    Run {
        /// The `[[server]]` entry to launch.
        name: String,
    },
    /// Find plaintext secrets in MCP client configs (Claude Code, Claude
    /// Desktop, Cursor, Windsurf, VS Code, Codex) and `.env` files. Read-only;
    /// shows where they are and what they look like, never their values.
    Scan(scan::ScanArgs),
    /// Move the keys `scan` marks importable (`env` of stdio MCP servers)
    /// into the keychain, and point each client entry at `mcp-warden run`.
    Import(import::ImportArgs),
    /// Manage wrapped MCP servers for `mcp-warden run`.
    Server {
        #[command(subcommand)]
        cmd: server::ServerCmd,
    },
    /// Kill switch: every MCP server, whatever config dir it was started on,
    /// refuses every call from its next one on.
    Lock {
        /// Why — shown by `unlock` and recorded in the audit log.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Remove the lock — this config dir's and the account-wide one — after
    /// a human approves it (dialog / notification / Telegram). Servers that
    /// saw the lock stay locked until they restart.
    Unlock,
    /// Start a local read-only web UI (binds 127.0.0.1 only).
    Web {
        /// TCP port to listen on (default 7077).
        #[arg(long, default_value_t = 7077)]
        port: u16,
    },
}

/// Construct a `KeychainStore` for the current process.
///
/// In debug builds, the env var `MCP_WARDEN_BACKEND=memory` selects an
/// in-memory store for tests. Release builds always use the system keychain.
pub fn keychain_for_env() -> Arc<dyn mcp_warden_core::keychain::KeychainStore> {
    #[cfg(debug_assertions)]
    {
        if std::env::var("MCP_WARDEN_BACKEND").as_deref() == Ok("memory") {
            return Arc::new(mcp_warden_core::keychain::memory::InMemoryKeychain::new());
        }
    }
    Arc::new(mcp_warden_core::keychain::system::SystemKeychain::new())
}

/// The account's own config dir (`osenv::account_config_dir`), which the
/// caller cannot move: `lock` writes the kill switch there as well as in
/// the config dir, every server honours it, and confirmations made before
/// they named their config dir count only there (audit 2026-12, X8).
///
/// In debug builds, `MCP_WARDEN_ACCOUNT_DIR` overrides it, so tests never
/// read or write the developer's real home. Release builds ignore the
/// variable: whoever starts the process chooses its environment (T11), and
/// an agent that could name this dir could put its servers out of reach of
/// the user's lock again.
pub fn account_dir_for_env() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    {
        if let Some(dir) = std::env::var_os("MCP_WARDEN_ACCOUNT_DIR") {
            return Some(PathBuf::from(dir));
        }
    }
    crate::osenv::account_config_dir()
}

/// Resolve the config directory.
///
/// `MCP_WARDEN_CONFIG_DIR` env var overrides; otherwise the platform default
/// (`~/.config/mcp-warden/` on Linux, `~/Library/Application Support/io.mcp-warden.mcp-warden/`
/// on macOS, `%APPDATA%\mcp-warden\mcp-warden\config\` on Windows).
pub fn config_dir_for_env() -> PathBuf {
    if let Ok(v) = std::env::var("MCP_WARDEN_CONFIG_DIR") {
        return PathBuf::from(v);
    }
    mcp_warden_core::config::config_path()
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper for the test below: runs in a child process with the
    /// environment that test sets, and writes what it resolved.
    #[test]
    #[ignore = "helper: runs only in the child process the test below starts"]
    fn account_dir_child() {
        let Ok(out) = std::env::var("ACCOUNT_DIR_OUT") else {
            return;
        };
        let dir = account_dir_for_env().map(|d| d.display().to_string());
        std::fs::write(out, dir.unwrap_or_default()).unwrap();
    }

    /// Resolve the account dir in a child process started with `env`.
    /// Nothing is written there; it is only computed.
    fn account_dir_in_child(env: &[(&str, &std::path::Path)], unset: &[&str]) -> String {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("account");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "cli::tests::account_dir_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("ACCOUNT_DIR_OUT", &out);
        for (k, v) in env {
            child.env(k, v);
        }
        for k in unset {
            child.env_remove(k);
        }
        assert!(child.output().unwrap().status.success());
        std::fs::read_to_string(&out).unwrap()
    }

    /// Audit 2026-12, X8: the account dir — where `lock` writes the lock
    /// every server honours — comes from the OS account. An agent that
    /// starts mcp-warden with its own `HOME` / `XDG_CONFIG_HOME` does not
    /// move it into a dir of its choosing.
    #[cfg(unix)]
    #[test]
    fn home_and_xdg_config_home_do_not_move_the_account_dir() {
        let fake = tempfile::tempdir().unwrap();
        let xdg = fake.path().join(".config");
        let seen = account_dir_in_child(
            &[("HOME", fake.path()), ("XDG_CONFIG_HOME", &xdg)],
            &["MCP_WARDEN_ACCOUNT_DIR"],
        );
        let want = crate::osenv::account_config_dir().unwrap();
        assert_eq!(seen, want.display().to_string());
        assert!(
            !std::path::Path::new(&seen).starts_with(fake.path()),
            "{seen} is inside the fake home"
        );
    }

    /// The test-only override, honoured in debug builds (release builds do
    /// not read it).
    #[test]
    fn debug_builds_take_the_account_dir_from_mcp_warden_account_dir() {
        let dir = tempfile::tempdir().unwrap();
        let seen = account_dir_in_child(&[("MCP_WARDEN_ACCOUNT_DIR", dir.path())], &[]);
        assert_eq!(seen, dir.path().display().to_string());
    }
}
