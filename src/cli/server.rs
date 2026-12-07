use crate::executor::ActionExecutor;
use clap::{Args, Subcommand};
use mcp_warden_core::config::{Config, WrappedServer};
use mcp_warden_core::error::{Result, WardenError};
use mcp_warden_core::keychain::KeychainStore;
use std::fs;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Subcommand)]
pub enum ServerCmd {
    /// Wrap another MCP server so `mcp-warden run <name>` launches it with
    /// its keys from the keychain, e.g.
    /// `server add github --env GITHUB_PERSONAL_ACCESS_TOKEN -- npx -y @modelcontextprotocol/server-github`.
    /// Each variable's value is read from stdin (prompted on a terminal) into
    /// the server's own keychain entry `server/<name>/<VAR>`.
    Add(ServerAddArgs),
    /// List wrapped servers: command and the variables they get.
    List,
    /// Remove a wrapped server and its keychain entries (after a human
    /// approves it in the approval prompt, if any of its keys is stored).
    Remove { name: String },
}

#[derive(Debug, Args)]
pub struct ServerAddArgs {
    /// Name to launch it by (`mcp-warden run <name>`).
    pub name: String,
    /// Environment variable the server reads its key from. Repeat for
    /// several. Values are read from stdin, never taken as arguments.
    #[arg(long = "env", value_name = "VAR")]
    pub env: Vec<String>,
    /// Directories to find the command in and to give the server as its
    /// PATH (`:`-separated, `;` on Windows, absolute). Default: system
    /// locations plus ~/.local/bin, ~/.cargo/bin and the nix profiles —
    /// never the PATH `run` is started with. Pass `--path "$PATH"` if the
    /// command lives elsewhere (nvm, asdf, …).
    #[arg(long, value_name = "DIRS")]
    pub path: Option<String>,
    /// Replace an existing server with the same name.
    #[arg(long)]
    pub force: bool,
    /// The server's command and arguments, after `--`.
    #[arg(last = true, required = true, num_args = 1..)]
    pub command: Vec<String>,
}

pub async fn run(
    cmd: ServerCmd,
    config_path: &Path,
    account_dir: Option<&Path>,
    kc: Arc<dyn KeychainStore>,
) -> Result<()> {
    match cmd {
        ServerCmd::Add(args) => add(args, config_path, kc.as_ref()),
        ServerCmd::List => list(config_path),
        ServerCmd::Remove { name } => {
            let exec = || {
                crate::cli::confirm::executor(
                    crate::cli::confirm::config_dir_of(config_path),
                    account_dir,
                    &load(config_path)?,
                    kc.clone(),
                )
            };
            remove(&name, config_path, kc.as_ref(), exec).await
        }
    }
}

pub(crate) fn load(config_path: &Path) -> Result<Config> {
    let raw = fs::read_to_string(config_path).unwrap_or_default();
    toml::from_str(&raw).map_err(|e| WardenError::Config(e.to_string()))
}

pub(crate) fn save(config_path: &Path, cfg: &Config) -> Result<()> {
    if let Some(dir) = config_path.parent() {
        fs::create_dir_all(dir).map_err(WardenError::Io)?;
    }
    let toml_str = toml::to_string_pretty(cfg).map_err(|e| WardenError::Config(e.to_string()))?;
    fs::write(config_path, toml_str).map_err(WardenError::Io)
}

/// Add or replace a `[[server]]` entry, keeping its shape valid.
pub(crate) fn upsert(config_path: &Path, server: WrappedServer, force: bool) -> Result<()> {
    let mut cfg = load(config_path)?;
    match cfg.server.iter_mut().find(|s| s.name == server.name) {
        Some(_) if !force => {
            return Err(WardenError::Validation(format!(
                "a server named '{}' already exists; pass --force to replace it",
                server.name
            )));
        }
        Some(existing) => *existing = server,
        None => cfg.server.push(server),
    }
    cfg.validate_servers()?;
    save(config_path, &cfg)
}

fn add(args: ServerAddArgs, config_path: &Path, kc: &dyn KeychainStore) -> Result<()> {
    if let Some(pair) = args.env.iter().find(|v| v.contains('=')) {
        // A value on the command line ends up in shell history and `ps`.
        return Err(WardenError::Validation(format!(
            "--env '{}': pass only the variable name; its value is read from stdin",
            pair.split('=').next().unwrap_or_default()
        )));
    }
    let mut command = args.command.into_iter();
    let server = WrappedServer {
        name: args.name.clone(),
        command: command.next().unwrap_or_default(),
        args: command.collect(),
        env: args.env,
        path: args.path,
    };
    // Validate before asking for any value.
    let mut probe = load(config_path)?;
    probe.server.retain(|s| s.name != server.name);
    probe.server.push(server.clone());
    probe.validate_servers()?;
    // `run` will look the command up in the server's own path; say now if
    // it is not there rather than at the first launch.
    let program = crate::cli::run::program(&server)?;
    for var in &server.env {
        let entry = server.secret_name(var);
        if kc.get(&entry)?.is_none() {
            kc.set(&entry, crate::cli::secret::read_value(&entry)?)?;
        }
    }
    upsert(config_path, server, args.force)?;
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "mcp-warden".into());
    eprintln!(
        "Added server '{}' (runs {}). In your MCP client config, launch it as:\n  \
         {{ \"command\": \"{exe}\", \"args\": [\"run\", \"{}\"] }}",
        args.name,
        program.display(),
        args.name
    );
    Ok(())
}

fn list(config_path: &Path) -> Result<()> {
    let cfg = load(config_path)?;
    if cfg.server.is_empty() {
        println!("(no servers)");
        return Ok(());
    }
    for s in &cfg.server {
        println!(
            "{:20} {} {}  [{}]{}",
            s.name,
            s.command,
            s.args.join(" "),
            s.env.join(", "),
            s.path
                .as_deref()
                .map(|p| format!("  PATH {p}"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

/// Remove the `[[server]]` entry `name` and its keychain entries. If any
/// of its keys is in the keychain, a human approves it first through
/// `exec()`'s transport; denied, timed out or failed, the entry and its
/// keys stay. Otherwise `server remove` and `server add` of the same entry
/// with another key would keep the server's confirmation, and its next
/// `run` would start with that key unasked (audit 2026-12, X9).
pub(crate) async fn remove(
    name: &str,
    config_path: &Path,
    kc: &dyn KeychainStore,
    exec: impl FnOnce() -> Result<ActionExecutor>,
) -> Result<()> {
    let mut cfg = load(config_path)?;
    let server = cfg
        .find_server(name)
        .cloned()
        .ok_or_else(|| WardenError::Validation(format!("no server named '{name}'")))?;
    let mut stored = Vec::new();
    for var in &server.env {
        let entry = server.secret_name(var);
        if kc.get(&entry)?.is_some() {
            stored.push(entry);
        }
    }
    let call = if stored.is_empty() {
        None
    } else {
        let exec = exec()?;
        let summary = format!(
            "Remove wrapped server '{name}' and its keychain entries {}",
            stored.join(", ")
        );
        let call = exec
            .authorise(
                &crate::cli::confirm::prompt_preset(),
                "remove_server",
                &summary,
                true,
            )
            .await
            .inspect_err(|_| eprintln!("Not removed: server '{name}' and its keys stay."))?;
        Some(call)
    };
    cfg.server.retain(|s| s.name != name);
    let removed = save(config_path, &cfg).and_then(|()| {
        server
            .env
            .iter()
            .try_for_each(|var| kc.delete(&server.secret_name(var)))
    });
    match call {
        Some(call) => call.finish(removed, |_| 200)?,
        None => removed?,
    }
    eprintln!("Removed server '{name}' and its keychain entries.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::CountingApproval;
    use mcp_warden_core::approval::ApprovalDecision;
    use mcp_warden_core::audit::sqlite_sink::LocalSqlite;
    use mcp_warden_core::keychain::memory::InMemoryKeychain;
    use mcp_warden_core::secret::Secret;
    use std::sync::Arc;

    fn with_server(dir: &Path, kc: &dyn KeychainStore, key: Option<&str>) -> std::path::PathBuf {
        let config = dir.join("config.toml");
        fs::write(
            &config,
            "[[server]]\nname = \"github\"\ncommand = \"npx\"\nenv = [\"TOKEN\"]\n",
        )
        .unwrap();
        if let Some(key) = key {
            kc.set("server/github/TOKEN", Secret::new(key.into()))
                .unwrap();
        }
        config
    }

    fn exec(kc: Arc<dyn KeychainStore>, dir: &Path, decision: ApprovalDecision) -> ActionExecutor {
        ActionExecutor::new(
            kc,
            CountingApproval::new(decision),
            None,
            Arc::new(LocalSqlite::open(&dir.join("audit.db")).unwrap()),
        )
    }

    /// Audit 2026-12, X9: `server remove` then `server add` with the same
    /// entry and the agent's key matched the server's stamp, so its next
    /// `run` started with the agent's key unasked. Removing a server whose
    /// keys are in the keychain asks; denied, the entry and its keys stay.
    #[tokio::test]
    async fn audit_2026_12_x9_removing_a_server_with_keys_asks() {
        let dir = tempfile::tempdir().unwrap();
        let kc: Arc<dyn KeychainStore> = Arc::new(InMemoryKeychain::new());
        let config = with_server(dir.path(), kc.as_ref(), Some("live"));
        let denying = exec(kc.clone(), dir.path(), ApprovalDecision::Denied);
        assert!(
            remove("github", &config, kc.as_ref(), || Ok(denying))
                .await
                .is_err()
        );
        assert!(load(&config).unwrap().find_server("github").is_some());
        assert_eq!(
            kc.get("server/github/TOKEN").unwrap().unwrap().expose(),
            "live"
        );

        let approving = exec(kc.clone(), dir.path(), ApprovalDecision::Approved);
        remove("github", &config, kc.as_ref(), || Ok(approving))
            .await
            .unwrap();
        assert!(load(&config).unwrap().find_server("github").is_none());
        assert!(kc.get("server/github/TOKEN").unwrap().is_none());
        let audit = LocalSqlite::open(&dir.path().join("audit.db")).unwrap();
        let e = mcp_warden_core::audit::AuditSink::recent(&audit, 1)
            .unwrap()
            .remove(0);
        assert_eq!(e.action, "remove_server");
        assert!(e.summary.contains("server/github/TOKEN"), "{}", e.summary);
    }

    #[tokio::test]
    async fn removing_a_server_without_keys_does_not_ask() {
        let dir = tempfile::tempdir().unwrap();
        let kc = InMemoryKeychain::new();
        let config = with_server(dir.path(), &kc, None);
        remove("github", &config, &kc, || -> Result<ActionExecutor> {
            unreachable!("no key to lose, nobody to ask")
        })
        .await
        .unwrap();
        assert!(load(&config).unwrap().find_server("github").is_none());
    }
}
