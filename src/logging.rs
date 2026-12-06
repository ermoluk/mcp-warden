//! What reaches mcp-warden's log (stderr), whatever `RUST_LOG` says.
//!
//! `RUST_LOG` belongs to whoever starts the process — the user while
//! debugging, or the agent through the `env` of an MCP client's config
//! (threat model T11) — and an MCP client keeps the server's stderr in its
//! log files. Below INFO, other crates log what passes through them: rmcp
//! every result it sends (a value `get_secret_for_env` revealed included),
//! HTTP, TLS and SSH stacks headers and payloads. So events from any crate
//! but mcp-warden's own are capped at INFO, by a filter of its own that no
//! `RUST_LOG` directive can lift (invariant 1; audit 2026-12 X7).

use tracing_subscriber::filter::{EnvFilter, FilterExt, filter_fn};
use tracing_subscriber::layer::{Filter, Layer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

/// mcp-warden's own crates: only their events may go below INFO.
const OWN_CRATES: [&str; 2] = ["mcp_warden", "mcp_warden_core"];

/// Whether `target` — a module path, unless the event set its own — is in
/// one of mcp-warden's own crates.
fn is_own(target: &str) -> bool {
    OWN_CRATES.iter().any(|krate| {
        target
            .strip_prefix(krate)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
    })
}

/// The filter every log output goes through: what `rust_log` (the value
/// of `RUST_LOG`) enables, and of other crates' events only INFO and
/// above. The cap is a filter of its own, combined with `RUST_LOG`'s, so
/// no directive (`trace`, `rmcp=trace`, a span or field filter) gets past
/// it. Records from the `log` crate (russh, rustls) arrive under the target
/// `log` and are capped too.
pub fn filter<S>(rust_log: &str) -> impl Filter<S> + Send + Sync + 'static
where
    S: tracing::Subscriber,
{
    filter_fn(|meta| is_own(meta.target()) || *meta.level() <= tracing::Level::INFO)
        .and(EnvFilter::builder().parse_lossy(rust_log))
}

/// Send the log to stderr — stdout is the MCP server's JSON-RPC channel —
/// through [`filter`] with the process's `RUST_LOG`.
pub fn init_stderr() {
    let rust_log = std::env::var("RUST_LOG").unwrap_or_default();
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_filter(filter(&rust_log)),
        )
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::capture_logs_with;

    #[test]
    fn own_crates_are_told_apart_by_crate_name() {
        for own in [
            "mcp_warden",
            "mcp_warden::executor::http",
            "mcp_warden_core",
            "mcp_warden_core::audit",
        ] {
            assert!(is_own(own), "{own}");
        }
        for other in [
            "rmcp",
            "rmcp::service",
            "hyper_util::client",
            "log",
            "mcp_wardenx",
            "mcp_warden_corex::y",
            "mcp_warden_plugin",
            "",
        ] {
            assert!(!is_own(other), "{other}");
        }
    }

    /// Audit 2026-12, X7. Whatever `RUST_LOG` asks for, another crate's
    /// event below INFO is never written; its INFO and above are, and
    /// mcp-warden's own events follow `RUST_LOG` down to TRACE.
    #[test]
    fn no_rust_log_lifts_the_cap_on_other_crates() {
        for rust_log in [
            "trace",
            "debug",
            "rmcp=trace",
            "rmcp::service=trace",
            "rmcp=trace,mcp_warden=trace",
            "trace,rmcp=trace,hyper=trace,reqwest=trace,russh=trace,log=trace",
            "[{result}]=trace",
            "[serve_inner]=trace",
            "off,rmcp=trace",
        ] {
            let (logs, guard) = capture_logs_with(rust_log);
            tracing::debug!(target: "rmcp::service", "rmcp-debug-line");
            tracing::trace!(target: "rmcp::service", "rmcp-trace-line");
            tracing::trace!(target: "hyper::proto", "hyper-trace-line");
            tracing::debug!(target: "log", "log-crate-debug-line");
            let span = tracing::info_span!(target: "rmcp::service", "serve_inner");
            span.in_scope(|| tracing::debug!(target: "rmcp::service", result = "x", "in-span"));
            drop(guard);
            let text = logs.text();
            for hidden in [
                "rmcp-debug-line",
                "rmcp-trace-line",
                "hyper-trace-line",
                "log-crate-debug-line",
                "in-span",
            ] {
                assert!(!text.contains(hidden), "RUST_LOG={rust_log}: {text}");
            }
        }
    }

    #[test]
    fn other_crates_keep_info_and_mcp_warden_keeps_its_debug() {
        let (logs, guard) = capture_logs_with("trace");
        tracing::info!(target: "rmcp::service", "rmcp-info-line");
        tracing::warn!(target: "rmcp::service", "rmcp-warn-line");
        tracing::debug!("own-debug-line");
        tracing::trace!(target: "mcp_warden_core::audit", "core-trace-line");
        drop(guard);
        let text = logs.text();
        for shown in [
            "rmcp-info-line",
            "rmcp-warn-line",
            "own-debug-line",
            "core-trace-line",
        ] {
            assert!(text.contains(shown), "{shown}: {text}");
        }

        // RUST_LOG still decides for mcp-warden's own events.
        let (logs, guard) = capture_logs_with("rmcp=trace");
        tracing::debug!("own-debug-line");
        tracing::error!(target: "rmcp::service", "rmcp-error-line");
        drop(guard);
        let text = logs.text();
        assert!(!text.contains("own-debug-line"), "{text}");
        assert!(text.contains("rmcp-error-line"), "{text}");
    }
}
