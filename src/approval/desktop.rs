use async_trait::async_trait;
use mcp_warden_core::approval::{
    ApprovalDecision, ApprovalRequest, ApprovalTransport, sanitise_for_prompt,
};
use mcp_warden_core::error::{Result, WardenError};

/// Desktop-notification approval transport.
///
/// On Linux the notification carries Approve / Deny actions via DBus.
/// Elsewhere notifications have no actions: the notification fires and the
/// transport returns `Timeout`. macOS and Windows use their native dialogs
/// instead (`OsascriptApproval`, `PowerShellApproval`; see
/// `cli::mcp::desktop_transport`).
pub struct DesktopApproval;

/// The most characters of the summary the notification shows; a longer call
/// is refused before it is asked (`ApprovalTransport::max_summary_chars`).
/// The same as the dialogs and the TUI: at 240, the first launch of a
/// wrapped server (full program path, args, keys, `PATH`) or the
/// confirmation of a preset with a few allowed paths would not fit, and on
/// Linux without Telegram the notification is the only prompt that may
/// confirm them. Some notification daemons collapse a long body until it is
/// expanded (threat model R1).
const MAX_SUMMARY_CHARS: usize = 480;

/// The notification's body, built from sanitised parts. Linux notification
/// daemons may interpret body markup, so encode text at that boundary.
fn body(req: &ApprovalRequest, markup: bool) -> String {
    let preset = sanitise_for_prompt(&req.preset, 64);
    let action = sanitise_for_prompt(&req.action, 32);
    let summary = sanitise_for_prompt(&req.summary, MAX_SUMMARY_CHARS);
    let text = format!("{action} → {preset}\n{summary}");
    if markup {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    } else {
        text
    }
}

#[async_trait]
impl ApprovalTransport for DesktopApproval {
    async fn request(&self, req: ApprovalRequest) -> Result<ApprovalDecision> {
        let body = body(&req, cfg!(target_os = "linux"));
        let timeout_ms: i32 = req
            .timeout
            .as_millis()
            .min(i32::MAX as u128)
            .try_into()
            .unwrap_or(60_000);
        let window_seconds = req.window_seconds;
        let window_text = super::window_button(&req);

        let res = tokio::task::spawn_blocking(move || -> Result<ApprovalDecision> {
            let mut n = notify_rust::Notification::new();
            n.summary("mcp-warden — approval requested")
                .body(&body)
                .timeout(notify_rust::Timeout::Milliseconds(timeout_ms.max(1) as u32));

            #[cfg(target_os = "linux")]
            {
                n.action("approve", "Approve once");
                if let Some(text) = &window_text {
                    n.action("approve_window", text);
                }
                n.action("deny", "Deny");
                let handle = n.show().map_err(|e| WardenError::Executor(e.to_string()))?;
                let mut decision = ApprovalDecision::Timeout;
                handle.wait_for_action(|act| {
                    decision = match act {
                        "approve" => ApprovalDecision::Approved,
                        "approve_window" if window_seconds.is_some() => {
                            ApprovalDecision::ApprovedForWindow
                        }
                        "deny" => ApprovalDecision::Denied,
                        _ => ApprovalDecision::Timeout,
                    };
                });
                Ok(decision)
            }
            #[cfg(not(target_os = "linux"))]
            {
                // window_seconds is unused on non-Linux because no interactive
                // notification actions are wired up.
                let _ = (window_seconds, window_text);
                let _ = n.show().map_err(|e| WardenError::Executor(e.to_string()))?;
                Ok(ApprovalDecision::Timeout)
            }
        })
        .await
        .map_err(|e| WardenError::Executor(e.to_string()))??;
        Ok(res)
    }

    fn max_summary_chars(&self) -> usize {
        MAX_SUMMARY_CHARS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit 2026-12, C1: the notification shows every character of a
    /// summary as long as the budget it reports, and cuts one longer.
    #[test]
    fn the_notification_shows_a_summary_as_long_as_its_budget() {
        let budget = DesktopApproval.max_summary_chars();
        let at = "s".repeat(budget);
        let req = ApprovalRequest::new("p".into(), "ssh_exec".into(), at.clone());
        assert!(body(&req, cfg!(target_os = "linux")).ends_with(&format!("\n{at}")));
        let req = ApprovalRequest::new("p".into(), "ssh_exec".into(), format!("{at}!"));
        assert!(!body(&req, cfg!(target_os = "linux")).contains('!'));
    }

    #[test]
    fn passthrough_notification_preserves_literal_markup() {
        let req = ApprovalRequest::new(
            "p".into(),
            "ssh_exec".into(),
            "printf '<b>&amp;</b>' > out".into(),
        );
        assert_eq!(
            body(&req, true),
            "ssh_exec → p\nprintf '&lt;b&gt;&amp;amp;&lt;/b&gt;' &gt; out"
        );
    }
}
