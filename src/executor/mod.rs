use mcp_warden_core::approval::{ApprovalDecision, ApprovalRequest, ApprovalTransport};
use mcp_warden_core::audit::{AuditDecision, AuditOutcome, AuditSink, clip};
use mcp_warden_core::config::{ApprovalPolicy, Preset};
use mcp_warden_core::error::{Result, WardenError};
use mcp_warden_core::keychain::KeychainStore;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

pub mod auth;
pub mod credential_echo;
pub mod db;
pub mod http;
pub mod known_hosts;
pub mod limits;
pub mod lock;
pub mod oauth2;
pub mod policy;
pub mod response;
pub mod sftp;
pub mod ssh;
pub mod summary;
#[cfg(test)]
pub(crate) mod test_ssh;

/// Longest agent-supplied text (preset name, summary, error) kept in a
/// `refused` audit event. Refusals are recorded without a human in the
/// loop, so this bounds how much a single call can write to the log.
pub const MAX_REFUSED_TEXT: usize = 1024;

/// Source of "now" for time-boxed approval windows. Production uses
/// `Instant::now`; tests substitute a controllable clock to advance time
/// without sleeping.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
    /// Wall-clock time, for preset access windows (`preset grant`).
    fn now_utc(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
}

/// An active approval window: when it ends, and the approval that opened it.
#[derive(Debug, Clone, Copy)]
struct OpenWindow {
    expires: Instant,
    approval_event: i64,
}

pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Recorded for a call that ended — cancelled by the client, or the server
/// stopping — while it was still being decided: nothing ran.
pub const NOT_DECIDED: &str = "not run: the call ended before it was decided (cancelled by the client, or the server stopped)";

/// Recorded for an authorised call that ended without an outcome: cancelled
/// by the client, the server stopping, or a crash. What it did is unknown.
pub const NOT_FINISHED: &str = "did not finish: the call ended before its outcome was known \
                                (cancelled by the client, the server stopped, or it crashed); \
                                the action may have started";

/// How the error starts that `authorise` returns when the transport could
/// not show the prompt at all.
const PROMPT_NOT_SHOWN: &str = "approval prompt could not be shown";

/// Whether `err` is `authorise`'s answer to a prompt the transport could
/// not show (the transport returned an error) — not a denial, a timeout, or
/// a call refused before anyone was asked. Only `prompt_failed` builds it.
pub fn prompt_not_shown(err: &WardenError) -> bool {
    matches!(err, WardenError::Executor(m) if m.starts_with(PROMPT_NOT_SHOWN))
}

/// The audit event of one call, from `record_pending` in
/// [`ActionExecutor::authorise`] to its outcome. Every event `authorise`
/// opens gets exactly one outcome, on every path: `authorise` records the
/// refusals and denials itself; a call it lets through returns this, and
/// the executor records how the action ended with [`Authorised::finish`]
/// (or [`Authorised::ok`] / [`Authorised::fail`]). Dropped without an
/// outcome — an early return, a call the client cancelled while it waited
/// for approval or ran — it records [`NOT_DECIDED`] or [`NOT_FINISHED`], so
/// the log never leaves `approved` without saying how the call ended
/// (audit 2026-12, L1).
///
/// An error's text goes into the log as the agent gets it, so it must
/// already be free of secrets (invariants 1–2): credentials are read only
/// after authorisation, and the executors scrub every form of one from
/// their errors before returning them.
#[must_use = "an authorised call records its outcome through this guard"]
pub struct Authorised {
    audit: Arc<dyn AuditSink>,
    event_id: i64,
    state: CallState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallState {
    /// `authorise` is still deciding.
    Deciding,
    /// Let through: the action may run.
    Running,
    /// The outcome is recorded (or recording it was tried once).
    Recorded,
}

impl Authorised {
    fn new(audit: Arc<dyn AuditSink>, event_id: i64) -> Self {
        Self {
            audit,
            event_id,
            state: CallState::Deciding,
        }
    }

    /// The call's audit event.
    pub fn event_id(&self) -> i64 {
        self.event_id
    }

    /// Record that the action ran and ended with `status` (an HTTP status,
    /// an exit code, 200). A failed audit write is returned: the result of
    /// an action the log does not hold is not handed back as if it did.
    pub fn ok(mut self, status: u16) -> Result<()> {
        self.state = CallState::Recorded;
        self.audit
            .record_outcome(self.event_id, AuditOutcome::Ok { status })
    }

    /// Record that the call failed with `err` (its display, which the agent
    /// gets too). Best effort: the call has failed either way, so a failed
    /// audit write goes to stderr instead of replacing `err`.
    pub fn fail(mut self, err: &WardenError) {
        self.record_err(err.to_string());
    }

    /// Record how `result` ended — `status` of a success, the error
    /// otherwise — and hand it back.
    pub fn finish<T>(self, result: Result<T>, status: impl FnOnce(&T) -> u16) -> Result<T> {
        match result {
            Ok(value) => {
                let status = status(&value);
                self.ok(status)?;
                Ok(value)
            }
            Err(err) => {
                self.fail(&err);
                Err(err)
            }
        }
    }

    fn record_err(&mut self, message: String) {
        self.state = CallState::Recorded;
        if let Err(e) = self
            .audit
            .record_outcome(self.event_id, AuditOutcome::Err { message })
        {
            tracing::warn!(
                "could not record the outcome of audit event {}: {e}",
                self.event_id
            );
        }
    }
}

impl std::fmt::Debug for Authorised {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authorised")
            .field("event_id", &self.event_id)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl Drop for Authorised {
    fn drop(&mut self) {
        let message = match self.state {
            CallState::Recorded => return,
            CallState::Deciding => NOT_DECIDED,
            CallState::Running => NOT_FINISHED,
        };
        self.record_err(message.into());
    }
}

/// Composition root for executing actions through a preset.
///
/// Holds references (Arc) to all the pluggable abstractions. The executor
/// decides whether the call may proceed (auto / prompt / deny + force-prompt
/// override for `get_secret_for_env`), records the decision in audit, and
/// returns either the authorised call ([`Authorised`]) or a structured error.
///
/// `approval_windows` is an in-process cache of active time-boxed approvals.
/// Each entry maps `(preset_name, action)` to its expiry instant and the id
/// of the `approved` audit event that opened it, which every call it lets
/// through records as `via_event`. The cache
/// is intentionally **never** persisted: a process restart clears every
/// window, by design (spec: time-boxed approvals).
pub struct ActionExecutor {
    pub keychain: Arc<dyn KeychainStore>,
    pub approval: Arc<dyn ApprovalTransport>,
    pub approval_fallback: Option<Arc<dyn ApprovalTransport>>,
    pub audit: Arc<dyn AuditSink>,
    pub clock: Arc<dyn Clock>,
    approval_windows: tokio::sync::Mutex<HashMap<(String, String), OpenWindow>>,
    /// Held while a prompt is shown, so this process shows one at a time.
    prompting: tokio::sync::Mutex<()>,
    /// The kill switch (`mcp-warden lock`), checked before every call.
    lock: lock::LockState,
    /// The config dir, for lock files shared with other mcp-warden
    /// processes (`<dir>/locks/`). `None` in tests: locks are per process.
    pub state_dir: Option<std::path::PathBuf>,
    /// The account's own config dir (`cli::account_dir_for_env`), for lock
    /// files shared with mcp-warden processes on every config dir.
    pub account_dir: Option<std::path::PathBuf>,
}

impl ActionExecutor {
    pub fn new(
        keychain: Arc<dyn KeychainStore>,
        approval: Arc<dyn ApprovalTransport>,
        approval_fallback: Option<Arc<dyn ApprovalTransport>>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        Self::with_clock(
            keychain,
            approval,
            approval_fallback,
            audit,
            Arc::new(SystemClock),
        )
    }

    pub fn with_clock(
        keychain: Arc<dyn KeychainStore>,
        approval: Arc<dyn ApprovalTransport>,
        approval_fallback: Option<Arc<dyn ApprovalTransport>>,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            keychain,
            approval,
            approval_fallback,
            audit,
            clock,
            approval_windows: tokio::sync::Mutex::new(HashMap::new()),
            prompting: tokio::sync::Mutex::new(()),
            lock: lock::LockState::none(),
            state_dir: None,
            account_dir: None,
        }
    }
}

impl ActionExecutor {
    /// Decide whether the call may proceed; record the decision in audit.
    /// Returns the [`Authorised`] guard of the audit event on success.
    ///
    /// `force_prompt = true` is used by `get_secret_for_env` to override the
    /// preset's policy — that tool always prompts (spec §6) and is never
    /// satisfied by an existing approval window.
    ///
    /// Time-boxed approvals: when `force_prompt = false` and the preset's
    /// policy is `prompt`, the executor first checks the in-process window
    /// cache for an active `(preset, action)` entry. If found, the call is
    /// authorised without re-prompting and recorded as `AuditDecision::Windowed`.
    /// If the user chooses `ApprovedForWindow` in the prompt, a new entry is
    /// inserted with `now + preset.approval_window_seconds`.
    ///
    /// A call that would prompt is refused, and audited as `refused`,
    /// without asking anyone if its summary is too long for the prompt to
    /// show in full (`max_summary_chars`).
    ///
    /// Every event it opens gets one outcome: a call refused, denied, timed
    /// out or not asked is recorded here; a call let through returns the
    /// [`Authorised`] guard that records how it ends, and a call dropped
    /// while it is still being decided (the client cancelled it) records
    /// [`NOT_DECIDED`].
    pub async fn authorise(
        &self,
        preset: &Preset,
        action: &str,
        summary: &str,
        force_prompt: bool,
    ) -> Result<Authorised> {
        let event_id = self.audit.record_pending(&preset.name, action, summary)?;
        let mut call = Authorised::new(self.audit.clone(), event_id);
        match self
            .decide(&mut call, preset, action, summary, force_prompt)
            .await
        {
            Ok(()) => {
                call.state = CallState::Running;
                Ok(call)
            }
            Err(err) => {
                if call.state != CallState::Recorded {
                    call.record_err(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// `authorise`'s decision for the event `call` opened: `Ok` lets the
    /// call through, with its decision recorded; an error has recorded the
    /// decision and, where it says more than the error, the outcome.
    async fn decide(
        &self,
        call: &mut Authorised,
        preset: &Preset,
        action: &str,
        summary: &str,
        force_prompt: bool,
    ) -> Result<()> {
        let event_id = call.event_id;

        // Active window short-circuit (only for non-forced prompt-policy calls).
        if !force_prompt
            && preset.approval == ApprovalPolicy::Prompt
            && let Some(approval_event) = self.active_window(&preset.name, action).await
        {
            self.audit.record_windowed(event_id, approval_event)?;
            return Ok(());
        }

        // One prompt at a time: a second dialog must not appear under the
        // cursor of a human about to click the first. A call that waited
        // here may find that the answer it waited behind opened a window.
        let asks = force_prompt || preset.approval == ApprovalPolicy::Prompt;
        let _turn = if asks {
            Some(self.prompting.lock().await)
        } else {
            None
        };
        if asks
            && !force_prompt
            && let Some(approval_event) = self.active_window(&preset.name, action).await
        {
            self.audit.record_windowed(event_id, approval_event)?;
            return Ok(());
        }

        // The human must see all of what they approve: a call the prompt
        // would cut short is refused before anyone is asked (audit 2026-12,
        // C1). Calls that ask nobody — `auto`, `deny`, an open window — show
        // nothing, so the limit does not apply to them.
        if asks && let Err(err) = self.check_shown_in_full(summary) {
            self.audit
                .record_decision(event_id, AuditDecision::Refused)?;
            call.record_err(err.to_string());
            return Err(err);
        }

        let answer = if force_prompt {
            self.prompt(preset, action, summary, /* offer_window = */ false)
                .await
        } else {
            match preset.approval {
                ApprovalPolicy::Auto => Ok((ApprovalDecision::Approved, None)),
                ApprovalPolicy::Deny => Ok((ApprovalDecision::Denied, None)),
                ApprovalPolicy::Prompt => {
                    let offer_window = preset.approval_window_seconds.is_some_and(|n| n > 0);
                    self.prompt(preset, action, summary, offer_window).await
                }
            }
        };
        let (decision, window_ends) = match answer {
            Ok(a) => a,
            Err(e) => return Err(self.prompt_failed(call, e)?),
        };

        // A prompt can stay open for minutes. If the kill switch was thrown
        // or the preset's access window ended meanwhile, an Approve clicked
        // on the dialog still in front of the human must not run the call.
        if matches!(
            decision,
            ApprovalDecision::Approved | ApprovalDecision::ApprovedForWindow
        ) {
            let stale = if self.lock.is_locked() {
                self.approval_windows.lock().await.clear();
                Some(WardenError::Locked)
            } else {
                policy::check_expiry(preset, self.clock.now_utc()).err()
            };
            if let Some(err) = stale {
                let label = if force_prompt || preset.approval != ApprovalPolicy::Auto {
                    AuditDecision::Approved
                } else {
                    AuditDecision::Auto
                };
                self.audit.record_decision(event_id, label)?;
                call.record_err(format!("not run: {err}"));
                return Err(err);
            }
        }

        // If the user approved for the window, register it BEFORE recording
        // audit so a race that observed audit decided=approved can already
        // see the window. force_prompt callers never register a window.
        if !force_prompt
            && matches!(decision, ApprovalDecision::ApprovedForWindow)
            && let Some(ends) = window_ends
        {
            self.register_window(&preset.name, action, ends, event_id)
                .await;
        }

        let audit_label = if !force_prompt && preset.approval == ApprovalPolicy::Auto {
            AuditDecision::Auto
        } else {
            match decision {
                // Both "Approved" and "ApprovedForWindow" represent a fresh
                // user-driven approval at this moment — audit them as
                // Approved. Windowed is reserved for *re-use* of a prior
                // window without a fresh prompt.
                ApprovalDecision::Approved | ApprovalDecision::ApprovedForWindow => {
                    AuditDecision::Approved
                }
                ApprovalDecision::Denied => AuditDecision::Denied,
                ApprovalDecision::Timeout => AuditDecision::Timeout,
            }
        };
        self.audit.record_decision(event_id, audit_label)?;

        match decision {
            ApprovalDecision::Approved | ApprovalDecision::ApprovedForWindow => Ok(()),
            ApprovalDecision::Denied => {
                call.record_err("denied".into());
                Err(WardenError::ApprovalDenied)
            }
            ApprovalDecision::Timeout => {
                call.record_err("approval timeout".into());
                Err(WardenError::ApprovalTimeout)
            }
        }
    }

    /// Watch these lock files for the kill switch (`lock::paths`: the
    /// config dir's and the account's); any one of them locks.
    pub fn with_lock(mut self, paths: Vec<std::path::PathBuf>) -> Self {
        self.lock = lock::LockState::at(paths);
        self
    }

    /// Keep cross-process lock files under `dir` (the config dir).
    pub fn with_state_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.state_dir = Some(dir);
        self
    }

    /// Also keep the lock files every process of this account must share,
    /// whatever its config dir, under `dir` (`cli::account_dir_for_env`).
    pub fn with_account_dir(mut self, dir: Option<std::path::PathBuf>) -> Self {
        self.account_dir = dir;
        self
    }

    /// Where spending an OAuth2 refresh token takes its lock files.
    pub fn oauth2_locks(&self) -> oauth2::LockDirs<'_> {
        oauth2::LockDirs {
            account: self.account_dir.as_deref(),
            config: self.state_dir.as_deref(),
        }
    }

    /// Look at the lock files every `every`, so the server latches a lock
    /// even if the file is gone again before the next call (an agent that
    /// deletes it right after `mcp-warden lock`). The task ends when the
    /// executor does.
    pub fn watch_lock(self: Arc<Self>, every: std::time::Duration) -> tokio::task::JoinHandle<()> {
        let exec = Arc::downgrade(&self);
        drop(self);
        tokio::spawn(async move {
            while let Some(exec) = exec.upgrade() {
                if exec.lock.is_locked() {
                    exec.approval_windows.lock().await.clear();
                    return;
                }
                drop(exec);
                tokio::time::sleep(every).await;
            }
        })
    }

    /// Move the audit log's keychain anchor up to the chain's tip every
    /// `every`, but only when the tip moved since this process last did:
    /// no keychain access while nothing is recorded, and never on the path
    /// of a call or a prompt. A log that no longer matches its anchor is
    /// left anchored where it was, and an error goes to stderr
    /// (`audit::anchor::advance`). The task ends when the executor does.
    pub fn watch_anchor(
        self: Arc<Self>,
        every: std::time::Duration,
        db: std::path::PathBuf,
    ) -> tokio::task::JoinHandle<()> {
        let exec = Arc::downgrade(&self);
        drop(self);
        tokio::spawn(async move {
            let mut last = None;
            loop {
                tokio::time::sleep(every).await;
                let Some(exec) = exec.upgrade() else {
                    return;
                };
                last = exec.anchor_if_moved(&db, last).await;
            }
        })
    }

    /// Advance the anchor if the tip is not `last`; returns the tip now
    /// anchored (or still `last`).
    pub async fn anchor_if_moved(&self, db: &std::path::Path, last: Option<i64>) -> Option<i64> {
        let tip = match self.audit.chain_tip() {
            Ok(Some((seq, _))) => seq,
            _ => return last,
        };
        if Some(tip) == last {
            return last;
        }
        let (kc, audit, db) = (self.keychain.clone(), self.audit.clone(), db.to_path_buf());
        let locks = self.state_dir.as_ref().map(|d| d.join("locks"));
        let moved = tokio::task::spawn_blocking(move || {
            mcp_warden_core::audit::anchor::advance(
                kc.as_ref(),
                audit.as_ref(),
                &db,
                locks.as_deref(),
            )
        })
        .await;
        use mcp_warden_core::audit::anchor::Advance;
        match moved {
            Ok(Ok(Advance::Moved { to })) => Some(to),
            Ok(Ok(Advance::Unchanged)) => Some(tip),
            // Another process is moving it: try again next round.
            Ok(Ok(Advance::Busy)) => last,
            // The log no longer matches (reported on stderr): say so again
            // only once more is recorded.
            Ok(Ok(Advance::Refused(_))) => Some(tip),
            Ok(Err(e)) => {
                tracing::warn!("could not move the audit anchor: {e}");
                last
            }
            Err(e) => {
                tracing::warn!("could not move the audit anchor: {e}");
                last
            }
        }
    }

    /// Refuse every call while mcp-warden is locked, and audit the refusal.
    /// The first locked call also drops every approval window, so nothing
    /// approved before the lock outlives it.
    pub async fn check_lock(&self, preset: &str, action: &str, summary: &str) -> Result<()> {
        if !self.lock.is_locked() {
            return Ok(());
        }
        self.approval_windows.lock().await.clear();
        let err = WardenError::Locked;
        self.record_refused(preset, action, summary, &err);
        Err(err)
    }

    /// The most characters of a summary that any prompt this executor may
    /// show displays: the primary transport's budget, or the fallback's if
    /// it is smaller, since either may end up asking.
    pub fn max_summary_chars(&self) -> usize {
        let primary = self.approval.max_summary_chars();
        self.approval_fallback.as_ref().map_or(primary, |fallback| {
            primary.min(fallback.max_summary_chars())
        })
    }

    /// An error unless every prompt this executor may show displays all of
    /// `summary`. The error gives lengths only, never the summary, so it
    /// cannot carry what the call holds (invariant 2).
    fn check_shown_in_full(&self, summary: &str) -> Result<()> {
        use mcp_warden_core::approval::{shown_in_full, shown_len};
        let max = self.max_summary_chars();
        if shown_in_full(summary, max) {
            return Ok(());
        }
        Err(WardenError::Validation(format!(
            "this call is too long to show in full in the approval prompt: it needs {} \
             characters and the prompt shows at most {max}. Nobody was asked and nothing ran; \
             split it into shorter calls",
            shown_len(summary)
        )))
    }

    /// Record a prompt the transport could not show and build the error the
    /// agent gets. Nobody approved, so the call is refused: errors fail closed
    /// and never become approvals. The transport error holds no secret —
    /// credentials are only read after authorisation (invariant 1).
    fn prompt_failed(&self, call: &mut Authorised, err: WardenError) -> Result<WardenError> {
        let message = clip(&err.to_string(), MAX_REFUSED_TEXT);
        self.audit
            .record_decision(call.event_id, AuditDecision::Failed)?;
        call.record_err(message.clone());
        Ok(WardenError::Executor(format!(
            "{PROMPT_NOT_SHOWN} ({message}); the action did not run"
        )))
    }

    /// Record a request refused before `authorise` — it failed validation,
    /// so nobody was prompted, no credential was read and the upstream was
    /// never called. `preset` is the name the agent asked for (it may not
    /// exist), `summary` what it asked for, `err` why it was refused. None of
    /// them can hold a secret value: credentials are only read after
    /// authorisation (invariant 1).
    ///
    /// Best effort: the request is refused either way, so an audit write
    /// failure is logged to stderr rather than replacing the validation
    /// error the agent needs to see.
    pub fn record_refused(&self, preset: &str, action: &str, summary: &str, err: &WardenError) {
        let recorded = self
            .audit
            .record_pending(
                &clip(preset, MAX_REFUSED_TEXT),
                action,
                &clip(summary, MAX_REFUSED_TEXT),
            )
            .and_then(|id| {
                self.audit.record_decision(id, AuditDecision::Refused)?;
                self.audit.record_outcome(
                    id,
                    AuditOutcome::Err {
                        message: clip(&err.to_string(), MAX_REFUSED_TEXT),
                    },
                )
            });
        if let Err(e) = recorded {
            tracing::warn!("could not audit refused {action} call: {e}");
        }
    }

    /// The approval event behind a non-expired window for `(preset, action)`,
    /// if there is one. Opportunistically GCs expired entries while the lock
    /// is held.
    async fn active_window(&self, preset: &str, action: &str) -> Option<i64> {
        let now = self.clock.now();
        let mut guard = self.approval_windows.lock().await;
        guard.retain(|_, w| w.expires > now);
        guard
            .get(&(preset.to_string(), action.to_string()))
            .filter(|w| w.expires > now)
            .map(|w| w.approval_event)
    }

    async fn register_window(
        &self,
        preset: &str,
        action: &str,
        expires: Instant,
        approval_event: i64,
    ) {
        self.approval_windows.lock().await.insert(
            (preset.to_string(), action.to_string()),
            OpenWindow {
                expires,
                approval_event,
            },
        );
    }

    /// Ask the human, and say when an approval window chosen in that prompt
    /// ends: the deadline fixed when the prompt was shown, so the window
    /// never outlasts the time on the button. A fallback prompt shown after
    /// the first one timed out gets a fresh deadline.
    async fn prompt(
        &self,
        preset: &Preset,
        action: &str,
        summary: &str,
        offer_window: bool,
    ) -> Result<(ApprovalDecision, Option<Instant>)> {
        // Config validation refuses a window over the maximum; a preset
        // that skipped it is offered the maximum, so the button's length
        // and its end time agree.
        let window_seconds = if offer_window {
            preset
                .approval_window_seconds
                .filter(|n| *n > 0)
                .map(|n| n.min(mcp_warden_core::config::MAX_APPROVAL_WINDOW_SECONDS))
        } else {
            None
        };
        let ask = |transport: Arc<dyn ApprovalTransport>| async move {
            let mut req = ApprovalRequest::new(preset.name.clone(), action.into(), summary.into())
                .with_window(window_seconds);
            let mut ends = None;
            if let Some(seconds) = window_seconds {
                let now = self.clock.now_utc().with_timezone(&chrono::Local);
                let until = crate::approval::window_deadline(now, seconds);
                ends = Some(self.clock.now() + (until - now).to_std().unwrap_or_default());
                req = req.with_window_until(until);
            }
            transport.request(req).await.map(|d| (d, ends))
        };
        let primary = ask(self.approval.clone()).await?;
        let (result, ends) = match (&primary.0, self.approval_fallback.as_ref()) {
            (ApprovalDecision::Timeout, Some(fb)) => ask(fb.clone()).await?,
            _ => primary,
        };
        // Defence-in-depth: if the transport returns ApprovedForWindow but
        // the preset didn't offer windowing (e.g. a buggy / malicious
        // transport), demote it to a one-shot Approved.
        if matches!(result, ApprovalDecision::ApprovedForWindow) && !offer_window {
            return Ok((ApprovalDecision::Approved, None));
        }
        Ok((result, ends))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use mcp_warden_core::approval::{ApprovalDecision, ApprovalRequest, ApprovalTransport};
    use mcp_warden_core::audit::sqlite_sink::LocalSqlite;
    use mcp_warden_core::config::{ApprovalPolicy, Auth, Preset, PresetType};
    use mcp_warden_core::keychain::memory::InMemoryKeychain;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct CountingApproval {
        decision: ApprovalDecision,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl ApprovalTransport for CountingApproval {
        async fn request(
            &self,
            _r: ApprovalRequest,
        ) -> mcp_warden_core::error::Result<ApprovalDecision> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.decision)
        }
    }

    fn preset(policy: ApprovalPolicy) -> Preset {
        Preset {
            name: "p".into(),
            preset_type: PresetType::Http,
            description: "x".into(),
            base_url: Some("https://api.example.com".into()),
            auth: Some(Auth::Bearer { secret: "k".into() }),
            allowed_paths: vec!["/users".into()],
            allowed_methods: vec!["GET".into()],
            approval: policy,
            approval_window_seconds: None,
            host: None,
            user: None,
            port: None,
            secret: None,
            command_filter: Default::default(),
            allowed_commands: vec![],
            timeout_seconds: None,
            known_hosts: None,
            allow_sftp: false,
            sftp_allowed_paths: vec![],
            database: None,
            queries: vec![],
            expires_at: None,
            max_response_bytes: None,
            response_fields: vec![],
            allowed_local_paths: vec![],
            max_output_bytes: None,
            expose_as_tools: false,
            commands: vec![],
        }
    }

    fn exec_with(
        primary: Arc<dyn ApprovalTransport>,
        fallback: Option<Arc<dyn ApprovalTransport>>,
    ) -> (ActionExecutor, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let exec = ActionExecutor::new(
            Arc::new(InMemoryKeychain::new()),
            primary,
            fallback,
            Arc::new(LocalSqlite::open(&dir.path().join("audit.db")).unwrap()),
        );
        (exec, dir)
    }

    fn exec_with_clock(
        primary: Arc<dyn ApprovalTransport>,
        clock: Arc<dyn Clock>,
    ) -> (ActionExecutor, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let exec = ActionExecutor::with_clock(
            Arc::new(InMemoryKeychain::new()),
            primary,
            None,
            Arc::new(LocalSqlite::open(&dir.path().join("audit.db")).unwrap()),
            clock,
        );
        (exec, dir)
    }

    /// Test clock: `now()` and `now_utc()` start at a fixed instant and
    /// move together with `advance(d)`.
    struct FakeClock {
        inner: std::sync::Mutex<(Instant, chrono::DateTime<chrono::Utc>)>,
    }
    impl FakeClock {
        /// Starts on a whole minute, so windows end exactly `N` s later.
        fn new() -> Arc<Self> {
            Self::at("2026-01-15T12:00:00Z")
        }
        fn at(utc: &str) -> Arc<Self> {
            let utc = chrono::DateTime::parse_from_rfc3339(utc).unwrap().to_utc();
            Arc::new(Self {
                inner: std::sync::Mutex::new((Instant::now(), utc)),
            })
        }
        fn advance(&self, d: Duration) {
            let mut g = self.inner.lock().unwrap();
            g.0 += d;
            g.1 += d;
        }
    }
    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.inner.lock().unwrap().0
        }
        fn now_utc(&self) -> chrono::DateTime<chrono::Utc> {
            self.inner.lock().unwrap().1
        }
    }

    fn preset_with_window(window: Option<u64>) -> Preset {
        Preset {
            approval_window_seconds: window,
            ..preset(ApprovalPolicy::Prompt)
        }
    }

    struct DecidingApproval {
        decision: ApprovalDecision,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl ApprovalTransport for DecidingApproval {
        async fn request(
            &self,
            _r: ApprovalRequest,
        ) -> mcp_warden_core::error::Result<ApprovalDecision> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.decision)
        }
    }

    /// Runs `during` while the prompt is open, then gives `decision`, and
    /// tracks how many prompts were open at once.
    struct SlowApproval<F: Fn() + Send + Sync> {
        decision: ApprovalDecision,
        during: F,
        open: AtomicUsize,
        most_open: AtomicUsize,
    }

    #[async_trait]
    impl<F: Fn() + Send + Sync> ApprovalTransport for SlowApproval<F> {
        async fn request(
            &self,
            _r: ApprovalRequest,
        ) -> mcp_warden_core::error::Result<ApprovalDecision> {
            let now = self.open.fetch_add(1, Ordering::SeqCst) + 1;
            self.most_open.fetch_max(now, Ordering::SeqCst);
            (self.during)();
            tokio::time::sleep(Duration::from_millis(50)).await;
            self.open.fetch_sub(1, Ordering::SeqCst);
            Ok(self.decision)
        }
    }

    fn slow<F: Fn() + Send + Sync>(decision: ApprovalDecision, during: F) -> Arc<SlowApproval<F>> {
        Arc::new(SlowApproval {
            decision,
            during,
            open: AtomicUsize::new(0),
            most_open: AtomicUsize::new(0),
        })
    }

    /// `mcp-warden lock` while a prompt is open: the human may still click
    /// Approve on the dialog in front of them, but the call must not run.
    #[tokio::test]
    async fn a_lock_set_while_the_prompt_is_open_stops_the_call() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(lock::LOCK_FILE);
        let writes_lock = lock_path.clone();
        let approval = slow(ApprovalDecision::ApprovedForWindow, move || {
            lock::write(
                &writes_lock,
                &lock::LockInfo {
                    since: chrono::Utc::now(),
                    reason: None,
                },
            )
            .unwrap();
        });
        let (exec, _audit_dir) = exec_with(approval, None);
        let exec = exec.with_lock(vec![lock_path]);
        let err = exec
            .authorise(
                &preset_with_window(Some(600)),
                "proxy_http",
                "GET /users",
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, WardenError::Locked), "{err}");
        let e = &exec.audit.recent(1).unwrap()[0];
        assert!(
            matches!(&e.outcome, Some(AuditOutcome::Err { message }) if message.contains("locked")),
            "{e:?}"
        );
        // No window survives either.
        assert!(exec.active_window("p", "proxy_http").await.is_none());
    }

    /// A `preset grant` window that ends while the prompt is open: a late
    /// Approve does not stretch it.
    #[tokio::test]
    async fn access_that_ends_while_the_prompt_is_open_stops_the_call() {
        let clock = FakeClock::new();
        let ticking = clock.clone();
        let approval = slow(ApprovalDecision::Approved, move || {
            ticking.advance(Duration::from_secs(120));
        });
        let (exec, _dir) = exec_with_clock(approval, clock.clone());
        let mut p = preset(ApprovalPolicy::Prompt);
        p.expires_at = Some(clock.now_utc() + chrono::Duration::seconds(60));
        let err = exec
            .authorise(&p, "proxy_http", "GET /users", false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("expired"), "{err}");
    }

    /// One prompt at a time, so a second dialog cannot pop up under the
    /// cursor of a human about to click the first; and a window opened by
    /// the first answer lets the queued call through without asking.
    #[tokio::test]
    async fn prompts_are_shown_one_at_a_time() {
        let approval = slow(ApprovalDecision::ApprovedForWindow, || {});
        let (exec, _dir) = exec_with(approval.clone(), None);
        let exec = Arc::new(exec);
        let p = preset_with_window(Some(600));
        let calls = (0..4).map(|i| {
            let (exec, p) = (exec.clone(), p.clone());
            tokio::spawn(async move {
                exec.authorise(&p, "proxy_http", &format!("GET /{i}"), false)
                    .await
            })
        });
        for call in calls.collect::<Vec<_>>() {
            let _ = call.await.unwrap().unwrap();
        }
        assert_eq!(approval.most_open.load(Ordering::SeqCst), 1);
        let decisions: Vec<_> = exec
            .audit
            .recent(10)
            .unwrap()
            .into_iter()
            .map(|e| e.decision)
            .collect();
        assert_eq!(
            decisions
                .iter()
                .filter(|d| **d == Some(AuditDecision::Approved))
                .count(),
            1,
            "{decisions:?}"
        );
    }

    /// `mcp-warden lock`, then the agent deletes the file before its next
    /// call: the server must have seen the lock anyway.
    #[tokio::test]
    async fn a_lock_deleted_before_the_next_call_still_holds() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(lock::LOCK_FILE);
        let (exec, _audit_dir) = exec_with(never_called(), None);
        let exec = Arc::new(exec.with_lock(vec![lock_path.clone()]));
        let _watcher = exec.clone().watch_lock(Duration::from_millis(10));
        lock::write(
            &lock_path,
            &lock::LockInfo {
                since: chrono::Utc::now(),
                reason: None,
            },
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        std::fs::remove_file(&lock_path).unwrap();
        let err = exec
            .check_lock("p", "proxy_http", "GET /x")
            .await
            .unwrap_err();
        assert!(matches!(err, WardenError::Locked));
    }

    /// Audit 2026-12, X8: a server on its own config dir is stopped by the
    /// lock in the account's dir, which the agent cannot choose, and
    /// latches it like its own.
    #[tokio::test]
    async fn the_accounts_lock_stops_a_server_on_another_config_dir() {
        let config = tempfile::tempdir().unwrap();
        let account = tempfile::tempdir().unwrap();
        let paths = lock::paths(config.path(), Some(account.path()));
        let (exec, _audit_dir) = exec_with(never_called(), None);
        let exec = Arc::new(exec.with_lock(paths));
        let _watcher = exec.clone().watch_lock(Duration::from_millis(10));
        exec.check_lock("p", "proxy_http", "GET /x").await.unwrap();
        let account_lock = account.path().join(lock::LOCK_FILE);
        lock::write(
            &account_lock,
            &lock::LockInfo {
                since: chrono::Utc::now(),
                reason: None,
            },
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        std::fs::remove_file(&account_lock).unwrap();
        let err = exec
            .check_lock("p", "proxy_http", "GET /x")
            .await
            .unwrap_err();
        assert!(matches!(err, WardenError::Locked));
    }

    #[tokio::test]
    async fn auto_does_not_call_approval() {
        let counter = Arc::new(CountingApproval {
            decision: ApprovalDecision::Approved,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(counter.clone(), None);
        let id = exec
            .authorise(
                &preset(ApprovalPolicy::Auto),
                "proxy_http",
                "GET /users",
                false,
            )
            .await
            .unwrap();
        assert!(id.event_id() > 0);
        assert_eq!(counter.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn prompt_calls_approval_and_proceeds_when_approved() {
        let counter = Arc::new(CountingApproval {
            decision: ApprovalDecision::Approved,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(counter.clone(), None);
        let id = exec
            .authorise(
                &preset(ApprovalPolicy::Prompt),
                "proxy_http",
                "GET /users",
                false,
            )
            .await
            .unwrap();
        assert!(id.event_id() > 0);
        assert_eq!(counter.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn deny_policy_short_circuits_without_calling_approval() {
        let counter = Arc::new(CountingApproval {
            decision: ApprovalDecision::Approved,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(counter.clone(), None);
        let err = exec
            .authorise(
                &preset(ApprovalPolicy::Deny),
                "proxy_http",
                "GET /users",
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, WardenError::ApprovalDenied));
        assert_eq!(counter.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn primary_timeout_falls_through_to_fallback() {
        let primary = Arc::new(CountingApproval {
            decision: ApprovalDecision::Timeout,
            calls: AtomicUsize::new(0),
        });
        let fallback = Arc::new(CountingApproval {
            decision: ApprovalDecision::Approved,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(primary.clone(), Some(fallback.clone()));
        let _ = exec
            .authorise(
                &preset(ApprovalPolicy::Prompt),
                "proxy_http",
                "GET /users",
                false,
            )
            .await
            .unwrap();
        assert_eq!(primary.calls.load(Ordering::SeqCst), 1);
        assert_eq!(fallback.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn force_prompt_overrides_auto_policy() {
        let counter = Arc::new(CountingApproval {
            decision: ApprovalDecision::Approved,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(counter.clone(), None);
        let _ = exec
            .authorise(
                &preset(ApprovalPolicy::Auto),
                "get_secret_for_env",
                "reveal foo",
                true,
            )
            .await
            .unwrap();
        assert_eq!(
            counter.calls.load(Ordering::SeqCst),
            1,
            "force_prompt must call approval even for Auto presets"
        );
    }

    // -------- what the prompt shows (audit 2026-12, C1) --------

    /// A transport that shows at most `max` characters of a summary.
    fn showing(decision: ApprovalDecision, max: usize) -> Arc<crate::testutil::CountingApproval> {
        crate::testutil::CountingApproval::with_budget(decision, max)
    }

    #[tokio::test]
    async fn a_summary_the_prompt_would_cut_is_refused_unasked() {
        let approval = showing(ApprovalDecision::Approved, 40);
        let (exec, _dir) = exec_with(approval.clone(), None);
        let p = preset(ApprovalPolicy::Prompt);
        let at = format!("GET /{}", "a".repeat(35));
        assert_eq!(at.chars().count(), 40);
        let _ = exec.authorise(&p, "proxy_http", &at, false).await.unwrap();
        assert_eq!(approval.calls(), 1, "a summary at the limit is asked");

        let over = format!("{at}b");
        let err = exec
            .authorise(&p, "proxy_http", &over, false)
            .await
            .unwrap_err();
        assert!(matches!(err, WardenError::Validation(_)), "{err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("too long to show in full in the approval prompt")
                && msg.contains("needs 41 characters")
                && msg.contains("shows at most 40")
                && msg.contains("nothing ran"),
            "{msg}"
        );
        assert!(!msg.contains("aaaa"), "the error echoes the call: {msg}");
        assert_eq!(approval.calls(), 1, "nobody is asked");
        let e = &exec.audit.recent(1).unwrap()[0];
        assert_eq!(e.summary, over);
        assert_eq!(e.decision, Some(AuditDecision::Refused));
        assert_eq!(e.outcome, Some(AuditOutcome::Err { message: msg }));
    }

    /// An invisible character is shown as an escape of eight characters or
    /// more, so a summary within the limit can need more room than it has.
    #[tokio::test]
    async fn a_summary_that_grows_past_the_limit_when_shown_is_refused() {
        let approval = showing(ApprovalDecision::Approved, 40);
        let (exec, _dir) = exec_with(approval.clone(), None);
        let p = preset(ApprovalPolicy::Prompt);
        let fits = format!("{}\u{202E}", "a".repeat(32));
        let _ = exec
            .authorise(&p, "proxy_http", &fits, false)
            .await
            .unwrap();
        let grows = format!("{}\u{202E}", "a".repeat(33));
        assert_eq!(grows.chars().count(), 34);
        let err = exec
            .authorise(&p, "proxy_http", &grows, false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("needs 41 characters"), "{err}");
        assert_eq!(approval.calls(), 1);
    }

    /// The fallback asks when the primary times out, so a summary must fit
    /// both.
    #[tokio::test]
    async fn the_limit_is_the_smaller_of_primary_and_fallback() {
        let wide = showing(ApprovalDecision::Timeout, 480);
        let narrow = showing(ApprovalDecision::Approved, 240);
        let (exec, _d1) = exec_with(wide.clone(), Some(narrow.clone()));
        assert_eq!(exec.max_summary_chars(), 240);
        let (other_way, _d2) = exec_with(narrow.clone(), Some(wide.clone()));
        assert_eq!(other_way.max_summary_chars(), 240);
        let (alone, _d3) = exec_with(wide.clone(), None);
        assert_eq!(alone.max_summary_chars(), 480);

        let err = exec
            .authorise(
                &preset(ApprovalPolicy::Prompt),
                "ssh_exec",
                &"x".repeat(300),
                false,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("shows at most 240"), "{err}");
        assert_eq!((wide.calls(), narrow.calls()), (0, 0));
    }

    /// Only a call that would be asked is held to the limit: `auto`, `deny`
    /// and a call inside an approval window show nobody anything. A forced
    /// prompt (`get_secret_for_env`, confirmations, `unlock`) is held to it.
    #[tokio::test]
    async fn calls_that_ask_nobody_are_not_held_to_the_limit() {
        let approval = showing(ApprovalDecision::ApprovedForWindow, 40);
        let (exec, _dir) = exec_with(approval.clone(), None);
        let long = format!("GET /{}", "x".repeat(400));

        let _ = exec
            .authorise(&preset(ApprovalPolicy::Auto), "proxy_http", &long, false)
            .await
            .unwrap();
        let err = exec
            .authorise(&preset(ApprovalPolicy::Deny), "proxy_http", &long, false)
            .await
            .unwrap_err();
        assert!(matches!(err, WardenError::ApprovalDenied), "{err:?}");
        assert_eq!(approval.calls(), 0);

        let p = preset_with_window(Some(600));
        let _ = exec
            .authorise(&p, "proxy_http", "GET /users", false)
            .await
            .unwrap();
        let _ = exec
            .authorise(&p, "proxy_http", &long, false)
            .await
            .unwrap();
        assert_eq!(approval.calls(), 1);
        let e = &exec.audit.recent(1).unwrap()[0];
        assert_eq!(e.decision, Some(AuditDecision::Windowed));

        let err = exec
            .authorise(&p, "proxy_http", &long, true)
            .await
            .unwrap_err();
        assert!(matches!(err, WardenError::Validation(_)), "{err:?}");
        assert_eq!(approval.calls(), 1);
    }

    // -------- time-boxed approvals --------

    #[tokio::test]
    async fn windowed_call_skips_approval_within_ttl() {
        let counter = Arc::new(DecidingApproval {
            decision: ApprovalDecision::ApprovedForWindow,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(counter.clone(), None);
        let p = preset_with_window(Some(600));

        let _ = exec
            .authorise(&p, "proxy_http", "GET /a", false)
            .await
            .unwrap();
        let _ = exec
            .authorise(&p, "proxy_http", "GET /b", false)
            .await
            .unwrap();

        assert_eq!(
            counter.calls.load(Ordering::SeqCst),
            1,
            "second call must reuse the window, not re-prompt"
        );
        let recent = exec.audit.recent(10).unwrap();
        // Events come back newest-first.
        assert_eq!(recent[0].decision, Some(AuditDecision::Windowed));
        assert_eq!(recent[1].decision, Some(AuditDecision::Approved));
        assert_eq!(
            recent[0].via_event,
            Some(recent[1].id),
            "a windowed call names the approval that opened its window"
        );
    }

    #[tokio::test]
    async fn window_expires_after_ttl() {
        let counter = Arc::new(DecidingApproval {
            decision: ApprovalDecision::ApprovedForWindow,
            calls: AtomicUsize::new(0),
        });
        let clock = FakeClock::new();
        let (exec, _dir) = exec_with_clock(counter.clone(), clock.clone());
        let p = preset_with_window(Some(60));

        let _ = exec
            .authorise(&p, "proxy_http", "first", false)
            .await
            .unwrap();
        clock.advance(Duration::from_secs(61));
        let _ = exec
            .authorise(&p, "proxy_http", "second", false)
            .await
            .unwrap();

        assert_eq!(
            counter.calls.load(Ordering::SeqCst),
            2,
            "expired window must trigger a fresh prompt"
        );
    }

    /// Approves for the window and remembers the requests it was shown.
    struct RecordingApproval {
        seen: std::sync::Mutex<Vec<ApprovalRequest>>,
    }

    #[async_trait]
    impl ApprovalTransport for RecordingApproval {
        async fn request(
            &self,
            r: ApprovalRequest,
        ) -> mcp_warden_core::error::Result<ApprovalDecision> {
            self.seen.lock().unwrap().push(r);
            Ok(ApprovalDecision::ApprovedForWindow)
        }
    }

    #[tokio::test]
    async fn window_ends_at_the_time_the_prompt_showed() {
        // Shown at 12:00:40 for 10 min: the button says "until 12:10" and
        // the window ends then, 9 min 20 s later — never after it.
        let approval = Arc::new(RecordingApproval {
            seen: Default::default(),
        });
        let clock = FakeClock::at("2026-01-15T12:00:40Z");
        let (exec, _dir) = exec_with_clock(approval.clone(), clock.clone());
        let p = preset_with_window(Some(600));

        let _ = exec
            .authorise(&p, "proxy_http", "first", false)
            .await
            .unwrap();
        let until = approval.seen.lock().unwrap()[0].window_until.unwrap();
        let shown = chrono::DateTime::parse_from_rfc3339("2026-01-15T12:10:00Z").unwrap();
        assert_eq!(until, shown);
        // The button shows the deadline the window is registered with.
        let button = crate::approval::window_button(&approval.seen.lock().unwrap()[0]).unwrap();
        assert!(
            button.ends_with(&until.format("%H:%M").to_string()),
            "{button}"
        );

        clock.advance(Duration::from_secs(559));
        let _ = exec
            .authorise(&p, "proxy_http", "inside", false)
            .await
            .unwrap();
        assert_eq!(approval.seen.lock().unwrap().len(), 1, "still inside");
        clock.advance(Duration::from_secs(1));
        let _ = exec
            .authorise(&p, "proxy_http", "at the deadline", false)
            .await
            .unwrap();
        assert_eq!(
            approval.seen.lock().unwrap().len(),
            2,
            "the window ends at the time on the button"
        );
    }

    #[tokio::test]
    async fn window_keyed_per_action() {
        let counter = Arc::new(DecidingApproval {
            decision: ApprovalDecision::ApprovedForWindow,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(counter.clone(), None);
        let p = preset_with_window(Some(600));

        let _ = exec.authorise(&p, "proxy_http", "x", false).await.unwrap();
        let _ = exec.authorise(&p, "ssh_exec", "y", false).await.unwrap();

        assert_eq!(
            counter.calls.load(Ordering::SeqCst),
            2,
            "approve-for-window on proxy_http must NOT cover ssh_exec"
        );
    }

    #[tokio::test]
    async fn force_prompt_ignores_existing_window() {
        let counter = Arc::new(DecidingApproval {
            decision: ApprovalDecision::ApprovedForWindow,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(counter.clone(), None);
        let p = preset_with_window(Some(600));

        let _ = exec.authorise(&p, "proxy_http", "x", false).await.unwrap();
        let _ = exec.authorise(&p, "proxy_http", "x", true).await.unwrap();

        assert_eq!(
            counter.calls.load(Ordering::SeqCst),
            2,
            "force_prompt must always re-prompt even with an active window"
        );
    }

    #[tokio::test]
    async fn force_prompt_does_not_create_window() {
        let counter = Arc::new(DecidingApproval {
            decision: ApprovalDecision::ApprovedForWindow,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(counter.clone(), None);
        let p = preset_with_window(Some(600));

        // force_prompt=true on first call — must be demoted, no window registered.
        let _ = exec.authorise(&p, "proxy_http", "x", true).await.unwrap();
        // Subsequent normal call must STILL prompt.
        let _ = exec.authorise(&p, "proxy_http", "x", false).await.unwrap();

        assert_eq!(counter.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn auto_policy_ignores_window_field() {
        let counter = Arc::new(DecidingApproval {
            decision: ApprovalDecision::ApprovedForWindow,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(counter.clone(), None);
        let p = Preset {
            approval_window_seconds: Some(600),
            ..preset(ApprovalPolicy::Auto)
        };

        let _ = exec.authorise(&p, "proxy_http", "x", false).await.unwrap();
        let _ = exec.authorise(&p, "proxy_http", "y", false).await.unwrap();

        assert_eq!(
            counter.calls.load(Ordering::SeqCst),
            0,
            "auto presets must not invoke approval, window field is moot"
        );
        let recent = exec.audit.recent(10).unwrap();
        assert!(
            recent
                .iter()
                .all(|e| e.decision == Some(AuditDecision::Auto)),
            "auto-policy calls must audit as Auto, never Windowed"
        );
    }

    // -------- refused requests --------

    fn never_called() -> Arc<CountingApproval> {
        Arc::new(CountingApproval {
            decision: ApprovalDecision::Approved,
            calls: AtomicUsize::new(0),
        })
    }

    /// The newest audit event must be a `refused` record of exactly what the
    /// agent asked for, with the validation error as its outcome.
    fn assert_refused(
        exec: &ActionExecutor,
        preset: &str,
        action: &str,
        summary: &str,
        err: &WardenError,
    ) {
        let recent = exec.audit.recent(10).unwrap();
        assert_eq!(recent.len(), 1, "exactly one event per refused call");
        let e = &recent[0];
        assert_eq!(e.preset, preset);
        assert_eq!(e.action, action);
        assert_eq!(e.summary, summary);
        assert_eq!(e.decision, Some(AuditDecision::Refused));
        assert_eq!(
            e.outcome,
            Some(AuditOutcome::Err {
                message: err.to_string()
            })
        );
    }

    fn ssh_preset() -> Preset {
        Preset {
            name: "deploy".into(),
            preset_type: PresetType::Ssh,
            host: Some("h".into()),
            user: Some("u".into()),
            port: Some(22),
            secret: Some("k".into()),
            command_filter: Default::default(),
            allowed_commands: vec!["^git pull$".into()],
            allow_sftp: true,
            sftp_allowed_paths: vec!["/srv/app".into()],
            base_url: None,
            auth: None,
            allowed_paths: vec![],
            allowed_methods: vec![],
            ..preset(ApprovalPolicy::Prompt)
        }
    }

    #[tokio::test]
    async fn refused_http_call_is_audited_with_raw_path() {
        let approval = never_called();
        let (exec, _dir) = exec_with(approval.clone(), None);
        let req = http::HttpRequest {
            preset_name: "p".into(),
            path: "/admin/keys".into(),
            method: "get".into(),
            body: None,
            query: None,
        };
        let err = http::execute(&exec, &preset(ApprovalPolicy::Prompt), req)
            .await
            .unwrap_err();
        assert!(matches!(err, WardenError::Validation(_)));
        assert_eq!(approval.calls.load(Ordering::SeqCst), 0);
        assert_refused(
            &exec,
            "p",
            "proxy_http",
            "GET https://api.example.com/admin/keys",
            &err,
        );
    }

    #[tokio::test]
    async fn refused_ssh_call_is_audited_with_raw_command() {
        let approval = never_called();
        let (exec, _dir) = exec_with(approval.clone(), None);
        let err = ssh::run(&exec, &ssh_preset(), "rm -rf /".into())
            .await
            .unwrap_err();
        assert!(matches!(err, WardenError::Validation(_)));
        assert_eq!(approval.calls.load(Ordering::SeqCst), 0);
        assert_refused(&exec, "deploy", "ssh_exec", "ssh h -- rm -rf /", &err);
    }

    #[tokio::test]
    async fn refused_sftp_call_is_audited_with_raw_paths() {
        let approval = never_called();
        let (exec, _dir) = exec_with(approval.clone(), None);
        let err = sftp::run(
            &exec,
            &ssh_preset(),
            sftp::SftpDirection::Get,
            "/etc/passwd".into(),
            "/tmp/passwd".into(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, WardenError::Validation(_)));
        assert_eq!(approval.calls.load(Ordering::SeqCst), 0);
        assert_refused(
            &exec,
            "deploy",
            "sftp_transfer",
            "sftp get h:/etc/passwd ↔ /tmp/passwd",
            &err,
        );
    }

    #[tokio::test]
    async fn refused_db_query_is_audited_with_requested_query_name() {
        let approval = never_called();
        let (exec, _dir) = exec_with(approval.clone(), None);
        let pg = Preset {
            name: "pg".into(),
            preset_type: PresetType::Postgres,
            ..preset(ApprovalPolicy::Prompt)
        };
        let err = db::run(&exec, &pg, "drop_users".into(), vec![])
            .await
            .unwrap_err();
        assert!(matches!(err, WardenError::Validation(_)));
        assert_eq!(approval.calls.load(Ordering::SeqCst), 0);
        assert_refused(
            &exec,
            "pg",
            "db_query",
            "db postgres → drop_users (0 param)",
            &err,
        );
    }

    #[tokio::test]
    async fn oversized_input_is_refused_and_audited_whatever_the_allow_list() {
        // Allow-lists that permit everything: only the input limits stand
        // between these calls and the approval prompt.
        let approval = never_called();
        let (exec, _dir) = exec_with(approval.clone(), None);
        let mut ssh = ssh_preset();
        ssh.allowed_commands = vec![".*".into()];
        let long = "a".repeat(limits::MAX_SSH_COMMAND_BYTES + 1);
        let err = ssh::run(&exec, &ssh, long).await.unwrap_err();
        assert!(err.to_string().contains("ssh_exec command"), "{err}");
        let recent = exec.audit.recent(1).unwrap();
        assert_eq!(recent[0].decision, Some(AuditDecision::Refused));

        let req = http::HttpRequest {
            preset_name: "p".into(),
            path: format!("/{}", "a".repeat(limits::MAX_HTTP_PATH_BYTES)),
            method: "GET".into(),
            body: None,
            query: None,
        };
        let mut open = preset(ApprovalPolicy::Prompt);
        open.allowed_paths = vec![];
        let err = http::execute(&exec, &open, req).await.unwrap_err();
        assert!(err.to_string().contains("proxy_http path"), "{err}");
        let recent = exec.audit.recent(1).unwrap();
        assert_eq!(recent[0].decision, Some(AuditDecision::Refused));
        assert_eq!(approval.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn refused_record_caps_agent_supplied_text() {
        // Refusals are written without any human in the loop, so a single
        // call must not be able to grow the audit log without bound.
        let (exec, _dir) = exec_with(never_called(), None);
        let long = format!("/{}", "a".repeat(10_000));
        let err = WardenError::Validation(format!("path '{long}' not allowed"));
        exec.record_refused(&long, "proxy_http", &long, &err);
        let e = &exec.audit.recent(1).unwrap()[0];
        for field in [&e.preset, &e.summary] {
            assert!(field.chars().count() <= MAX_REFUSED_TEXT);
            assert!(field.ends_with('…'));
        }
        let Some(AuditOutcome::Err { message }) = &e.outcome else {
            panic!("refused event must carry the validation error");
        };
        assert!(message.chars().count() <= MAX_REFUSED_TEXT);
    }

    #[tokio::test]
    async fn approve_for_window_is_demoted_when_window_not_offered() {
        // Window field absent → executor must not register a window,
        // even if the transport (buggy) returns ApprovedForWindow.
        let counter = Arc::new(DecidingApproval {
            decision: ApprovalDecision::ApprovedForWindow,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(counter.clone(), None);
        let p = preset_with_window(None);

        let _ = exec.authorise(&p, "proxy_http", "x", false).await.unwrap();
        let _ = exec.authorise(&p, "proxy_http", "x", false).await.unwrap();

        assert_eq!(
            counter.calls.load(Ordering::SeqCst),
            2,
            "no window must be cached when the preset disables windowing"
        );
    }

    #[tokio::test]
    async fn lock_refuses_audits_and_drops_approval_windows() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(lock::LOCK_FILE);
        let counter = Arc::new(DecidingApproval {
            decision: ApprovalDecision::ApprovedForWindow,
            calls: AtomicUsize::new(0),
        });
        let (exec, _audit_dir) = exec_with(counter.clone(), None);
        let exec = exec.with_lock(vec![lock_path.clone()]);
        let p = preset_with_window(Some(600));
        let _ = exec.authorise(&p, "proxy_http", "x", false).await.unwrap();
        assert!(exec.active_window(&p.name, "proxy_http").await.is_some());

        exec.check_lock(&p.name, "proxy_http", "GET /x")
            .await
            .unwrap();
        lock::write(
            &lock_path,
            &lock::LockInfo {
                since: chrono::Utc::now(),
                reason: None,
            },
        )
        .unwrap();
        let err = exec
            .check_lock(&p.name, "proxy_http", "GET /x")
            .await
            .unwrap_err();
        assert!(matches!(err, WardenError::Locked));
        assert!(exec.active_window(&p.name, "proxy_http").await.is_none());
        let e = &exec.audit.recent(1).unwrap()[0];
        assert_eq!(e.decision, Some(AuditDecision::Refused));
        assert_eq!(e.summary, "GET /x");

        std::fs::remove_file(&lock_path).unwrap();
        assert!(
            exec.check_lock(&p.name, "proxy_http", "GET /x")
                .await
                .is_err()
        );
    }

    /// A transport that cannot show its prompt at all (no display, no tty, …).
    struct FailingApproval;

    #[async_trait]
    impl ApprovalTransport for FailingApproval {
        async fn request(
            &self,
            _r: ApprovalRequest,
        ) -> mcp_warden_core::error::Result<ApprovalDecision> {
            Err(WardenError::Io(std::io::Error::other(
                "Device not configured",
            )))
        }
    }

    /// The newest audit event must be a `failed` record whose outcome names
    /// the transport error, and the agent must get an error that says the
    /// action did not run.
    fn assert_failed(exec: &ActionExecutor, err: &WardenError) {
        let msg = err.to_string();
        assert!(matches!(err, WardenError::Executor(_)), "{err:?}");
        assert!(msg.contains("approval prompt could not be shown"), "{msg}");
        assert!(msg.contains("Device not configured"), "{msg}");
        let recent = exec.audit.recent(10).unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].decision, Some(AuditDecision::Failed));
        match &recent[0].outcome {
            Some(AuditOutcome::Err { message }) => {
                assert!(message.contains("Device not configured"), "{message}")
            }
            other => panic!("expected an Err outcome, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn transport_error_is_audited_as_failed() {
        let (exec, _dir) = exec_with(Arc::new(FailingApproval), None);
        let err = exec
            .authorise(
                &preset(ApprovalPolicy::Prompt),
                "proxy_http",
                "GET /users",
                false,
            )
            .await
            .unwrap_err();
        assert_failed(&exec, &err);
    }

    #[tokio::test]
    async fn fallback_error_after_primary_timeout_is_audited_as_failed() {
        let primary = Arc::new(CountingApproval {
            decision: ApprovalDecision::Timeout,
            calls: AtomicUsize::new(0),
        });
        let (exec, _dir) = exec_with(primary.clone(), Some(Arc::new(FailingApproval)));
        let err = exec
            .authorise(
                &preset(ApprovalPolicy::Prompt),
                "proxy_http",
                "GET /users",
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(primary.calls.load(Ordering::SeqCst), 1);
        assert_failed(&exec, &err);
    }

    #[tokio::test]
    async fn forced_prompt_transport_error_is_audited_as_failed() {
        let (exec, _dir) = exec_with(Arc::new(FailingApproval), None);
        let err = exec
            .authorise(
                &preset(ApprovalPolicy::Auto),
                "get_secret_for_env",
                "reveal k",
                true,
            )
            .await
            .unwrap_err();
        assert_failed(&exec, &err);
    }

    /// The watcher writes the anchor when the log grew, and leaves the
    /// keychain alone while it does not.
    #[tokio::test]
    async fn the_anchor_moves_only_when_the_log_grew() {
        use mcp_warden_core::audit::sqlite_sink::LocalSqlite;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.db");
        let audit = Arc::new(LocalSqlite::open(&db).unwrap());
        let kc = crate::testutil::CountingKeychain::with(&[]);
        let exec = Arc::new(ActionExecutor::new(
            kc.clone(),
            crate::testutil::CountingApproval::new(ApprovalDecision::Approved),
            None,
            audit.clone(),
        ));
        let _watch = exec
            .clone()
            .watch_anchor(Duration::from_millis(20), db.clone());
        audit.record_pending("p", "proxy_http", "GET /").unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let anchored = mcp_warden_core::audit::anchor::read(kc.as_ref(), &db)
            .unwrap()
            .unwrap();
        assert_eq!(anchored.seq, 2);
        let reads = kc.gets();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            kc.gets(),
            reads,
            "no keychain access while nothing is recorded"
        );
        audit.record_pending("p", "proxy_http", "GET /").unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let anchored = mcp_warden_core::audit::anchor::read(kc.as_ref(), &db)
            .unwrap()
            .unwrap();
        assert_eq!(anchored.seq, 3);
    }

    /// Counts `record_outcome` per event, for the one-outcome rule.
    struct OutcomeCounter {
        inner: LocalSqlite,
        outcomes: std::sync::Mutex<HashMap<i64, usize>>,
    }

    impl AuditSink for OutcomeCounter {
        fn record_pending(&self, preset: &str, action: &str, summary: &str) -> Result<i64> {
            self.inner.record_pending(preset, action, summary)
        }
        fn record_decision(&self, id: i64, d: AuditDecision) -> Result<()> {
            self.inner.record_decision(id, d)
        }
        fn record_windowed(&self, id: i64, via: i64) -> Result<()> {
            self.inner.record_windowed(id, via)
        }
        fn record_outcome(&self, id: i64, o: AuditOutcome) -> Result<()> {
            *self.outcomes.lock().unwrap().entry(id).or_default() += 1;
            self.inner.record_outcome(id, o)
        }
        fn recent(&self, limit: usize) -> Result<Vec<mcp_warden_core::audit::AuditEvent>> {
            self.inner.recent(limit)
        }
        fn since(
            &self,
            ts: chrono::DateTime<chrono::Utc>,
        ) -> Result<Vec<mcp_warden_core::audit::AuditEvent>> {
            self.inner.since(ts)
        }
    }

    /// An approval prompt nobody ever answers.
    struct Unanswered;

    #[async_trait]
    impl ApprovalTransport for Unanswered {
        async fn request(
            &self,
            _r: ApprovalRequest,
        ) -> mcp_warden_core::error::Result<ApprovalDecision> {
            std::future::pending().await
        }
    }

    /// Audit 2026-12, L1. Every event `authorise` opens ends with exactly
    /// one outcome, whichever way the call ends: run, failed, dropped after
    /// approval, denied, timed out, refused unasked, a prompt that could
    /// not be shown, or a call dropped while its prompt was open.
    #[tokio::test]
    async fn every_event_gets_exactly_one_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(OutcomeCounter {
            inner: LocalSqlite::open(&dir.path().join("audit.db")).unwrap(),
            outcomes: Default::default(),
        });
        let exec = |approval: Arc<dyn ApprovalTransport>| {
            ActionExecutor::new(
                Arc::new(InMemoryKeychain::new()),
                approval,
                None,
                audit.clone(),
            )
        };
        let approving = exec(Arc::new(DecidingApproval {
            decision: ApprovalDecision::ApprovedForWindow,
            calls: AtomicUsize::new(0),
        }));
        let windowed = preset_with_window(Some(600));

        // Approved and ran; then inside the window, failed.
        let call = approving
            .authorise(&windowed, "proxy_http", "GET /a", false)
            .await
            .unwrap();
        call.ok(200).unwrap();
        let call = approving
            .authorise(&windowed, "proxy_http", "GET /b", false)
            .await
            .unwrap();
        let failed: Result<()> = Err(WardenError::Executor("upstream down".into()));
        assert!(call.finish(failed, |_| 200).is_err());
        // Auto, then dropped by an early return.
        drop(
            approving
                .authorise(&preset(ApprovalPolicy::Auto), "proxy_http", "GET /c", false)
                .await
                .unwrap(),
        );
        // Denied by policy; refused unasked (too long to show).
        let _ = approving
            .authorise(&preset(ApprovalPolicy::Deny), "proxy_http", "GET /d", false)
            .await
            .unwrap_err();
        let long = "x".repeat(10_000);
        let _ = approving
            .authorise(&preset(ApprovalPolicy::Prompt), "proxy_http", &long, true)
            .await
            .unwrap_err();
        // Timed out; a prompt that could not be shown.
        let timing_out = exec(Arc::new(DecidingApproval {
            decision: ApprovalDecision::Timeout,
            calls: AtomicUsize::new(0),
        }));
        let _ = timing_out
            .authorise(
                &preset(ApprovalPolicy::Prompt),
                "proxy_http",
                "GET /e",
                false,
            )
            .await
            .unwrap_err();
        let _ = exec(Arc::new(FailingApproval))
            .authorise(
                &preset(ApprovalPolicy::Prompt),
                "proxy_http",
                "GET /f",
                false,
            )
            .await
            .unwrap_err();
        // Dropped while the prompt is open (the client cancelled it).
        let waiting = exec(Arc::new(Unanswered));
        let cancelled = tokio::time::timeout(
            Duration::from_millis(50),
            waiting.authorise(
                &preset(ApprovalPolicy::Prompt),
                "proxy_http",
                "GET /g",
                false,
            ),
        )
        .await;
        assert!(cancelled.is_err(), "the prompt is never answered");

        let events = audit.recent(20).unwrap();
        assert_eq!(events.len(), 8);
        let counts = audit.outcomes.lock().unwrap().clone();
        for e in &events {
            assert_eq!(counts.get(&e.id), Some(&1), "{e:?}");
        }
        let outcome = |summary: &str| {
            let e = events.iter().find(|e| e.summary == summary).unwrap();
            match &e.outcome {
                Some(AuditOutcome::Err { message }) => message.clone(),
                other => panic!("{summary}: {other:?}"),
            }
        };
        assert_eq!(outcome("GET /b"), "executor: upstream down");
        assert_eq!(outcome("GET /c"), NOT_FINISHED);
        assert_eq!(outcome("GET /g"), NOT_DECIDED);
        let g = events.iter().find(|e| e.summary == "GET /g").unwrap();
        assert_eq!(g.decision, None, "nobody decided");
    }
}
