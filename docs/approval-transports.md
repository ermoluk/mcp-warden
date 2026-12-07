# Approval transports

When a preset's approval policy is `prompt` (the default), `mcp-warden`
asks a human before running the action. *How* it asks is the job of an
`ApprovalTransport`. The OSS binary ships three.

| Transport  | How it asks                                                                 | Good for                                   |
|------------|-----------------------------------------------------------------------------|--------------------------------------------|
| `desktop`  | macOS and Windows: native dialog. Linux: notification with Approve / Deny actions | The default on desktops                    |
| `tui`      | Full-screen prompt drawn on the terminal (stderr)                           | Running `mcp-warden mcp` by hand in a terminal (Linux) |
| `telegram` | Bot message with inline Approve / Deny buttons; `/lock` from the chat       | Approving from your phone; machines without a desktop; an out-of-band kill switch |

Every decision — `approved`, `denied`, `timeout`, `windowed`, plus `refused`
(the allow-list turned the call away before anyone was asked) and `failed`
(the prompt could not be shown) — is written to the append-only audit log
regardless of transport.

## How the transport is chosen

Resolved once when `mcp-warden mcp` starts (config is load-once-and-freeze):

1. **`[approval.telegram]`** block present in `config.toml` *and confirmed*
   (`mcp-warden approval telegram-confirm`, see [below](#confirm-the-settings))
   → Telegram, and only Telegram. `MCP_WARDEN_APPROVAL_TRANSPORT` may then
   only be `telegram`; any other value refuses to start. The environment
   comes from the MCP client's config, which an agent may be able to edit,
   and Telegram is what you pick when the agent can drive your screen — a
   dialog it could click must not replace it. A Telegram block nobody
   confirmed, or one edited since, is ignored as if it were not there, with
   a warning on stderr.
2. **`MCP_WARDEN_APPROVAL_TRANSPORT`** env var — `desktop`, or `tui` on
   Linux. On macOS and Windows `tui` is ignored, with a warning on stderr,
   and the native dialog asks: whoever starts mcp-warden chooses its
   environment, and a terminal prompt answers to whoever holds the
   terminal — an agent can hand mcp-warden one (`script -q /dev/null …`)
   and type `y`.
3. **Default** → the `desktop` prompt: the native dialog on macOS and
   Windows, a notification on Linux.

The fallback is asked only when the primary **times out** — nobody answered,
or (for Telegram) polling kept failing until the deadline — so it has to be a
prompt you can actually see:

| Primary    | Fallback on macOS / Windows | Fallback on Linux                                |
|------------|-----------------------------|--------------------------------------------------|
| `desktop`  | none                        | `tui`, only if the server's stderr is a terminal |
| `telegram` | none; the native dialog with `desktop_fallback = true` | none; `tui` with `desktop_fallback = true`, only if stderr is a terminal |
| `tui`      | none                        | none                                             |

Up to v0.5.3 a Telegram prompt that timed out was asked again in the local
dialog, and `MCP_WARDEN_APPROVAL_TRANSPORT=desktop` replaced Telegram
altogether — both let an agent with screen control approve its own call.

An MCP client (Claude Code, Cursor, …) captures the server's stderr and feeds
JSON-RPC through its stdin, so a TUI prompt there can't be seen — and on
macOS can't read keys at all. That is why the TUI is never a silent fallback
under a client; choose it explicitly only when you run `mcp-warden mcp`
yourself in a terminal on Linux.

### The prompt shows all of the call, or nobody is asked

Each transport shows the call's summary — the command line, the method and
URL, the sftp paths — up to a fixed number of characters: 480 in the macOS
and Windows dialogs, the TUI and the Linux notification, 600 on Telegram.
(Some Linux notification daemons collapse a long body until you expand it:
read the whole notification before you press Approve.) A call whose summary is longer than the prompt can show is refused
before anyone is asked, audited as `refused`, and the agent is told to split
it into shorter calls. With a fallback the smaller of the two limits holds,
since either may end up asking. Invisible characters count at the length of
the `\u{XXXX}` escape the prompt shows for them. Calls that ask nobody —
`auto`, `deny`, or a call inside an approval window — are not affected;
`get_secret_for_env`, confirmations (a very large preset or a wrapped server with a long
`path` may not fit) and `unlock` are. Up to v0.6.1 the summary was cut at that
length without a marker, so a long command could put a harmless start in
view and run its end unseen.

If a transport returns an error outright (e.g. Telegram rejects
`sendMessage`, or no desktop session is available for the dialog), the call
is refused without asking the fallback and audited as `failed`; the agent is
told the prompt could not be shown. Errors fail closed; they never become
approvals.

### Confirmations never ask in the terminal

Some prompts come from the CLI and outlast the call: `preset confirm` (and
the confirmation that follows when `preset add`, `preset add-query`, `preset
grant` or `approval … auto --confirm-auto` leaves a preset `auto`), the
first `run` of a wrapped server, replacing or removing a keychain entry that
exists (`secret add` of a name already stored, `secret remove`, `server
remove` of a server whose keys are stored), and `unlock`. They create
lasting trust, change what a credential is, or lift the kill switch, so on
every platform they ask only through the
desktop prompt or a confirmed Telegram (`approval telegram-confirm` asks
through the desktop prompt alone), never the TUI: the Linux terminal
fallback is skipped (an unanswered prompt stays a timeout), and with
`MCP_WARDEN_APPROVAL_TRANSPORT=tui` on Linux they refuse to ask at all —
nothing is confirmed, and the lock stays. `doctor --deep --include-prompt`
probes ask like tool calls.

A confirmation holds only in the config dir it was made in, and the prompt
names that dir. The same preset or wrapped server in another config dir — a
copied or moved config, or one an agent pointed `MCP_WARDEN_CONFIG_DIR` at
to start a server of its own — is not confirmed there: an `auto` preset runs
as `prompt` and a wrapped server asks on its first launch, until you confirm
it in that dir. Confirmations made by 0.6.1 or earlier, which name no dir,
still count in your account's default config dir (worked out from the OS
account, not from `HOME` or `XDG_CONFIG_HOME`) and nowhere else; if you keep
your config elsewhere, run `mcp-warden preset confirm` there once.

## macOS dialog

On macOS the `desktop` transport shows a native dialog through
`/usr/bin/osascript`:

```
mcp-warden — approval requested

proxy_http → stripe-write

POST /charges, body ~120 bytes

No answer in 60 s means Deny.

  [Approve for 10 min: every proxy_http call stripe-write allows runs without asking until 14:32]
                                              [Approve once]  [ Deny ]
```

- **Deny is the default.** Return and Esc both deny; approving takes a click.
- **The window button** appears only when the preset has a time-boxed window
  (`mcp-warden approval <preset> prompt --window N`). Its text says what it
  covers: every call of that tool the preset allows, without a prompt, until
  the time shown. That time is fixed when the dialog appears (to the minute
  for windows of 10 min or more, to the second for shorter ones), and the
  window ends exactly then — clicking late shortens it, never extends it.
  Every transport words it the same way.
- **Unanswered means no.** The dialog closes itself after 60 s and the call
  is refused as `timeout`.
- **No script injection.** The AppleScript is a fixed constant; the preset
  name, action and summary are passed to it as arguments, never as script
  source, and are sanitised like every other prompt.
- **No extra permissions.** The dialog needs no Automation or Accessibility
  grant. It may open behind other windows if you are busy elsewhere.

A local dialog is only as trustworthy as the screen it is on: an agent that
can drive your desktop (computer-use tools) could click it. If you give an
agent screen control, approve through Telegram instead.

## Windows dialog

On Windows the `desktop` transport is a small window drawn with Windows
Forms by the system Windows PowerShell — the same buttons and rules as on
macOS: Deny is both the accept (Enter) and cancel (Esc) button, closing the
window denies, and it gives up after 60 s. The script is a fixed constant
passed with `-EncodedCommand`; the request text reaches it only through
environment variables, sanitised. No extra permissions are needed.

This dialog is new and has been checked only by CI on `windows-latest` and
with a stand-in helper, not by hand on a desktop. If it misbehaves, use
Telegram and please open an issue.

## Telegram

### Setup

1. Create a bot with [@BotFather](https://t.me/BotFather) and copy its token.
2. Send any message to your bot, then find your numeric chat id
   (e.g. via `https://api.telegram.org/bot<token>/getUpdates`, field
   `message.chat.id`).
3. Store the token in the OS keychain — paste it when prompted:

   ```bash
   mcp-warden secret add tg_bot_token
   ```

4. Add to your `config.toml` (`mcp-warden doctor` prints where it is):

   ```toml
   [approval.telegram]
   bot_token_secret = "tg_bot_token"   # keychain entry NAME, not the token
   chat_id = 123456789                  # your numeric chat id
   timeout_seconds = 120                # optional, default 120
   desktop_fallback = false             # optional: ask locally after a timeout
   ```

5. Confirm the settings — see [Confirm the settings](#confirm-the-settings):

   ```bash
   mcp-warden approval telegram-test      # optional: check token and chat first
   mcp-warden approval telegram-confirm   # approve in the desktop prompt
   ```

`mcp-warden mcp` refuses to start if `bot_token_secret` is not in the
keychain or `chat_id` is zero.

### Confirm the settings

`[approval.telegram]` says who answers every prompt, and `config.toml` is a
file an agent with file access can edit (or replace, by pointing
`MCP_WARDEN_CONFIG_DIR` at a dir of its own). A section naming the agent's
own bot and chat would send every prompt, and every confirmation, to
whoever pressed Approve there. So mcp-warden uses the section only once you
have confirmed it, as it is, in that config dir:

```bash
mcp-warden approval telegram-confirm
```

asks in the desktop prompt — the macOS or Windows dialog, the Linux
notification; never Telegram itself, never the terminal — showing the chat
id, the keychain entry the token comes from and the config dir, and records
the confirmation in the keychain (`stamp/telegram`) and in the audit log
(`confirm_telegram`). Until then, and after any edit to the section (another
chat, another entry, a new timeout, `desktop_fallback`), Telegram is not
used: prompts go to the desktop prompt, `/lock` in Telegram does nothing,
and the server, `doctor` and `telegram-test` say so. Restart running MCP
servers after confirming. Like every confirmation, it holds only in the
config dir it was made in. *Upgrading from 0.6.x: run it once, or prompts
go to the desktop prompt instead of Telegram.*

**Linux without a desktop session.** The notification needs a session bus,
so on a headless box the desktop prompt cannot be shown and the
confirmation fails — which would leave Telegram unusable exactly where it is
the only prompt. There, and only on Linux,

```bash
mcp-warden approval telegram-confirm --without-desktop
```

first tries the desktop prompt and, only if it cannot be shown at all (not
if it is denied or times out), confirms the settings without asking anyone:
trust on first use, audited as such. That is no stronger than the Linux
notification itself, whose session bus the caller's environment chooses
(threat model R1) — so run it yourself, check the chat id and keychain
entry it prints, and keep the box's config dir out of the agent's reach. macOS and
Windows always have their dialog and refuse the flag.

### What you see

```
🔐 mcp-warden approval

Preset: stripe-write
Action: proxy_http

POST /charges, body ~120 bytes

⏱ Approve for 10 min: every proxy_http call stripe-write allows runs without asking until 14:32

[✓ Approve] [✗ Deny]
[⏱ Approve for 10 min: every proxy_http call stripe-write allows …]
```

The window button only appears when the preset has a time-boxed approval
window (`mcp-warden approval <preset> prompt --window N`). It gets a row of
its own, and the message repeats its full text, since Telegram cuts long
buttons short on narrow screens. After you press a button — or the prompt
times out — the message is edited to show the outcome.

### Security properties

- **Token in the keychain only.** The config holds the entry name, never the
  token value.
- **Chat pinning.** Button presses from any chat other than `chat_id` are
  ignored and logged.
- **Prompt pinning.** A press is accepted only from the message sent for
  *this* request, and its callback data carries a per-request id — a stale
  button from an earlier prompt cannot approve a new one.
- **`protect_content: true`.** Telegram blocks forwarding and saving of the
  prompt message.
- **Sanitised summaries.** Control characters and ANSI escapes are stripped
  from preset / action / summary text before sending. A call whose summary is
  over 600 characters is refused before it is sent, so the message always
  shows all of it. Secrets are never part of the summary.
- **Timeout means no.** If nobody answers within `timeout_seconds`, the
  decision is `timeout` and the action does not run.
- **Answers can't be forged locally.** Each button carries its own random
  128-bit token as its callback data, and the token *is* the answer. When
  one server process receives a press meant for another (see below), it
  leaves only "this button was pressed" in `telegram/inbox/<token>`; the
  owner knows which of its tokens means Approve, and that token never
  touches the disk — so whoever can write to the inbox, the agent included,
  can't turn a Deny into an Approve or invent one.

### Check the setup

```bash
mcp-warden approval telegram-test
```

checks the token (`getMe`), sends a test prompt to `chat_id`, and tells you
which button you pressed — or what to fix if no press arrives. It works on
settings not yet confirmed, and reminds you to run `approval
telegram-confirm` if they are not.

### `/lock` from your phone

Send `/lock` (optionally `/lock <reason>`) to the bot from the configured
chat and mcp-warden locks, exactly like `mcp-warden lock`: every MCP server,
on this config dir or any other, refuses every call from its next one on, and
the bot confirms. Unlocking
still needs `mcp-warden unlock` on the computer. `/lock` from any other chat
is ignored.

For `/lock` to arrive when nothing is asking, every `mcp-warden mcp` with
a confirmed `[approval.telegram]` listens in the background. Telegram hands
each update to one `getUpdates` caller, so the servers — one per Claude session — take
turns through a file lock (`<config dir>/telegram/poll.lock`) and share the
offset (`telegram/offset`); whoever polls handles `/lock` and passes button
presses to the server that asked. Don't point the bot at another program
that also polls it or has a webhook set.

## Writing your own transport

`ApprovalTransport` lives in the `mcp-warden-core` crate, so an alternate
implementation (Slack, mobile push, web UI, …) depends only on core:

```rust
use async_trait::async_trait;
use mcp_warden_core::approval::{ApprovalDecision, ApprovalRequest, ApprovalTransport};
use mcp_warden_core::error::Result;

struct MyTransport;

#[async_trait]
impl ApprovalTransport for MyTransport {
    async fn request(&self, req: ApprovalRequest) -> Result<ApprovalDecision> {
        // Show req.preset / req.action / req.summary to a human.
        // Offer "approve for window" only if req.window_seconds is Some.
        // Return Timeout — never Approved — if nobody answers.
        Ok(ApprovalDecision::Denied)
    }

    // How many characters of the (sanitised) summary this prompt shows.
    // Longer calls are refused before `request` is called. Default: 240.
    fn max_summary_chars(&self) -> usize {
        480
    }
}
```

Rules every transport must follow:

- Never display or log secret values; render only `preset`, `action`,
  `summary` and sanitise them for the target medium.
- Never offer `ApprovedForWindow` when `window_seconds` is `None`.
- Show at least `max_summary_chars()` characters of the sanitised summary;
  if the medium cuts text, return the length it cuts at.
- Fail closed: errors and timeouts must not be reported as approvals.
