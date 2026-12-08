# Presets cookbook

Worked examples for each preset type. Copy → adjust → drop into your config file (`mcp-warden doctor` prints its path: `~/.config/mcp-warden/` on Linux, `~/Library/Application Support/io.mcp-warden.mcp-warden/` on macOS). Validate with `mcp-warden preset test <name>`.

## HTTP — GitHub read-only

```toml
[[preset]]
name = "github-read"
type = "http"
description = "GitHub API (read-only)"
base_url = "https://api.github.com"
auth = { type = "bearer", secret = "gh_pat" }
allowed_methods = ["GET"]
allowed_paths = ["/user/repos", "/repos/OWNER/[^/]+"]
approval = "auto"
```

```bash
mcp-warden secret add gh_pat
mcp-warden preset add github-read \
  --type http --base-url https://api.github.com \
  --auth-bearer gh_pat --allowed-methods GET \
  --allowed-paths '/user/repos,/repos/OWNER/[^/]+' \
  --approval auto --confirm-auto
```

Replace `OWNER` with your account or org. Without `allowed_paths`, every path under `base_url` is allowed: with a classic PAT and `approval = "auto"` the agent could read every private repo the token can see, without a prompt — so keep `auto` only on narrowed presets (the built-in `github-read` template ships with `approval = "prompt"` because it has no paths) and prefer a fine-grained PAT limited to specific repositories — `mcp-warden doctor` warns about every HTTP preset without `allowed_paths`.

Each `allowed_paths` entry must match the whole path, as an exact string or a regex anchored as `^(?:…)$` — never as a prefix, so `/repos/` allows only `/repos/` itself — and `[^/]+` is safer than `.*` for one path segment, because `.*` also matches `/` and reaches everything below.

Patterns are matched against the percent-decoded path; the request still goes out with the path exactly as the agent sent it. `%2F` therefore counts as a separator: `/repos/OWNER/[^/]+` does not let `/repos/OWNER/x%2Fcollaborators` through, and a GitLab-style namespaced id like `/projects/group%2Fproject` needs `/projects/[^/]+/[^/]+` (one more `/[^/]+` per nested subgroup level). Paths with an empty segment (`//`), or that decode to invalid UTF-8, control characters, `\` or `.` / `..` segments, are always refused.

## HTTP — Stripe write (prompt per call)

```toml
[[preset]]
name = "stripe-write"
type = "http"
description = "Stripe API — create customers/charges"
base_url = "https://api.stripe.com/v1"
auth = { type = "bearer", secret = "stripe_key" }
allowed_paths = ["/customers", "/charges", "/refunds"]
allowed_methods = ["GET", "POST"]
approval = "prompt"
```

## HTTP — chatty read API with time-boxed approval

```toml
[[preset]]
name = "linear-read"
type = "http"
description = "Linear API (read-only). One approve covers ~10 min of follow-up reads."
base_url = "https://api.linear.app"
auth = { type = "header", secret = "linear_key", name = "Authorization" }
allowed_methods = ["POST"]   # GraphQL
allowed_paths = ["/graphql"]
approval = "prompt"
approval_window_seconds = 600
```

When the agent triggers the first call, the approval prompt offers a
third choice: **Approve for 10 min: every proxy_http call linear-read allows
runs without asking until 14:32** (the time the window ends, fixed when the
prompt appears). Subsequent `proxy_http` calls on `linear-read` inside the
window proceed without re-prompting and are recorded with
`decision = "windowed"` — `mcp-warden audit --decision windowed` lists them.
Restart `mcp-warden mcp` to clear all active windows.

Set or change the cap from the CLI. It is at most 86400 seconds (24
hours); a longer window is refused here and, in `config.toml`, when the
server starts:

```bash
mcp-warden approval linear-read prompt --window 600   # set 10 min
mcp-warden approval linear-read prompt --window 0     # disable windowing
```

Windows are per `(preset, action_type)`: an approve-for-window on
`proxy_http` does **not** cover `ssh_exec` on the same preset, and
`get_secret_for_env` is *never* windowed (it always re-prompts).

## SSH — Production deploy

```toml
[[preset]]
name = "deploy-prod"
type = "ssh"
description = "Production deploy host"
host = "deploy.example.com"
user = "deploy"
port = 22
secret = "prod_ssh_key"
allowed_commands = [
  "^docker compose (pull|up -d|ps|logs --tail \\d+)$",
  "^git pull$",
  "^systemctl status [a-z0-9][a-z0-9_-]*$",
]
approval = "prompt"
timeout_seconds = 300
```

The remote shell runs the command, so the default `command_filter = "strict"`
mode of `ssh_exec` refuses shell syntax whatever
the patterns say: words are separated by single spaces and may contain only
letters, digits and `- _ . / : = @ , + %`. Quotes, `$`, backticks, globs and
redirections never reach the host, so don't write patterns that need them.
Still keep each argument tight (`[a-z0-9][a-z0-9_-]*`, `\d+`), and don't let
it start with `-`: `.*`, `\S+` and even `[a-z0-9_-]+` admit options of the
agent's own — `systemctl status -Hother-host`, `git checkout -f`,
`tar --to-command=…`, `rsync -e …`. Spell out the options you want
(` -n [0-9]+`) and begin free arguments with a letter or digit.
`mcp-warden doctor` warns about every pattern that lets an argument start
with `-`.

On the server, give the key its own account and a second allow-list — a
forced command in `authorized_keys` or `ForceCommand` — so a pattern that is
too broad or a leaked key still can't run anything else. Step by step, with a
working gate script: [`docs/ssh-hardening.md`](ssh-hardening.md).

## SSH — Shell passthrough

Use passthrough when you want broader SSH execution permissions and enforce
command restrictions on the server, for example with a restricted shell or a
forced command. It sends the original command string to the SSH exec channel,
including quotes, pipes, redirects, substitutions and compound commands.
Control characters such as newlines are escaped in approval and audit summaries;
the command sent to the server is unchanged.

```toml
[[preset]]
name = "dev-shell"
type = "ssh"
description = "Shell access with server-side command restrictions"
host = "dev.example.com"
user = "developer"
secret = "dev_key"
command_filter = "passthrough"
approval = "prompt"
```

Or create the preset through the CLI after storing `dev_key`:

```bash
mcp-warden preset add dev-shell --type ssh \
  --host dev.example.com --user developer --secret dev_key \
  --command-filter passthrough --approval prompt
```

The agent can pass a command such as `cd /srv/app && docker compose ps | grep app`
to `ssh_exec`. `allowed_commands` is ignored in passthrough mode; an existing
list may stay in the config for switching back to `strict`. Omitting
`command_filter` selects `strict` and preserves existing behaviour.

The existing approval policy applies: use `prompt`, `deny`, or the usual
confirmed `auto` policy. Passthrough adds no confirmation flag or extra
approval step. Changing the mode invalidates an existing `auto` confirmation;
confirm the updated preset and restart the MCP server as for other config
changes. Audit, lock, expiry, host-key verification, the 1024-byte command
limit, timeout and output limits continue to apply. `ssh_run` and its typed
parameters keep their checks in either mode.

In this mode mcp-warden grants the command capabilities of the remote account,
subject to the server's own restrictions. See [SSH hardening](ssh-hardening.md)
for dedicated accounts and forced-command gates.

## SSH — named commands (v0.6.0)

Instead of letting the agent compose a command line that a regex then has to
judge, declare the commands it may run and the values it may fill in. The agent
calls `ssh_run` with the command's name and typed values; nothing else reaches
the host.

```toml
[[preset]]
name = "deploy"
type = "ssh"
description = "Production deploy host"
host = "deploy.example.com"
user = "warden-deploy"
secret = "deploy_key"
approval = "prompt"
approval_window_seconds = 600
max_output_bytes = 65536

[[preset.commands]]
name = "tail_log"
description = "Last N lines of the app log"
template = "journalctl -u app -n {lines} --no-pager"
params.lines = { type = "int", min = 1, max = 500 }

[[preset.commands]]
name = "restart"
description = "Restart one service"
template = "sudo -n systemctl restart {unit}"
params.unit = { type = "enum", values = ["app.service", "worker.service"] }

[[preset.commands]]
name = "trash_file"
description = "Move one uploaded file to the trash folder"
template = "mv {path} /srv/app/.trash/"
params.path = { type = "path", pattern = "/srv/app/uploads/[a-z0-9._-]+" }
```

- **Parameter types.** `int` (`min`, `max`; a decimal number without sign or
  leading zeros), `enum` (`values`, matched exactly), `string` (one word
  matching `pattern`) and `path` (an absolute path matching `pattern`, with no
  `//` and no `.` or `..` segment). No value may start with `-`, contain a
  space or shell syntax.
- **Placeholders.** A `string` or `path` fills a whole word; an `int` or
  `enum` may be part of one (`--lines={n}`). Only an `enum` may be the first
  word.
- **Checked at startup.** A template that could ever produce shell syntax or a
  command over 1024 bytes, an undeclared or unused parameter, or a bad pattern
  stops the server with the preset and command named.
- **Approval.** A command may set its own `approval`; the window is per
  command (`ssh_run:tail_log`), and the prompt shows the full command line —
  a call too long to show in full is refused before anyone is asked. A
  command's `auto` needs `mcp-warden approval deploy auto --command tail_log
  --confirm-auto` and counts only once the preset is confirmed.
- **Try it first.** `mcp-warden preset test deploy --run tail_log --param
  lines=50` prints the verdict and the exact command it would send.
- **Tools of their own.** `expose_as_tools = true` also offers each command as
  `ssh_deploy_tail_log` and so on (at most 32 tools across the config).
- **Starting point.** `mcp-warden preset scaffold ssh-deploy --host H --user U`
  writes a preset with status, logs, restart and pull commands and no
  `allowed_commands`, so `ssh_exec` refuses everything.

## SSH + SFTP — Log fetcher

```toml
[[preset]]
name = "logs-readonly"
type = "ssh"
description = "Pull rotated logs from prod"
host = "logs.example.com"
user = "logreader"
secret = "logs_ssh_key"
allowed_commands = [
  "^ls /var/log/app/$",
  "^tail -n [0-9]+ /var/log/app/[a-z0-9._-]+$",
]
allow_sftp = true
sftp_allowed_paths = ["/var/log/app/"]
allowed_local_paths = ["/tmp/app-logs"]   # local side: only this directory
approval = "auto"
```

```bash
# Agent can now: ssh_exec "ls /var/log/app/"
#               sftp_transfer get /var/log/app/today.log /tmp/today.log
```

## PostgreSQL — Read-only analytics

```toml
[[preset]]
name = "analytics-readonly"
type = "postgres"
description = "Read-only analytics queries"
host = "db.example.com"
user = "analytics_ro"
port = 5432
database = "analytics"
secret = "analytics_pg_password"
approval = "auto"

  [[preset.queries]]
  name = "find_user"
  template = "SELECT id, email, created_at FROM users WHERE id = $1"
  param_types = ["int8"]
  readonly = true

  [[preset.queries]]
  name = "signups_by_day"
  template = "SELECT date_trunc('day', created_at) AS day, count(*) FROM users WHERE created_at >= $1 GROUP BY day ORDER BY day DESC"
  param_types = ["text"]
  readonly = true
```

```bash
mcp-warden secret add analytics_pg_password
mcp-warden preset add analytics-readonly \
  --type postgres --host db.example.com --port 5432 \
  --user analytics_ro --secret analytics_pg_password --database analytics \
  --approval auto --confirm-auto
mcp-warden preset add-query analytics-readonly find_user \
  --template "SELECT id, email FROM users WHERE id = \$1" \
  --param-types int8 --readonly
```

## Redis — Cache ops

```toml
[[preset]]
name = "cache-ops"
type = "redis"
description = "Read keys; flush is locked behind prompt"
host = "cache.example.com"
port = 6379
user = "default"
secret = "redis_password"
approval = "prompt"

  [[preset.queries]]
  name = "get"
  template = "GET"
  param_types = ["text"]

  [[preset.queries]]
  name = "set"
  template = "SET"
  param_types = ["text", "text"]

  [[preset.queries]]
  name = "incr"
  template = "INCR"
  param_types = ["text"]
```

The Redis `template` is the command name; `param_types` is the positional arg schema.

## HTTP — other ways to authenticate (v0.6.0)

Besides `bearer`, `header` and `basic`, an HTTP preset can send its key as a
query parameter, use OAuth2, or sign requests with AWS SigV4. Every field that
names a secret holds a **keychain entry name**, as `secret` does elsewhere.

**Query parameter** — for APIs that want `?key=…` (Google Maps):

```toml
[[preset]]
name = "google-maps"
type = "http"
description = "Google Maps Platform web services"
base_url = "https://maps.googleapis.com"
auth = { type = "query", name = "key", secret = "gmaps_key" }
allowed_methods = ["GET"]
allowed_paths = ["/maps/api/geocode/json", "/maps/api/place/textsearch/json"]
approval = "prompt"
```

The key is appended after the agent's own query parameters. A parameter of
the same name from the agent, in any case, is refused before the key is read.
The prompt and the audit log never show the query string, and upstream errors
no longer include the URL.

**OAuth2** — a fresh access token from the provider for every call
(`refresh_token` or `client_credentials` grant), sent as a bearer token and
never kept between calls:

```toml
[[preset]]
name = "google-drive-read"
type = "http"
description = "Google Drive (read-only)"
base_url = "https://www.googleapis.com"
allowed_methods = ["GET"]
allowed_paths = ["/drive/v3/files", "/drive/v3/files/[A-Za-z0-9_-]+"]
approval = "prompt"

[preset.auth]
type = "oauth2"
grant = "refresh_token"            # or "client_credentials"
token_url = "https://oauth2.googleapis.com/token"
client_id = "YOUR_CLIENT_ID.apps.googleusercontent.com"
client_secret = "gdrive_client_secret"
refresh_token = "gdrive_refresh_token"
scopes = ["https://www.googleapis.com/auth/drive.readonly"]
# client_auth = "body"             # client id and secret in the form body, not HTTP Basic
```

- `token_url` must be https (plain http only to localhost): it receives the
  client secret and the refresh token.
- When the provider rotates the refresh token, the new one is written back to
  `refresh_token`'s keychain entry, under a lock shared by every mcp-warden
  process of your account, whatever its config dir (a lock file in the
  account's own config dir). That entry may not be used by anything else, and
  it is written back only over a token stored with `mcp-warden secret add`
  while this preset (same `token_url` and `client_id`) is in the config: add
  the preset first, then the token. If storing it fails, or the stored token
  was not added that way, the call fails and says so; `mcp-warden doctor`
  lists refresh tokens a rotation would not replace.
- `get_secret_for_env` never reveals an OAuth2 preset's secrets.
- A failing token endpoint is reported by status and `error` code only.

**AWS SigV4** — for AWS APIs, signed after every allow-list check:

```toml
[[preset]]
name = "aws-s3-read"
type = "http"
description = "Amazon S3 bucket (read-only)"
base_url = "https://your-bucket.s3.eu-central-1.amazonaws.com"
allowed_methods = ["GET"]
allowed_paths = ["/", "/[A-Za-z0-9!_.*'()/-]+"]
approval = "prompt"

[preset.auth]
type = "aws_sigv4"
region = "eu-central-1"
service = "s3"
access_key_id = "aws_s3_access_key_id"
secret_access_key = "aws_s3_secret_access_key"
# session_token = "aws_s3_session_token"   # for temporary credentials
```

`mcp-warden preset scaffold google-maps`, `google-drive-read` and `aws-s3-read`
write these presets; each prints the `secret add` commands it needs.

## HTTP — limit what the agent sees

A list endpoint can return megabytes, and most of it is noise in the agent's context — or text written by strangers (issue bodies, comments) that can try to steer it. Cap the size and keep only the fields the task needs:

```toml
[[preset]]
name = "gh-issues"
type = "http"
description = "Issue titles and states for one repo"
base_url = "https://api.github.com"
auth = { type = "bearer", secret = "gh_pat" }
allowed_methods = ["GET"]
allowed_paths = ["/repos/OWNER/REPO/issues"]
approval = "auto"
max_response_bytes = 200000
response_fields = ["[].number", "[].title", "[].state", "[].user.login"]
```

- **Too large.** A body larger than `max_response_bytes` is not returned. The agent gets the status, `body: null` and a `notice`.
- **Field paths.** Keys are separated by `.`, and `[]` means "every element": `items[].title`. A leading `[]` addresses a top-level array.
- **CLI.** The same flags exist: `preset add … --max-response-bytes 200000 --response-fields '[].number,[].title'`.

## More templates

`mcp-warden preset scaffold --list` shows every built-in template. All of these are `prompt`, with allow-lists that keep secret-bearing endpoints out of reach:

| Template | What it reaches | Notes |
|---|---|---|
| `gitlab-read` | user, projects by **numeric** id, issues, MRs, tree, commits | A looser pattern would also reach `/projects/:id/variables` (CI secrets) |
| `linear` | `POST /graphql` | GraphQL carries mutations too, so every call prompts |
| `jira-read` | myself, `search/jql`, issues and comments, projects | Basic auth with your account e-mail; set `MCP_WARDEN_JIRA_BASE_URL` / `MCP_WARDEN_JIRA_EMAIL` before scaffolding, or edit afterwards |
| `slack-read` | `auth.test`, `conversations.*` reads, `users.list` / `users.info` | Bot token (`xoxb-…`) |
| `vercel-read` | user, projects, deployments | Not `/v9/projects/:id/env`, which returns a project's secrets |
| `google-maps` | geocoding, place search and details, distance matrix | `query` auth; restrict the key to these APIs in Google Cloud Console |
| `google-drive-read` | file list and metadata | `oauth2` with a refresh token; replace `client_id` |
| `aws-s3-read` | list and get objects in one bucket | `aws_sigv4`; replace the bucket and region, use a read-only IAM identity |
| `ssh-deploy` | status, logs, restart, pull as named commands | needs `--host` and `--user`; `ssh_exec` refuses everything |

## Patterns to AVOID

- **Wildcard SSH commands.** `^git.*$` lets the agent pick any git subcommand and options, such as `git pull --upload-pack=/tmp/x`. Anchor the entire pattern with explicit alternations, or better, use named commands. `mcp-warden doctor` warns about catch-alls.
- **Open-ended SFTP allow-lists.** `sftp_allowed_paths = ["/"]` is a footgun. Pick the narrowest prefix that covers your use case.
- **Destructive named queries with `auto` approval.** `DELETE FROM users WHERE id = $1` paired with `approval = "auto"` lets the agent drop arbitrary rows. Use `prompt` (or `deny`) for any query that mutates.
- **Sharing a preset secret across types.** A preset's `secret` is read once per call; don't reuse the same keychain entry as both an SSH key and a DB password — rotate independently.
