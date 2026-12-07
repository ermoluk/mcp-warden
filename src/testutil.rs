//! Shared test doubles: a keychain and an approval transport that count how
//! often they are used, a keychain in a file that processes share, a TCP
//! listener that counts connections, the hostile-input corpus reader, fake
//! upstreams, and checks that a text holds no form of a secret. Test-only.

use async_trait::async_trait;
use base64::Engine;
use mcp_warden_core::approval::{ApprovalDecision, ApprovalRequest, ApprovalTransport};
use mcp_warden_core::error::{Result, WardenError};
use mcp_warden_core::keychain::KeychainStore;
use mcp_warden_core::keychain::memory::InMemoryKeychain;
use mcp_warden_core::secret::Secret;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// An in-memory keychain that counts reads.
#[derive(Default)]
pub struct CountingKeychain {
    inner: InMemoryKeychain,
    gets: AtomicUsize,
}

impl CountingKeychain {
    pub fn with(entries: &[(&str, &str)]) -> Arc<Self> {
        let kc = Self::default();
        for (name, value) in entries {
            kc.inner.set(name, Secret::new(value.to_string())).unwrap();
        }
        Arc::new(kc)
    }

    pub fn gets(&self) -> usize {
        self.gets.load(Ordering::SeqCst)
    }
}

impl KeychainStore for CountingKeychain {
    fn set(&self, name: &str, value: Secret) -> Result<()> {
        self.inner.set(name, value)
    }
    fn get(&self, name: &str) -> Result<Option<Secret>> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        self.inner.get(name)
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.inner.delete(name)
    }
    fn list_names(&self) -> Result<Vec<String>> {
        self.inner.list_names()
    }
}

/// A keychain kept in a JSON file, so that processes — a test and the
/// children it starts — share one. A write replaces the file atomically;
/// writes from two processes at once may lose one, as a test of a lock
/// wants.
pub struct FileKeychain(pub std::path::PathBuf);

impl FileKeychain {
    fn load(&self) -> Result<std::collections::BTreeMap<String, String>> {
        match std::fs::read(&self.0) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| WardenError::Keychain(e.to_string()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
            Err(e) => Err(WardenError::Io(e)),
        }
    }

    fn save(&self, entries: &std::collections::BTreeMap<String, String>) -> Result<()> {
        let json = serde_json::to_vec(entries).map_err(|e| WardenError::Keychain(e.to_string()))?;
        let tmp = self.0.with_extension(format!("tmp-{}", std::process::id()));
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, &self.0)?;
        Ok(())
    }
}

impl KeychainStore for FileKeychain {
    fn set(&self, name: &str, value: Secret) -> Result<()> {
        let mut entries = self.load()?;
        entries.insert(name.to_string(), value.expose().to_string());
        self.save(&entries)
    }
    fn get(&self, name: &str) -> Result<Option<Secret>> {
        Ok(self.load()?.remove(name).map(Secret::new))
    }
    fn delete(&self, name: &str) -> Result<()> {
        let mut entries = self.load()?;
        entries.remove(name);
        self.save(&entries)
    }
    fn list_names(&self) -> Result<Vec<String>> {
        Ok(self.load()?.into_keys().collect())
    }
}

/// An approval transport that answers every prompt with one decision and
/// keeps what it was shown. It reports the default summary budget unless
/// built `with_budget`.
pub struct CountingApproval {
    decision: ApprovalDecision,
    max_summary_chars: usize,
    pub shown: Mutex<Vec<ApprovalRequest>>,
}

impl CountingApproval {
    pub fn new(decision: ApprovalDecision) -> Arc<Self> {
        Self::with_budget(
            decision,
            mcp_warden_core::approval::DEFAULT_MAX_SUMMARY_CHARS,
        )
    }

    /// One that shows at most `max_summary_chars` characters of a summary.
    pub fn with_budget(decision: ApprovalDecision, max_summary_chars: usize) -> Arc<Self> {
        Arc::new(Self {
            decision,
            max_summary_chars,
            shown: Mutex::new(Vec::new()),
        })
    }

    pub fn calls(&self) -> usize {
        self.shown.lock().unwrap().len()
    }
}

#[async_trait]
impl ApprovalTransport for CountingApproval {
    async fn request(&self, req: ApprovalRequest) -> Result<ApprovalDecision> {
        self.shown.lock().unwrap().push(req);
        Ok(self.decision)
    }

    fn max_summary_chars(&self) -> usize {
        self.max_summary_chars
    }
}

/// A TCP listener on 127.0.0.1 that accepts and counts connections, so a
/// test can prove that nothing was sent to an "upstream".
pub struct CountingListener {
    pub port: u16,
    accepted: Arc<AtomicUsize>,
}

impl CountingListener {
    pub fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                count.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        Self { port, accepted }
    }

    pub fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

/// A TCP listener on 127.0.0.1 that accepts connections and never answers
/// or closes them: an upstream that hangs.
pub struct SilentListener {
    pub port: u16,
}

impl SilentListener {
    pub fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                held.push(stream);
            }
        });
        Self { port }
    }
}

/// A minimal Redis server on 127.0.0.1: it reads RESP commands and answers
/// each with what `reply` returns for its arguments.
pub struct FakeRedis {
    pub port: u16,
}

impl FakeRedis {
    pub async fn start(reply: impl Fn(&[String]) -> Vec<u8> + Send + Sync + 'static) -> Self {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let reply = Arc::new(reply);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let reply = reply.clone();
                tokio::spawn(async move {
                    let mut stream = tokio::io::BufReader::new(stream);
                    while let Some(args) = read_resp_command(&mut stream).await {
                        if stream.get_mut().write_all(&reply(&args)).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self { port }
    }
}

async fn read_resp_command(
    r: &mut tokio::io::BufReader<tokio::net::TcpStream>,
) -> Option<Vec<String>> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};
    let mut line = String::new();
    if r.read_line(&mut line).await.ok()? == 0 {
        return None;
    }
    let n: usize = line.trim().strip_prefix('*')?.parse().ok()?;
    let mut args = Vec::with_capacity(n);
    for _ in 0..n {
        line.clear();
        r.read_line(&mut line).await.ok()?;
        let len: usize = line.trim().strip_prefix('$')?.parse().ok()?;
        let mut buf = vec![0; len + 2];
        r.read_exact(&mut buf).await.ok()?;
        args.push(String::from_utf8_lossy(&buf[..len]).into_owned());
    }
    Some(args)
}

/// A minimal PostgreSQL server on 127.0.0.1 that asks for the password in
/// clear text and then rejects it with an error that quotes it back — an
/// upstream that reflects the credential in its error message.
pub struct FakePostgres {
    pub port: u16,
}

impl FakePostgres {
    pub async fn start() -> Self {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    // Startup message: length, then the rest.
                    let len = s.read_u32().await.ok()? as usize;
                    let mut rest = vec![0; len.checked_sub(4)?];
                    s.read_exact(&mut rest).await.ok()?;
                    // AuthenticationCleartextPassword.
                    s.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 3]).await.ok()?;
                    // PasswordMessage: 'p', length, password NUL.
                    if s.read_u8().await.ok()? != b'p' {
                        return None;
                    }
                    let len = s.read_u32().await.ok()? as usize;
                    let mut pw = vec![0; len.checked_sub(4)?];
                    s.read_exact(&mut pw).await.ok()?;
                    let pw =
                        String::from_utf8_lossy(&pw[..pw.len().saturating_sub(1)]).into_owned();
                    let mut fields = Vec::new();
                    for (code, value) in [
                        (b'S', "FATAL".to_string()),
                        (b'V', "FATAL".to_string()),
                        (b'C', "28P01".to_string()),
                        (b'M', format!("password authentication failed: \"{pw}\"")),
                    ] {
                        fields.push(code);
                        fields.extend_from_slice(value.as_bytes());
                        fields.push(0);
                    }
                    fields.push(0);
                    let mut msg = vec![b'E'];
                    msg.extend_from_slice(&(fields.len() as u32 + 4).to_be_bytes());
                    msg.extend_from_slice(&fields);
                    s.write_all(&msg).await.ok()?;
                    Some(())
                });
            }
        });
        Self { port }
    }
}

/// `tests/corpus/*.txt` entries as `(line, input, note)`. The format is
/// described at the top of each file.
pub fn corpus(text: &str) -> Vec<(usize, String, String)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(i, line)| {
            let (raw, note) = line
                .split_once("  # ")
                .unwrap_or_else(|| panic!("line {}: no `  # <note>`: {line:?}", i + 1));
            assert!(
                note.contains("(since v"),
                "line {}: the note must say `(since vX.Y.Z)`: {line:?}",
                i + 1
            );
            (i + 1, unescape(raw, i + 1), note.to_string())
        })
        .collect()
}

pub fn unescape(raw: &str, line: usize) -> String {
    let mut out = String::new();
    let mut chars = raw.chars();
    let bad = |what: &str| -> ! { panic!("line {line}: {what} in {raw:?}") };
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                let byte = u8::from_str_radix(&hex, 16).unwrap_or_else(|_| bad("bad \\xNN"));
                out.push(char::from(byte));
            }
            Some('u') => {
                if chars.next() != Some('{') {
                    bad("\\u without {");
                }
                let hex: String = chars.by_ref().take_while(|c| *c != '}').collect();
                let code = u32::from_str_radix(&hex, 16).unwrap_or_else(|_| bad("bad \\u{}"));
                out.push(char::from_u32(code).unwrap_or_else(|| bad("bad \\u{}")));
            }
            Some('{') => {
                let spec: String = chars.by_ref().take_while(|c| *c != '}').collect();
                let (c, n) = spec.split_once('*').unwrap_or_else(|| bad("bad \\{c*N}"));
                let n: usize = n.parse().unwrap_or_else(|_| bad("bad \\{c*N}"));
                out.push_str(&c.repeat(n));
            }
            _ => bad("unknown escape"),
        }
    }
    out
}
/// The forms a leaked secret could take in text: raw, upper and lower case,
/// base64 (standard and URL-safe, padded or not), hex and percent-encoded.
pub fn secret_forms(secret: &str) -> Vec<String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let bytes = secret.as_bytes();
    let mut forms = vec![
        secret.to_string(),
        secret.to_ascii_lowercase(),
        secret.to_ascii_uppercase(),
        STANDARD.encode(bytes),
        STANDARD_NO_PAD.encode(bytes),
        URL_SAFE.encode(bytes),
        URL_SAFE_NO_PAD.encode(bytes),
        bytes.iter().map(|b| format!("{b:02x}")).collect(),
        bytes.iter().map(|b| format!("{b:02X}")).collect(),
        percent_encoding::utf8_percent_encode(secret, percent_encoding::NON_ALPHANUMERIC)
            .to_string(),
    ];
    forms.sort();
    forms.dedup();
    forms
}

/// Panic if `text` holds any form of `secret`; `what` names where it came from.
pub fn assert_no_secret(what: &str, text: &str, secret: &str) {
    for form in secret_forms(secret) {
        assert!(
            !text.contains(&form),
            "{what} holds a form of the secret ({form:?}):\n{text}"
        );
    }
}

/// Every text column of every row of the audit database, one row per line.
pub fn audit_text(db: &std::path::Path) -> String {
    let conn = rusqlite::Connection::open(db).unwrap();
    let mut stmt = conn.prepare("SELECT * FROM events").unwrap();
    let columns = stmt.column_count();
    let rows = stmt
        .query_map([], |row| {
            Ok((0..columns)
                .map(|i| match row.get_ref(i).unwrap() {
                    rusqlite::types::ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                    other => format!("{other:?}"),
                })
                .collect::<Vec<_>>()
                .join(" | "))
        })
        .unwrap();
    rows.map(|r| r.unwrap()).collect::<Vec<_>>().join("\n")
}

/// Collect what `tracing` writes while the returned guard lives, to check
/// what would reach stderr: through the server's own filter
/// (`logging::filter`), with the most `RUST_LOG` can ask for (`trace`).
pub fn capture_logs() -> (CapturedLogs, tracing::subscriber::DefaultGuard) {
    capture_logs_with("trace")
}

/// [`capture_logs`] with `rust_log` as the value of `RUST_LOG`.
pub fn capture_logs_with(rust_log: &str) -> (CapturedLogs, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::{Layer, SubscriberExt};
    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_filter(crate::logging::filter(rust_log)),
    );
    (logs, tracing::subscriber::set_default(subscriber))
}

#[derive(Clone, Default)]
pub struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl CapturedLogs {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
