use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::repeat_safety::{may_apply_in_part, changes_one_row, ErrorEvidence};

/// Total bytes accepted from a database server on a single connection (`databaseReplyLimit.ts`).
pub const DB_MAX_REPLY_BYTES: usize = 128 * 1024 * 1024;
/// Rows times columns of one statement (10,000 rows x 500 columns).
pub const DB_MAX_CELLS: usize = 5_000_000;
/// All columns of all results of one statement.
pub const DB_MAX_COLUMNS: usize = 100_000;
/// Results of one statement text.
pub const DB_MAX_RESULTS: usize = 100_000;
/// Bytes from the server on one connection before login completes.
pub const DB_MAX_LOGIN_BYTES: usize = 256 * 1024;
/// Rows of a statement whose rows are not returned (`execute` mode).
pub const DB_MAX_UNRETURNED_ROWS: usize = 1_000_000;
/// Added to a server/driver time limit so its own error surfaces first.
pub const DB_DEADLINE_GRACE_MS: u64 = 6_000;
/// Maximum characters retained from a server error message (`databaseReplyLimit.ts`).
pub const DB_MAX_ERROR_CHARS: usize = 10_000;
/// Default row cap for `query` operations (overridable via `DB_QUERY_ROW_CAP`).
pub const DB_DEFAULT_ROW_CAP: usize = 10_000;
/// Maximum JSON value length (16 MiB) and nesting depth (1,000) in MySQL JSON columns.
pub const DB_MAX_JSON_BYTES: usize = 16 * 1024 * 1024;
pub const DB_MAX_JSON_DEPTH: usize = 1_000;

pub const MAY_BE_APPLIED: &str = "The statement may have been applied.";
pub const CHANGE_MAY_BE_APPLIED: &str =
    "If the statement changes data, the change may have been applied.";

/// Structured error returned by Postgres, MySQL, and MSSQL clients with repeat-safety
/// evidence set directly at the failure site.
#[derive(Debug, Clone)]
pub struct DbQueryError {
    pub message: String,
    pub cancelled: bool,
    pub evidence: ErrorEvidence,
}

impl DbQueryError {
    pub fn pre_connect(message: impl Into<String>) -> Self {
        Self {
            message: shorten_error(&message.into()),
            cancelled: false,
            evidence: ErrorEvidence {
                proven_not_applied: true,
                is_not_sent_connect: true,
                ..Default::default()
            },
        }
    }

    pub fn query_error(message: impl Into<String>) -> Self {
        Self {
            message: shorten_error(&message.into()),
            cancelled: false,
            evidence: ErrorEvidence::default(),
        }
    }

    pub fn refused(message: impl Into<String>) -> Self {
        Self {
            message: shorten_error(&message.into()),
            cancelled: false,
            evidence: ErrorEvidence {
                statement_refused: true,
                ..Default::default()
            },
        }
    }

    pub fn post_send_lost(message: impl Into<String>) -> Self {
        Self {
            message: shorten_error(&message.into()),
            cancelled: false,
            evidence: ErrorEvidence {
                is_transient_transport: true,
                is_lost_answer: true,
                ..Default::default()
            },
        }
    }

    pub fn cancelled() -> Self {
        Self {
            message: "Query aborted".to_string(),
            cancelled: true,
            evidence: ErrorEvidence::default(),
        }
    }

    pub fn with_scrubbed_password(mut self, password: &str) -> Self {
        self.message = scrub_password(&self.message, password);
        self
    }
}

impl std::fmt::Display for DbQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DbQueryError {}

pub fn resolve_row_cap() -> usize {
    std::env::var("DB_QUERY_ROW_CAP")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DB_DEFAULT_ROW_CAP)
}

pub fn shorten_error(msg: &str) -> String {
    if msg.chars().count() <= DB_MAX_ERROR_CHARS {
        return msg.to_string();
    }
    let clipped: String = msg.chars().take(DB_MAX_ERROR_CHARS).collect();
    format!("{clipped}...")
}

pub fn scrub_password(msg: &str, password: &str) -> String {
    if password.is_empty() {
        msg.to_string()
    } else {
        msg.replace(password, "***")
    }
}

pub fn append_note(msg: &str, note: &str) -> String {
    let trimmed = msg.trim_end_matches(|c: char| c.is_ascii_whitespace() || c == '.');
    if note.is_empty() {
        trimmed.to_string()
    } else {
        format!("{trimmed}. {note}")
    }
}

/// Shared state tracking login-phase vs total reply bytes read on a guarded database socket.
#[derive(Clone)]
pub struct StreamLimitState {
    server: &'static str,
    login_complete: Arc<std::sync::atomic::AtomicBool>,
    login_bytes: Arc<std::sync::atomic::AtomicUsize>,
    total_bytes: Arc<std::sync::atomic::AtomicUsize>,
    max_login_bytes: usize,
    max_reply_bytes: usize,
    pub failure: Arc<Mutex<Option<String>>>,
}

impl StreamLimitState {
    pub fn new(server: &'static str) -> Self {
        Self {
            server,
            login_complete: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            login_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            total_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            max_login_bytes: DB_MAX_LOGIN_BYTES,
            max_reply_bytes: DB_MAX_REPLY_BYTES,
            failure: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_caps(mut self, max_login_bytes: usize, max_reply_bytes: usize) -> Self {
        self.max_login_bytes = max_login_bytes;
        self.max_reply_bytes = max_reply_bytes;
        self
    }

    pub fn mark_login_done(&self) {
        self.login_complete
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn set_failure(&self, msg: String) {
        let mut guard = self.failure.lock().unwrap();
        if guard.is_none() {
            *guard = Some(msg);
        }
    }

    pub fn take_failure(&self) -> Option<String> {
        self.failure.lock().unwrap().clone()
    }

    fn record_read(&self, n: usize) -> Result<(), io::Error> {
        if n == 0 {
            return Ok(());
        }
        if !self.login_complete.load(std::sync::atomic::Ordering::Acquire) {
            let prev = self
                .login_bytes
                .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            if prev.saturating_add(n) > self.max_login_bytes {
                let msg = format!(
                    "{} returned more than {} KiB before the login was complete.",
                    self.server,
                    self.max_login_bytes / 1024
                );
                self.set_failure(msg.clone());
                return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
            }
        }
        let prev = self
            .total_bytes
            .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        if prev.saturating_add(n) > self.max_reply_bytes {
            let msg = format!(
                "{} returned more than {} MiB.",
                self.server,
                self.max_reply_bytes / (1024 * 1024)
            );
            self.set_failure(msg.clone());
            return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
        }
        Ok(())
    }
}

/// Async stream wrapper enforcing login-phase (256 KiB) and total reply (128 MiB) byte limits
/// on raw wire bytes before the database driver buffers them.
pub struct LimitedStream<S> {
    inner: S,
    state: StreamLimitState,
}

impl<S> LimitedStream<S> {
    pub fn new(inner: S, state: StreamLimitState) -> Self {
        Self { inner, state }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for LimitedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(msg) = self.state.take_failure() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, msg)));
        }
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let n = buf.filled().len().saturating_sub(before);
            if let Err(e) = self.state.record_read(n) {
                return Poll::Ready(Err(e));
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LimitedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Matching `REFUSED_SQL_STATE` in `databaseReplyLimit.ts` for Postgres.
pub fn pg_sqlstate_proves_refusal(sql_state: &str, severity: &str, where_field: Option<&str>, sql: &str) -> bool {
    if severity.is_empty() {
        return false;
    }
    if !sql.is_empty() && may_apply_in_part(sql) {
        return false;
    }
    let matched = sql_state.starts_with("22")
        || sql_state.starts_with("23")
        || sql_state.starts_with("28")
        || sql_state.starts_with("3D")
        || sql_state.starts_with("42")
        || sql_state.starts_with("40001")
        || sql_state.starts_with("40P01")
        || sql_state.starts_with("55P03")
        || sql_state.starts_with("57014")
        || sql_state.starts_with("25006");
    if !matched {
        return false;
    }
    if let Some(w) = where_field {
        let is_value_where = w.starts_with("unnamed portal parameter")
            || (w.starts_with("portal \"") && w.contains("\" parameter"))
            || w.starts_with("JSON data");
        if !is_value_where {
            return false;
        }
    }
    true
}

/// Matching `REFUSED_SQL_STATE` in `databaseReplyLimit.ts` for MySQL.
pub fn mysql_sqlstate_proves_refusal(sql_state: &str, sql: &str) -> bool {
    if !sql.is_empty() && may_apply_in_part(sql) {
        return false;
    }
    let matched = sql_state.starts_with("22")
        || sql_state.starts_with("23")
        || sql_state.starts_with("28")
        || sql_state.starts_with("3D")
        || sql_state.starts_with("42")
        || sql_state.starts_with("40001")
        || sql_state.starts_with("40P01")
        || sql_state.starts_with("55P03")
        || sql_state.starts_with("57014")
        || sql_state.starts_with("25006");
    if !matched {
        return false;
    }
    // MyISAM keeps rows written before the failing row on 22*/23*.
    if (sql_state.starts_with("22") || sql_state.starts_with("23"))
        && !sql.is_empty()
        && !changes_one_row(sql)
    {
        return false;
    }
    true
}

/// Matching `REFUSED_MSSQL` in `databaseReplyLimit.ts` for SQL Server.
pub fn mssql_number_proves_refusal(number: u32, proc_name: &str, sql: &str) -> bool {
    if !proc_name.is_empty() {
        return false;
    }
    if !sql.is_empty() && may_apply_in_part(sql) {
        return false;
    }
    matches!(
        number,
        102 | 105
            | 137
            | 156
            | 170
            | 201
            | 207
            | 208
            | 209
            | 213
            | 229
            | 230
            | 262
            | 911
            | 916
            | 1038
            | 2714
            | 3701
            | 4060
            | 4902
            | 8120
            | 18456
            | 220
            | 232
            | 241
            | 242
            | 245
            | 248
            | 295
            | 2628
            | 8114
            | 8115
            | 8134
            | 8152
            | 339
            | 515
            | 544
            | 547
            | 2601
            | 2627
            | 1205
    )
}

/// Encode raw bytes matching Node's `Buffer.prototype.toJSON()`: `{"type":"Buffer","data":[...]}`.
pub fn encode_node_buffer(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 4 + 32);
    s.push_str(r#"{"type":"Buffer","data":["#);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&b.to_string());
    }
    s.push_str("]}");
    s
}

/// Check MySQL JSON string limits (16 MiB and 1,000 nesting depth).
pub fn check_json_limits(raw: &str) -> Result<(), String> {
    if raw.len() > DB_MAX_JSON_BYTES {
        return Err(format!(
            "JSON value exceeds {} byte limit",
            DB_MAX_JSON_BYTES
        ));
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for b in raw.bytes() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > DB_MAX_JSON_DEPTH {
                    return Err(format!(
                        "JSON value exceeds maximum nesting depth of {DB_MAX_JSON_DEPTH}"
                    ));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}
