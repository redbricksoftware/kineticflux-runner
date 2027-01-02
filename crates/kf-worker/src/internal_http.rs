//! What the modes that answer svc (`probe`, `triggers`) share: the check of its signature, answers in JSON, and settings.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use bytes::Bytes;
use hmac::{Hmac, Mac};
use http_body_util::Full;
use hyper::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use hyper::{HeaderMap, Response, StatusCode};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::svc_client::{internal_hmac_canonical_v2, sha256_hex};

const INTERNAL_HMAC_MAX_AGE_SEC: i64 = 30;
const INTERNAL_HMAC_MAX_FUTURE_SEC: i64 = 5;
const MAX_NONCE_ENTRIES: usize = 50_000;

/// A setting that is a number above 0, read like `parseInt`. Anything else gives the default.
pub fn positive_env(name: &str, default: usize) -> usize {
    let text = std::env::var(name).unwrap_or_default();
    let text = text.trim_start();
    let digits = text.strip_prefix('+').unwrap_or(text);
    let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
    digits[..end].parse().ok().filter(|number| *number > 0).unwrap_or(default)
}

pub fn json_response(status: StatusCode, body: &Value) -> Response<Full<Bytes>> {
    let payload = body.to_string();
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header(CONTENT_LENGTH, payload.len())
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(payload)))
        .expect("a valid answer")
}

type HmacSha256 = Hmac<Sha256>;

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ab = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= (ab ^ bb) as usize;
    }
    diff == 0
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    // Hash both inputs first so comparison time does not reveal secret length.
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    constant_time_eq_bytes(&ha, &hb) && constant_time_eq_bytes(a.as_bytes(), b.as_bytes())
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub token: String,
    pub previous_token: Option<String>,
}

/// The secret of one mode, with the one before it while it is being changed. Each mode has its own: there is no way back to another
/// one, and without it the mode does not start.
pub fn load_auth_config(mode: &str, token_env: &str, previous_token_env: &str, env: impl Fn(&str) -> Option<String>) -> Result<AuthConfig, String> {
    let read = |name| env(name).map(|text| text.trim().to_string()).filter(|text| !text.is_empty());
    let token = read(token_env).ok_or_else(|| format!("Refusing to start {mode} mode: {token_env} must be set and non-empty."))?;
    Ok(AuthConfig { token, previous_token: read(previous_token_env) })
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthResult {
    Ok { used_previous: bool },
    Err {
        status: u16,
        code: &'static str,
        message: String,
    },
}

struct NonceTable {
    map: HashMap<String, i64>,
    order: VecDeque<(String, i64)>,
}

impl NonceTable {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn evict_expired(&mut self, now_sec: i64) {
        while let Some((_, exp)) = self.order.front() {
            if *exp <= now_sec {
                if let Some((key, exp_val)) = self.order.pop_front() {
                    if self.map.get(&key) == Some(&exp_val) {
                        self.map.remove(&key);
                    }
                }
            } else {
                break;
            }
        }
    }

    fn check_and_insert(&mut self, nonce: &str, now_sec: i64) -> bool {
        self.evict_expired(now_sec);
        if self.map.contains_key(nonce) {
            return false;
        }
        while self.map.len() >= MAX_NONCE_ENTRIES {
            if let Some((oldest, exp_val)) = self.order.pop_front() {
                if self.map.get(&oldest) == Some(&exp_val) {
                    self.map.remove(&oldest);
                }
            } else {
                break;
            }
        }
        let expires_at = now_sec + INTERNAL_HMAC_MAX_FUTURE_SEC + INTERNAL_HMAC_MAX_AGE_SEC + 1;
        self.map.insert(nonce.to_string(), expires_at);
        self.order.push_back((nonce.to_string(), expires_at));
        true
    }
}

/// Checks the token and the signature of a request, and that it comes only once.
pub struct AuthVerifier {
    config: AuthConfig,
    /// For the message of a wrong token.
    mode: &'static str,
    nonces: Mutex<NonceTable>,
}

impl AuthVerifier {
    pub fn new(config: AuthConfig, mode: &'static str) -> Self {
        Self {
            config,
            mode,
            nonces: Mutex::new(NonceTable::new()),
        }
    }

    pub fn verify(
        &self,
        headers: &HeaderMap,
        method: &str,
        pathname: &str,
        raw_body: &str,
        now_sec: i64,
    ) -> AuthResult {
        let auth_raw = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let Some(auth_raw) = auth_raw.and_then(|s| s.strip_prefix("Bearer ")) else {
            return unauthorized("Missing or malformed Authorization header");
        };
        let bearer = auth_raw.trim();

        let used_previous = if constant_time_str_eq(&self.config.token, bearer) {
            false
        } else if self
            .config
            .previous_token
            .as_deref()
            .is_some_and(|prev| constant_time_str_eq(prev, bearer))
        {
            true
        } else {
            return unauthorized(format!("Invalid {} token", self.mode));
        };

        let sig = header_str(headers, "x-internal-signature");
        let ts = header_str(headers, "x-internal-timestamp");
        let nonce = header_str(headers, "x-internal-nonce");
        let sig_version = header_str(headers, "x-internal-sig-version");

        let (Some(sig), Some(ts), Some(nonce), Some("2")) = (sig, ts, nonce, sig_version) else {
            return unauthorized("HMAC verification failed");
        };
        if sig.is_empty() || ts.is_empty() || nonce.is_empty() {
            return unauthorized("HMAC verification failed");
        }

        let Ok(ts_num) = ts.trim().parse::<f64>() else {
            return unauthorized("HMAC verification failed");
        };
        if !ts_num.is_finite()
            || (now_sec as f64) - ts_num > INTERNAL_HMAC_MAX_AGE_SEC as f64
            || ts_num - (now_sec as f64) > INTERNAL_HMAC_MAX_FUTURE_SEC as f64
        {
            return unauthorized("HMAC verification failed");
        }

        let body_hash = sha256_hex(raw_body);
        let canonical = internal_hmac_canonical_v2(method, pathname, ts, nonce, &body_hash);
        let mut mac =
            HmacSha256::new_from_slice(bearer.as_bytes()).expect("hmac accepts any key len");
        mac.update(canonical.as_bytes());
        let expected = hex::encode(mac.finalize().into_bytes());
        if !constant_time_eq_bytes(sig.as_bytes(), expected.as_bytes()) {
            return unauthorized("HMAC verification failed");
        }

        let mut table = self.nonces.lock().unwrap_or_else(|e| e.into_inner());
        if !table.check_and_insert(nonce, now_sec) {
            return AuthResult::Err {
                status: 409,
                code: "NONCE_REPLAYED",
                message: "Request nonce already used — re-sign with a fresh nonce and retry.".to_string(),
            };
        }

        AuthResult::Ok { used_previous }
    }
}

fn unauthorized(message: impl Into<String>) -> AuthResult {
    AuthResult::Err { status: 401, code: "UNAUTHORIZED", message: message.into() }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}
