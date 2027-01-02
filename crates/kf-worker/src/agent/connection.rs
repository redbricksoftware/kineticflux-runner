//! HTTP to the cloud: always encrypted, unless the cloud is on this machine. Connections are kept for the next request.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
/// Between two parts of a body.
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
const KEEP_IDLE: Duration = Duration::from_secs(30);
const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
/// Of an answer that is no success: only its beginning is of use.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

type Sender = SendRequest<Full<Bytes>>;
pub type Headers<'a> = &'a [(&'static str, String)];

pub struct Connection {
    host: String,
    port: u16,
    authority: String,
    tls: Option<TlsConnector>,
    idle: Mutex<Vec<(Instant, Sender)>>,
}

pub struct Answer {
    pub status: u16,
    pub retry_after: Option<String>,
    /// Or why it could not be read. The status counts all the same.
    pub body: Result<Vec<u8>, String>,
}

/// The session token and the secrets of a run must not travel in the clear. `field` is the name that the user knows.
pub fn secure_url(url: &str, field: &str) -> Result<Url, String> {
    let parsed = Url::parse(url).map_err(|_| format!("{field}: invalid URL"))?;
    let host = parsed.host_str().ok_or_else(|| format!("{field}: invalid URL"))?;
    let is_here = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    if parsed.scheme() == "https" || (parsed.scheme() == "http" && is_here) {
        return Ok(parsed);
    }
    Err(format!("{field}: must use https:// (got {}://{host}); plaintext http is only permitted for loopback hosts", parsed.scheme()))
}

impl Connection {
    pub fn new(url: &Url, extra_ca: Option<&[u8]>) -> Result<Self, String> {
        let host = url.host_str().ok_or("the address has no host")?;
        let port = url.port_or_known_default().ok_or("the address has no port")?;
        Ok(Self {
            authority: url.port().map_or_else(|| host.to_string(), |port| format!("{host}:{port}")),
            host: host.trim_matches(['[', ']']).to_string(),
            port,
            tls: (url.scheme() == "https").then(|| kf_engine::http_guard::build_tls_config(extra_ca)).transpose().map_err(|e| e.to_string())?.map(TlsConnector::from),
            idle: Mutex::default(),
        })
    }

    async fn connect(&self) -> Result<Sender, String> {
        let connecting = async {
            let tcp = TcpStream::connect((self.host.as_str(), self.port)).await.map_err(|e| e.to_string())?;
            let _ = tcp.set_nodelay(true);
            match &self.tls {
                None => start(tcp).await,
                Some(tls) => {
                    let name = ServerName::try_from(self.host.clone()).map_err(|e| e.to_string())?;
                    start(tls.connect(name, tcp).await.map_err(|e| e.to_string())?).await
                }
            }
        };
        let answer = timeout(CONNECT_TIMEOUT, connecting).await.unwrap_or_else(|_| Err("no answer".to_string()));
        answer.map_err(|why| format!("cannot connect to {}: {why}", self.authority))
    }

    fn kept(&self) -> Option<Sender> {
        let mut idle = self.idle.lock().expect("idle connections");
        idle.retain(|(since, sender)| since.elapsed() < KEEP_IDLE && sender.is_ready());
        idle.pop().map(|(_, sender)| sender)
    }

    fn request(&self, method: &Method, path: &str, headers: Headers<'_>, body: Bytes) -> Result<Request<Full<Bytes>>, String> {
        let request = Request::builder().method(method).uri(path).header("host", &self.authority);
        let request = headers.iter().fold(request, |request, (name, value)| request.header(*name, value));
        request.body(Full::new(body)).map_err(|e| e.to_string())
    }

    /// An answer that goes on, on a connection of its own.
    pub async fn open(&self, path: &str, headers: Headers<'_>) -> Result<Response<Incoming>, String> {
        let request = self.request(&Method::GET, path, headers, Bytes::new())?;
        self.connect().await?.send_request(request).await.map_err(|e| e.to_string())
    }

    pub async fn send(&self, method: Method, path: &str, headers: Headers<'_>, body: String) -> Result<Answer, String> {
        let mut request = self.request(&method, path, headers, body.into())?;
        let (sender, response) = loop {
            let kept = self.kept();
            let is_kept = kept.is_some();
            let mut sender = match kept {
                Some(sender) => sender,
                None => self.connect().await?,
            };
            match timeout(ANSWER_TIMEOUT, sender.try_send_request(request)).await {
                Err(_) => return Err(format!("{} did not answer within {} s", self.authority, ANSWER_TIMEOUT.as_secs())),
                Ok(Ok(response)) => break (sender, response),
                Ok(Err(mut failed)) => match failed.take_message() {
                    // The cloud had closed the kept connection, and nothing has left.
                    Some(unsent) if is_kept => request = unsent,
                    _ => return Err(failed.into_error().to_string()),
                },
            }
        };
        let status = response.status().as_u16();
        let retry_after = response.headers().get("retry-after").and_then(|value| value.to_str().ok()).map(str::to_owned);
        let limit = if response.status().is_success() { MAX_BODY_BYTES } else { MAX_ERROR_BODY_BYTES };
        let body = read(response.into_body(), limit).await;
        if body.is_ok() {
            self.keep(sender);
        }
        Ok(Answer { status, retry_after, body })
    }

    fn keep(&self, sender: Sender) {
        self.idle.lock().expect("idle connections").push((Instant::now(), sender));
    }
}

async fn start(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Result<Sender, String> {
    let (sender, connection) = http1::handshake(TokioIo::new(stream)).await.map_err(|e| e.to_string())?;
    tokio::spawn(connection);
    Ok(sender)
}

async fn read(mut body: Incoming, limit: usize) -> Result<Vec<u8>, String> {
    let mut read = Vec::new();
    while let Some(frame) = timeout(BODY_TIMEOUT, body.frame()).await.map_err(|_| "the answer stopped in the middle")? {
        let frame = frame.map_err(|e| e.to_string())?;
        let Some(part) = frame.data_ref() else { continue };
        if read.len() + part.len() > limit {
            return Err(format!("response body exceeds {limit} byte limit"));
        }
        read.extend_from_slice(part);
    }
    Ok(read)
}
