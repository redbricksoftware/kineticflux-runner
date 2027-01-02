//! `core.smtp-send-email`. The conversation with the server follows nodemailer: what is sent when, and the text of each error.
//! `lettre` builds the message, `smtp_address` the addresses.

use std::net::SocketAddr;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use lettre::address::Envelope;
use lettre::message::header::{ContentType, HeaderName, HeaderValue};
use lettre::message::{Attachment, MultiPart, SinglePart};
use lettre::{Address as LettreAddress, Message as LettreMessage};
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use super::r2a_steps::{opt_str, req_str};
use super::r2b_steps::{
    check_no_crlf, collect_attachments, is_cancelled, map_schema_err, resolve_messaging_creds, scrub, R2bStepContext, R2bStepError,
};
use crate::http_guard::{build_tls_config, resolve_and_validate_host, HttpEffect};

/// For the connection, for TLS, and for the greeting.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Silence, not the whole mail.
const SOCKET_TIMEOUT: Duration = Duration::from_secs(60);
/// What one server may answer on one connection, in all.
const MAX_REPLY_BYTES: usize = 1024 * 1024;
const ABORTED: &str = "SMTP send aborted";

/// Port 25, 587, 2525 and 2587 begin in plain text and change to TLS with STARTTLS.
fn uses_implicit_tls(use_tls: bool, port: u16) -> bool {
    use_tls && !matches!(port, 25 | 587 | 2525 | 2587)
}

/// The type for a file name, from the table of nodemailer.
fn mime_type_of(filename: &str) -> &'static str {
    const TYPES: &str = include_str!("../../assets/mime_types.tsv");
    let name = filename.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let extension = match name.rfind('.') {
        Some(at) if at > 0 && at + 1 < name.len() => &name[at + 1..],
        Some(at) if at > 0 => &name[..at],
        _ => name,
    };
    let extension = extension.split('?').next().unwrap_or("").trim().to_lowercase();
    let known = TYPES.lines().filter_map(|line| line.split_once('\t')).find(|(known, _)| *known == extension);
    known.map_or("application/octet-stream", |(_, mime_type)| mime_type)
}

/// The name for EHLO: the name of this computer if it is a full one. Many servers refuse others, but take an address.
fn own_name() -> String {
    let name = hostname::get().ok().and_then(|name| name.into_string().ok()).filter(|name| name.contains('.'));
    match name {
        Some(name) if name.parse::<std::net::Ipv4Addr>().is_ok() => format!("[{name}]"),
        Some(name) => name.replace(['\r', '\n'], ""),
        None => "[127.0.0.1]".to_string(),
    }
}

struct Mail {
    message_id: String,
    /// Ready to follow `DATA`, with the line that ends it.
    raw: Vec<u8>,
    from: String,
    to: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn build_message(
    from: &str,
    to: &str,
    cc: Option<&str>,
    bcc: Option<&str>,
    reply_to: Option<&str>,
    subject: &str,
    body_text: &str,
    html_body: Option<&str>,
    attachments: &[(String, Vec<u8>, Option<String>)],
) -> Result<Mail, R2bStepError> {
    let prepared = crate::smtp_address::build_smtp_envelope_and_headers(from, to, cc, bcc, reply_to)
        .map_err(R2bStepError::plain)?;

    let domain = prepared.mail_from.rsplit('@').next().filter(|domain| !domain.is_empty()).unwrap_or("localhost");
    let message_id = format!("<{}@{domain}>", Uuid::new_v4());
    let mut builder = LettreMessage::builder()
        .message_id(Some(message_id.clone()))
        .raw_header(HeaderValue::new(
            HeaderName::new_from_ascii_str("From"),
            prepared.from_header,
        ))
        .subject(subject)
        .raw_header(HeaderValue::new(
            HeaderName::new_from_ascii_str("To"),
            prepared.to_header,
        ));

    if let Some(cc_hdr) = prepared.cc_header {
        if !cc_hdr.is_empty() {
            builder = builder.raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("Cc"),
                cc_hdr,
            ));
        }
    }
    if let Some(rt_hdr) = prepared.reply_to_header {
        if !rt_hdr.is_empty() {
            builder = builder.raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("Reply-To"),
                rt_hdr,
            ));
        }
    }

    // Build an explicit lettre Envelope so group headers like `To: Team:b@y.org, c@y.org;`
    // don't trip lettre's internal To-header envelope scraper (SMTP itself already uses our
    // exact `prepared.mail_from` and `prepared.rcpt_to`).
    let env_from = prepared.mail_from.parse::<LettreAddress>().ok();
    let env_rcpts: Vec<LettreAddress> = prepared
        .rcpt_to
        .iter()
        .filter_map(|a| a.parse::<LettreAddress>().ok())
        .collect();
    if let (Some(ef), false) = (env_from, env_rcpts.is_empty()) {
        if let Ok(env) = Envelope::new(Some(ef), env_rcpts) {
            builder = builder.envelope(env);
        }
    }

    let email = if attachments.is_empty() {
        match html_body {
            Some(html) => builder.multipart(MultiPart::alternative_plain_html(
                body_text.to_string(),
                html.to_string(),
            )),
            None => builder.singlepart(SinglePart::plain(body_text.to_string())),
        }
    } else {
        let mut mix = match html_body {
            Some(html) => MultiPart::mixed().multipart(MultiPart::alternative_plain_html(
                body_text.to_string(),
                html.to_string(),
            )),
            None => MultiPart::mixed().singlepart(SinglePart::plain(body_text.to_string())),
        };
        for (fname, bytes, ctype) in attachments {
            let safe_name = fname.replace(['\r', '\n', '\0'], "");
            let ct_raw = ctype.as_deref().filter(|given| !given.is_empty()).unwrap_or_else(|| mime_type_of(fname));
            if ct_raw.contains('\r') || ct_raw.contains('\n') || ct_raw.contains('\0') {
                return Err(R2bStepError::plain("Attachment Content-Type contains CR/LF"));
            }
            let ct = ContentType::parse(ct_raw)
                .map_err(|e| R2bStepError::plain(format!("Invalid attachment Content-Type: {e}")))?;
            mix = mix.singlepart(Attachment::new(safe_name).body(bytes.clone(), ct));
        }
        builder.multipart(mix)
    }
    .map_err(|e| R2bStepError::plain(format!("Failed to build email message: {e}")))?;

    Ok(Mail { message_id, raw: dot_stuff(&email.formatted()), from: prepared.mail_from, to: prepared.rcpt_to })
}

/// Lines end with CR LF, a dot at the start of a line is doubled, and a line with one dot ends the message.
fn dot_stuff(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + message.len() / 32 + 8);
    for line in message.strip_suffix(b"\n").unwrap_or(message).split(|byte| *byte == b'\n') {
        if line.starts_with(b".") {
            out.push(b'.');
        }
        out.extend_from_slice(line.strip_suffix(b"\r").unwrap_or(line));
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Waits for `work`, at most `limit`, and not after the run was stopped.
async fn within<T, E: std::fmt::Display>(
    cancel_rx: &Option<watch::Receiver<bool>>,
    limit: Duration,
    too_late: &str,
    work: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, R2bStepError> {
    let stopped = async {
        let Some(mut stop) = cancel_rx.clone() else { return std::future::pending().await };
        if stop.wait_for(|stop| *stop).await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        biased;
        () = stopped => Err(R2bStepError::cancelled(ABORTED)),
        done = tokio::time::timeout(limit, work) => match done {
            Ok(done) => done.map_err(|e| R2bStepError::pre_send(e.to_string())),
            Err(_) => Err(R2bStepError::pre_send(too_late)),
        },
    }
}

/// A connection to a server. All its errors say that no mail was sent; only the end of `DATA` can't say that.
struct Connection<'a> {
    stream: Box<dyn Stream>,
    cancel_rx: &'a Option<watch::Receiver<bool>>,
    buffer: Vec<u8>,
    received: usize,
}

impl Connection<'_> {
    /// One answer, which may have several lines.
    async fn reply(&mut self, limit: Duration, too_late: &str) -> Result<String, R2bStepError> {
        let mut reply = String::new();
        loop {
            let line = self.line(limit, too_late).await?;
            reply.push_str(&line);
            if line.as_bytes().get(3) != Some(&b'-') {
                return Ok(reply);
            }
            reply.push('\n');
        }
    }

    async fn line(&mut self, limit: Duration, too_late: &str) -> Result<String, R2bStepError> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(end) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=end).collect();
                let line = String::from_utf8_lossy(&line);
                return Ok(line.trim_end_matches(['\r', '\n']).to_string());
            }
            let count = within(self.cancel_rx, limit, too_late, self.stream.read(&mut chunk)).await?;
            if count == 0 {
                return Err(R2bStepError::pre_send("Connection closed unexpectedly"));
            }
            self.received += count;
            if self.received > MAX_REPLY_BYTES {
                return Err(R2bStepError::pre_send("SMTP response too large (exceeded 1 MB cap)"));
            }
            self.buffer.extend_from_slice(&chunk[..count]);
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), R2bStepError> {
        // In parts, so that the limit is one for silence.
        for part in bytes.chunks(16 * 1024) {
            within(self.cancel_rx, SOCKET_TIMEOUT, "Timeout", self.stream.write_all(part)).await?;
        }
        within(self.cancel_rx, SOCKET_TIMEOUT, "Timeout", self.stream.flush()).await
    }

    async fn command(&mut self, command: &str) -> Result<String, R2bStepError> {
        self.write(format!("{command}\r\n").as_bytes()).await?;
        self.reply(SOCKET_TIMEOUT, "Timeout").await
    }

    async fn sign_in(&mut self, method: &str, username: &str, password: &str) -> Result<(), R2bStepError> {
        let encoded = |text: &str| B64_STD.encode(text);
        let waits = |reply: &str| reply.starts_with("334 ") || reply.starts_with("334-");
        let mut reply = match method {
            "LOGIN" => {
                let reply = self.command("AUTH LOGIN").await?;
                if !waits(&reply) {
                    return Err(refused("Invalid login sequence while waiting for \"334 VXNlcm5hbWU6\"", &reply));
                }
                let reply = self.command(&encoded(username)).await?;
                if !waits(&reply) {
                    return Err(refused("Invalid login sequence while waiting for \"334 UGFzc3dvcmQ6\"", &reply));
                }
                self.command(&encoded(password)).await?
            }
            "CRAM-MD5" => {
                let reply = self.command("AUTH CRAM-MD5").await?;
                let challenge = reply.strip_prefix("334").filter(|rest| rest.starts_with([' ', '\t'])).map(str::trim).unwrap_or("");
                let Some(challenge) = B64_STD.decode(challenge).ok().filter(|challenge| !challenge.is_empty()) else {
                    return Err(refused("Invalid login sequence while waiting for server challenge string", &reply));
                };
                let proof = hmac_md5_hex(password.as_bytes(), &challenge);
                let reply = self.command(&encoded(&format!("{username} {proof}"))).await?;
                return if reply.starts_with("235 ") {
                    Ok(())
                } else {
                    Err(refused("Invalid login sequence while waiting for \"235\"", &reply))
                };
            }
            _ => self.command(&format!("AUTH PLAIN {}", encoded(&format!("\0{username}\0{password}")))).await?,
        };
        // Some servers explain a refusal in a challenge of its own, which wants an empty line.
        for _ in 0..8 {
            if !reply.starts_with("334") {
                break;
            }
            reply = self.command("").await?;
        }
        if reply.starts_with('2') { Ok(()) } else { Err(refused("Invalid login", &reply)) }
    }
}

fn refused(what: &str, reply: &str) -> R2bStepError {
    R2bStepError::pre_send(format!("{what}: {reply}"))
}

/// HMAC-MD5 (RFC 2104), which only the sign-in CRAM-MD5 still asks for.
fn hmac_md5_hex(key: &[u8], text: &[u8]) -> String {
    use md5::{Digest as _, Md5};
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..16].copy_from_slice(&Md5::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner = Md5::new().chain_update(block.map(|byte| byte ^ 0x36)).chain_update(text).finalize();
    hex::encode(Md5::new().chain_update(block.map(|byte| byte ^ 0x5c)).chain_update(inner).finalize())
}

/// What a server can do, from its answer to EHLO.
#[derive(Default)]
struct Offers {
    /// It knows AUTH. A server that answers only HELO can't say, so there we try.
    auth: bool,
    method: Option<&'static str>,
    utf8_addresses: bool,
}

impl Offers {
    fn of(reply: &str) -> Self {
        let lines = || reply.lines().skip(1).map(|line| line.get(4..).unwrap_or("").trim().to_ascii_uppercase());
        let mut methods = Vec::new();
        let mut auth = false;
        for line in lines() {
            if let Some(rest) = line.strip_prefix("AUTH").filter(|rest| rest.is_empty() || rest.starts_with([' ', '\t', '='])) {
                auth = true;
                methods.extend(rest.split([' ', '\t', '=']).map(str::to_string));
            }
        }
        let method = ["PLAIN", "LOGIN", "CRAM-MD5"].into_iter().find(|known| methods.iter().any(|method| method == known));
        Self { auth, method, utf8_addresses: lines().any(|line| line == "SMTPUTF8") }
    }
}

fn offers_starttls(reply: &str) -> bool {
    reply.lines().skip(1).any(|line| line.get(4..).is_some_and(|name| name.trim().eq_ignore_ascii_case("STARTTLS")))
}

pub async fn run_smtp_send_email(inputs: &Value, ctx: &R2bStepContext<'_>) -> Result<Value, R2bStepError> {
    let required = |name: &str| req_str(inputs, name).map_err(map_schema_err);
    let optional = |name: &str| opt_str(inputs, name).map_err(map_schema_err).map(|text| text.filter(|text| !text.is_empty()));
    let conn_id = required("smtpConnection")?;
    let (from, to) = (required("from")?, required("to")?);
    let (subject, body) = (required("subject")?, required("body")?);
    let (cc, bcc, reply_to, html_body) = (optional("cc")?, optional("bcc")?, optional("replyTo")?, optional("htmlBody")?);
    let attachments = collect_attachments(inputs)?;
    if conn_id.is_empty() {
        return Err(R2bStepError::plain("smtpConnection is required"));
    }
    let creds =
        resolve_messaging_creds(ctx, conn_id, "SMTP", false, |got| format!("expected SMTP, got {got}"), "expected SMTP, got missing").await?;
    let cred = |name: &str| creds.get(name).map_or("", String::as_str);
    let host = Some(cred("host").trim()).filter(|host| !host.is_empty()).ok_or_else(|| R2bStepError::plain("SMTP credential missing host"))?;
    let port: u16 = cred("port").trim().parse().map_err(|_| R2bStepError::plain("SMTP credential invalid port"))?;
    let server = Server { host, port, use_tls: cred("secure") == "true", username: cred("username"), password: cred("password") };

    check_no_crlf(&[Some(from), Some(to), cc, bcc, reply_to, Some(subject)])?;
    if is_cancelled(&ctx.cancel_rx) {
        return Err(R2bStepError::cancelled(ABORTED));
    }
    // The message is built before anything is opened.
    let sent = match build_message(from, to, cc, bcc, reply_to, subject, body, html_body, &attachments) {
        Ok(mail) => send(&server, mail, ctx).await,
        Err(e) => Err(e),
    };
    sent.map_err(|e| match e {
        e if e.cancelled || e.taken_over => e,
        e => R2bStepError { message: format!("Email send failed: {}", scrub(&e.message, server.password)), ..e },
    })
}

/// Connection check: everything before the first line of a mail, so that a wrong password shows.
pub async fn check(host: &str, port: u16, use_tls: bool, username: &str, password: &str, ctx: &R2bStepContext<'_>) -> Result<(), R2bStepError> {
    let server = Server { host, port, use_tls, username, password };
    let signed_in = async {
        let (mut connection, _) = sign_in_to(&server, ctx).await?;
        let _ = connection.write(b"QUIT\r\n").await;
        Ok(())
    };
    signed_in.await.map_err(|e: R2bStepError| R2bStepError { message: scrub(&e.message, password), ..e })
}

struct Server<'a> {
    host: &'a str,
    port: u16,
    use_tls: bool,
    username: &'a str,
    password: &'a str,
}

/// Opens a connection, changes to TLS where it must or can, and signs in.
async fn sign_in_to<'a>(server: &Server<'_>, ctx: &'a R2bStepContext<'_>) -> Result<(Connection<'a>, Offers), R2bStepError> {
    let cancel_rx = &ctx.cancel_rx;
    let &Server { host, port, .. } = server;
    let tcp = connect(host, port, ctx).await?;
    let secure = async |stream: Box<dyn Stream>| -> Result<Box<dyn Stream>, R2bStepError> {
        let config = build_tls_config(ctx.extra_ca_cert_der).map_err(|e| R2bStepError::pre_send(e.to_string()))?;
        let name = ServerName::try_from(host.to_string()).map_err(|e| R2bStepError::pre_send(e.to_string()))?;
        let tls = within(cancel_rx, CONNECT_TIMEOUT, "TLS handshake timed out", TlsConnector::from(config).connect(name, stream)).await?;
        Ok(Box::new(tls) as Box<dyn Stream>)
    };
    let mut is_secure = uses_implicit_tls(server.use_tls, port);
    let must_be_secure = server.use_tls || !ctx.allow_private_ips;
    let mut stream: Box<dyn Stream> = Box::new(tcp);
    if is_secure {
        stream = secure(stream).await?;
    }
    let mut connection = Connection { stream, cancel_rx, buffer: Vec::new(), received: 0 };

    let greeting = connection.reply(CONNECT_TIMEOUT, "Greeting never received").await?;
    if !greeting.starts_with("220") {
        return Err(R2bStepError::pre_send(format!("Invalid greeting. response={greeting}")));
    }
    let own_name = own_name();
    let offers = loop {
        let reply = connection.command(&format!("EHLO {own_name}")).await?;
        if reply.starts_with("421") {
            return Err(R2bStepError::pre_send(format!("Server terminates connection. response={reply}")));
        }
        if !reply.starts_with('2') {
            if must_be_secure && !is_secure {
                return Err(R2bStepError::pre_send(format!("EHLO failed but HELO does not support required STARTTLS. response={reply}")));
            }
            let reply = connection.command(&format!("HELO {own_name}")).await?;
            if !reply.starts_with('2') {
                return Err(R2bStepError::pre_send(format!("Invalid HELO. response={reply}")));
            }
            break Offers { auth: true, ..Offers::default() };
        }
        // TLS whenever the server has it, so that the password never goes out readable without need.
        if is_secure || !(must_be_secure || offers_starttls(&reply)) {
            break Offers::of(&reply);
        }
        let reply = connection.command("STARTTLS").await?;
        if !reply.starts_with('2') {
            return Err(refused("Error upgrading connection with STARTTLS", &reply));
        }
        // Whatever came before the change to TLS may be from somebody else and is dropped.
        let stream = secure(connection.stream).await.map_err(|e| match e {
            e if e.cancelled => e,
            e => R2bStepError { message: format!("Error initiating TLS - {}", e.message), ..e },
        })?;
        connection = Connection { stream, cancel_rx, buffer: Vec::new(), received: connection.received };
        is_secure = true;
    };
    if offers.auth && !(server.username.is_empty() && server.password.is_empty()) {
        connection.sign_in(offers.method.unwrap_or("PLAIN"), server.username, server.password).await?;
    }
    Ok((connection, offers))
}

async fn send(server: &Server<'_>, mail: Mail, ctx: &R2bStepContext<'_>) -> Result<Value, R2bStepError> {
    let &Server { host, port, .. } = server;
    let (mut connection, offers) = sign_in_to(server, ctx).await?;
    let utf8 = offers.utf8_addresses && std::iter::once(&mail.from).chain(&mail.to).any(|address| !address.is_ascii());
    let no_such_name = |reply: &str, code: &str, address: &str| utf8 && reply.starts_with(code) && !address.is_ascii();
    let reply = connection.command(&format!("MAIL FROM:<{}>{}", mail.from, if utf8 { " SMTPUTF8" } else { "" })).await?;
    if !reply.starts_with('2') {
        let what = if no_such_name(&reply, "550 ", &mail.from) { "Internationalized mailbox name not allowed" } else { "Mail command failed" };
        return Err(refused(what, &reply));
    }
    let (mut accepted, mut rejected) = (Vec::new(), Vec::new());
    let (mut deferred, mut last) = (None, String::new());
    for address in mail.to {
        last = connection.command(&format!("RCPT TO:<{address}>")).await?;
        if last.starts_with('2') {
            accepted.push(address);
            continue;
        }
        rejected.push(address);
        if deferred.is_none() && last.get(..3).and_then(|code| code.parse::<u16>().ok()).is_some_and(|code| code < 500) {
            deferred = Some(last.clone());
        }
    }
    if accepted.is_empty() {
        return Err(refused("Can't send mail - all recipients were rejected", &deferred.unwrap_or(last)));
    }

    if let Some(guard) = ctx.write_guard {
        use crate::runtime_services::WriteGuardError;
        guard.before_write(ctx.vertex_id, false).await.map_err(|e| match e {
            WriteGuardError::TakenOver => R2bStepError::taken_over(),
            WriteGuardError::Cancelled => R2bStepError::cancelled(ABORTED),
            WriteGuardError::Other(text) => R2bStepError::plain(text),
        })?;
    }
    ctx.witness.record(format!("smtp://{host}:{port}"), "SEND", HttpEffect::Write, None);
    let reply = connection.command("DATA").await?;
    if !reply.starts_with(['2', '3']) {
        return Err(refused("Data command failed", &reply));
    }
    if let Some(scope) = ctx.effect_scope {
        scope.note_contacted();
    }
    let lost = |e: R2bStepError| if e.cancelled { e } else { R2bStepError::post_send_lost(e.message) };
    connection.write(&mail.raw).await.map_err(lost)?;
    let reply = connection.reply(SOCKET_TIMEOUT, "Timeout").await.map_err(lost)?;
    if !reply.starts_with('2') {
        return Err(R2bStepError::plain(format!("Message failed: {reply}")));
    }
    let _ = connection.write(b"QUIT\r\n").await;
    Ok(json!({ "messageId": mail.message_id, "accepted": accepted, "rejected": rejected }))
}

async fn connect(host: &str, port: u16, ctx: &R2bStepContext<'_>) -> Result<TcpStream, R2bStepError> {
    let targets = match ctx.test_endpoint_overrides.and_then(|test| test.smtp_connect_override) {
        Some((ip, port)) => vec![SocketAddr::new(ip, port)],
        None => {
            let limit = Duration::from_secs(5);
            let found = within(&ctx.cancel_rx, limit, "host: DNS resolution timed out", resolve_and_validate_host(host, port, ctx.allow_private_ips, limit));
            found.await?.1.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
        }
    };
    let mut last = R2bStepError::pre_send("host: host not allowed");
    for target in targets {
        match within(&ctx.cancel_rx, CONNECT_TIMEOUT, "Connection timeout", TcpStream::connect(target)).await {
            Err(e) if !e.cancelled => last = e,
            done => return done,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_reply_may_hold_any_bytes() {
        for raw in ["éé\r\n", "aé\r\n"] {
            let (mut server, client) = tokio::io::duplex(64);
            server.write_all(raw.as_bytes()).await.unwrap();
            drop(server);
            let mut connection = Connection { stream: Box::new(client), cancel_rx: &None, buffer: Vec::new(), received: 0 };
            assert_eq!(connection.reply(SOCKET_TIMEOUT, "").await.unwrap(), raw.trim_end());
        }
    }

    #[test]
    fn a_dot_at_the_start_of_a_line_is_doubled() {
        assert_eq!(dot_stuff(b"a\r\n.b\n..\r\n"), b"a\r\n..b\r\n...\r\n.\r\n");
    }
}
