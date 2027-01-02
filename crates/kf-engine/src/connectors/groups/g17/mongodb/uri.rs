//! MongoDB URI parser, option allowlist (`_uriOptions.ts`), member address validator
//! (`_replyGuard.ts::isMemberAddress`), and the SRV/TXT records of `mongodb+srv` (`_srvResolve.ts`).

use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::sync::OnceLock;

use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;
use regex::Regex;

use crate::connectors::groups::g17::pinned_socket;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::ConnectorContext;

const ALLOWED_AUTH_MECHANISMS: &[&str] = &["DEFAULT", "SCRAM-SHA-1", "SCRAM-SHA-256", "PLAIN"];
const NAMED_REFUSALS: &[&str] = &[
    "tlsCAFile",
    "tlsCRLFile",
    "tlsCertificateKeyFile",
    "tlsCertificateKeyFilePassword",
    "authMechanismProperties",
    "proxyHost",
    "proxyPort",
    "proxyUsername",
    "proxyPassword",
];
const VALID_TXT_KEYS: &[&str] = &["authSource", "replicaSet", "loadBalanced"];

fn allowed_options() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "appname",
            "authmechanism",
            "authsource",
            "autoselectfamily",
            "autoselectfamilyattempttimeout",
            "compressors",
            "connecttimeoutms",
            "directconnection",
            "enableoverloadretargeting",
            "family",
            "heartbeatfrequencyms",
            "j",
            "journal",
            "loadbalanced",
            "localthresholdms",
            "maxadaptiveretries",
            "maxconnecting",
            "maxidletimems",
            "maxpoolsize",
            "maxstalenessseconds",
            "minpoolsize",
            "nodelay",
            "readconcernlevel",
            "readpreference",
            "readpreferencetags",
            "replicaset",
            "retryreads",
            "retrywrites",
            "servermonitoringmode",
            "serverselectiontimeoutms",
            "sockettimeoutms",
            "srvmaxhosts",
            "srvservicename",
            "ssl",
            "timeoutms",
            "tls",
            "w",
            "waitqueuetimeoutms",
            "wtimeout",
            "wtimeoutms",
            "zlibcompressionlevel",
        ]
        .into_iter()
        .collect()
    })
}

fn percent_decode_plus(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.push((percent_decode_plus(k), percent_decode_plus(v)));
    }
    out
}

/// Exact port of `_uriOptions.ts::mongoUriOptionProblem`.
pub fn mongo_uri_option_problem(connection_string: &str) -> Option<String> {
    let uri: String = connection_string
        .chars()
        .filter(|c| !matches!(*c, '\t' | '\r' | '\n'))
        .collect();
    let query_start = uri.find('?')?;
    let allowed = allowed_options();
    for (idx, (name, value)) in parse_query_pairs(&uri[query_start + 1..]).into_iter().enumerate() {
        let position = idx + 1;
        let key = name.to_ascii_lowercase();
        if !allowed.contains(key.as_str()) {
            if let Some(known) = NAMED_REFUSALS
                .iter()
                .find(|opt| opt.eq_ignore_ascii_case(&key))
            {
                return Some(format!(
                    "The connection string option {known} is not supported. Remove it from the connection string."
                ));
            }
            return Some(format!(
                "Option number {position} in the connection string is not supported. Remove it from the connection string."
            ));
        }
        if key == "authmechanism"
            && !ALLOWED_AUTH_MECHANISMS
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&value))
        {
            return Some(format!(
                "The authMechanism in the connection string is not supported. Use a username and password with one of: {}.",
                ALLOWED_AUTH_MECHANISMS.join(", ")
            ));
        }
    }
    None
}

pub fn assert_uri_options_allowed(uri: &str) -> Result<(), ConnectorError> {
    if let Some(problem) = mongo_uri_option_problem(uri) {
        return Err(ConnectorError {
            code: "CONNECTOR_API_ERROR".to_string(),
            vendor: "mongodb".to_string(),
            message: problem,
            retryable: false,
            repeat_unsafe: false,
            status: None,
            retry_after_ms: None,
            vendor_error: None,
        });
    }
    Ok(())
}

/// Exact port of `_replyGuard.ts::isMemberAddress`.
pub fn is_member_address(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let (host, port_str, is_ipv6) = if let Some(rest) = value.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return false;
        };
        let ipv6 = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        };
        (ipv6, port, true)
    } else {
        match value.split_once(':') {
            Some((h, p)) => (h, Some(p), false),
            None => (value, None, false),
        }
    };
    if let Some(ps) = port_str {
        if ps.is_empty() || ps.len() > 5 || !ps.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(p) = ps.parse::<u32>() else { return false };
        if !(1..=65535).contains(&p) {
            return false;
        }
    }
    if is_ipv6 {
        return !host.contains('%') && host.parse::<Ipv6Addr>().is_ok();
    }
    if host.is_empty() {
        return false;
    }
    for ch in host.chars() {
        let code = ch as u32;
        if ch.is_whitespace()
            || code <= 0x1f
            || (0x7f..=0x9f).contains(&code)
            || matches!(
                ch,
                '%' | '/' | '?' | '#' | '@' | '\\' | '[' | ']' | '<' | '>' | '^' | '|' | ',' | '"' | '\'' | '`' | '{' | '}'
            )
        {
            return false;
        }
    }
    true
}

pub fn parse_database_from_uri(connection_string: &str) -> Option<String> {
    let scheme_idx = connection_string.find("://")?;
    let without_scheme = &connection_string[scheme_idx + 3..];
    let slash_idx = without_scheme.find('/')?;
    let after_slash = &without_scheme[slash_idx + 1..];
    let db_seg = match after_slash.find('?') {
        Some(q) => &after_slash[..q],
        None => after_slash,
    };
    if db_seg.is_empty() {
        return None;
    }
    Some(percent_decode(db_seg))
}

#[derive(Clone, Debug)]
pub struct ParsedMongoUri {
    pub is_srv: bool,
    pub username: Option<String>,
    pub password: Option<String>,
    pub hosts: Vec<(String, u16)>,
    pub database: Option<String>,
    pub auth_source: Option<String>,
    pub auth_mechanism: Option<String>,
    pub direct_connection: bool,
    pub replica_set: Option<String>,
    pub tls: bool,
    pub tls_explicit: bool,
    pub connect_timeout_ms: u64,
    pub socket_timeout_ms: u64,
    pub server_selection_timeout_ms: u64,
    pub write_concern_w: Option<WriteConcernW>,
    pub write_concern_j: Option<bool>,
    pub write_concern_wtimeout_ms: Option<i64>,
    pub read_concern_level: Option<String>,
    pub read_preference: Option<String>,
    pub read_preference_tags: Vec<Vec<(String, String)>>,
    pub max_staleness_seconds: Option<i64>,
    pub retry_reads: bool,
    pub retry_writes: bool,
    pub srv_service_name: String,
    pub load_balanced: bool,
}

#[derive(Clone, Debug)]
pub enum WriteConcernW {
    Num(i32),
    Tag(String),
}

pub fn parse_host_port(entry: &str) -> Result<(String, u16), ConnectorError> {
    let s = entry.trim();
    if s.is_empty() {
        return Err(ConnectorError::plain("", "mongodb", "mongodb.connectionString: empty host list in URI"));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(ConnectorError::plain("", "mongodb", "mongodb.connectionString: invalid IPv6 host"));
        };
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            27017
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| ConnectorError::plain("", "mongodb", "mongodb.connectionString: invalid port"))?
        } else {
            return Err(ConnectorError::plain("", "mongodb", "mongodb.connectionString: invalid IPv6 host"));
        };
        return Ok((host.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) => {
            if h.is_empty() {
                return Err(ConnectorError::plain("", "mongodb", "mongodb.connectionString: empty host"));
            }
            let port = p
                .parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| ConnectorError::plain("", "mongodb", "mongodb.connectionString: invalid port"))?;
            Ok((h.to_string(), port))
        }
        None => Ok((s.to_string(), 27017)),
    }
}

pub fn parse_mongo_uri(raw: &str) -> Result<ParsedMongoUri, ConnectorError> {
    let cleaned: String = raw.trim().chars().filter(|c| !matches!(*c, '\t' | '\r' | '\n')).collect();
    let lower = cleaned.to_ascii_lowercase();
    let (is_srv, rest) = if let Some(r) = lower.strip_prefix("mongodb+srv://") {
        (true, &cleaned[cleaned.len() - r.len()..])
    } else if let Some(r) = lower.strip_prefix("mongodb://") {
        (false, &cleaned[cleaned.len() - r.len()..])
    } else {
        return Err(ConnectorError::plain(
            "",
            "mongodb",
            "mongodb.connectionString: URI must start with mongodb:// or mongodb+srv://",
        ));
    };

    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() {
        return Err(ConnectorError::plain(
            "",
            "mongodb",
            "mongodb.connectionString: could not parse host list from URI",
        ));
    }
    let after_auth = &rest[auth_end..];
    let (path, query) = if let Some(p) = after_auth.strip_prefix('/') {
        match p.split_once('?') {
            Some((dbp, q)) => (Some(dbp), Some(q)),
            None => (Some(p), None),
        }
    } else if let Some(q) = after_auth.strip_prefix('?') {
        (None, Some(q))
    } else {
        (None, None)
    };

    let (userinfo, host_list_raw) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    if host_list_raw.is_empty() {
        return Err(ConnectorError::plain(
            "",
            "mongodb",
            "mongodb.connectionString: empty host list in URI",
        ));
    }

    let (username, password) = match userinfo {
        Some(ui) => match ui.split_once(':') {
            Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p))),
            None => (Some(percent_decode(ui)), None),
        },
        None => (None, None),
    };

    let mut hosts = Vec::new();
    for entry in host_list_raw.split(',') {
        let e = entry.trim();
        if e.is_empty() {
            continue;
        }
        if is_srv && e.contains(':') && !(e.starts_with('[') && e.ends_with(']')) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                "mongodb",
                "mongodb+srv URI cannot include a port number",
            ));
        }
        let (h, p) = parse_host_port(e)?;
        if !is_srv && !is_member_address(e) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                "mongodb",
                "The connection string contains a host that is not a public address.",
            ));
        }
        hosts.push((h, p));
    }
    if hosts.is_empty() {
        return Err(ConnectorError::plain(
            "",
            "mongodb",
            "mongodb.connectionString: empty host list in URI",
        ));
    }
    if is_srv && hosts.len() != 1 {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            "mongodb",
            "mongodb+srv URI must specify exactly one hostname",
        ));
    }

    let database = path.and_then(|p| if p.is_empty() { None } else { Some(percent_decode(p)) });

    let mut parsed = ParsedMongoUri {
        is_srv,
        username,
        password,
        hosts,
        database,
        auth_source: None,
        auth_mechanism: None,
        direct_connection: false,
        replica_set: None,
        tls: is_srv,
        tls_explicit: false,
        connect_timeout_ms: 10_000,
        socket_timeout_ms: 30_000,
        server_selection_timeout_ms: 10_000,
        write_concern_w: None,
        write_concern_j: None,
        write_concern_wtimeout_ms: None,
        read_concern_level: None,
        read_preference: None,
        read_preference_tags: Vec::new(),
        max_staleness_seconds: None,
        retry_reads: true,
        retry_writes: true,
        srv_service_name: "mongodb".to_string(),
        load_balanced: false,
    };

    let mut tls_opt: Option<bool> = None;
    if let Some(q) = query {
        for (k, v) in parse_query_pairs(q) {
            apply_option(&mut parsed, &mut tls_opt, &k, &v)?;
        }
    }
    if let Some(t) = tls_opt {
        parsed.tls = t;
        parsed.tls_explicit = true;
    }
    Ok(parsed)
}

fn parse_bool_opt(v: &str) -> Result<bool, ConnectorError> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            "mongodb",
            "Invalid boolean option in MongoDB connection string",
        )),
    }
}

fn apply_option(
    parsed: &mut ParsedMongoUri,
    tls_opt: &mut Option<bool>,
    key: &str,
    val: &str,
) -> Result<(), ConnectorError> {
    match key.to_ascii_lowercase().as_str() {
        "authsource" => {
            if !val.is_empty() {
                parsed.auth_source = Some(val.to_string());
            }
        }
        "authmechanism" => {
            if !val.is_empty() {
                parsed.auth_mechanism = Some(val.to_ascii_uppercase());
            }
        }
        "directconnection" => parsed.direct_connection = parse_bool_opt(val)?,
        "replicaset" => {
            if !val.is_empty() {
                parsed.replica_set = Some(val.to_string());
            }
        }
        "tls" | "ssl" => {
            let b = parse_bool_opt(val)?;
            if let Some(prev) = *tls_opt {
                if prev != b {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        "mongodb",
                        "All values of tls/ssl must be the same",
                    ));
                }
            }
            *tls_opt = Some(b);
        }
        "connecttimeoutms" => {
            if let Ok(n) = val.parse::<u64>() {
                if n > 0 { parsed.connect_timeout_ms = n; }
            }
        }
        "sockettimeoutms" => {
            if let Ok(n) = val.parse::<u64>() {
                if n > 0 { parsed.socket_timeout_ms = n; }
            }
        }
        "serverselectiontimeoutms" => {
            if let Ok(n) = val.parse::<u64>() {
                if n > 0 { parsed.server_selection_timeout_ms = n; }
            }
        }
        "w" => {
            if let Ok(n) = val.parse::<i32>() {
                parsed.write_concern_w = Some(WriteConcernW::Num(n));
            } else if !val.is_empty() {
                parsed.write_concern_w = Some(WriteConcernW::Tag(val.to_string()));
            }
        }
        "j" | "journal" => parsed.write_concern_j = Some(parse_bool_opt(val)?),
        "wtimeout" | "wtimeoutms" => {
            if let Ok(n) = val.parse::<i64>() {
                parsed.write_concern_wtimeout_ms = Some(n);
            }
        }
        "readconcernlevel" => {
            if !val.is_empty() {
                parsed.read_concern_level = Some(val.to_string());
            }
        }
        "readpreference" => {
            if !val.is_empty() {
                let canon = match val.to_ascii_lowercase().as_str() {
                    "primary" => "primary",
                    "primarypreferred" => "primaryPreferred",
                    "secondary" => "secondary",
                    "secondarypreferred" => "secondaryPreferred",
                    "nearest" => "nearest",
                    _ => {
                        return Err(ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            "mongodb",
                            format!("Invalid readPreference mode: {val}"),
                        ));
                    }
                };
                parsed.read_preference = Some(canon.to_string());
            }
        }
        "readpreferencetags" => {
            let mut set = Vec::new();
            for pair in val.split(',') {
                let p = pair.trim();
                if p.is_empty() {
                    continue;
                }
                if let Some((tk, tv)) = p.split_once(':') {
                    set.push((tk.trim().to_string(), tv.trim().to_string()));
                } else {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        "mongodb",
                        "Invalid readPreferenceTags entry in MongoDB connection string",
                    ));
                }
            }
            parsed.read_preference_tags.push(set);
        }
        "maxstalenessseconds" => {
            let n = val.parse::<i64>().map_err(|_| {
                ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    "mongodb",
                    "Invalid maxStalenessSeconds value in MongoDB connection string",
                )
            })?;
            if n != -1 && n < 90 {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    "mongodb",
                    "maxStalenessSeconds must be -1 or at least 90",
                ));
            }
            if n >= 90 {
                parsed.max_staleness_seconds = Some(n);
            }
        }
        "retryreads" => parsed.retry_reads = parse_bool_opt(val)?,
        "retrywrites" => parsed.retry_writes = parse_bool_opt(val)?,
        "srvservicename" => {
            if !val.is_empty() {
                parsed.srv_service_name = val.to_string();
            }
        }
        "loadbalanced" => parsed.load_balanced = parse_bool_opt(val)?,
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 1035 DNS-over-UDP SRV/TXT resolver (`_srvResolve.ts`)
// ---------------------------------------------------------------------------

fn refuse_srv_target(problem: &str) -> ConnectorError {
    let message = format!("The connection string cannot be used: an SRV record of its host {problem}.");
    ConnectorError {
        code: "CONNECTOR_API_ERROR".to_string(),
        vendor: "mongodb".to_string(),
        message,
        retryable: false,
        repeat_unsafe: false,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn check_srv_target(name: &str, port: u16, seed_host: &str) -> Result<(String, u16), ConnectorError> {
    static RE_HOST: OnceLock<Regex> = OnceLock::new();
    let re = RE_HOST.get_or_init(|| Regex::new(r"^[A-Za-z0-9_.-]+$").unwrap());
    if !re.is_match(name) {
        return Err(refuse_srv_target("has a target that is not a valid host name"));
    }
    if port == 0 {
        return Err(refuse_srv_target("has a port that is not a number from 1 to 65535"));
    }
    let norm = normalize_name(name);
    let seed_norm = normalize_name(seed_host);
    let seed_labels: Vec<&str> = seed_norm.split('.').collect();
    let parent = if seed_labels.len() < 3 {
        seed_labels.join(".")
    } else {
        seed_labels[1..].join(".")
    };
    if !norm.ends_with(&format!(".{parent}")) {
        return Err(refuse_srv_target("has a target outside the parent domain of that host"));
    }
    Ok((norm, port))
}

/// The name servers of the system, as Node's `dns` module takes them.
fn dns_resolver(ctx: &ConnectorContext<'_>) -> Result<TokioResolver, NetError> {
    let mut builder = match ctx.http_opts.test_dns_server {
        Some(server) => {
            let mut name_server = NameServerConfig::udp_and_tcp(server.ip());
            name_server.connections.iter_mut().for_each(|connection| connection.port = server.port());
            TokioResolver::builder_with_config(ResolverConfig::from_parts(None, Vec::new(), vec![name_server]), TokioRuntimeProvider::default())
        }
        None => TokioResolver::builder_tokio()?,
    };
    let options = builder.options_mut();
    // Time for another name server within the limit for the whole question.
    options.timeout = ctx.http_opts.dns_timeout / 3;
    options.cache_size = 0;
    builder.build()
}

/// The records of `name`, none if it has none or doesn't exist.
async fn ask_dns(ctx: &ConnectorContext<'_>, resolver: &TokioResolver, name: &str, kind: RecordType, on_cancel: impl Fn() -> ConnectorError) -> Result<Vec<RData>, ConnectorError> {
    let failed = |why: String| ConnectorError::plain("CONNECTOR_NETWORK_ERROR", "mongodb", format!("MongoDB network error — check host reachability and firewall rules. query{kind} {name}: {why}"));
    // With the dot at the end no search domain of this machine is added.
    let question = resolver.lookup(format!("{}.", name.trim_end_matches('.')), kind);
    match pinned_socket::race_cancel(&ctx.cancel_rx, tokio::time::timeout(ctx.http_opts.dns_timeout, question), on_cancel).await? {
        Err(_) => Err(failed("DNS resolution timed out".into())),
        Ok(Ok(found)) => Ok(found.answers().iter().map(|record| record.data.clone()).filter(|data| data.record_type() == kind).collect()),
        Ok(Err(none)) if none.is_no_records_found() => Ok(Vec::new()),
        Ok(Err(why)) => Err(failed(why.to_string())),
    }
}

/// Resolve `mongodb+srv://` seed, validate parent domain & SSRF pin every target, merge TXT options,
/// and re-run option allowlist on the merged options.
pub async fn resolve_srv_and_rewrite(
    ctx: &ConnectorContext<'_>,
    mut parsed: ParsedMongoUri,
    raw_uri: &str,
    on_cancel: impl Fn() -> ConnectorError,
) -> Result<ParsedMongoUri, ConnectorError> {
    let seed_host = parsed.hosts[0].0.clone();
    let resolver = dns_resolver(ctx).map_err(|why| ConnectorError::plain("CONNECTOR_NETWORK_ERROR", "mongodb", format!("The name servers of this machine could not be read: {why}")))?;
    let srv_name = format!("_{}._tcp.{seed_host}", parsed.srv_service_name);
    let (servers, options) = tokio::join!(ask_dns(ctx, &resolver, &srv_name, RecordType::SRV, &on_cancel), ask_dns(ctx, &resolver, &seed_host, RecordType::TXT, &on_cancel));

    let mut validated_hosts = Vec::new();
    for record in servers? {
        let RData::SRV(server) = record else { continue };
        let (name, port) = check_srv_target(server.target.to_utf8().trim_end_matches('.'), server.port, &seed_host)?;
        // Validate & pin every SRV target against SSRF.
        pinned_socket::resolve_and_pin_addrs(ctx, "mongodb", &["mongodb"], &name, port, &on_cancel).await.map_err(super::map_seed_ssrf_err)?;
        validated_hosts.push((name, port));
    }
    if validated_hosts.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_NETWORK_ERROR",
            "mongodb",
            format!("MongoDB network error — check host reachability and firewall rules. querySrv ENOTFOUND {srv_name}"),
        ));
    }

    let mut txt_defaults: HashMap<String, String> = HashMap::new();
    if let Some(RData::TXT(text)) = options?.first() {
        for (key, value) in parse_query_pairs(&String::from_utf8_lossy(&text.txt_data.concat())) {
            if VALID_TXT_KEYS.contains(&key.as_str()) && !value.is_empty() {
                txt_defaults.insert(key, value);
            }
        }
    }

    // Build effective URI query string for re-validating merged options (TXT < original query).
    let mut merged: Vec<(String, String)> = Vec::new();
    for (k, v) in &txt_defaults {
        merged.push((k.clone(), v.clone()));
    }
    if let Some(qidx) = raw_uri.find('?') {
        for (k, v) in parse_query_pairs(&raw_uri[qidx + 1..]) {
            let lk = k.to_ascii_lowercase();
            if lk == "srvmaxhosts" || lk == "srvservicename" {
                continue;
            }
            merged.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
            merged.push((k, v));
        }
    }
    let has_tls_or_ssl = merged
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("tls") || k.eq_ignore_ascii_case("ssl"));
    if !has_tls_or_ssl {
        merged.push(("tls".to_string(), "true".to_string()));
    }
    let qs = merged
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let rewritten = format!("mongodb://placeholder/{}?{qs}", parsed.database.as_deref().unwrap_or(""));
    assert_uri_options_allowed(&rewritten)?;

    // Apply TXT defaults only where the original URI didn't set them.
    if parsed.auth_source.is_none() {
        parsed.auth_source = txt_defaults.get("authSource").cloned();
    }
    if parsed.replica_set.is_none() {
        parsed.replica_set = txt_defaults.get("replicaSet").cloned();
    }
    if let Some(lb) = txt_defaults.get("loadBalanced") {
        let orig_has_lb = raw_uri
            .find('?')
            .is_some_and(|i| parse_query_pairs(&raw_uri[i + 1..]).iter().any(|(k, _)| k.eq_ignore_ascii_case("loadbalanced")));
        if !orig_has_lb {
            parsed.load_balanced = parse_bool_opt(lb)?;
        }
    }
    if !parsed.tls_explicit {
        parsed.tls = true;
    }
    parsed.hosts = validated_hosts;
    parsed.is_srv = false;
    Ok(parsed)
}
