use std::net::SocketAddr;
use std::time::Duration;

use mysql_async::prelude::*;
use mysql_async::{
    Column, Conn, OptsBuilder, Params, SslOpts, Value as MySqlValue,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::components::db_limit::{
    append_note, check_json_limits, encode_node_buffer, mysql_sqlstate_proves_refusal,
    resolve_row_cap, scrub_password, DbQueryError, LimitedStream, StreamLimitState,
    CHANGE_MAY_BE_APPLIED, DB_DEADLINE_GRACE_MS, DB_MAX_CELLS, DB_MAX_COLUMNS, DB_MAX_RESULTS,
    DB_MAX_UNRETURNED_ROWS, MAY_BE_APPLIED,
};
use crate::components::postgres::{classify_sql_effect, POSTGRES_DEFAULT_QUERY_TIMEOUT_MS};
use crate::hash::{format_js_number, format_js_string};
use crate::http_guard::{resolve_and_validate_host, EffectWitness};
use crate::raw_json::RawJson;

pub const MYSQL_CONNECT_TIMEOUT_MAX_MS: u64 = 15_000;
const JS_MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const JS_MIN_SAFE_INTEGER: i64 = -9_007_199_254_740_991;

#[derive(Debug, Clone)]
pub struct MysqlQueryParams {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub user: String,
    pub password: String,
    pub sql: String,
    pub operation: String,
    pub allow_private_ips: bool,
    pub ssl: bool,
    pub extra_ca_cert_der: Option<Vec<u8>>,
    pub row_cap: usize,
    pub parameters: Vec<serde_json::Value>,
    pub timeout_ms: u64,
    pub cancel_rx: Option<watch::Receiver<bool>>,
}

impl Default for MysqlQueryParams {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 3306,
            database: String::new(),
            user: String::new(),
            password: String::new(),
            sql: String::new(),
            operation: "query".to_string(),
            allow_private_ips: false,
            ssl: false,
            extra_ca_cert_der: None,
            row_cap: resolve_row_cap(),
            parameters: Vec::new(),
            timeout_ms: POSTGRES_DEFAULT_QUERY_TIMEOUT_MS,
            cancel_rx: None,
        }
    }
}

/// Mirror `MYSQL_TYPE_MAP` in `runner/src/components/database-query/mysql.client.ts`.
fn mysql_column_type_name(col: &Column) -> String {
    let code = col.column_type() as u8;
    match code {
        1 => "tinyint".to_string(),
        3 => "int".to_string(),
        5 => "double".to_string(),
        12 => "datetime".to_string(),
        252 => "blob".to_string(),
        253 => "varchar".to_string(),
        254 => "string".to_string(),
        other => other.to_string(),
    }
}

fn json_to_mysql_param(v: &serde_json::Value) -> MySqlValue {
    match v {
        serde_json::Value::Null => MySqlValue::NULL,
        serde_json::Value::Bool(b) => MySqlValue::Int(if *b { 1 } else { 0 }),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                MySqlValue::Int(i)
            } else if let Some(u) = n.as_u64() {
                MySqlValue::UInt(u)
            } else {
                MySqlValue::Double(n.as_f64().unwrap_or(f64::NAN))
            }
        }
        serde_json::Value::String(s) => MySqlValue::Bytes(s.as_bytes().to_vec()),
        other => MySqlValue::Bytes(other.to_string().into_bytes()),
    }
}

fn format_mysql_datetime(y: u16, m: u8, d: u8, h: u8, min: u8, s: u8, micros: u32) -> String {
    if micros == 0 {
        format!("\"{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}.000Z\"")
    } else {
        let ms = micros / 1000;
        format!("\"{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}.{ms:03}Z\"")
    }
}

fn format_mysql_time(is_neg: bool, days: u32, h: u8, min: u8, s: u8, micros: u32) -> String {
    let sign = if is_neg { "-" } else { "" };
    let total_h = days.saturating_mul(24).saturating_add(h as u32);
    if micros == 0 {
        format_js_string(&format!("{sign}{total_h:02}:{min:02}:{s:02}"))
    } else {
        let frac = format!("{micros:06}");
        let trimmed = frac.trim_end_matches('0');
        format_js_string(&format!("{sign}{total_h:02}:{min:02}:{s:02}.{trimmed}"))
    }
}

fn decode_mysql_value(col: &Column, val: MySqlValue) -> Result<String, String> {
    let col_type = col.column_type() as u8;
    let is_binary_flag = col.flags().contains(mysql_async::consts::ColumnFlags::BINARY_FLAG);
    let is_blob_type = matches!(col_type, 249..=252);
    let is_json_type = col_type == 245;

    match val {
        MySqlValue::NULL => Ok("null".to_string()),
        MySqlValue::Int(i) => {
            // v7 parity: BIGINT outside JS safe integer range stays as exact decimal string.
            if !(JS_MIN_SAFE_INTEGER..=JS_MAX_SAFE_INTEGER).contains(&i) {
                Ok(format_js_string(&i.to_string()))
            } else {
                Ok(i.to_string())
            }
        }
        MySqlValue::UInt(u) => {
            if u > (JS_MAX_SAFE_INTEGER as u64) {
                Ok(format_js_string(&u.to_string()))
            } else {
                Ok(u.to_string())
            }
        }
        MySqlValue::Float(f) => {
            if !f.is_finite() {
                Ok("null".to_string())
            } else {
                let s = f.to_string();
                Ok(format_js_number(s.parse::<f64>().unwrap_or(f as f64)))
            }
        }
        MySqlValue::Double(d) => Ok(format_js_number(d)),
        MySqlValue::Date(y, m, d, h, min, s, micros) => {
            Ok(format_mysql_datetime(y, m, d, h, min, s, micros))
        }
        MySqlValue::Time(is_neg, days, h, min, s, micros) => {
            Ok(format_mysql_time(is_neg, days, h, min, s, micros))
        }
        MySqlValue::Bytes(bytes) => {
            if is_json_type {
                let txt = std::str::from_utf8(&bytes)
                    .map_err(|e| format!("MySQL sent invalid UTF-8 in JSON column: {e}"))?;
                check_json_limits(txt)?;
                let parsed = RawJson::from_string(txt.to_string(), 1_000)
                    .map_err(|e| format!("MySQL sent invalid JSON value: {e}"))?;
                return parsed
                    .to_js_canonical_string()
                    .map_err(|e| format!("MySQL JSON canonicalize error: {e}"));
            }
            // Match mysql2: GEOMETRY POINT (type 255, WKB: 4-byte SRID + 1-byte order + 4-byte type=1 + f64 x + f64 y).
            if col_type == 255 && bytes.len() == 25 {
                let le = match bytes[4] {
                    1 => true,
                    0 => false,
                    _ => return Ok(encode_node_buffer(&bytes)),
                };
                let geom_type = if le {
                    u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]])
                } else {
                    u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]])
                };
                if geom_type == 1 {
                    let x = if le {
                        f64::from_le_bytes(bytes[9..17].try_into().unwrap())
                    } else {
                        f64::from_be_bytes(bytes[9..17].try_into().unwrap())
                    };
                    let y = if le {
                        f64::from_le_bytes(bytes[17..25].try_into().unwrap())
                    } else {
                        f64::from_be_bytes(bytes[17..25].try_into().unwrap())
                    };
                    return Ok(format!(
                        "{{\"x\":{},\"y\":{}}}",
                        format_js_number(x),
                        format_js_number(y)
                    ));
                }
                return Ok(encode_node_buffer(&bytes));
            }
            // Match mysql2: BIT (type 16), BLOB/BINARY columns (or charset 63 binary) return Buffer JSON.
            if col_type == 16
                || (is_blob_type && col.character_set() == 63)
                || (is_binary_flag && col.character_set() == 63 && !matches!(col_type, 0 | 246))
            {
                return Ok(encode_node_buffer(&bytes));
            }
            let txt = String::from_utf8_lossy(&bytes);
            // Match mysql2 supportBigNumbers for DECIMAL/NEWDECIMAL (0 / 246) text wire values.
            Ok(format_js_string(&txt))
        }
    }
}

/// Spawn a one-shot in-process loopback proxy forwarding to the already-validated, IP-pinned
/// remote socket wrapped in `LimitedStream`. The name is looked up only once, so the checked address is the one in use, and
/// enforces the 256 KiB login byte cap + 128 MiB reply byte cap directly on wire bytes while
/// `mysql_async` still performs full rustls SNI + certificate hostname verification against
/// `servername`.
async fn spawn_pinned_mysql_proxy(
    remote: TcpStream,
    limit_state: StreamLimitState,
    abort_tx: watch::Sender<bool>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), DbQueryError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| DbQueryError::pre_connect(format!("mysql proxy bind failed: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| DbQueryError::pre_connect(format!("mysql proxy addr failed: {e}")))?;
    let mut abort_rx = abort_tx.subscribe();
    let handle = tokio::spawn(async move {
        let accept_res = tokio::select! {
            _ = async {
                while !*abort_rx.borrow() {
                    if abort_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => return,
            res = tokio::time::timeout(Duration::from_secs(10), listener.accept()) => res,
        };
        let Ok(Ok((mut local, _))) = accept_res else {
            return;
        };
        let mut guarded_remote = LimitedStream::new(remote, limit_state);
        tokio::select! {
            _ = async {
                while !*abort_rx.borrow() {
                    if abort_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {},
            _ = tokio::io::copy_bidirectional(&mut local, &mut guarded_remote) => {},
        }
    });
    Ok((local_addr, handle))
}

fn map_mysql_error(
    err: mysql_async::Error,
    sql: &str,
    note: &str,
    password: &str,
    limit_state: &StreamLimitState,
) -> DbQueryError {
    if let Some(limit_msg) = limit_state.take_failure() {
        return DbQueryError::post_send_lost(append_note(&limit_msg, note))
            .with_scrubbed_password(password);
    }
    let raw_msg = scrub_password(&err.to_string(), password);
    if let mysql_async::Error::Server(ref se) = err {
        let state = se.state.as_str();
        if mysql_sqlstate_proves_refusal(state, sql) {
            return DbQueryError::refused(raw_msg);
        }
    }
    DbQueryError::query_error(append_note(&raw_msg, note))
}

async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub async fn run_mysql_query(
    params: &MysqlQueryParams,
    witness: &EffectWitness,
) -> Result<RawJson, DbQueryError> {
    if params
        .cancel_rx
        .as_ref()
        .is_some_and(|rx| *rx.borrow())
    {
        return Err(DbQueryError::cancelled());
    }

    let (servername, ips, _) = resolve_and_validate_host(
        &params.host,
        params.port,
        params.allow_private_ips,
        Duration::from_secs(5),
    )
    .await
    .map_err(|e| DbQueryError::pre_connect(e.to_string()).with_scrubbed_password(&params.password))?;

    let connect_timeout_ms = params.timeout_ms.max(1).min(MYSQL_CONNECT_TIMEOUT_MAX_MS);
    let connect_timeout = Duration::from_millis(connect_timeout_ms);

    let mut remote_opt = None;
    let mut last_err = String::new();
    for &target_ip in &ips {
        match tokio::time::timeout(connect_timeout, TcpStream::connect((target_ip, params.port)))
            .await
        {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                remote_opt = Some(s);
                break;
            }
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = format!("MySQL did not accept the connection within {} seconds.", connect_timeout_ms / 1000),
        }
    }
    let remote = remote_opt.ok_or_else(|| {
        DbQueryError::pre_connect(format!("mysql connect failed: {last_err}"))
            .with_scrubbed_password(&params.password)
    })?;

    let limit_state = StreamLimitState::new("MySQL");
    let (proxy_abort_tx, _proxy_abort_rx) = watch::channel(false);
    let (proxy_addr, proxy_task) =
        spawn_pinned_mysql_proxy(remote, limit_state.clone(), proxy_abort_tx.clone()).await?;

    let mut opts_builder = OptsBuilder::default()
        .ip_or_hostname(proxy_addr.ip().to_string())
        .tcp_port(proxy_addr.port())
        .prefer_socket(false)
        .db_name(if params.database.is_empty() {
            None
        } else {
            Some(params.database.as_str())
        })
        .user(if params.user.is_empty() {
            None
        } else {
            Some(params.user.as_str())
        })
        .pass(if params.password.is_empty() {
            None
        } else {
            Some(params.password.as_str())
        });

    if params.ssl {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut ssl_opts = SslOpts::default()
            .with_danger_tls_hostname_override(Some(servername.clone()));
        if let Some(ref ca_der) = params.extra_ca_cert_der {
            // Beside the public ones, as `NODE_EXTRA_CA_CERTS` in Node.
            ssl_opts = ssl_opts.with_root_certs(vec![ca_der.clone().into()]);
        }
        opts_builder = opts_builder.ssl_opts(ssl_opts);
    }

    let connect_deadline = Duration::from_millis(connect_timeout_ms.saturating_add(DB_DEADLINE_GRACE_MS));
    let mut conn: Conn = if let Some(ref rx) = params.cancel_rx {
        let mut crx = rx.clone();
        tokio::select! {
            _ = wait_for_cancel(&mut crx) => {
                let _ = proxy_abort_tx.send(true);
                proxy_task.abort();
                return Err(DbQueryError::cancelled());
            }
            res = tokio::time::timeout(connect_deadline, Conn::new(opts_builder)) => {
                match res {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => {
                        let _ = proxy_abort_tx.send(true);
                        proxy_task.abort();
                        let msg = if let Some(lm) = limit_state.take_failure() {
                            lm
                        } else {
                            scrub_password(&e.to_string(), &params.password)
                        };
                        return Err(DbQueryError::pre_connect(msg).with_scrubbed_password(&params.password));
                    }
                    Err(_) => {
                        let _ = proxy_abort_tx.send(true);
                        proxy_task.abort();
                        return Err(DbQueryError::pre_connect(format!(
                            "MySQL did not accept the connection within {} seconds.",
                            connect_deadline.as_secs_f64()
                        )));
                    }
                }
            }
        }
    } else {
        match tokio::time::timeout(connect_deadline, Conn::new(opts_builder)).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                let _ = proxy_abort_tx.send(true);
                proxy_task.abort();
                let msg = if let Some(lm) = limit_state.take_failure() {
                    lm
                } else {
                    scrub_password(&e.to_string(), &params.password)
                };
                return Err(DbQueryError::pre_connect(msg).with_scrubbed_password(&params.password));
            }
            Err(_) => {
                let _ = proxy_abort_tx.send(true);
                proxy_task.abort();
                return Err(DbQueryError::pre_connect(format!(
                    "MySQL did not accept the connection within {} seconds.",
                    connect_deadline.as_secs_f64()
                )));
            }
        }
    };

    limit_state.mark_login_done();

    let effect = classify_sql_effect(&params.sql);
    witness.record(
        format!("mysql://{}:{}/{}", servername, params.port, params.database),
        &params.operation,
        effect,
        None,
    );

    let is_execute = params.operation == "execute";
    let note = if is_execute {
        MAY_BE_APPLIED
    } else {
        CHANGE_MAY_BE_APPLIED
    };
    let stmt_timeout = Duration::from_millis(params.timeout_ms.max(1).saturating_add(DB_DEADLINE_GRACE_MS));
    let mysql_params = if params.parameters.is_empty() {
        Params::Empty
    } else {
        Params::Positional(params.parameters.iter().map(json_to_mysql_param).collect())
    };
    let row_cap = if is_execute {
        DB_MAX_UNRETURNED_ROWS
    } else {
        params.row_cap.max(1)
    };
    let sql = params.sql.clone();
    let password = params.password.clone();

    let run_fut = async {
        let mut results_count = 0usize;
        let mut columns_count = 0usize;
        let mut cells_count = 0usize;
        let mut first_rows: Option<(Vec<Column>, Vec<String>)> = None;
        let mut affected_rows: u64 = 0;

        let mut qr = conn
            .exec_iter(sql.as_str(), mysql_params)
            .await
            .map_err(|e| map_mysql_error(e, &sql, note, &password, &limit_state))?;

        while !qr.is_empty() {
            results_count += 1;
            if results_count > DB_MAX_RESULTS {
                return Err(DbQueryError::post_send_lost(append_note(
                    &format!("MySQL returned more than {DB_MAX_RESULTS} results."),
                    note,
                )));
            }
            let cols: Vec<Column> = qr
                .columns()
                .map(|c| c.as_ref().to_vec())
                .unwrap_or_default();
            if cols.is_empty() {
                affected_rows = affected_rows.saturating_add(qr.affected_rows());
                while qr
                    .next()
                    .await
                    .map_err(|e| map_mysql_error(e, &sql, note, &password, &limit_state))?
                    .is_some()
                {}
                continue;
            }
            columns_count = columns_count.saturating_add(cols.len());
            if columns_count > DB_MAX_COLUMNS {
                return Err(DbQueryError::post_send_lost(append_note(
                    &format!("MySQL returned more than {DB_MAX_COLUMNS} columns."),
                    note,
                )));
            }

            let capture_this = !is_execute && first_rows.is_none();
            let mut rows_json = Vec::new();
            let mut row_count_this = 0usize;

            while let Some(row) = qr
                .next()
                .await
                .map_err(|e| map_mysql_error(e, &sql, note, &password, &limit_state))?
            {
                row_count_this += 1;
                cells_count = cells_count.saturating_add(cols.len());
                if row_count_this > row_cap {
                    let advice = if is_execute {
                        ""
                    } else {
                        " Add a LIMIT clause or raise DB_QUERY_ROW_CAP."
                    };
                    return Err(DbQueryError::post_send_lost(append_note(
                        &format!("MySQL returned more than {row_cap} rows.{advice}"),
                        note,
                    )));
                }
                if cells_count > DB_MAX_CELLS {
                    return Err(DbQueryError::post_send_lost(append_note(
                        &format!("MySQL returned more than {DB_MAX_CELLS} values. Add a LIMIT clause or raise DB_QUERY_ROW_CAP."),
                        note,
                    )));
                }
                if capture_this {
                    let values = row.unwrap();
                    let mut obj = String::from("{");
                    for (idx, (col, val)) in cols.iter().zip(values.into_iter()).enumerate() {
                        if idx > 0 {
                            obj.push(',');
                        }
                        obj.push_str(&format_js_string(col.name_str().as_ref()));
                        obj.push(':');
                        let encoded = decode_mysql_value(col, val)
                            .map_err(|e| DbQueryError::query_error(append_note(&e, note)))?;
                        obj.push_str(&encoded);
                    }
                    obj.push('}');
                    rows_json.push(obj);
                }
            }
            if capture_this {
                first_rows = Some((cols, rows_json));
            }
            affected_rows = affected_rows.saturating_add(qr.affected_rows());
        }
        // Handle non-SELECT statements where `qr.is_empty()` is true immediately.
        if first_rows.is_none() {
            affected_rows = affected_rows.saturating_add(qr.affected_rows());
        }
        drop(qr);

        if is_execute || first_rows.is_none() {
            let json = format!(r#"{{"rows":[],"rowCount":{affected_rows},"fields":[]}}"#);
            return RawJson::from_string(json, 64)
                .map_err(|e| DbQueryError::query_error(e.to_string()));
        }

        let (cols, rows_json) = first_rows.unwrap();
        let mut fields_json = String::from("[");
        for (idx, col) in cols.iter().enumerate() {
            if idx > 0 {
                fields_json.push(',');
            }
            fields_json.push_str("{\"name\":");
            fields_json.push_str(&format_js_string(col.name_str().as_ref()));
            fields_json.push_str(",\"dataType\":");
            fields_json.push_str(&format_js_string(&mysql_column_type_name(col)));
            fields_json.push('}');
        }
        fields_json.push(']');

        let json = format!(
            r#"{{"rows":[{}],"rowCount":{},"fields":{fields_json}}}"#,
            rows_json.join(","),
            rows_json.len(),
        );
        RawJson::from_string(json, 1_024).map_err(|e| DbQueryError::query_error(e.to_string()))
    };

    let outcome = if let Some(ref rx) = params.cancel_rx {
        let mut crx = rx.clone();
        tokio::select! {
            _ = wait_for_cancel(&mut crx) => {
                Err(DbQueryError::cancelled())
            }
            res = tokio::time::timeout(stmt_timeout, run_fut) => {
                match res {
                    Ok(r) => r,
                    Err(_) => Err(DbQueryError::post_send_lost(append_note(
                        &format!("MySQL did not finish the statement within {} seconds.", stmt_timeout.as_secs_f64()),
                        note,
                    ))),
                }
            }
        }
    } else {
        match tokio::time::timeout(stmt_timeout, run_fut).await {
            Ok(r) => r,
            Err(_) => Err(DbQueryError::post_send_lost(append_note(
                &format!("MySQL did not finish the statement within {} seconds.", stmt_timeout.as_secs_f64()),
                note,
            ))),
        }
    };

    let _ = proxy_abort_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(1), conn.disconnect()).await;
    proxy_task.abort();
    outcome.map_err(|e| e.with_scrubbed_password(&params.password))
}
