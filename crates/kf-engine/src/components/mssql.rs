use std::time::Duration;

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use futures_util::TryStreamExt;
use tiberius::{
    AuthMethod, Client, Column, ColumnData, ColumnType, Config, EncryptionLevel, FromSql, Query,
    QueryItem,
};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

use crate::components::db_limit::{
    append_note, encode_node_buffer, mssql_number_proves_refusal, resolve_row_cap, scrub_password,
    DbQueryError, LimitedStream, StreamLimitState, CHANGE_MAY_BE_APPLIED, DB_DEADLINE_GRACE_MS,
    DB_MAX_CELLS, DB_MAX_COLUMNS, DB_MAX_RESULTS, DB_MAX_UNRETURNED_ROWS, MAY_BE_APPLIED,
};
use crate::components::postgres::{classify_sql_effect, POSTGRES_DEFAULT_QUERY_TIMEOUT_MS};
use crate::hash::{format_js_number, format_js_string};
use crate::http_guard::{resolve_and_validate_host, EffectWitness};
use crate::raw_json::RawJson;

pub const MSSQL_CONNECT_TIMEOUT_MS: u64 = 15_000;
const MAX_REDIRECTS: usize = 4;
const MAX_CONNECTIONS: usize = 10;

#[derive(Debug, Clone)]
pub struct MssqlQueryParams {
    pub server: String,
    pub port: u16,
    pub database: String,
    pub user: String,
    pub password: String,
    pub sql: String,
    pub operation: String,
    pub allow_private_ips: bool,
    /// Only an explicit `false` disables TLS encryption (`mssql.client.ts`).
    pub encrypt: bool,
    pub extra_ca_cert_der: Option<Vec<u8>>,
    pub row_cap: usize,
    pub parameters: Vec<serde_json::Value>,
    pub timeout_ms: u64,
    pub cancel_rx: Option<watch::Receiver<bool>>,
}

impl Default for MssqlQueryParams {
    fn default() -> Self {
        Self {
            server: String::new(),
            port: 1433,
            database: String::new(),
            user: String::new(),
            password: String::new(),
            sql: String::new(),
            operation: "query".to_string(),
            allow_private_ips: false,
            encrypt: true,
            extra_ca_cert_der: None,
            row_cap: resolve_row_cap(),
            parameters: Vec::new(),
            timeout_ms: POSTGRES_DEFAULT_QUERY_TIMEOUT_MS,
            cancel_rx: None,
        }
    }
}

/// Map `tiberius::ColumnType` to tedious/mssql human-readable type names.
fn mssql_column_type_name(col: &Column) -> &'static str {
    match col.column_type() {
        ColumnType::Null => "Null",
        ColumnType::Bit | ColumnType::Bitn => "Bit",
        ColumnType::Int1 => "TinyInt",
        ColumnType::Int2 => "SmallInt",
        ColumnType::Int4 => "Int",
        ColumnType::Int8 => "BigInt",
        ColumnType::Intn => "Int",
        ColumnType::Float4 => "Real",
        ColumnType::Float8 | ColumnType::Floatn => "Float",
        ColumnType::Money => "Money",
        ColumnType::Money4 => "SmallMoney",
        ColumnType::Decimaln => "Decimal",
        ColumnType::Numericn => "Numeric",
        ColumnType::Datetime4 => "SmallDateTime",
        ColumnType::Datetime | ColumnType::Datetimen => "DateTime",
        ColumnType::Daten => "Date",
        ColumnType::Timen => "Time",
        ColumnType::Datetime2 => "DateTime2",
        ColumnType::DatetimeOffsetn => "DateTimeOffset",
        ColumnType::Guid => "UniqueIdentifier",
        ColumnType::BigVarBin | ColumnType::BigBinary => "VarBinary",
        ColumnType::BigVarChar | ColumnType::BigChar => "VarChar",
        ColumnType::NVarchar | ColumnType::NChar => "NVarChar",
        ColumnType::Xml => "Xml",
        ColumnType::Text => "Text",
        ColumnType::NText => "NText",
        ColumnType::Image => "Image",
        ColumnType::Udt => "UDT",
        ColumnType::SSVariant => "Variant",
    }
}

fn format_chrono_utc(dt: DateTime<Utc>) -> String {
    format!("\"{}Z\"", dt.format("%Y-%m-%dT%H:%M:%S%.3f"))
}

fn decode_mssql_column(data: &ColumnData<'_>) -> Result<String, String> {
    match data {
        ColumnData::U8(v) => Ok(v.map(|x| x.to_string()).unwrap_or_else(|| "null".into())),
        ColumnData::I16(v) => Ok(v.map(|x| x.to_string()).unwrap_or_else(|| "null".into())),
        ColumnData::I32(v) => Ok(v.map(|x| x.to_string()).unwrap_or_else(|| "null".into())),
        // Match tedious/mssql: BIGINT returned as decimal string to preserve precision.
        ColumnData::I64(v) => Ok(v
            .map(|x| format_js_string(&x.to_string()))
            .unwrap_or_else(|| "null".into())),
        ColumnData::F32(v) => Ok(v
            .map(|f| {
                if !f.is_finite() {
                    "null".to_string()
                } else {
                    let s = f.to_string();
                    format_js_number(s.parse::<f64>().unwrap_or(f as f64))
                }
            })
            .unwrap_or_else(|| "null".into())),
        ColumnData::F64(v) => Ok(v.map(format_js_number).unwrap_or_else(|| "null".into())),
        ColumnData::Bit(v) => Ok(v
            .map(|b| if b { "true" } else { "false" }.to_string())
            .unwrap_or_else(|| "null".into())),
        ColumnData::String(v) => Ok(v
            .as_deref()
            .map(format_js_string)
            .unwrap_or_else(|| "null".into())),
        ColumnData::Guid(v) => Ok(v
            .map(|u| format_js_string(&u.to_string().to_uppercase()))
            .unwrap_or_else(|| "null".into())),
        ColumnData::Binary(v) => Ok(v
            .as_deref()
            .map(encode_node_buffer)
            .unwrap_or_else(|| "null".into())),
        ColumnData::Numeric(v) => Ok(v
            .map(|n| {
                let s = n.to_string();
                match s.parse::<f64>() {
                    Ok(f) if f.is_finite() => format_js_number(f),
                    _ => format_js_string(&s),
                }
            })
            .unwrap_or_else(|| "null".into())),
        ColumnData::Xml(v) => Ok(v
            .as_deref()
            .map(|x| format_js_string(x.as_ref()))
            .unwrap_or_else(|| "null".into())),
        ColumnData::DateTime(v) => {
            if let Some(dt) = v {
                let ndt = NaiveDateTime::from_sql(&ColumnData::DateTime(Some(*dt)))
                    .map_err(|e| format!("MSSQL DateTime decode failed: {e}"))?;
                Ok(ndt
                    .map(|d| format_chrono_utc(d.and_utc()))
                    .unwrap_or_else(|| "null".into()))
            } else {
                Ok("null".into())
            }
        }
        ColumnData::SmallDateTime(v) => {
            if let Some(dt) = v {
                let ndt = NaiveDateTime::from_sql(&ColumnData::SmallDateTime(Some(*dt)))
                    .map_err(|e| format!("MSSQL SmallDateTime decode failed: {e}"))?;
                Ok(ndt
                    .map(|d| format_chrono_utc(d.and_utc()))
                    .unwrap_or_else(|| "null".into()))
            } else {
                Ok("null".into())
            }
        }
        ColumnData::Date(v) => {
            if let Some(d) = v {
                let nd = NaiveDate::from_sql(&ColumnData::Date(Some(*d)))
                    .map_err(|e| format!("MSSQL Date decode failed: {e}"))?;
                Ok(nd
                    .map(|date| format!("\"{}T00:00:00.000Z\"", date.format("%Y-%m-%d")))
                    .unwrap_or_else(|| "null".into()))
            } else {
                Ok("null".into())
            }
        }
        ColumnData::Time(v) => {
            if let Some(t) = v {
                let nt = NaiveTime::from_sql(&ColumnData::Time(Some(*t)))
                    .map_err(|e| format!("MSSQL Time decode failed: {e}"))?;
                Ok(nt
                    .map(|time| format!("\"1970-01-01T{}Z\"", time.format("%H:%M:%S%.3f")))
                    .unwrap_or_else(|| "null".into()))
            } else {
                Ok("null".into())
            }
        }
        ColumnData::DateTime2(v) => {
            if let Some(dt) = v {
                let ndt = NaiveDateTime::from_sql(&ColumnData::DateTime2(Some(*dt)))
                    .map_err(|e| format!("MSSQL DateTime2 decode failed: {e}"))?;
                Ok(ndt
                    .map(|d| format_chrono_utc(d.and_utc()))
                    .unwrap_or_else(|| "null".into()))
            } else {
                Ok("null".into())
            }
        }
        ColumnData::DateTimeOffset(v) => {
            if let Some(dt) = v {
                // SQL Server TDS stores DATETIMEOFFSET's `datetime2` component ALREADY in UTC,
                // plus the original timezone offset in minutes (-14:00..=+14:00).
                // tiberius 0.13's `DateTime::<Utc>::from_sql` mistakenly subtracts `offset` a
                // second time, shifting UTC instants by `-offset` (verified vs live SQL Server
                // & Node tedious/mssql). Decode `dt.datetime2()` directly as UTC after checking
                // the offset bounds.
                let off_min = dt.offset();
                if !(-840..=840).contains(&off_min) {
                    return Err(format!(
                        "MSSQL DateTimeOffset offset {off_min} minutes is outside -14:00..=+14:00"
                    ));
                }
                let ndt = NaiveDateTime::from_sql(&ColumnData::DateTime2(Some(dt.datetime2())))
                    .map_err(|e| format!("MSSQL DateTimeOffset decode failed: {e}"))?;
                Ok(ndt
                    .map(|d| format_chrono_utc(d.and_utc()))
                    .unwrap_or_else(|| "null".into()))
            } else {
                Ok("null".into())
            }
        }
    }
}

fn bind_json_param(query: &mut Query<'_>, val: &serde_json::Value) {
    match val {
        serde_json::Value::Null => query.bind(Option::<String>::None),
        serde_json::Value::Bool(b) => query.bind(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if let Ok(i32v) = i32::try_from(i) {
                    query.bind(i32v);
                } else {
                    query.bind(i);
                }
            } else {
                query.bind(n.as_f64().unwrap_or(f64::NAN));
            }
        }
        serde_json::Value::String(s) => query.bind(s.clone()),
        other => query.bind(other.to_string()),
    }
}

async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn map_mssql_error(
    err: tiberius::error::Error,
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
    if let tiberius::error::Error::Server(ref te) = err {
        if mssql_number_proves_refusal(te.code(), te.procedure(), sql) {
            return DbQueryError::refused(raw_msg);
        }
    }
    DbQueryError::query_error(append_note(&raw_msg, note))
}

fn build_mssql_config(params: &MssqlQueryParams, servername: &str, port: u16) -> Config {
    let mut cfg = Config::new();
    cfg.host(servername);
    cfg.port(port);
    if !params.database.is_empty() {
        cfg.database(&params.database);
    }
    cfg.authentication(AuthMethod::sql_server(&params.user, &params.password));
    if params.encrypt {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        cfg.encryption(EncryptionLevel::Required);
        cfg.hostname_in_certificate(servername);
        cfg.trust_webpki_roots();
        if let Some(ref ca_der) = params.extra_ca_cert_der {
            cfg.trust_cert_ca_bundle(ca_der.clone());
        }
    } else {
        cfg.encryption(EncryptionLevel::NotSupported);
    }
    let connect_ms = params.timeout_ms.max(1).min(MSSQL_CONNECT_TIMEOUT_MS);
    cfg.handshake_timeout(Some(Duration::from_millis(connect_ms)));
    cfg.command_timeout(Some(Duration::from_millis(params.timeout_ms.max(1))));
    cfg
}

/// Connect to MSSQL at the address that was checked, with validated TDS routing redirects
/// (up to `MAX_REDIRECTS = 4`, `MAX_CONNECTIONS = 10`, checking every redirected host via
/// `resolve_and_validate_host`).
async fn connect_with_redirects(
    params: &MssqlQueryParams,
    limit_state: &StreamLimitState,
) -> Result<(String, u16, Client<Compat<LimitedStream<TcpStream>>>), DbQueryError> {
    let mut cur_host = params.server.clone();
    let mut cur_port = params.port;
    let mut redirects = 0usize;
    let mut connections = 0usize;

    let connect_ms = params.timeout_ms.max(1).min(MSSQL_CONNECT_TIMEOUT_MS);
    let connect_deadline = Duration::from_millis(connect_ms.saturating_add(DB_DEADLINE_GRACE_MS));

    loop {
        connections += 1;
        if connections > MAX_CONNECTIONS {
            return Err(DbQueryError::pre_connect(format!(
                "SQL Server refused, ended or redirected {MAX_CONNECTIONS} connections."
            )));
        }
        let (servername, ips, _) = resolve_and_validate_host(
            &cur_host,
            cur_port,
            params.allow_private_ips,
            Duration::from_secs(5),
        )
        .await
        .map_err(|e| DbQueryError::pre_connect(e.to_string()).with_scrubbed_password(&params.password))?;

        let mut tcp_opt = None;
        let mut last_err = String::new();
        for &target_ip in &ips {
            match tokio::time::timeout(
                Duration::from_millis(connect_ms),
                TcpStream::connect((target_ip, cur_port)),
            )
            .await
            {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    tcp_opt = Some(s);
                    break;
                }
                Ok(Err(e)) => last_err = e.to_string(),
                Err(_) => {
                    last_err = format!(
                        "SQL Server did not accept the connection within {} seconds.",
                        connect_ms / 1000
                    )
                }
            }
        }
        let tcp = tcp_opt.ok_or_else(|| {
            DbQueryError::pre_connect(format!("mssql connect failed: {last_err}"))
                .with_scrubbed_password(&params.password)
        })?;

        let guarded = LimitedStream::new(tcp, limit_state.clone()).compat_write();
        let cfg = build_mssql_config(params, &servername, cur_port);
        let connect_res = tokio::time::timeout(connect_deadline, Client::connect(cfg, guarded))
            .await
            .map_err(|_| {
                DbQueryError::pre_connect(format!(
                    "SQL Server did not accept the connection within {} seconds.",
                    connect_deadline.as_secs_f64()
                ))
            })?;

        match connect_res {
            Ok(client) => return Ok((servername, cur_port, client)),
            Err(tiberius::error::Error::Routing { host, port }) => {
                redirects += 1;
                if redirects > MAX_REDIRECTS {
                    return Err(DbQueryError::pre_connect(format!(
                        "SQL Server sent the client to another server more than {MAX_REDIRECTS} times."
                    )));
                }
                cur_host = host;
                cur_port = port;
            }
            Err(e) => {
                let msg = if let Some(lm) = limit_state.take_failure() {
                    lm
                } else {
                    scrub_password(&e.to_string(), &params.password)
                };
                return Err(DbQueryError::pre_connect(msg).with_scrubbed_password(&params.password));
            }
        }
    }
}

pub async fn run_mssql_query(
    params: &MssqlQueryParams,
    witness: &EffectWitness,
) -> Result<RawJson, DbQueryError> {
    if params
        .cancel_rx
        .as_ref()
        .is_some_and(|rx| *rx.borrow())
    {
        return Err(DbQueryError::cancelled());
    }

    let limit_state = StreamLimitState::new("SQL Server");
    let (servername, connected_port, mut client) = if let Some(ref rx) = params.cancel_rx {
        let mut crx = rx.clone();
        tokio::select! {
            _ = wait_for_cancel(&mut crx) => return Err(DbQueryError::cancelled()),
            res = connect_with_redirects(params, &limit_state) => res?,
        }
    } else {
        connect_with_redirects(params, &limit_state).await?
    };

    limit_state.mark_login_done();

    let effect = classify_sql_effect(&params.sql);
    witness.record(
        format!("mssql://{}:{}/{}", servername, connected_port, params.database),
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
    let row_cap = if is_execute {
        DB_MAX_UNRETURNED_ROWS
    } else {
        params.row_cap.max(1)
    };
    let stmt_timeout = Duration::from_millis(params.timeout_ms.max(1).saturating_add(DB_DEADLINE_GRACE_MS));
    let sql = params.sql.clone();
    let password = params.password.clone();

    let run_fut = async {
        let mut query = Query::new(sql.as_str());
        for p in &params.parameters {
            bind_json_param(&mut query, p);
        }

        if is_execute {
            let res = query
                .execute(&mut client)
                .await
                .map_err(|e| map_mssql_error(e, &sql, note, &password, &limit_state))?;
            let count = res.rows_affected().first().copied().unwrap_or(0);
            let json = format!(r#"{{"rows":[],"rowCount":{count},"fields":[]}}"#);
            return RawJson::from_string(json, 64)
                .map_err(|e| DbQueryError::query_error(e.to_string()));
        }

        let mut stream = query
            .query(&mut client)
            .await
            .map_err(|e| map_mssql_error(e, &sql, note, &password, &limit_state))?;

        let mut results_count = 0usize;
        let mut columns_count = 0usize;
        let mut cells_count = 0usize;
        let mut first_cols: Option<Vec<(String, &'static str)>> = None;
        let mut rows_json: Vec<String> = Vec::new();
        let mut row_count_cur = 0usize;
        let mut in_first_result = false;

        while let Some(item) = stream
            .try_next()
            .await
            .map_err(|e| map_mssql_error(e, &sql, note, &password, &limit_state))?
        {
            match item {
                QueryItem::Metadata(meta) => {
                    results_count += 1;
                    if results_count > DB_MAX_RESULTS {
                        return Err(DbQueryError::post_send_lost(append_note(
                            &format!("SQL Server returned more than {DB_MAX_RESULTS} results."),
                            note,
                        )));
                    }
                    let cols = meta.columns();
                    columns_count = columns_count.saturating_add(cols.len());
                    if columns_count > DB_MAX_COLUMNS {
                        return Err(DbQueryError::post_send_lost(append_note(
                            &format!("SQL Server returned more than {DB_MAX_COLUMNS} columns."),
                            note,
                        )));
                    }
                    row_count_cur = 0;
                    if first_cols.is_none() {
                        first_cols = Some(
                            cols.iter()
                                .map(|c| (c.name().to_string(), mssql_column_type_name(c)))
                                .collect(),
                        );
                        in_first_result = true;
                    } else {
                        in_first_result = false;
                    }
                }
                QueryItem::Row(row) => {
                    let ncols = row.columns().len();
                    row_count_cur += 1;
                    cells_count = cells_count.saturating_add(ncols);
                    if row_count_cur > row_cap {
                        return Err(DbQueryError::post_send_lost(append_note(
                            &format!(
                                "SQL Server returned more than {row_cap} rows. Add a TOP clause or raise DB_QUERY_ROW_CAP."
                            ),
                            note,
                        )));
                    }
                    if cells_count > DB_MAX_CELLS {
                        return Err(DbQueryError::post_send_lost(append_note(
                            &format!(
                                "SQL Server returned more than {DB_MAX_CELLS} values. Add a TOP clause or raise DB_QUERY_ROW_CAP."
                            ),
                            note,
                        )));
                    }
                    if in_first_result {
                        let col_names: Vec<String> =
                            row.columns().iter().map(|c| c.name().to_string()).collect();
                        let mut obj = String::from("{");
                        for (idx, (col_name, val)) in col_names.iter().zip(row.into_iter()).enumerate() {
                            if idx > 0 {
                                obj.push(',');
                            }
                            obj.push_str(&format_js_string(col_name));
                            obj.push(':');
                            let encoded = decode_mssql_column(&val)
                                .map_err(|e| DbQueryError::query_error(append_note(&e, note)))?;
                            obj.push_str(&encoded);
                        }
                        obj.push('}');
                        rows_json.push(obj);
                    }
                }
            }
        }

        let mut fields_json = String::from("[");
        if let Some(cols) = first_cols {
            for (idx, (name, dtype)) in cols.iter().enumerate() {
                if idx > 0 {
                    fields_json.push(',');
                }
                fields_json.push_str("{\"name\":");
                fields_json.push_str(&format_js_string(name));
                fields_json.push_str(",\"dataType\":");
                fields_json.push_str(&format_js_string(dtype));
                fields_json.push('}');
            }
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
            _ = wait_for_cancel(&mut crx) => Err(DbQueryError::cancelled()),
            res = tokio::time::timeout(stmt_timeout, run_fut) => {
                match res {
                    Ok(r) => r,
                    Err(_) => Err(DbQueryError::post_send_lost(append_note(
                        &format!("SQL Server did not finish the statement within {} seconds.", stmt_timeout.as_secs_f64()),
                        note,
                    ))),
                }
            }
        }
    } else {
        match tokio::time::timeout(stmt_timeout, run_fut).await {
            Ok(r) => r,
            Err(_) => Err(DbQueryError::post_send_lost(append_note(
                &format!("SQL Server did not finish the statement within {} seconds.", stmt_timeout.as_secs_f64()),
                note,
            ))),
        }
    };

    outcome.map_err(|e| e.with_scrubbed_password(&params.password))
}
