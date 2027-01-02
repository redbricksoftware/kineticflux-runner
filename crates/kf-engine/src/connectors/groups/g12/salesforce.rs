//! Salesforce connector (G12, 6 steps).
//! Direct REST / SOQL port of `runner/src/connectors/salesforce/*` (zero `jsforce`).

use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use super::common::{build_qs, fetch_no_accept, redact_auth_tokens};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_nonempty_str, path_seg, req_str_input,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::{js_as_record, normalize_base_url};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough_dynamic};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "salesforce";
const NAME: &str = "Salesforce";
const API_VERSION: &str = "v50.0";
const TIMEOUT_MS: u64 = 30_000;
const MINT_UNAVAILABLE: &str = "Salesforce connection resolved without a server-minted access token. This usually means the connected app does not have the Client Credentials flow enabled with a run-as user, or Salesforce rejected the Consumer Key/Secret. Re-test the connection in Settings → Connectors.";

const AUTH_ERROR_CODES: &[&str] = &[
    "INVALID_LOGIN",
    "INVALID_SESSION_ID",
    "AUTHENTICATION_REQUIRED",
    "LOGIN_MUST_USE_SECURITY_TOKEN",
    "API_DISABLED_FOR_ORG",
    "REQUEST_LIMIT_EXCEEDED",
    "invalid_client",
    "invalid_client_id",
    "invalid_grant",
];

fn validate_my_domain_url(url: &str) -> Result<(), ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if RE
        .get_or_init(|| Regex::new(r"^https://([A-Za-z0-9-]+\.)*salesforce\.com(/.*)?$").unwrap())
        .is_match(url)
    {
        Ok(())
    } else {
        Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "INVALID_MY_DOMAIN_URL: myDomainUrl must be an https:// URL on a salesforce.com host (e.g. https://acme.my.salesforce.com or https://acme--uat.sandbox.my.salesforce.com).",
        ))
    }
}

fn redact_sf(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let s1 = redact_auth_tokens(s);
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9]{15,18}![A-Za-z0-9._-]{32,}").unwrap())
        .replace_all(&s1, "[redacted-salesforce-session]")
        .into_owned()
}

fn api_name(name: &str, value: &str) -> Result<String, ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if RE
        .get_or_init(|| Regex::new(r"^[A-Za-z]\w*$").unwrap())
        .is_match(value)
    {
        Ok(value.to_string())
    } else {
        Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("{name} is not a Salesforce API name (letters, digits and _, starting with a letter)"),
        ))
    }
}

fn record_id_of(value: &str) -> Result<String, ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if RE
        .get_or_init(|| Regex::new(r"^[A-Za-z0-9]+$").unwrap())
        .is_match(value)
    {
        Ok(value.to_string())
    } else {
        Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "recordId is not a Salesforce record ID (letters and digits only)",
        ))
    }
}

fn locator_of(next_url: &str) -> Result<String, ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let trimmed = crate::input_schema::js_trim(next_url);
    RE.get_or_init(|| Regex::new(r"(?:^|/)([A-Za-z0-9]+-\d+)$").unwrap())
        .captures(trimmed)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .ok_or_else(|| {
            ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "INVALID_NEXT_RECORDS_URL: not a URL for the next records of a query",
            )
        })
}

fn escape_soql_string(s: &str) -> String {
    let esc = s
        .replace('\\', "\\\\")
        .replace('\'', "\\'")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("'{esc}'")
}

fn soql_literal(val: &Value, name: &str) -> Result<String, ConnectorError> {
    match val {
        Value::Null => Ok("null".to_string()),
        Value::String(s) => Ok(escape_soql_string(s)),
        Value::Bool(b) => Ok(if *b { "TRUE" } else { "FALSE" }.to_string()),
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(f64::NAN);
            if !f.is_finite() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("INVALID_BINDING: Binding :{name} must be a finite number"),
                ));
            }
            Ok(crate::hash::format_js_number(f))
        }
        _ => Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "INVALID_BINDING: Binding :{name} has unsupported type object (arrays and objects are not supported; expand IN clauses in the caller)."
            ),
        )),
    }
}

fn substitute_soql_bindings(soql: &str, bindings: &serde_json::Map<String, Value>) -> Result<String, ConnectorError> {
    static RE_BIND: OnceLock<Regex> = OnceLock::new();
    let re = RE_BIND.get_or_init(|| Regex::new(r"^:([A-Za-z_][A-Za-z0-9_]*)").unwrap());
    let mut out = String::with_capacity(soql.len());
    let mut in_lit = false;
    let mut chars = soql.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if in_lit {
            if ch == '\\' {
                out.push(ch);
                if let Some((_, next_ch)) = chars.next() {
                    out.push(next_ch);
                }
                continue;
            }
            out.push(ch);
            if ch == '\'' {
                in_lit = false;
            }
            continue;
        }
        if ch == '\'' {
            in_lit = true;
            out.push(ch);
            continue;
        }
        if ch == ':'
            && let Some(cap) = re.captures(&soql[idx..])
        {
            let name = cap.get(1).unwrap().as_str();
            let Some(val) = bindings.get(name) else {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("MISSING_BINDING: SOQL references :{name} but no binding was provided"),
                ));
            };
            out.push_str(&soql_literal(val, name)?);
            for _ in 0..name.chars().count() {
                chars.next();
            }
            continue;
        }
        out.push(ch);
    }
    Ok(out)
}

fn wrap_sf_http_error(status: u16, json_body: Option<&Value>, text: &str) -> ConnectorError {
    let (err_code, raw_msg) = if let Some(arr) = json_body.and_then(Value::as_array) {
        if let Some(first) = arr.first() {
            let c = str_val(prop(first, "errorCode"), "");
            let m = str_val(prop(first, "message"), "");
            (c, m)
        } else {
            (String::new(), String::new())
        }
    } else if let Some(obj) = json_body.filter(|v| v.is_object()) {
        let c = str_val(prop(obj, "errorCode"), "");
        let m = str_val(prop(obj, "message").or_else(|| prop(obj, "error_description")), "");
        let c = if c.is_empty() && status == 401 {
            str_val(prop(obj, "error"), "")
        } else {
            c
        };
        (c, m)
    } else {
        (String::new(), text.to_string())
    };
    let clean_msg = redact_sf(if raw_msg.is_empty() {
        text
    } else {
        &raw_msg
    });
    let is_auth = status == 401
        || AUTH_ERROR_CODES.contains(&err_code.as_str())
        || clean_msg.to_ascii_uppercase().contains("INVALID_SESSION_ID");
    let code_prefix = if err_code.is_empty() {
        "Error"
    } else {
        err_code.as_str()
    };
    let ce_code = if is_auth {
        "CONNECTOR_AUTH_FAILED"
    } else {
        "CONNECTOR_API_ERROR"
    };
    let mut err = ConnectorError::plain(ce_code, VENDOR, format!("{code_prefix}: {clean_msg}"));
    err.retryable = false;
    err.status = Some(status);
    err.vendor_error = Some(clean_msg);
    err
}

struct SfSession {
    my_domain: String,
    consumer_key: String,
    consumer_secret: String,
    instance_url: String,
    access_token: String,
    can_refresh: bool,
}

async fn sf_mint_token(
    ctx: &ConnectorContext<'_>,
    my_domain: &str,
    consumer_key: &str,
    consumer_secret: &str,
) -> Result<(String, String), ConnectorError> {
    let token_url = format!("{}/services/oauth2/token", normalize_base_url(my_domain));
    let form = build_qs(&[
        ("grant_type", "client_credentials"),
        ("client_id", consumer_key),
        ("client_secret", consumer_secret),
    ]);
    let reply = fetch_no_accept(
        VENDOR,
        ctx,
        &token_url,
        "POST",
        &[],
        &[("content-type", "application/x-www-form-urlencoded")],
        None,
        Some(Bytes::from(form.into_bytes())),
        TIMEOUT_MS,
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(wrap_sf_http_error(
            reply.status,
            reply.json.as_ref(),
            &reply.text,
        ));
    }
    let data = reply
        .json
        .filter(|v| v.is_object() || v.is_array())
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))?;
    let inst = str_val(prop(&data, "instance_url"), "");
    let tok = str_val(prop(&data, "access_token"), "");
    validate_my_domain_url(&inst)?;
    Ok((normalize_base_url(&inst), tok))
}

async fn sf_session(ctx: &ConnectorContext<'_>) -> Result<SfSession, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["SALESFORCE_CLIENT_CREDENTIALS"])?;
    let my_domain = cred_str(conn, "myDomainUrl");
    let consumer_key = cred_str(conn, "consumerKey");
    let consumer_secret = cred_str(conn, "consumerSecret");
    let existing_token = cred_str(conn, "accessToken");
    let existing_instance = cred_str(conn, "instanceUrl");

    if my_domain.is_empty() || consumer_key.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "MISSING_CREDENTIALS: Salesforce My Domain URL, Consumer Key, and Consumer Secret are required",
        ));
    }
    if !existing_token.is_empty() && !existing_instance.is_empty() {
        validate_my_domain_url(my_domain)?;
        validate_my_domain_url(existing_instance)?;
        return Ok(SfSession {
            my_domain: my_domain.to_string(),
            consumer_key: consumer_key.to_string(),
            consumer_secret: consumer_secret.to_string(),
            instance_url: normalize_base_url(existing_instance),
            access_token: existing_token.to_string(),
            can_refresh: !consumer_secret.is_empty(),
        });
    }
    if consumer_secret.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "MISSING_CREDENTIALS: Salesforce My Domain URL, Consumer Key, and Consumer Secret are required",
        ));
    }
    validate_my_domain_url(my_domain)?;
    let (instance_url, access_token) =
        sf_mint_token(ctx, my_domain, consumer_key, consumer_secret).await?;
    Ok(SfSession {
        my_domain: my_domain.to_string(),
        consumer_key: consumer_key.to_string(),
        consumer_secret: consumer_secret.to_string(),
        instance_url,
        access_token,
        can_refresh: true,
    })
}

async fn sf_req(
    ctx: &ConnectorContext<'_>,
    sess: &SfSession,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<(u16, Option<Value>), ConnectorError> {
    let mut token = sess.access_token.clone();
    let mut refreshed = false;
    let can_retry_transient = method == "GET" || method == "DELETE";
    let mut transient_retries = 0usize;
    loop {
        let url = format!("{}{path}", sess.instance_url);
        let auth_owned;
        let auth: &[ConnectorAuth] = if token.is_empty() {
            &[]
        } else {
            auth_owned = [ConnectorAuth::prefixed_authorization("Bearer", &token)];
            &auth_owned
        };
        let reply = fetch_no_accept(
            VENDOR,
            ctx,
            &url,
            method,
            auth,
            &[],
            body,
            None,
            TIMEOUT_MS,
            writes,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            if can_retry_transient
                && (reply.status == 429 || reply.status >= 500)
                && transient_retries < 5
            {
                transient_retries += 1;
                continue;
            }
            if reply.status == 401 && sess.can_refresh {
                if refreshed {
                    let msg = "Unable to refresh session due to: INVALID_SESSION_ID: Salesforce refuses a new access token as well.";
                    let mut err = ConnectorError::plain(
                        "CONNECTOR_AUTH_FAILED",
                        VENDOR,
                        format!("INVALID_SESSION_ID: {msg}"),
                    );
                    err.vendor_error = Some(msg.to_string());
                    return Err(err);
                }
                refreshed = true;
                match sf_mint_token(
                    ctx,
                    &sess.my_domain,
                    &sess.consumer_key,
                    &sess.consumer_secret,
                )
                .await
                {
                    Ok((_, new_tok)) => {
                        token = new_tok;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            return Err(wrap_sf_http_error(
                reply.status,
                reply.json.as_ref(),
                &reply.text,
            ));
        }
        if reply.status == 204 {
            return Ok((reply.status, None));
        }
        if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
            return Err(unreadable_answer(VENDOR, NAME, writes, true));
        }
        let v = reply
            .json
            .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))?;
        return Ok((reply.status, Some(v)));
    }
}

fn check_saved(what: &str, result: Option<&Value>) -> Result<Value, ConnectorError> {
    let Some(r) = result else {
        return Err(unreadable_answer(VENDOR, NAME, true, false));
    };
    let single = if let Some(arr) = r.as_array() {
        arr.first().cloned().unwrap_or(Value::Null)
    } else {
        r.clone()
    };
    let single_rec = js_as_record(&single);
    match prop(&single_rec, "success") {
        Some(Value::Bool(true)) => Ok(single_rec),
        Some(Value::Bool(false)) => {
            let reasons: Vec<String> = prop(&single_rec, "errors")
                .map(as_array)
                .unwrap_or(&[])
                .iter()
                .filter_map(|e| {
                    let c = str_val(
                        prop(e, "statusCode").or_else(|| prop(e, "errorCode")),
                        "",
                    );
                    let m = if let Some(s) = e.as_str() {
                        s.to_string()
                    } else {
                        str_val(prop(e, "message"), "")
                    };
                    match (c.is_empty(), m.is_empty()) {
                        (true, true) => None,
                        (false, true) => Some(c),
                        (true, false) => Some(m),
                        (false, false) => Some(format!("{c}: {m}")),
                    }
                })
                .collect();
            let reason = if reasons.is_empty() {
                "Salesforce gave no reason".to_string()
            } else {
                redact_sf(&reasons.join("; "))
            };
            let mut err = ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Salesforce did not {what} the record: {reason}"),
            );
            err.vendor_error = Some(reason);
            Err(err)
        }
        _ => Err(unreadable_answer(VENDOR, NAME, true, false)),
    }
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SALESFORCE_CLIENT_CREDENTIALS"])?;
        let inst = cred_str(conn, "instanceUrl");
        let tok = cred_str(conn, "accessToken");
        if inst.is_empty() || tok.is_empty() {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                MINT_UNAVAILABLE,
            ));
        }
        let base = normalize_base_url(inst);
        run_passthrough_dynamic(
            ctx,
            VENDOR,
            "Salesforce API Request",
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {tok}"))],
            vec![],
        )
        .await
    })
}

fn query<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sess = sf_session(ctx).await?;
        let soql_raw = req_str_input(ctx, "soql");
        let final_soql = if let Some(b) = ctx.inputs.get("bindings").and_then(Value::as_object) {
            substitute_soql_bindings(soql_raw, b)?
        } else {
            soql_raw.to_string()
        };
        let path = if let Some(next_url) = opt_nonempty_str(ctx, "nextRecordsUrl") {
            let loc = locator_of(next_url)?;
            format!("/services/data/{API_VERSION}/query/{loc}")
        } else {
            let qs = build_qs(&[("q", &final_soql)]).replace('+', "%20");
            format!("/services/data/{API_VERSION}/query?{qs}")
        };
        let (status, data_opt) = sf_req(ctx, &sess, "GET", &path, None, false).await?;
        let data = match data_opt {
            Some(d) => d,
            None if status == 204 => {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "TypeError: Cannot read properties of undefined (reading 'totalSize')",
                ));
            }
            None => return Err(unreadable_answer(VENDOR, NAME, false, true)),
        };
        if !data.is_object() {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        }
        let Some(records) = prop(&data, "records").and_then(Value::as_array) else {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "TypeError: Cannot read properties of undefined (reading 'length')",
            ));
        };
        let records = records.clone();
        let total_size = prop(&data, "totalSize").cloned().unwrap_or_else(|| json!(0));
        let done = match prop(&data, "done") {
            None | Some(Value::Null) => Value::Bool(true),
            Some(v) => v.clone(),
        };
        let next_records_url = prop(&data, "nextRecordsUrl")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(Value::Null);
        Ok(json!({
            "records": records,
            "totalSize": total_size,
            "done": done,
            "nextRecordsUrl": next_records_url,
        }))
    })
}

fn create_record<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sess = sf_session(ctx).await?;
        let sobject = api_name("sobject", req_str_input(ctx, "sobject"))?;
        let fields = ctx.inputs.get("fields").cloned().unwrap_or_else(|| json!({}));
        let path = format!("/services/data/{API_VERSION}/sobjects/{sobject}");
        let (_, data) = sf_req(ctx, &sess, "POST", &path, Some(&fields), true).await?;
        let saved = check_saved("create", data.as_ref())?;
        let id = written_id(VENDOR, NAME, prop(&saved, "id"))?;
        Ok(json!({ "id": id, "success": true }))
    })
}

fn update_record<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sess = sf_session(ctx).await?;
        let sobject = api_name("sobject", req_str_input(ctx, "sobject"))?;
        let rec_id = record_id_of(req_str_input(ctx, "recordId"))?;
        let mut safe_fields = ctx
            .inputs
            .get("fields")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        safe_fields.remove("Id");
        safe_fields.remove("id");
        let path = format!("/services/data/{API_VERSION}/sobjects/{sobject}/{rec_id}");
        let (status, data) =
            sf_req(ctx, &sess, "PATCH", &path, Some(&Value::Object(safe_fields)), true).await?;
        let out_id = if status == 204 {
            rec_id
        } else {
            let saved = check_saved("update", data.as_ref())?;
            prop(&saved, "id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or(rec_id)
        };
        Ok(json!({ "id": out_id, "success": true }))
    })
}

fn upsert_record<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sess = sf_session(ctx).await?;
        let ext_field = api_name("externalIdField", req_str_input(ctx, "externalIdField"))?;
        let mut fields = ctx
            .inputs
            .get("fields")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let ext_val_raw = match fields.remove(&ext_field) {
            None | Some(Value::Null) => String::new(),
            Some(v) => super::common::val_to_str(Some(&v)),
        };
        let ext_seg = path_seg(VENDOR, &ext_field, &ext_val_raw)?;
        let sobject = api_name("sobject", req_str_input(ctx, "sobject"))?;
        let path = format!("/services/data/{API_VERSION}/sobjects/{sobject}/{ext_field}/{ext_seg}");
        let (status, data) =
            sf_req(ctx, &sess, "PATCH", &path, Some(&Value::Object(fields)), true).await?;
        if status == 204 {
            return Ok(json!({ "id": "", "created": false, "success": true }));
        }
        let saved = check_saved("upsert", data.as_ref())?;
        let id = prop(&saved, "id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let created = prop(&saved, "created") == Some(&Value::Bool(true));
        Ok(json!({ "id": id, "created": created, "success": true }))
    })
}

fn delete_record<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sess = sf_session(ctx).await?;
        let sobject = api_name("sobject", req_str_input(ctx, "sobject"))?;
        let rec_id = record_id_of(req_str_input(ctx, "recordId"))?;
        let path = format!("/services/data/{API_VERSION}/sobjects/{sobject}/{rec_id}");
        let (status, data) = sf_req(ctx, &sess, "DELETE", &path, None, true).await?;
        let out_id = if status == 204 {
            rec_id
        } else {
            let saved = check_saved("delete", data.as_ref())?;
            prop(&saved, "id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or(rec_id)
        };
        Ok(json!({ "id": out_id, "success": true }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("salesforce.salesforce_api_request", 1, api_request),
        action_entry("salesforce.salesforce_query", 2, RepeatSafety::ReadOnly, query),
        action_entry("salesforce.salesforce_create_record", 1, RepeatSafety::Unsafe, create_record),
        action_entry("salesforce.salesforce_update_record", 1, RepeatSafety::Idempotent, update_record),
        action_entry("salesforce.salesforce_upsert_record", 1, RepeatSafety::Idempotent, upsert_record),
        action_entry("salesforce.salesforce_delete_record", 1, RepeatSafety::Idempotent, delete_record),
    ]
}
