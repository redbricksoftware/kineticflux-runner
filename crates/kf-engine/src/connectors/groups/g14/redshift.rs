//! Group G14 — AWS Redshift Data connector (4 actions, `AWS_ACCESS_KEY`, JSON 1.1).

use bytes::Bytes;
use serde_json::{json, Map, Value};

use super::common::{
    aws_creds, aws_list_in, check_has_fields, check_json_answer, classify_aws_json_error,
    classify_aws_transport_err, cred_opt_str, cred_str, idempotency_key_base32_hex, js_nullish_or,
    parse_aws_json_error, parse_json_object_input, redact_redshift_token, run_idempotency_key,
    send_aws_signed, unreadable_aws, AWS_TIMEOUT_MS, STD_AWS_AUTH_ERRORS,
};
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "aws-redshift";
const SDK_NAME: &str = "AWS Redshift Data";
const LIST_NAME: &str = "AWS Redshift";
const SERVICE: &str = "redshift-data";
const THROTTLE_ERRORS: &[&str] = &["ThrottlingException", "RequestLimitExceeded"];
const NON_RETRY_ERRORS: &[&str] = &[
    "ValidationException",
    "ActiveStatementsExceededException",
    "ExecuteStatementException",
    "BatchExecuteStatementException",
    "ResourceNotFoundException",
    "DatabaseConnectionException",
];

async fn redshift_rpc(
    ctx: &ConnectorContext<'_>,
    target: &str,
    body: &Value,
    writes: bool,
    has_fields: &[&str],
) -> Result<Value, ConnectorError> {
    let conn = aws_creds(ctx, "AWS_ACCESS_KEY")?;
    let access_key = cred_str(conn, "accessKeyId");
    let secret_key = cred_str(conn, "secretAccessKey");
    let session_token = cred_opt_str(conn, "sessionToken");
    let region = cred_str(conn, "region");
    let url = format!("https://redshift-data.{region}.{}/", crate::aws_sigv4::aws_domain(region));
    let payload = serde_json::to_vec(body).unwrap_or_default();

    let resp = send_aws_signed(
        ctx,
        &url,
        "POST",
        "/",
        "",
        region,
        SERVICE,
        access_key,
        secret_key,
        session_token,
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", target),
        ],
        Bytes::from(payload),
        AWS_TIMEOUT_MS,
        3,
        3,
        true,
    )
    .await
    .map_err(|e| classify_aws_transport_err(VENDOR, &e, false, redact_redshift_token))?;

    let text = String::from_utf8_lossy(&resp.body).into_owned();
    if resp.status >= 300 {
        let (ename, emsg) = parse_aws_json_error(resp.status, &resp.headers, &text);
        return Err(classify_aws_json_error(
            VENDOR,
            resp.status,
            &ename,
            &emsg,
            STD_AWS_AUTH_ERRORS,
            THROTTLE_ERRORS,
            NON_RETRY_ERRORS,
            "CONNECTOR_API_ERROR",
            redact_redshift_token,
        ));
    }
    check_json_answer(VENDOR, SDK_NAME, writes, resp.status, &text)?;
    let parsed: Value = crate::raw_json::parse_json_slice_js(&resp.body)
        .map_err(|_| unreadable_aws(VENDOR, SDK_NAME, writes, false))?;
    if !has_fields.is_empty() {
        check_has_fields(VENDOR, SDK_NAME, writes, &parsed, has_fields)?;
    }
    Ok(parsed)
}

fn opt_truthy_str<'a>(ctx: &'a ConnectorContext<'a>, key: &str) -> Option<&'a str> {
    ctx.inputs
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn js_val_to_param_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                crate::hash::format_js_number(f)
            } else {
                n.to_string()
            }
        }
        other => other.to_string(),
    }
}

fn parse_named_parameters(raw: Option<&str>) -> Result<Option<Vec<Value>>, ConnectorError> {
    let Some(s) = raw.filter(|x| !js_trim(x).is_empty()) else {
        return Ok(None);
    };
    let map = parse_json_object_input(
        VENDOR,
        s,
        "parameters must be a valid JSON object string mapping :name → value",
        "parameters must be a JSON object (not an array or primitive)",
    )?;
    if map.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(map.len());
    for (k, v) in map {
        if v.is_null() || v.is_object() || v.is_array() {
            return Err(ConnectorError::plain(
                "",
                VENDOR,
                format!("Parameter \"{k}\" must be a primitive value (string, number, or boolean)"),
            ));
        }
        out.push(json!({ "name": k, "value": js_val_to_param_string(&v) }));
    }
    Ok(Some(out))
}

fn run_describe_statement<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let body = json!({ "Id": req_str_input(ctx, "statementId") });
        let result = redshift_rpc(ctx, "RedshiftData.DescribeStatement", &body, false, &["Id"]).await?;
        let status = js_nullish_or(result.get("Status"), json!(""));
        let is_finished = status
            .as_str()
            .is_some_and(|s| matches!(s, "FINISHED" | "FAILED" | "ABORTED"));
        let result_rows = match result.get("ResultRows") {
            Some(Value::Number(n)) => n
                .as_i64()
                .map(|i| json!(i.max(0)))
                .unwrap_or_else(|| json!(n)),
            None | Some(Value::Null) => json!(0),
            Some(other) => other.clone(),
        };
        Ok(json!({
            "status": status,
            "isFinished": is_finished,
            "error": js_nullish_or(result.get("Error"), json!("")),
            "hasResultSet": js_nullish_or(result.get("HasResultSet"), json!(false)),
            "resultRows": result_rows,
        }))
    })
}

fn run_execute_statement<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let cluster = opt_truthy_str(ctx, "clusterIdentifier");
        let workgroup = opt_truthy_str(ctx, "workgroupName");
        if cluster.is_none() && workgroup.is_none() {
            return Err(ConnectorError::plain(
                "",
                VENDOR,
                "Either clusterIdentifier or workgroupName must be provided",
            ));
        }
        let database = req_str_input(ctx, "database");
        let db_user = opt_truthy_str(ctx, "dbUser");
        let sql = req_str_input(ctx, "sql");
        let params = parse_named_parameters(ctx.inputs.get("parameters").and_then(Value::as_str))?;

        let raw_opt = |k: &str| ctx.inputs.get(k).cloned().unwrap_or(Value::Null);
        let key_arr = json!([
            raw_opt("clusterIdentifier"),
            raw_opt("workgroupName"),
            database,
            raw_opt("dbUser"),
            sql,
            params,
        ]);
        let key_src = format!(
            "{}:{}",
            run_idempotency_key(ctx),
            serde_json::to_string(&key_arr).unwrap_or_default()
        );
        let client_token = idempotency_key_base32_hex(&key_src, 32);

        let mut body = Map::new();
        body.insert("Sql".into(), json!(sql));
        if let Some(c) = cluster {
            body.insert("ClusterIdentifier".into(), json!(c));
        }
        if let Some(u) = db_user {
            body.insert("DbUser".into(), json!(u));
        }
        body.insert("Database".into(), json!(database));
        if let Some(p) = params {
            body.insert("Parameters".into(), Value::Array(p));
        }
        if let Some(w) = workgroup {
            body.insert("WorkgroupName".into(), json!(w));
        }
        body.insert("ClientToken".into(), json!(client_token));

        let result = redshift_rpc(
            ctx,
            "RedshiftData.ExecuteStatement",
            &Value::Object(body),
            true,
            &["Id"],
        )
        .await?;
        let id = result
            .get("Id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| unreadable_aws(VENDOR, SDK_NAME, true, false))?;
        Ok(json!({ "statementId": id }))
    })
}

fn run_get_statement_result<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("Id".into(), json!(req_str_input(ctx, "statementId")));
        if let Some(nt) = opt_truthy_str(ctx, "nextToken") {
            body.insert("NextToken".into(), json!(nt));
        }
        let result = redshift_rpc(
            ctx,
            "RedshiftData.GetStatementResult",
            &Value::Object(body),
            false,
            &["Records"],
        )
        .await?;
        let mut out = Map::new();
        out.insert(
            "records".into(),
            js_nullish_or(result.get("Records"), json!([])),
        );
        let col_meta = match result.get("ColumnMetadata").and_then(Value::as_array) {
            Some(arr) => Value::Array(
                arr.iter()
                    .map(|item| match item.as_object() {
                        Some(m) => Value::Object(
                            m.iter()
                                .filter(|(_, v)| !v.is_null())
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect(),
                        ),
                        None => item.clone(),
                    })
                    .collect(),
            ),
            None => json!([]),
        };
        out.insert("columnMetadata".into(), col_meta);
        out.insert(
            "totalNumRows".into(),
            js_nullish_or(result.get("TotalNumRows"), json!(0)),
        );
        if let Some(nt) = result.get("NextToken").and_then(Value::as_str) {
            out.insert("nextToken".into(), json!(nt));
        }
        Ok(Value::Object(out))
    })
}

fn run_list_databases<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let cluster = opt_truthy_str(ctx, "clusterIdentifier");
        let workgroup = opt_truthy_str(ctx, "workgroupName");
        let database = req_str_input(ctx, "database");
        let db_user = opt_truthy_str(ctx, "dbUser");

        let mut databases: Vec<Value> = Vec::new();
        let mut next_token: Option<String> = None;
        loop {
            let mut body = Map::new();
            if let Some(c) = cluster {
                body.insert("ClusterIdentifier".into(), json!(c));
            }
            body.insert("Database".into(), json!(database));
            if let Some(u) = db_user {
                body.insert("DbUser".into(), json!(u));
            }
            if let Some(w) = workgroup {
                body.insert("WorkgroupName".into(), json!(w));
            }
            if let Some(ref nt) = next_token {
                body.insert("NextToken".into(), json!(nt));
            }
            let result = redshift_rpc(
                ctx,
                "RedshiftData.ListDatabases",
                &Value::Object(body),
                false,
                &[],
            )
            .await?;
            // Display name here is "AWS Redshift" (from listIn), not "AWS Redshift Data" (from readableAnswers).
            let list = aws_list_in(VENDOR, LIST_NAME, result.get("Databases"))?;
            databases.extend(list);
            next_token = result
                .get("NextToken")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if next_token.is_none() {
                break;
            }
        }
        Ok(json!({ "databases": databases }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("aws-redshift.aws-redshift-describe-statement", 1, RepeatSafety::ReadOnly, run_describe_statement),
        action_entry("aws-redshift.aws-redshift-execute-statement", 2, RepeatSafety::Idempotent, run_execute_statement),
        action_entry("aws-redshift.aws-redshift-get-statement-result", 1, RepeatSafety::ReadOnly, run_get_statement_result),
        action_entry("aws-redshift.aws-redshift-list-databases", 1, RepeatSafety::ReadOnly, run_list_databases),
    ]
}
