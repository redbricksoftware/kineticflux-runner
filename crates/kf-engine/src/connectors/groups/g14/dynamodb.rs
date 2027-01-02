//! Group G14 — AWS DynamoDB connector (4 actions, `AWS_ACCESS_KEY`, JSON 1.0).

use bytes::Bytes;
use serde_json::{json, Map, Value};

use super::common::{
    aws_creds, aws_header, check_has_fields, check_json_answer, classify_aws_json_error,
    classify_aws_transport_err, cred_str, parse_aws_json_error, parse_json_object_input,
    redact_aws_key, send_aws_signed, unreadable_aws, AWS_TIMEOUT_MS, STD_AWS_AUTH_ERRORS,
};
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "aws-dynamodb";
const NAME: &str = "AWS DynamoDB";
const SERVICE: &str = "dynamodb";
const THROTTLE_ERRORS: &[&str] = &[
    "ThrottlingException",
    "ProvisionedThroughputExceededException",
    "RequestLimitExceeded",
    "TransactionConflictException",
];
const NON_RETRY_ERRORS: &[&str] = &["ResourceNotFoundException", "TableNotFoundException"];

const MAX_DYNAMO_DEPTH: usize = 128;

fn marshall_value(v: &Value) -> Value {
    enum Frame<'a> {
        Enter(&'a Value),
        BuildArray(usize),
        BuildObject(Vec<String>),
    }
    let mut stack = vec![Frame::Enter(v)];
    let mut vals: Vec<Value> = Vec::new();
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(cur) => match cur {
                Value::Null => vals.push(json!({ "NULL": true })),
                Value::Bool(b) => vals.push(json!({ "BOOL": b })),
                Value::String(s) => vals.push(json!({ "S": s })),
                Value::Number(n) => vals.push(json!({ "N": n.to_string() })),
                Value::Array(arr) => {
                    stack.push(Frame::BuildArray(arr.len()));
                    for x in arr.iter().rev() {
                        stack.push(Frame::Enter(x));
                    }
                }
                Value::Object(map) => {
                    let keys: Vec<String> = map.keys().cloned().collect();
                    stack.push(Frame::BuildObject(keys));
                    for val in map.values().rev() {
                        stack.push(Frame::Enter(val));
                    }
                }
            },
            Frame::BuildArray(len) => {
                let items = vals.split_off(vals.len() - len);
                vals.push(json!({ "L": items }));
            }
            Frame::BuildObject(keys) => {
                let items = vals.split_off(vals.len() - keys.len());
                let mut m = Map::with_capacity(keys.len());
                for (k, val) in keys.into_iter().zip(items) {
                    m.insert(k, val);
                }
                vals.push(json!({ "M": Value::Object(m) }));
            }
        }
    }
    vals.pop().unwrap_or_else(|| json!({ "NULL": true }))
}

fn marshall_map(map: &Map<String, Value>) -> Value {
    let mut out = Map::new();
    for (k, v) in map {
        out.insert(k.clone(), marshall_value(v));
    }
    Value::Object(out)
}

fn unmarshall_number(s: &str) -> Value {
    if let Ok(f) = s.parse::<f64>() {
        if f.is_finite() && (f.fract() != 0.0 || f.abs() <= 9_007_199_254_740_991.0) {
            // Preserve exact decimal/large integers as strings if JS Number would lose precision.
            let formatted = crate::hash::format_js_number(f);
            let digits_of = |x: &str| -> String {
                let mantissa = x.split(['e', 'E']).next().unwrap_or(x);
                let trimmed = mantissa
                    .trim_start_matches(['-', '+'])
                    .replace('.', "");
                let stripped = trimmed.trim_start_matches('0').trim_end_matches('0');
                if stripped.is_empty() {
                    "0".to_string()
                } else {
                    stripped.to_string()
                }
            };
            if digits_of(s) == digits_of(&formatted) {
                return f64_to_json(f);
            }
        }
    }
    Value::String(s.to_string())
}

fn unmarshall_value(av: &Value) -> Result<Value, ConnectorError> {
    enum Frame<'a> {
        Enter(&'a Value, usize),
        BuildArray(usize),
        BuildObject(Vec<String>),
    }
    let mut stack = vec![Frame::Enter(av, 0)];
    let mut vals: Vec<Value> = Vec::new();
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(cur, depth) => {
                if depth > MAX_DYNAMO_DEPTH {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        "DynamoDB item nesting depth exceeded",
                    ));
                }
                let Some(obj) = cur.as_object() else {
                    if cur.is_null() {
                        return Err(ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            VENDOR,
                            "Cannot convert undefined or null to object",
                        ));
                    }
                    if matches!(cur, Value::String(s) if !s.is_empty())
                        || matches!(cur, Value::Array(arr) if !arr.is_empty())
                    {
                        return Err(ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            VENDOR,
                            "Unsupported type passed: 0",
                        ));
                    }
                    let repr = serde_json::to_string(cur).unwrap_or_else(|_| "undefined".to_string());
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        format!("No value defined: {repr}"),
                    ));
                };
                if let Some(s) = obj.get("S") {
                    vals.push(s.clone());
                } else if let Some(n) = obj.get("N").and_then(Value::as_str) {
                    vals.push(unmarshall_number(n));
                } else if let Some(b) = obj.get("BOOL") {
                    vals.push(b.clone());
                } else if obj.get("NULL").and_then(Value::as_bool) == Some(true) {
                    vals.push(Value::Null);
                } else if let Some(b) = obj.get("B") {
                    vals.push(b.clone());
                } else if let Some(ss) = obj.get("SS").and_then(Value::as_array) {
                    vals.push(Value::Array(ss.clone()));
                } else if let Some(ns) = obj.get("NS").and_then(Value::as_array) {
                    vals.push(Value::Array(
                        ns.iter()
                            .map(|x| x.as_str().map(unmarshall_number).unwrap_or_else(|| x.clone()))
                            .collect(),
                    ));
                } else if let Some(bs) = obj.get("BS").and_then(Value::as_array) {
                    vals.push(Value::Array(bs.clone()));
                } else if let Some(l) = obj.get("L").and_then(Value::as_array) {
                    stack.push(Frame::BuildArray(l.len()));
                    for item in l.iter().rev() {
                        stack.push(Frame::Enter(item, depth + 1));
                    }
                } else if let Some(m) = obj.get("M").and_then(Value::as_object) {
                    let keys: Vec<String> = m.keys().cloned().collect();
                    stack.push(Frame::BuildObject(keys));
                    for v in m.values().rev() {
                        stack.push(Frame::Enter(v, depth + 1));
                    }
                } else if let Some(k) = obj.keys().next() {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        format!("Unsupported type passed: {k}"),
                    ));
                } else {
                    let repr = serde_json::to_string(cur).unwrap_or_else(|_| "{}".to_string());
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        format!("No value defined: {repr}"),
                    ));
                }
            }
            Frame::BuildArray(len) => {
                let items = vals.split_off(vals.len() - len);
                vals.push(Value::Array(items));
            }
            Frame::BuildObject(keys) => {
                let items = vals.split_off(vals.len() - keys.len());
                let mut out = Map::with_capacity(keys.len());
                for (k, v) in keys.into_iter().zip(items) {
                    out.insert(k, v);
                }
                vals.push(Value::Object(out));
            }
        }
    }
    Ok(vals.pop().unwrap_or(Value::Null))
}

fn unmarshall_map(m: &Map<String, Value>) -> Result<Map<String, Value>, ConnectorError> {
    let mut out = Map::new();
    for (k, v) in m {
        out.insert(k.clone(), unmarshall_value(v)?);
    }
    Ok(out)
}

fn unmarshall_items(raw: Option<&Value>) -> Result<Vec<Value>, ConnectorError> {
    match raw {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for it in arr {
                match it.as_object() {
                    Some(m) => out.push(Value::Object(unmarshall_map(m)?)),
                    None if it.is_null() => {
                        return Err(ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            VENDOR,
                            "Cannot convert undefined or null to object",
                        ));
                    }
                    None => {
                        return Err(ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            VENDOR,
                            "Unsupported type passed: 0",
                        ));
                    }
                }
            }
            Ok(out)
        }
        Some(Value::String(_)) => Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Unsupported type passed: 0",
        )),
        Some(_) => Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Cannot convert undefined or null to object",
        )),
    }
}

fn to_cursor(last_key: Option<&Value>) -> String {
    match last_key {
        Some(Value::Object(m)) => serde_json::to_string(&Value::Object(m.clone())).unwrap_or_default(),
        _ => String::new(),
    }
}

fn from_cursor(raw: Option<&str>) -> Result<Option<Value>, ConnectorError> {
    let trimmed = raw.map(js_trim).unwrap_or("");
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed: Value = serde_json::from_str(trimmed).map_err(|_| {
        ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Cursor must be the Next Cursor of an earlier page.",
        )
    })?;
    let Value::Object(map) = parsed else {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Cursor must be the Next Cursor of an earlier page.",
        ));
    };
    for v in map.values() {
        let Some(av) = v.as_object() else {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cursor must be the Next Cursor of an earlier page.",
            ));
        };
        if !(av.contains_key("S") || av.contains_key("N") || av.contains_key("B")) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cursor must be the Next Cursor of an earlier page.",
            ));
        }
    }
    Ok(Some(Value::Object(map)))
}

async fn ddb_rpc(
    ctx: &ConnectorContext<'_>,
    target: &str,
    body: &Value,
    writes: bool,
    has_fields: &[&str],
) -> Result<(Value, Option<String>), ConnectorError> {
    let conn = aws_creds(ctx, "AWS_ACCESS_KEY")?;
    let access_key = cred_str(conn, "accessKeyId");
    let secret_key = cred_str(conn, "secretAccessKey");
    let region = cred_str(conn, "region");
    let url = format!("https://dynamodb.{region}.{}/", crate::aws_sigv4::aws_domain(region));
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
        None,
        &[
            ("content-type", "application/x-amz-json-1.0"),
            ("x-amz-target", target),
        ],
        Bytes::from(payload),
        AWS_TIMEOUT_MS,
        4,
        4,
        true,
    )
    .await
    .map_err(|e| classify_aws_transport_err(VENDOR, &e, false, redact_aws_key))?;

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
            redact_aws_key,
        ));
    }
    check_json_answer(VENDOR, NAME, writes, resp.status, &text)?;
    let parsed: Value = crate::raw_json::parse_json_slice_js(&resp.body)
        .map_err(|_| unreadable_aws(VENDOR, NAME, writes, false))?;
    if !has_fields.is_empty() {
        check_has_fields(VENDOR, NAME, writes, &parsed, has_fields)?;
    }
    let req_id = aws_header(&resp.headers, "x-amzn-requestid")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok((parsed, req_id))
}

fn opt_trimmed_str<'a>(ctx: &'a ConnectorContext<'a>, key: &str) -> Option<&'a str> {
    ctx.inputs
        .get(key)
        .and_then(Value::as_str)
        .map(js_trim)
        .filter(|s| !s.is_empty())
}

fn run_get_item<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let key_map = parse_json_object_input(
            VENDOR,
            req_str_input(ctx, "key"),
            "Key must be a valid JSON object string",
            "Key must be a JSON object (not an array or primitive)",
        )?;
        let body = json!({
            "TableName": req_str_input(ctx, "tableName"),
            "Key": marshall_map(&key_map),
        });
        let (result, req_id) =
            ddb_rpc(ctx, "DynamoDB_20120810.GetItem", &body, false, &[]).await?;
        let item = match result.get("Item").and_then(Value::as_object) {
            Some(m) => Value::Object(unmarshall_map(m)?),
            None => {
                if req_id.is_none() {
                    return Err(unreadable_aws(VENDOR, NAME, false, false));
                }
                Value::Null
            }
        };
        Ok(json!({ "item": item }))
    })
}

fn run_put_item<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let item_map = parse_json_object_input(
            VENDOR,
            req_str_input(ctx, "item"),
            "Item must be a valid JSON object string",
            "Item must be a JSON object (not an array or primitive)",
        )?;
        let body = json!({
            "TableName": req_str_input(ctx, "tableName"),
            "Item": marshall_map(&item_map),
        });
        let (_result, req_id) =
            ddb_rpc(ctx, "DynamoDB_20120810.PutItem", &body, true, &[]).await?;
        if req_id.is_none() {
            return Err(unreadable_aws(VENDOR, NAME, true, false));
        }
        Ok(json!({ "success": true }))
    })
}

fn run_query<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let eav_map = parse_json_object_input(
            VENDOR,
            req_str_input(ctx, "expressionAttributeValues"),
            "Expression Attribute Values must be a valid JSON object string",
            "Expression Attribute Values must be a JSON object (not an array or primitive)",
        )?;
        let ean_map = if let Some(raw_names) = ctx
            .inputs
            .get("expressionAttributeNames")
            .and_then(Value::as_str)
            .filter(|s| !js_trim(s).is_empty())
        {
            Some(parse_json_object_input(
                VENDOR,
                raw_names,
                "Expression Attribute Names must be a valid JSON object string",
                "Expression Attribute Names must be a JSON object (not an array or primitive)",
            )?)
        } else {
            None
        };
        let mut body = Map::new();
        body.insert("TableName".into(), json!(req_str_input(ctx, "tableName")));
        if let Some(idx) = opt_trimmed_str(ctx, "indexName") {
            body.insert("IndexName".into(), json!(idx));
        }
        body.insert(
            "Limit".into(),
            ctx.inputs.get("limit").cloned().unwrap_or(json!(100)),
        );
        if let Some(esk) = from_cursor(ctx.inputs.get("cursor").and_then(Value::as_str))? {
            body.insert("ExclusiveStartKey".into(), esk);
        }
        body.insert(
            "KeyConditionExpression".into(),
            json!(req_str_input(ctx, "keyConditionExpression")),
        );
        if let Some(ean) = ean_map {
            body.insert("ExpressionAttributeNames".into(), Value::Object(ean));
        }
        body.insert("ExpressionAttributeValues".into(), marshall_map(&eav_map));

        let (result, _req_id) =
            ddb_rpc(ctx, "DynamoDB_20120810.Query", &Value::Object(body), false, &[]).await?;
        let items = unmarshall_items(result.get("Items"))?;
        check_has_fields(VENDOR, NAME, false, &result, &["Count"])?;
        let last_raw = result.get("LastEvaluatedKey");
        let last_json = match last_raw.and_then(Value::as_object) {
            Some(m) => Value::Object(unmarshall_map(m)?),
            None => Value::Null,
        };
        Ok(json!({
            "items": items,
            "count": result.get("Count").cloned().unwrap_or(json!(0)),
            "lastEvaluatedKey": last_json,
            "nextCursor": to_cursor(last_raw),
        }))
    })
}

fn run_scan<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let eav_map = if let Some(raw_vals) = ctx
            .inputs
            .get("expressionAttributeValues")
            .and_then(Value::as_str)
            .filter(|s| !js_trim(s).is_empty())
        {
            Some(parse_json_object_input(
                VENDOR,
                raw_vals,
                "Expression Attribute Values must be a valid JSON object string",
                "Expression Attribute Values must be a JSON object (not an array or primitive)",
            )?)
        } else {
            None
        };
        let ean_map = if let Some(raw_names) = ctx
            .inputs
            .get("expressionAttributeNames")
            .and_then(Value::as_str)
            .filter(|s| !js_trim(s).is_empty())
        {
            Some(parse_json_object_input(
                VENDOR,
                raw_names,
                "Expression Attribute Names must be a valid JSON object string",
                "Expression Attribute Names must be a JSON object (not an array or primitive)",
            )?)
        } else {
            None
        };
        let mut body = Map::new();
        body.insert("TableName".into(), json!(req_str_input(ctx, "tableName")));
        if let Some(idx) = opt_trimmed_str(ctx, "indexName") {
            body.insert("IndexName".into(), json!(idx));
        }
        body.insert(
            "Limit".into(),
            ctx.inputs.get("limit").cloned().unwrap_or(json!(100)),
        );
        if let Some(esk) = from_cursor(ctx.inputs.get("cursor").and_then(Value::as_str))? {
            body.insert("ExclusiveStartKey".into(), esk);
        }
        if let Some(fe) = ctx.inputs.get("filterExpression").and_then(Value::as_str) {
            body.insert("FilterExpression".into(), json!(fe));
        }
        if let Some(ean) = ean_map {
            body.insert("ExpressionAttributeNames".into(), Value::Object(ean));
        }
        if let Some(eav) = eav_map {
            body.insert("ExpressionAttributeValues".into(), marshall_map(&eav));
        }

        let (result, _req_id) =
            ddb_rpc(ctx, "DynamoDB_20120810.Scan", &Value::Object(body), false, &[]).await?;
        let items = unmarshall_items(result.get("Items"))?;
        check_has_fields(VENDOR, NAME, false, &result, &["Count"])?;
        let last_raw = result.get("LastEvaluatedKey");
        let last_json = match last_raw.and_then(Value::as_object) {
            Some(m) => Value::Object(unmarshall_map(m)?),
            None => Value::Null,
        };
        Ok(json!({
            "items": items,
            "count": result.get("Count").cloned().unwrap_or(json!(0)),
            "lastEvaluatedKey": last_json,
            "nextCursor": to_cursor(last_raw),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("aws-dynamodb.aws_dynamodb_get_item", 2, RepeatSafety::ReadOnly, run_get_item),
        action_entry("aws-dynamodb.aws_dynamodb_put_item", 1, RepeatSafety::Idempotent, run_put_item),
        action_entry("aws-dynamodb.aws_dynamodb_query", 3, RepeatSafety::ReadOnly, run_query),
        action_entry("aws-dynamodb.aws_dynamodb_scan", 3, RepeatSafety::ReadOnly, run_scan),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nest(depth: usize, leaf: Value) -> Value {
        let mut cur = leaf;
        for _ in 0..depth {
            cur = json!({ "a": cur });
        }
        cur
    }

    #[test]
    fn marshall_handles_deep_values_iteratively_without_null() {
        for depth in [100, 300] {
            let v = nest(depth, json!("DEEPVALUE"));
            let m = marshall_value(&v);
            let s = serde_json::to_string(&m).unwrap();
            assert!(s.contains("DEEPVALUE"), "depth {depth} lost value");
            assert!(!s.contains("\"NULL\""), "depth {depth} emitted NULL");
        }
    }

    #[test]
    fn unmarshall_handles_100_levels_and_errors_over_128() {
        let v100 = nest(100, json!("DEEPVALUE"));
        let m100 = marshall_value(&v100);
        let rt = unmarshall_value(&m100).unwrap();
        assert_eq!(rt, v100);

        let v129 = nest(129, json!("DEEPVALUE"));
        let m129 = marshall_value(&v129);
        assert!(unmarshall_value(&m129).is_err());
    }

    #[test]
    fn a_number_that_json_cannot_hold_stays_as_text() {
        for (text, value) in [
            ("42", json!(42)),
            ("-1.5", json!(-1.5)),
            ("9007199254740991", json!(9_007_199_254_740_991_i64)),
            ("12345678901234567890", json!("12345678901234567890")),
            ("-12345678901234567890", json!("-12345678901234567890")),
        ] {
            assert_eq!(unmarshall_number(text), value, "{text}");
        }
    }
}
