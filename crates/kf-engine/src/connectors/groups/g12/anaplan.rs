//! Anaplan connector (G12, 5 steps).
//! Port of `runner/src/connectors/anaplan/*`.

use serde_json::{json, Value};

use super::common::{list_or_left_out, numeric_retry_after_ms, redact_auth_tokens, PtAuthResult};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, fetch_raw_ct, opt_nonempty_str, path_seg, req_str_input,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::js_as_record;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "anaplan";
const NAME: &str = "Anaplan";
const BASE: &str = "https://api.anaplan.com/2/0";
const TIMEOUT_MS: u64 = 30_000;

fn apply_pt_auth(conn: &ResolvedConnectorCreds, _vendor: &str) -> PtAuthResult {
    let token = cred_str(conn, "accessToken");
    Ok((
        vec![("Authorization".to_string(), format!("AnaplanAuthToken {token}"))],
        vec![],
    ))
}

const ANAPLAN_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Anaplan API Request",
    base_url: BASE,
    auth_types: &["ANAPLAN_BASIC"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn wrap_error(status: u16, body: Option<&Value>, retry_after: Option<&str>) -> ConnectorError {
    let msg = body
        .and_then(|b| {
            prop(b, "status")
                .and_then(|s| prop(s, "message"))
                .or_else(|| prop(b, "message"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .map(redact_auth_tokens)
        .unwrap_or_else(|| "Anaplan request failed".to_string());
    let (code, final_msg, retryable, ra) = match status {
        401 => (
            "CONNECTOR_AUTH_FAILED",
            format!("Anaplan authentication failed — verify the username and password are correct. {msg}").trim().to_string(),
            false,
            None,
        ),
        403 => (
            "CONNECTOR_AUTH_FAILED",
            format!("Anaplan access denied — the account may lack required permissions. {msg}").trim().to_string(),
            false,
            None,
        ),
        404 => (
            "CONNECTOR_API_ERROR",
            format!("Anaplan resource not found. {msg}").trim().to_string(),
            false,
            None,
        ),
        429 => (
            "CONNECTOR_RATE_LIMITED",
            msg,
            true,
            numeric_retry_after_ms(retry_after),
        ),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", msg, true, None),
        _ => ("CONNECTOR_API_ERROR", msg, false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, final_msg);
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = ra;
    err
}

async fn anaplan_req(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let writes = method != "GET";
    let auth = [ConnectorAuth::raw_authorization(format!(
        "AnaplanAuthToken {token}"
    ))];
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE,
        method,
        path,
        &auth,
        &[],
        body,
        TIMEOUT_MS,
        writes,
        true,
    )
    .await?;
    let parsed = if reply.status == 204 || reply.raw_body.is_empty() || reply.text.trim().is_empty()
    {
        if (200..300).contains(&reply.status) {
            if reply.status == 204 {
                return Err(unreadable_answer(VENDOR, NAME, writes, false));
            }
            return Err(unreadable_answer(VENDOR, NAME, writes, true));
        }
        None
    } else {
        match reply.json.clone() {
            Some(v) => Some(v),
            None if (200..300).contains(&reply.status) => {
                return Err(unreadable_answer(VENDOR, NAME, writes, false));
            }
            None => None,
        }
    };
    if !(200..300).contains(&reply.status) {
        return Err(wrap_error(
            reply.status,
            parsed.as_ref(),
            reply.headers.get("retry-after").map(String::as_str),
        ));
    }
    parsed.ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))
}

fn extract_task_status(body: &Value) -> Result<(Value, String), ConnectorError> {
    let rec = js_as_record(body);
    let task = js_as_record(prop(&rec, "task").unwrap_or(&Value::Null));
    let task_id_str = str_val(prop(&task, "taskId"), "");
    let task_id = written_id(VENDOR, NAME, Some(&Value::String(task_id_str)))?;
    let task_state = {
        let s = str_val(prop(&task, "taskState"), "");
        if s.is_empty() {
            "NOTSTARTED".to_string()
        } else {
            s
        }
    };
    Ok((task_id, task_state))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&ANAPLAN_PT, ctx).await })
}

fn list_workspaces<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ANAPLAN_BASIC"])?;
        let token = cred_str(conn, "accessToken");
        let body = anaplan_req(ctx, token, "GET", "/workspaces", None).await?;
        let workspaces = list_or_left_out(VENDOR, NAME, &body, "workspaces", &["meta", "status"])?;
        Ok(json!({ "workspaces": workspaces }))
    })
}

fn list_models<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ANAPLAN_BASIC"])?;
        let token = cred_str(conn, "accessToken");
        let ws_opt = opt_nonempty_str(ctx, "workspaceId");
        let path = match ws_opt {
            Some(ws) => format!("/workspaces/{}/models", path_seg(VENDOR, "workspaceId", crate::input_schema::js_trim(ws))?),
            None => "/models".to_string(),
        };
        let body = anaplan_req(ctx, token, "GET", &path, None).await?;
        let models = list_or_left_out(VENDOR, NAME, &body, "models", &["meta", "status"])?;
        Ok(json!({ "models": models }))
    })
}

fn run_export_action<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ANAPLAN_BASIC"])?;
        let token = cred_str(conn, "accessToken");
        let ws = req_str_input(ctx, "workspaceId");
        let model = req_str_input(ctx, "modelId");
        let export_id_in = ctx.inputs.get("exportId").and_then(Value::as_str).unwrap_or("");
        let export_name_in = ctx.inputs.get("exportName").and_then(Value::as_str);
        let ws_seg = path_seg(VENDOR, "workspaceId", ws)?;
        let model_seg = path_seg(VENDOR, "modelId", model)?;

        let mut resolved = crate::input_schema::js_trim(export_id_in).to_string();
        if resolved.is_empty()
            && let Some(name) = export_name_in.filter(|s| !s.is_empty())
        {
            let target_name = crate::input_schema::js_trim(name);
            let exports_body = anaplan_req(
                ctx,
                token,
                "GET",
                &format!("/workspaces/{ws_seg}/models/{model_seg}/exports"),
                None,
            )
            .await?;
            let exports =
                list_or_left_out(VENDOR, NAME, &exports_body, "exports", &["meta", "status"])?;
            let found = exports.iter().find(|e| {
                let r = js_as_record(e);
                str_val(prop(&r, "name"), "") == target_name
                    || str_val(prop(&r, "exportName"), "") == target_name
            });
            let Some(m) = found else {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("Anaplan: export with name \"{name}\" not found in model {model}"),
                ));
            };
            let mr = js_as_record(m);
            let id1 = str_val(prop(&mr, "id"), "");
            resolved = if !id1.is_empty() {
                id1
            } else {
                str_val(prop(&mr, "exportId"), "")
            };
        }
        if resolved.is_empty() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "AnaplanRunExportActionComponent: either Export ID or Export Name must be provided",
            ));
        }
        let exp_seg = path_seg(VENDOR, "exportId", &resolved)?;
        let task_body = anaplan_req(
            ctx,
            token,
            "POST",
            &format!("/workspaces/{ws_seg}/models/{model_seg}/exports/{exp_seg}/tasks"),
            Some(&json!({ "localeName": "en_US" })),
        )
        .await?;
        let (task_id, task_state) = extract_task_status(&task_body)?;
        Ok(json!({
            "taskId": task_id,
            "taskState": task_state,
            "exportId": resolved,
        }))
    })
}

fn run_process<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ANAPLAN_BASIC"])?;
        let token = cred_str(conn, "accessToken");
        let ws = req_str_input(ctx, "workspaceId");
        let model = req_str_input(ctx, "modelId");
        let proc_id = req_str_input(ctx, "processId");
        let ws_seg = path_seg(VENDOR, "workspaceId", ws)?;
        let model_seg = path_seg(VENDOR, "modelId", model)?;
        let proc_seg = path_seg(VENDOR, "processId", proc_id)?;
        let task_body = anaplan_req(
            ctx,
            token,
            "POST",
            &format!("/workspaces/{ws_seg}/models/{model_seg}/processes/{proc_seg}/tasks"),
            Some(&json!({ "localeName": "en_US" })),
        )
        .await?;
        let (task_id, task_state) = extract_task_status(&task_body)?;
        Ok(json!({ "taskId": task_id, "taskState": task_state }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("anaplan.anaplan_api_request", 1, api_request),
        action_entry("anaplan.anaplan-list-workspaces", 1, RepeatSafety::ReadOnly, list_workspaces),
        action_entry("anaplan.anaplan-list-models", 1, RepeatSafety::ReadOnly, list_models),
        action_entry("anaplan.anaplan-run-export-action", 1, RepeatSafety::Idempotent, run_export_action),
        action_entry("anaplan.anaplan-run-process", 1, RepeatSafety::Unsafe, run_process),
    ]
}
