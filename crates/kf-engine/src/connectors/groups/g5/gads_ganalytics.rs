//! Group G5: Google Ads (3 actions) and Google Analytics Data API (2 actions).

use std::collections::HashMap;

use bytes::Bytes;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, cred_str, opt_i64_input, opt_nonempty_str, path_seg, req_str_input,
    unreadable_answer,
};
use crate::connectors::groups::g5::common::{
    g_list, g_list_or_left_out, g_str, google_json_req, google_json_req_ex, resolve_google_oauth,
    str_or_csv_list,
};
use crate::connectors::object_access::prop;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const GADS_VENDOR: &str = "gads";
const GADS_DISPLAY: &str = "Google Ads";
const GADS_BASE: &str = "https://googleads.googleapis.com/v26";

const GA_VENDOR: &str = "ganalytics";
const GA_DISPLAY: &str = "Google Analytics";
const GA_BASE: &str = "https://analyticsdata.googleapis.com/v1beta";

pub fn require_gads_dev_token(conn: &crate::runtime_services::ResolvedConnectorCreds) -> Result<String, crate::connectors::helpers::ConnectorError> {
    let from_conn = cred_str(conn, "developerToken");
    if !from_conn.is_empty() {
        return Ok(from_conn.to_string());
    }
    let from_env = std::env::var("GOOGLE_ADS_DEVELOPER_TOKEN").unwrap_or_default();
    if from_env.trim().is_empty() {
        return Err(crate::connectors::helpers::ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            GADS_VENDOR,
            "GOOGLE_ADS_DEVELOPER_TOKEN env var is not set. Configure it on the runner worker to use Google Ads components.",
        ));
    }
    Ok(from_env)
}

fn gads_headers(conn: &crate::runtime_services::ResolvedConnectorCreds, ctx: &ConnectorContext<'_>) -> Result<HashMap<String, String>, crate::connectors::helpers::ConnectorError> {
    let dev_tok = require_gads_dev_token(conn)?;
    let mut h = HashMap::new();
    h.insert("Accept".to_string(), "application/json".to_string());
    h.insert("developer-token".to_string(), dev_tok);
    if let Some(lcid) = opt_nonempty_str(ctx, "loginCustomerId").or_else(|| {
        let s = cred_str(conn, "loginCustomerId");
        if s.is_empty() { None } else { Some(s) }
    }) {
        h.insert("login-customer-id".to_string(), lcid.replace('-', ""));
    }
    Ok(h)
}

fn clean_customer_id(raw: &str) -> String {
    raw.replace('-', "")
}

fn run_gads_list_accessible<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (conn, auth) = resolve_google_oauth(ctx, GADS_VENDOR, "GadsListAccessibleCustomersComponent", &["adwords"]).await?;
        let headers = gads_headers(conn, ctx)?;
        let data = google_json_req(
            ctx,
            GADS_VENDOR,
            GADS_DISPLAY,
            &auth,
            "GET",
            &format!("{GADS_BASE}/customers:listAccessibleCustomers"),
            headers,
            None,
            false,
        )
        .await?;
        let rns = match data.get("resourceNames") {
            Some(Value::Array(a)) => a.clone(),
            Some(Value::Null) => Vec::new(),
            None => {
                if data.as_object().is_some_and(|m| !m.is_empty()) {
                    return Err(unreadable_answer(GADS_VENDOR, GADS_DISPLAY, false, false));
                }
                Vec::new()
            }
            _ => return Err(unreadable_answer(GADS_VENDOR, GADS_DISPLAY, false, false)),
        };
        let count = rns.len();
        Ok(json!({ "resourceNames": rns, "count": count }))
    })
}

fn run_gads_list_campaigns<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (conn, auth) = resolve_google_oauth(ctx, GADS_VENDOR, "GadsListCampaignsComponent", &["adwords"]).await?;
        let headers = gads_headers(conn, ctx)?;
        let cid = path_seg(GADS_VENDOR, "customerId", &clean_customer_id(req_str_input(ctx, "customerId")))?;
        let mut payload = Map::new();
        payload.insert(
            "query".to_string(),
            json!("SELECT campaign.id, campaign.name, campaign.status FROM campaign ORDER BY campaign.name ASC"),
        );
        payload.insert("searchSettings".to_string(), json!({ "returnTotalResultsCount": true }));
        let data = google_json_req_ex(
            ctx,
            GADS_VENDOR,
            GADS_DISPLAY,
            &auth,
            "POST",
            &format!("{GADS_BASE}/customers/{cid}/googleAds:search"),
            headers,
            Some(Bytes::from(serde_json::to_vec(&Value::Object(payload)).unwrap())),
            false,
            false,
            false,
        )
        .await?;
        let rows = g_list_or_left_out(
            GADS_VENDOR,
            GADS_DISPLAY,
            &data,
            "results",
            &["totalResultsCount", "nextPageToken", "fieldMask", "queryResourceConsumption"],
            true,
        )?;
        let campaigns: Vec<Value> = rows
            .iter()
            .map(|r| {
                let c = prop(r, "campaign").unwrap_or(&Value::Null);
                json!({
                    "id": g_str(prop(c, "id")),
                    "name": g_str(prop(c, "name")),
                    "status": g_str(prop(c, "status")),
                })
            })
            .collect();
        let total = crate::connectors::groups::g6a::common::js_num_val(data.get("totalResultsCount"));
        let has_more = data
            .get("nextPageToken")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        Ok(json!({
            "campaigns": campaigns,
            "totalResultsCount": total,
            "hasMore": has_more,
        }))
    })
}

fn run_gads_search<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (conn, auth) = resolve_google_oauth(ctx, GADS_VENDOR, "GadsSearchComponent", &["adwords"]).await?;
        let headers = gads_headers(conn, ctx)?;
        let cid = path_seg(GADS_VENDOR, "customerId", &clean_customer_id(req_str_input(ctx, "customerId")))?;
        let mut payload = Map::new();
        payload.insert("query".to_string(), json!(req_str_input(ctx, "query")));
        payload.insert("searchSettings".to_string(), json!({ "returnTotalResultsCount": true }));
        if let Some(pt) = opt_nonempty_str(ctx, "pageToken") {
            payload.insert("pageToken".to_string(), json!(pt));
        }
        let data = google_json_req_ex(
            ctx,
            GADS_VENDOR,
            GADS_DISPLAY,
            &auth,
            "POST",
            &format!("{GADS_BASE}/customers/{cid}/googleAds:search"),
            headers,
            Some(Bytes::from(serde_json::to_vec(&Value::Object(payload)).unwrap())),
            false,
            false,
            false,
        )
        .await?;
        let results = g_list_or_left_out(
            GADS_VENDOR,
            GADS_DISPLAY,
            &data,
            "results",
            &["totalResultsCount", "nextPageToken", "fieldMask", "queryResourceConsumption"],
            true,
        )?
        .clone();
        let total = crate::connectors::groups::g6a::common::js_num_val(data.get("totalResultsCount"));
        let next = data
            .get("nextPageToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| json!(s))
            .unwrap_or(Value::Null);
        Ok(json!({
            "results": results,
            "totalResultsCount": total,
            "nextPageToken": next,
        }))
    })
}

fn ga_headers() -> HashMap<String, String> {
    let mut h = HashMap::new();
    h.insert("Accept".to_string(), "application/json".to_string());
    h
}

fn run_ga_get_metadata<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GA_VENDOR, "GAnalyticsGetMetadataComponent", &["analytics.readonly"]).await?;
        let pid = path_seg(GA_VENDOR, "propertyId", req_str_input(ctx, "propertyId"))?;
        let data = google_json_req(
            ctx,
            GA_VENDOR,
            GA_DISPLAY,
            &auth,
            "GET",
            &format!("{GA_BASE}/properties/{pid}/metadata"),
            ga_headers(),
            None,
            false,
        )
        .await?;
        if !data.get("name").is_some_and(|v| !v.is_null() && v.as_str() != Some("")) {
            return Err(unreadable_answer(GA_VENDOR, GA_DISPLAY, false, false));
        }
        let dims_slice = match data.get("dimensions") {
            Some(Value::Array(a)) => a.as_slice(),
            Some(Value::Null) | None => &[],
            _ => return Err(unreadable_answer(GA_VENDOR, GA_DISPLAY, false, false)),
        };
        let mut dims = Vec::with_capacity(dims_slice.len());
        for d in dims_slice {
            if d.is_null() {
                return Err(unreadable_answer(GA_VENDOR, GA_DISPLAY, false, false));
            }
            dims.push(json!({
                "apiName": g_str(prop(d, "apiName")),
                "uiName": g_str(prop(d, "uiName")),
                "description": g_str(prop(d, "description")),
            }));
        }
        let mets = g_list(GA_VENDOR, GA_DISPLAY, &data, "metrics")?
            .iter()
            .map(|m| {
                let mut o = Map::new();
                o.insert("apiName".to_string(), json!(g_str(prop(m, "apiName"))));
                o.insert("uiName".to_string(), json!(g_str(prop(m, "uiName"))));
                o.insert("description".to_string(), json!(g_str(prop(m, "description"))));
                if let Some(t) = prop(m, "type").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    o.insert("type".to_string(), json!(t));
                }
                Value::Object(o)
            })
            .collect::<Vec<_>>();
        Ok(json!({ "dimensions": dims, "metrics": mets }))
    })
}

fn run_ga_run_report<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GA_VENDOR, "GAnalyticsRunReportComponent", &["analytics.readonly"]).await?;
        let pid = path_seg(GA_VENDOR, "propertyId", req_str_input(ctx, "propertyId"))?;
        let metrics: Vec<Value> = str_or_csv_list(ctx, "metrics")
            .into_iter()
            .map(|n| json!({ "name": n }))
            .collect();
        let dims_list = str_or_csv_list(ctx, "dimensions");
        let mut body = Map::new();
        body.insert(
            "dateRanges".to_string(),
            json!([{
                "startDate": req_str_input(ctx, "startDate"),
                "endDate": req_str_input(ctx, "endDate"),
            }]),
        );
        body.insert("metrics".to_string(), Value::Array(metrics));
        if !dims_list.is_empty() {
            body.insert(
                "dimensions".to_string(),
                Value::Array(dims_list.iter().map(|n| json!({ "name": n })).collect()),
            );
        }
        body.insert("limit".to_string(), json!(opt_i64_input(ctx, "limit").unwrap_or(1000)));
        body.insert("offset".to_string(), json!(opt_i64_input(ctx, "offset").unwrap_or(0)));
        let data = google_json_req_ex(
            ctx,
            GA_VENDOR,
            GA_DISPLAY,
            &auth,
            "POST",
            &format!("{GA_BASE}/properties/{pid}:runReport"),
            ga_headers(),
            Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())),
            false,
            false,
            false,
        )
        .await?;
        crate::connectors::groups::g2::common::found_id(GA_VENDOR, GA_DISPLAY, prop(&data, "kind"))?;
        let dim_headers: Vec<String> = match data.get("dimensionHeaders") {
            Some(Value::Array(a)) => {
                let mut out = Vec::with_capacity(a.len());
                for h in a {
                    match h.get("name") {
                        Some(Value::String(s)) => out.push(s.clone()),
                        Some(Value::Null) | None => out.push(String::new()),
                        Some(other) => out.push(other.to_string()),
                    }
                }
                out
            }
            Some(Value::Null) | None => Vec::new(),
            _ => return Err(unreadable_answer(GA_VENDOR, GA_DISPLAY, false, false)),
        };
        let met_headers: Vec<String> = match data.get("metricHeaders") {
            Some(Value::Array(a)) => {
                let mut out = Vec::with_capacity(a.len());
                for h in a {
                    if h.is_null() {
                        return Err(unreadable_answer(GA_VENDOR, GA_DISPLAY, false, false));
                    }
                    let name = match h.get("name") {
                        Some(Value::String(s)) => s.clone(),
                        _ => String::new(),
                    };
                    out.push(name);
                }
                out
            }
            Some(Value::Null) | None => Vec::new(),
            _ => return Err(unreadable_answer(GA_VENDOR, GA_DISPLAY, false, false)),
        };
        let rows_raw = g_list_or_left_out(
            GA_VENDOR,
            GA_DISPLAY,
            &data,
            "rows",
            &[
                "dimensionHeaders",
                "metricHeaders",
                "rowCount",
                "metadata",
                "kind",
                "totals",
                "maximums",
                "minimums",
                "propertyQuota",
            ],
            false,
        )?;
        let rows: Vec<Value> = rows_raw
            .iter()
            .map(|row| {
                let mut dims_obj = Map::new();
                if let Some(dvs) = row.get("dimensionValues").and_then(Value::as_array) {
                    for (i, dv) in dvs.iter().enumerate() {
                        let name = dim_headers
                            .get(i)
                            .cloned()
                            .unwrap_or_else(|| format!("dim_{i}"));
                        dims_obj.insert(name, json!(g_str(dv.get("value"))));
                    }
                }
                let mut mets_obj = Map::new();
                if let Some(mvs) = row.get("metricValues").and_then(Value::as_array) {
                    for (i, mv) in mvs.iter().enumerate() {
                        let name = met_headers
                            .get(i)
                            .cloned()
                            .unwrap_or_else(|| format!("metric_{i}"));
                        mets_obj.insert(name, json!(g_str(mv.get("value"))));
                    }
                }
                json!({ "dimensions": dims_obj, "metrics": mets_obj })
            })
            .collect();
        let row_count = data
            .get("rowCount")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(rows.len()));
        let metadata = match data.get("metadata") {
            Some(v @ Value::Object(_)) => v.clone(),
            _ => json!({}),
        };
        Ok(json!({
            "rows": rows,
            "rowCount": row_count,
            "metadata": metadata,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("google.gads_list_accessible_customers", 1, RepeatSafety::ReadOnly, run_gads_list_accessible),
        action_entry("google.gads_list_campaigns", 2, RepeatSafety::ReadOnly, run_gads_list_campaigns),
        action_entry("google.gads_search", 3, RepeatSafety::ReadOnly, run_gads_search),
        action_entry("google.ganalytics_get_metadata", 1, RepeatSafety::ReadOnly, run_ga_get_metadata),
        action_entry("google.ganalytics_run_report", 1, RepeatSafety::ReadOnly, run_ga_run_report),
    ]
}
