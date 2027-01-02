//! Mailchimp native G6b actions:
//! - `mailchimp.mailchimp_api_request@1`
//! - `mailchimp.mailchimp_add_subscriber@3`
//! - `mailchimp.mailchimp_list_audiences@1`
//! - `mailchimp.mailchimp_list_members@1`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, list_in, opt_bool_input, opt_i64_input,
    opt_str_input, path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, http_status_error, js_num_val, redact_basic_bearer, require_json_reply,
    run_dynamic_passthrough,
};
use crate::connectors::helpers::{message_text, CheckedHost, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::connectors::text_list::parse_text_list;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "mailchimp";
const TIMEOUT_MS: u64 = 30_000;

fn redact_mc(s: &str) -> String {
    static RE_KEY: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_KEY
        .get_or_init(|| Regex::new(r"(?i)\b[a-f0-9]{32}(-us\d+)\b").unwrap())
        .replace_all(s, "****${1}");
    redact_basic_bearer(&s1)
}

/// Pure-Rust RFC 1321 MD5 hex digest for Mailchimp subscriber email hashes.
pub(crate) fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    hex::encode(digest)
}

fn mc_creds(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let api_key = cred_str(conn, "apiKey");
    let dc = api_key.rsplit('-').next().unwrap_or("");
    if dc.is_empty() || dc == api_key {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Invalid Mailchimp API key format. Key must end with a datacenter suffix (e.g. abc123-us21).",
        ));
    }
    let host = CheckedHost::from_subdomain(VENDOR, dc, ".api.mailchimp.com")?;
    Ok((format!("{}/3.0", host.as_str()), api_key.to_string()))
}

fn mc_status_error(
    reply: &crate::connectors::groups::g2::common::HttpReply,
    now_ms: i64,
) -> ConnectorError {
    let detail = reply
        .json
        .as_ref()
        .and_then(|j| {
            prop(j, "detail")
                .or_else(|| prop(j, "message"))
                .map(message_text)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Mailchimp API error: HTTP {}", reply.status));
    let msg = if matches!(reply.status, 401 | 403) {
        format!("Authentication failed — verify your Mailchimp API key. {detail}")
    } else {
        detail
    };
    http_status_error(
        VENDOR,
        reply.status,
        redact_mc(&msg),
        &reply.headers,
        now_ms,
        None,
    )
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = mc_creds(ctx)?;
        run_dynamic_passthrough(
            VENDOR,
            "Mailchimp API Request",
            &base_url,
            vec![("Authorization".to_string(), format!("Bearer {api_key}"))],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn add_subscriber<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = mc_creds(ctx)?;
        let list_id = req_str_input(ctx, "listId");
        let email = req_str_input(ctx, "email");
        let status = opt_str_input(ctx, "status").unwrap_or("subscribed");
        let change_existing = opt_bool_input(ctx, "changeExistingStatus").unwrap_or(false);
        let first_name = opt_str_input(ctx, "firstName").filter(|s| !s.is_empty());
        let last_name = opt_str_input(ctx, "lastName").filter(|s| !s.is_empty());

        let mut merge = Map::new();
        if let Some(f) = first_name {
            merge.insert("FNAME".to_string(), Value::String(f.to_string()));
        }
        if let Some(l) = last_name {
            merge.insert("LNAME".to_string(), Value::String(l.to_string()));
        }

        let mut body = Map::new();
        body.insert("email_address".to_string(), Value::String(email.to_string()));
        body.insert("status_if_new".to_string(), Value::String(status.to_string()));
        if change_existing || status == "unsubscribed" {
            body.insert("status".to_string(), Value::String(status.to_string()));
        }
        body.insert("merge_fields".to_string(), Value::Object(merge));

        let tags: Vec<String> = match ctx.inputs.get("tagList") {
            Some(Value::String(s)) => parse_text_list(s),
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect(),
            _ => Vec::new(),
        };
        if !tags.is_empty() {
            body.insert("tags".to_string(), json!(tags));
        }

        let list_seg = path_seg(VENDOR, "listId", list_id)?;
        let hash = md5_hex(email.to_lowercase().as_bytes());
        let url = format!("{base_url}/lists/{list_seg}/members/{hash}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "PUT",
            &[ConnectorAuth::prefixed_authorization("Bearer", &api_key)],
            &[],
            Some(&Value::Object(body)),
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(mc_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "Mailchimp", true, false, &reply)?;
        let id_raw = str_val(prop(&data, "id").or_else(|| prop(&data, "unique_email_id")), "");
        let id = written_id(VENDOR, "Mailchimp", Some(&Value::String(id_raw)))?;
        let out_status = prop(&data, "status")
            .filter(|v| !v.is_null())
            .map(|v| str_val(Some(v), ""))
            .unwrap_or_else(|| {
                if change_existing || status == "unsubscribed" {
                    status.to_string()
                } else {
                    String::new()
                }
            });
        Ok(json!({
            "id": id,
            "email": str_val(prop(&data, "email_address"), email),
            "status": out_status,
            "listId": str_val(prop(&data, "list_id"), list_id),
        }))
    })
}

fn list_audiences<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = mc_creds(ctx)?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(10);
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0);
        let qs = build_query(&[
            ("count", limit.to_string()),
            ("offset", offset.to_string()),
            (
                "fields",
                "lists.id,lists.name,lists.stats.member_count,lists.date_created,total_items"
                    .to_string(),
            ),
        ]);
        let url = format!("{base_url}/lists?{qs}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::prefixed_authorization("Bearer", &api_key)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(mc_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "Mailchimp", false, false, &reply)?;
        let audiences: Vec<Value> = list_in(VENDOR, "Mailchimp", prop(&data, "lists"))?
            .iter()
            .map(|l| {
                json!({
                    "id": str_val(prop(l, "id"), ""),
                    "name": str_val(prop(l, "name"), ""),
                    "memberCount": js_num_val(prop(l, "stats").and_then(|s| prop(s, "member_count"))),
                    "dateCreated": str_val(prop(l, "date_created"), ""),
                })
            })
            .collect();
        Ok(json!({
            "audiences": audiences,
            "totalItems": js_num_val(prop(&data, "total_items")),
        }))
    })
}

fn list_members<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = mc_creds(ctx)?;
        let list_id = req_str_input(ctx, "listId");
        let list_seg = path_seg(VENDOR, "listId", list_id)?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(20);
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0);
        let mut pairs = vec![
            ("count", limit.to_string()),
            ("offset", offset.to_string()),
            (
                "fields",
                "members.id,members.email_address,members.status,members.merge_fields,total_items"
                    .to_string(),
            ),
        ];
        if let Some(st) = opt_str_input(ctx, "status").filter(|s| !s.is_empty() && *s != "any") {
            pairs.push(("status", st.to_string()));
        }
        let qs = build_query(&pairs);
        let url = format!("{base_url}/lists/{list_seg}/members?{qs}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::prefixed_authorization("Bearer", &api_key)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(mc_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "Mailchimp", false, false, &reply)?;
        let members: Vec<Value> = list_in(VENDOR, "Mailchimp", prop(&data, "members"))?
            .iter()
            .map(|m| {
                let mf = prop(m, "merge_fields");
                json!({
                    "id": str_val(prop(m, "id").or_else(|| prop(m, "unique_email_id")), ""),
                    "email": str_val(prop(m, "email_address"), ""),
                    "status": str_val(prop(m, "status"), ""),
                    "firstName": str_val(mf.and_then(|f| prop(f, "FNAME")), ""),
                    "lastName": str_val(mf.and_then(|f| prop(f, "LNAME")), ""),
                })
            })
            .collect();
        Ok(json!({
            "members": members,
            "totalItems": js_num_val(prop(&data, "total_items")),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("mailchimp.mailchimp_api_request", 1, api_request),
        action_entry(
            "mailchimp.mailchimp_add_subscriber",
            3,
            RepeatSafety::Idempotent,
            add_subscriber,
        ),
        action_entry(
            "mailchimp.mailchimp_list_audiences",
            1,
            RepeatSafety::ReadOnly,
            list_audiences,
        ),
        action_entry(
            "mailchimp.mailchimp_list_members",
            1,
            RepeatSafety::ReadOnly,
            list_members,
        ),
    ]
}
