use std::collections::HashMap;
use serde::Deserialize;

use crate::hash::format_js_string;
use crate::http_guard::{guarded_fetch, EffectWitness, HttpGuardOptions};
use crate::raw_json::RawJson;

#[derive(Debug, Clone, Deserialize)]
pub struct ConnectorDescription {
    #[serde(rename = "componentId")]
    pub component_id: String,
    pub vendor: String,
    #[serde(rename = "componentName")]
    pub component_name: String,
    pub version: u32,
    #[serde(rename = "repeatSafety")]
    pub repeat_safety: String,
    #[serde(rename = "allowedHosts")]
    pub allowed_hosts: Vec<String>,
    #[serde(rename = "baseUrl")]
    pub base_url: String,
    pub auth: AuthDescription,
    pub request: RequestDescription,
    pub response: ResponseDescription,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthDescription {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "credentialField")]
    pub credential_field: String,
    #[serde(rename = "headerName")]
    pub header_name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RequestDescription {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub query: Vec<QueryParamDescription>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QueryParamDescription {
    pub param: String,
    pub input: String,
    #[serde(default)]
    pub default: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResponseDescription {
    pub fields: Vec<ResponseFieldDescription>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResponseFieldDescription {
    pub output: String,
    pub path: String,
    #[serde(default)]
    pub default: Option<serde_json::Value>,
    #[serde(rename = "mapArray", default)]
    pub map_array: Option<HashMap<String, ArrayFieldProjection>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ArrayFieldProjection {
    pub path: String,
    #[serde(default)]
    pub default: Option<serde_json::Value>,
}

/// Execute a declarative HTTP connector (no conditions or loops in the description).
/// Uses either a prepared reply (`offline_reply`) or our single hardened `guarded_fetch`.
pub async fn run_declarative_connector(
    desc: &ConnectorDescription,
    inputs: &RawJson,
    creds: &HashMap<String, String>,
    offline_reply: Option<RawJson>,
    witness: &EffectWitness,
    opts: &HttpGuardOptions,
) -> Result<RawJson, String> {
    let raw_body = match offline_reply {
        Some(r) => {
            let effect = crate::http_guard::classify_http_effect(
                &desc.request.method,
                &format!("{}{}", desc.base_url, desc.request.path),
                &desc.request.headers,
            );
            witness.record(format!("{}{}", desc.base_url, desc.request.path), &desc.request.method, effect, Some(200));
            r
        }
        None => {
            let mut query_parts = Vec::new();
            for q in &desc.request.query {
                let val = inputs.get_field(&q.input).map_err(|e| e.to_string())?;
                let s = match val {
                    Some(ref v) if !v.is_null() => v.decode_string().unwrap_or_else(|| v.as_str().to_string()),
                    _ => match &q.default {
                        Some(serde_json::Value::String(s)) => s.clone(),
                        Some(other) => other.to_string(),
                        None => continue,
                    },
                };
                query_parts.push(format!("{}={}", q.param, url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>()));
            }
            let url = if query_parts.is_empty() {
                format!("{}{}", desc.base_url.trim_end_matches('/'), desc.request.path)
            } else {
                format!("{}{}?{}", desc.base_url.trim_end_matches('/'), desc.request.path, query_parts.join("&"))
            };
            let mut headers = desc.request.headers.clone();
            let mut req_opts = opts.clone();
            req_opts.allowed_hosts = Some(desc.allowed_hosts.clone());
            if desc.auth.kind == "api_key_header" {
                let secret = creds
                    .get(&desc.auth.credential_field)
                    .ok_or_else(|| format!("missing credential field {}", desc.auth.credential_field))?;
                headers.insert(desc.auth.header_name.clone(), secret.clone());
                req_opts.credential_headers.insert(desc.auth.header_name.clone(), secret.clone());
            }
            let resp = guarded_fetch(&url, &desc.request.method, headers, None, &req_opts, witness)
                .await
                .map_err(|e| e.to_string())?;
            if resp.status >= 400 {
                return Err(format!("{} HTTP {}", desc.vendor, resp.status));
            }
            let text = String::from_utf8(Vec::from(resp.body)).map_err(|e| e.to_string())?;
            RawJson::parse_with_lease(text, 512, resp.body_lease).map_err(|e| e.to_string())?
        }
    };

    project_response(&raw_body, &desc.response)
}

fn project_response(body: &RawJson, spec: &ResponseDescription) -> Result<RawJson, String> {
    let mut out = String::from("{");
    for (i, field) in spec.fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format_js_string(&field.output));
        out.push(':');
        let extracted = body.get_path(&field.path).map_err(|e| e.to_string())?;
        if let Some(ref map_spec) = field.map_array {
            match extracted {
                Some(ref arr) if arr.kind() == crate::raw_json::JsonKind::Array => {
                    let mut keys: Vec<&String> = map_spec.keys().collect();
                    keys.sort();
                    out.push('[');
                    let mut it = arr.iter_array().map_err(|e| e.to_string())?;
                    let mut first = true;
                    while let Some(item) = it.next_item().map_err(|e| e.to_string())? {
                        if !first {
                            out.push(',');
                        }
                        first = false;
                        out.push('{');
                        for (k_idx, out_key) in keys.iter().enumerate() {
                            if k_idx > 0 {
                                out.push(',');
                            }
                            let proj = &map_spec[*out_key];
                            out.push_str(&format_js_string(out_key));
                            out.push(':');
                            match item.get_path(&proj.path).map_err(|e| e.to_string())? {
                                Some(ref v) if !v.is_null() => out.push_str(v.as_str()),
                                _ => {
                                    let d = proj.default.as_ref().map(|x| x.to_string()).unwrap_or_else(|| "null".into());
                                    out.push_str(&d);
                                }
                            }
                        }
                        out.push('}');
                    }
                    out.push(']');
                }
                _ => out.push_str("[]"),
            }
        } else {
            match extracted {
                Some(ref v) if !v.is_null() => out.push_str(v.as_str()),
                _ => {
                    let d = field.default.as_ref().map(|x| x.to_string()).unwrap_or_else(|| "null".into());
                    out.push_str(&d);
                }
            }
        }
    }
    out.push('}');
    RawJson::from_string(out, 512).map_err(|e| e.to_string())
}
