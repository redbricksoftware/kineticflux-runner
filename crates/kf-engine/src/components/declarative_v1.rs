use std::collections::{BTreeMap, HashMap};

use base64::Engine as _;
use bytes::Bytes;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use crate::hash::format_js_string;
use crate::http_guard::{guarded_fetch, EffectWitness, HttpGuardOptions, RedirectCheck};

#[derive(Debug, Clone, Serialize)]
pub struct DeclarativeError {
    pub code: String,
    pub vendor: String,
    pub message: String,
    pub retryable: bool,
    pub repeat_unsafe: bool,
    pub status: Option<u16>,
    pub retry_after_ms: Option<u64>,
}

impl std::fmt::Display for DeclarativeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl DeclarativeError {
    fn plain(
        code: &str,
        vendor: &str,
        msg: impl Into<String>,
        retryable: bool,
        repeat_unsafe: bool,
        status: Option<u16>,
    ) -> Self {
        Self {
            code: code.to_string(),
            vendor: vendor.to_string(),
            message: msg.into(),
            retryable,
            repeat_unsafe,
            status,
            retry_after_ms: None,
        }
    }

    fn unreadable(vendor: &str, display_name: &str, writes: bool, empty: bool) -> Self {
        if writes {
            Self {
                code: "CONNECTOR_API_ERROR".to_string(),
                vendor: vendor.to_string(),
                message: format!(
                    "The answer of {display_name} could not be read, so the request may have been carried out. Look in {display_name} before you run the step again."
                ),
                retryable: false,
                repeat_unsafe: true,
                status: None,
                retry_after_ms: None,
            }
        } else if empty {
            Self::plain(
                "CONNECTOR_NETWORK_ERROR",
                vendor,
                format!("The answer of {display_name} could not be read: it is empty."),
                true,
                false,
                None,
            )
        } else {
            Self::plain(
                "CONNECTOR_API_ERROR",
                vendor,
                format!(
                    "The answer of {display_name} could not be read: it is not what {display_name} documents. Something between the runner and {display_name} may have answered instead."
                ),
                false,
                false,
                None,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// H5.5 — Strict shared-dto `dataPath.ts` grammar validator
// ---------------------------------------------------------------------------

fn is_forbidden_seg(seg: &str) -> bool {
    matches!(seg, "__proto__" | "constructor" | "prototype")
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

pub fn validate_data_path(path: &str) -> Result<(), String> {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'$') {
        return Err(format!("path must start with $: {path}"));
    }
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'.' {
            i += 1;
            let start = i;
            if i >= bytes.len() || !is_ident_start(bytes[i]) {
                return Err(format!("unparseable segment near '{}' in path '{path}'", &path[start..]));
            }
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let name = &path[start..i];
            if is_forbidden_seg(name) {
                return Err(format!("forbidden segment '{name}' in path '{path}'"));
            }
        } else if bytes[i] == b'[' {
            i += 1;
            if i >= bytes.len() {
                return Err(format!("unterminated '[' in path '{path}'"));
            }
            if bytes[i] == b'\'' {
                i += 1;
                let mut name = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == b'\'' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if b == b'{' || b == b'}' {
                        return Err(format!("braces are forbidden in path '{path}'"));
                    }
                    if b == b'\\' {
                        i += 1;
                        if i >= bytes.len() || (bytes[i] != b'\'' && bytes[i] != b'\\') {
                            return Err(format!("invalid escape in quoted segment in path '{path}'"));
                        }
                        name.push(bytes[i] as char);
                        i += 1;
                    } else {
                        let ch = path[i..].chars().next().unwrap();
                        name.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed || i >= bytes.len() || bytes[i] != b']' {
                    return Err(format!("unterminated quoted segment in path '{path}'"));
                }
                i += 1;
                if is_forbidden_seg(&name) {
                    return Err(format!("forbidden segment '{name}' in path '{path}'"));
                }
            } else {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let digits = i - start;
                if digits == 0 || digits > 6 || i >= bytes.len() || bytes[i] != b']' {
                    return Err(format!("invalid array index segment in path '{path}'"));
                }
                i += 1;
            }
        } else {
            return Err(format!("unparseable segment near '{}' in path '{path}'", &path[i..]));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Ordered JSON map helpers (preserve JS property/query order for byte parity)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct OrderedStringMap(pub Vec<(String, String)>);

impl<'de> Deserialize<'de> for OrderedStringMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OrderedStringMap;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("string map object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, String>()? {
                    out.push((k, v));
                }
                Ok(OrderedStringMap(out))
            }
        }
        deserializer.deserialize_map(V)
    }
}

#[derive(Debug, Clone)]
pub struct OrderedQueryMap(pub Vec<(String, ValueBinding)>);

impl<'de> Deserialize<'de> for OrderedQueryMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OrderedQueryMap;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("query object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, ValueBinding>()? {
                    out.push((k, v));
                }
                Ok(OrderedQueryMap(out))
            }
        }
        deserializer.deserialize_map(V)
    }
}

#[derive(Debug, Clone)]
pub struct VecOrMapTemplate(pub Vec<(String, JsonBodyTemplate)>);

impl<'de> Deserialize<'de> for VecOrMapTemplate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = VecOrMapTemplate;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON object mapping field names to JsonBodyTemplate")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, JsonBodyTemplate>()? {
                    out.push((k, v));
                }
                Ok(VecOrMapTemplate(out))
            }
        }
        deserializer.deserialize_map(V)
    }
}

// ---------------------------------------------------------------------------
// H5 strict ConnectorDescriptionV1 structs (NO defaults, NO unknown fields)
//
// Format v1 status: CLOSED after the three Job N additions (`found-id`,
// `keepNull`, and `headers` as a list with static / credential / optional
// prefix items). All remaining connectors are implemented as Rust code on the
// shared helpers.
// ---------------------------------------------------------------------------

pub const FORMAT_V1_STATUS: &str = "closed";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorDescriptionV1 {
    #[serde(rename = "formatVersion")]
    pub format_version: u32,
    #[serde(rename = "formatStatus", default)]
    pub format_status: Option<String>,
    #[serde(rename = "componentId")]
    pub component_id: String,
    pub vendor: String,
    #[serde(rename = "vendorDisplayName")]
    pub vendor_display_name: String,
    #[serde(rename = "vendorIcon")]
    pub vendor_icon: String,
    #[serde(rename = "componentName")]
    pub component_name: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    pub description: String,
    pub icon: String,
    pub category: String,
    pub kind: String,
    pub version: u32,
    #[serde(rename = "credentialAuthTypes")]
    pub credential_auth_types: Vec<String>,
    pub changelog: Vec<ChangelogEntry>,
    #[serde(rename = "defaultHeaders")]
    pub default_headers: BTreeMap<String, String>,
    #[serde(rename = "pathRules")]
    pub path_rules: PathRulesSpec,
    pub host: HostSpec,
    #[serde(rename = "signIn")]
    pub sign_in: SignInSpec,
    pub request: RequestSpec,
    pub pages: PagesSpec,
    #[serde(rename = "successProof")]
    pub success_proof: SuccessProofSpec,
    pub errors: ErrorsSpec,
    pub safety: SafetySpec,
    pub inputs: Vec<InputFieldSpec>,
    pub outputs: Vec<OutputProjection>,
    pub limits: LimitsSpec,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathRulesSpec {
    #[serde(rename = "allowedPrefixes")]
    pub allowed_prefixes: Vec<String>,
    #[serde(rename = "refusedSegments")]
    pub refused_segments: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangelogEntry {
    pub version: u32,
    pub breaking: bool,
    pub summary: String,
    pub details: String,
    #[serde(rename = "releasedAt")]
    pub released_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum HostSpec {
    #[serde(rename = "static")]
    Static {
        #[serde(rename = "baseUrl")]
        base_url: String,
    },
    #[serde(rename = "subdomain-template")]
    SubdomainTemplate {
        #[serde(rename = "credentialField")]
        credential_field: String,
        label: String,
        template: String,
    },
    #[serde(rename = "credential-url")]
    CredentialUrl {
        #[serde(rename = "credentialField")]
        credential_field: String,
        #[serde(rename = "pathSuffix")]
        path_suffix: String,
        #[serde(rename = "prependHttps")]
        prepend_https: bool,
        #[serde(rename = "defaultUrl", default)]
        default_url: Option<String>,
    },
    #[serde(rename = "host-selector")]
    HostSelector {
        #[serde(rename = "displayName")]
        display_name: String,
        #[serde(rename = "credentialField")]
        credential_field: String,
        hosts: BTreeMap<String, String>,
        #[serde(rename = "defaultKey")]
        default_key: String,
    },
}

// ---------------------------------------------------------------------------
// H5.1 remark (a) — Comment/string/brace-aware GraphQL operation scanner
// ---------------------------------------------------------------------------

pub fn scan_graphql_operations(source: &str) -> Vec<&'static str> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut ops = Vec::new();

    let skip_ignorable = |pos: &mut usize| {
        while *pos < len {
            let b = bytes[*pos];
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',') {
                *pos += 1;
            } else if b == b'#' {
                while *pos < len && bytes[*pos] != b'\n' {
                    *pos += 1;
                }
            } else {
                break;
            }
        }
    };

    let skip_string = |pos: &mut usize| -> bool {
        if *pos + 2 < len && bytes[*pos] == b'"' && bytes[*pos + 1] == b'"' && bytes[*pos + 2] == b'"' {
            *pos += 3;
            while *pos < len {
                if *pos + 3 < len
                    && bytes[*pos] == b'\\'
                    && bytes[*pos + 1] == b'"'
                    && bytes[*pos + 2] == b'"'
                    && bytes[*pos + 3] == b'"'
                {
                    *pos += 4;
                    continue;
                }
                if *pos + 2 < len && bytes[*pos] == b'"' && bytes[*pos + 1] == b'"' && bytes[*pos + 2] == b'"' {
                    *pos += 3;
                    break;
                }
                *pos += 1;
            }
            return true;
        }
        if *pos < len && bytes[*pos] == b'"' {
            *pos += 1;
            while *pos < len {
                if bytes[*pos] == b'\\' && *pos + 1 < len {
                    *pos += 2;
                    continue;
                }
                if bytes[*pos] == b'"' {
                    *pos += 1;
                    break;
                }
                *pos += 1;
            }
            return true;
        }
        false
    };

    while i < len {
        skip_ignorable(&mut i);
        if i >= len {
            break;
        }
        if skip_string(&mut i) {
            continue;
        }
        let b = bytes[i];
        if b == b'{' {
            if depth == 0 {
                ops.push("query");
            }
            depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && (b.is_ascii_alphabetic() || b == b'_') {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &source[start..i];
            let op_kind = match word {
                "query" => Some("query"),
                "mutation" => Some("mutation"),
                "subscription" => Some("subscription"),
                _ => None,
            };
            if let Some(kind) = op_kind {
                ops.push(kind);
                while i < len {
                    skip_ignorable(&mut i);
                    if i >= len {
                        break;
                    }
                    if skip_string(&mut i) {
                        continue;
                    }
                    if bytes[i] == b'{' {
                        depth += 1;
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            } else if word == "fragment" {
                while i < len {
                    skip_ignorable(&mut i);
                    if i >= len {
                        break;
                    }
                    if bytes[i] == b'{' {
                        depth += 1;
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            continue;
        }
        i += 1;
    }

    ops
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum LeafSignInSpec {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "bearer")]
    Bearer {
        #[serde(rename = "credentialField")]
        credential_field: String,
    },
    #[serde(rename = "basic")]
    Basic {
        #[serde(rename = "usernameField")]
        username_field: String,
        #[serde(rename = "passwordField")]
        password_field: Option<String>,
        #[serde(rename = "passwordLiteral")]
        password_literal: Option<String>,
    },
    #[serde(rename = "raw-header")]
    RawHeader {
        #[serde(rename = "credentialField")]
        credential_field: String,
        #[serde(rename = "headerName")]
        header_name: String,
    },
    #[serde(rename = "api-key-header")]
    ApiKeyHeader {
        #[serde(rename = "credentialField")]
        credential_field: String,
        #[serde(rename = "headerName")]
        header_name: String,
        prefix: String,
    },
    #[serde(rename = "token-exchange")]
    TokenExchange {
        #[serde(rename = "tokenMint")]
        token_mint: bool,
        #[serde(rename = "tokenUrl")]
        token_url: String,
        method: String,
        #[serde(rename = "contentType")]
        content_type: String,
        #[serde(rename = "clientAuth")]
        client_auth: String,
        #[serde(rename = "clientIdField")]
        client_id_field: String,
        #[serde(rename = "clientSecretField")]
        client_secret_field: String,
        #[serde(rename = "grantType")]
        grant_type: String,
        #[serde(rename = "extraBody")]
        extra_body: OrderedStringMap,
        #[serde(rename = "extraBodyCredentialFields")]
        extra_body_credential_fields: OrderedStringMap,
        #[serde(rename = "accessTokenPath")]
        access_token_path: String,
        #[serde(rename = "applyAsHeader")]
        apply_as_header: String,
        #[serde(rename = "applyPrefix")]
        apply_prefix: String,
        #[serde(rename = "retryOn401")]
        retry_on_401: bool,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum SignInSpec {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "bearer")]
    Bearer {
        #[serde(rename = "credentialField")]
        credential_field: String,
    },
    #[serde(rename = "basic")]
    Basic {
        #[serde(rename = "usernameField")]
        username_field: String,
        #[serde(rename = "passwordField")]
        password_field: Option<String>,
        #[serde(rename = "passwordLiteral")]
        password_literal: Option<String>,
    },
    #[serde(rename = "raw-header")]
    RawHeader {
        #[serde(rename = "credentialField")]
        credential_field: String,
        #[serde(rename = "headerName")]
        header_name: String,
    },
    #[serde(rename = "api-key-header")]
    ApiKeyHeader {
        #[serde(rename = "credentialField")]
        credential_field: String,
        #[serde(rename = "headerName")]
        header_name: String,
        prefix: String,
    },
    #[serde(rename = "token-exchange")]
    TokenExchange {
        #[serde(rename = "tokenMint")]
        token_mint: bool,
        #[serde(rename = "tokenUrl")]
        token_url: String,
        method: String,
        #[serde(rename = "contentType")]
        content_type: String,
        #[serde(rename = "clientAuth")]
        client_auth: String,
        #[serde(rename = "clientIdField")]
        client_id_field: String,
        #[serde(rename = "clientSecretField")]
        client_secret_field: String,
        #[serde(rename = "grantType")]
        grant_type: String,
        #[serde(rename = "extraBody")]
        extra_body: OrderedStringMap,
        #[serde(rename = "extraBodyCredentialFields")]
        extra_body_credential_fields: OrderedStringMap,
        #[serde(rename = "accessTokenPath")]
        access_token_path: String,
        #[serde(rename = "applyAsHeader")]
        apply_as_header: String,
        #[serde(rename = "applyPrefix")]
        apply_prefix: String,
        #[serde(rename = "retryOn401")]
        retry_on_401: bool,
    },
    #[serde(rename = "by-auth")]
    ByAuth {
        #[serde(rename = "selectFrom")]
        select_from: String,
        field: Option<String>,
        #[serde(rename = "defaultKey")]
        default_key: Option<String>,
        modes: BTreeMap<String, LeafSignInSpec>,
        #[serde(rename = "retry401Mode")]
        retry_401_mode: Option<String>,
    },
}

impl SignInSpec {
    fn as_single_leaf(&self) -> Option<LeafSignInSpec> {
        match self {
            SignInSpec::None => Some(LeafSignInSpec::None),
            SignInSpec::Bearer { credential_field } => Some(LeafSignInSpec::Bearer {
                credential_field: credential_field.clone(),
            }),
            SignInSpec::Basic {
                username_field,
                password_field,
                password_literal,
            } => Some(LeafSignInSpec::Basic {
                username_field: username_field.clone(),
                password_field: password_field.clone(),
                password_literal: password_literal.clone(),
            }),
            SignInSpec::RawHeader { credential_field, header_name } => Some(LeafSignInSpec::RawHeader {
                credential_field: credential_field.clone(),
                header_name: header_name.clone(),
            }),
            SignInSpec::ApiKeyHeader { credential_field, header_name, prefix } => Some(LeafSignInSpec::ApiKeyHeader {
                credential_field: credential_field.clone(),
                header_name: header_name.clone(),
                prefix: prefix.clone(),
            }),
            SignInSpec::TokenExchange {
                token_mint,
                token_url,
                method,
                content_type,
                client_auth,
                client_id_field,
                client_secret_field,
                grant_type,
                extra_body,
                extra_body_credential_fields,
                access_token_path,
                apply_as_header,
                apply_prefix,
                retry_on_401,
            } => Some(LeafSignInSpec::TokenExchange {
                token_mint: *token_mint,
                token_url: token_url.clone(),
                method: method.clone(),
                content_type: content_type.clone(),
                client_auth: client_auth.clone(),
                client_id_field: client_id_field.clone(),
                client_secret_field: client_secret_field.clone(),
                grant_type: grant_type.clone(),
                extra_body: extra_body.clone(),
                extra_body_credential_fields: extra_body_credential_fields.clone(),
                access_token_path: access_token_path.clone(),
                apply_as_header: apply_as_header.clone(),
                apply_prefix: apply_prefix.clone(),
                retry_on_401: *retry_on_401,
            }),
            SignInSpec::ByAuth { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "from", deny_unknown_fields)]
pub enum ValueBinding {
    #[serde(rename = "input")]
    Input {
        name: String,
        default: Option<Value>,
        #[serde(rename = "omitIfEmpty")]
        omit_if_empty: bool,
    },
    #[serde(rename = "credential")]
    Credential { name: String },
    #[serde(rename = "literal")]
    Literal { value: Value },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum JsonBodyTemplate {
    #[serde(rename = "literal")]
    Literal { value: Value },
    #[serde(rename = "binding")]
    Binding { binding: ValueBinding },
    #[serde(rename = "object")]
    Object { entries: VecOrMapTemplate },
    #[serde(rename = "array")]
    Array { items: Vec<JsonBodyTemplate> },
    #[serde(rename = "wrapped-input")]
    WrappedInput {
        input: String,
        #[serde(rename = "omitIfEmpty")]
        omit_if_empty: bool,
        wrap: Box<JsonBodyTemplate>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum RequestBodySpec {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "json")]
    Json {
        fields: OrderedQueryMap,
        #[serde(rename = "omitNullOrUndefined")]
        omit_null_or_undefined: bool,
    },
    #[serde(rename = "json-template")]
    JsonTemplate { template: JsonBodyTemplate },
    #[serde(rename = "graphql")]
    Graphql {
        query: String,
        variables: BTreeMap<String, ValueBinding>,
        #[serde(rename = "operationName")]
        operation_name: Option<String>,
    },
    #[serde(rename = "form-urlencoded")]
    FormUrlencoded {
        fields: OrderedQueryMap,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassthroughRequestConfig {
    #[serde(rename = "methodInput")]
    pub method_input: String,
    #[serde(rename = "allowedMethods")]
    pub allowed_methods: Vec<String>,
    #[serde(rename = "defaultMethod")]
    pub default_method: String,
    #[serde(rename = "pathInput")]
    pub path_input: String,
    #[serde(rename = "queryParamsInput")]
    pub query_params_input: String,
    #[serde(rename = "headersInput")]
    pub headers_input: String,
    #[serde(rename = "bodyInput")]
    pub body_input: String,
    #[serde(rename = "raiseOnStatusInput")]
    pub raise_on_status_input: String,
    #[serde(rename = "timeoutSecondsInput")]
    pub timeout_seconds_input: String,
    #[serde(rename = "pathCharset")]
    pub path_charset: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum RequestHeaderItem {
    #[serde(rename = "static")]
    Static {
        name: String,
        value: String,
    },
    #[serde(rename = "credential")]
    Credential {
        name: String,
        #[serde(rename = "credentialField")]
        credential_field: String,
        #[serde(default)]
        prefix: Option<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RequestHeadersSpec {
    List(Vec<RequestHeaderItem>),
    Map(BTreeMap<String, ValueBinding>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestSpec {
    pub method: String,
    #[serde(rename = "pathTemplate")]
    pub path_template: String,
    #[serde(rename = "pathParams")]
    pub path_params: BTreeMap<String, ValueBinding>,
    pub query: OrderedQueryMap,
    pub headers: RequestHeadersSpec,
    pub body: RequestBodySpec,
    pub passthrough: Option<PassthroughRequestConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum PagesSpec {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "single-page-cursor")]
    SinglePageCursor {
        #[serde(rename = "nextCursorPaths")]
        next_cursor_paths: Vec<String>,
        #[serde(rename = "emptyNextCursorValue")]
        empty_next_cursor_value: Value,
    },
    #[serde(rename = "single-page-link-header")]
    SinglePageLinkHeader {
        #[serde(rename = "headerName")]
        header_name: String,
        #[serde(rename = "cursorInput")]
        cursor_input: String,
        #[serde(rename = "emptyNextCursorValue")]
        empty_next_cursor_value: Value,
    },
    #[serde(rename = "offset-loop")]
    OffsetLoop {
        #[serde(rename = "itemsPath")]
        items_path: String,
        #[serde(rename = "offsetParam")]
        offset_param: String,
        #[serde(rename = "limitParam")]
        limit_param: String,
        #[serde(rename = "startOffset")]
        start_offset: u64,
        #[serde(rename = "pageSize")]
        page_size: usize,
        #[serde(rename = "maxItemsInput")]
        max_items_input: Option<String>,
        #[serde(rename = "defaultMaxItems")]
        default_max_items: usize,
        #[serde(rename = "maxItemsHardLimit")]
        max_items_hard_limit: usize,
        #[serde(rename = "maxPages")]
        max_pages: usize,
        #[serde(rename = "maxTotalBytes")]
        max_total_bytes: usize,
        #[serde(rename = "stopMode")]
        stop_mode: String,
        #[serde(rename = "nextOffsetPath")]
        next_offset_path: Option<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum BodyProofSpec {
    #[serde(rename = "written-id")]
    WrittenId { paths: Vec<String> },
    #[serde(rename = "found-id")]
    FoundId { paths: Vec<String> },
    #[serde(rename = "list-in")]
    ListIn { paths: Vec<String> },
    #[serde(rename = "list-or-left-out")]
    ListOrLeftOut {
        path: String,
        #[serde(rename = "otherKeys")]
        other_keys: Vec<String>,
        #[serde(rename = "allowEmptyObject")]
        allow_empty_object: bool,
    },
    #[serde(rename = "status-only")]
    StatusOnly,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum ErrorIn200Rule {
    #[serde(rename = "graphql-errors")]
    GraphqlErrors {
        #[serde(rename = "errorsPaths")]
        errors_paths: Vec<String>,
    },
    #[serde(rename = "field-equals")]
    FieldEquals {
        paths: Vec<String>,
        equals: Value,
        #[serde(rename = "messagePaths")]
        message_paths: Vec<String>,
        #[serde(rename = "defaultMessage")]
        default_message: String,
        #[serde(rename = "messagePrefix")]
        message_prefix: String,
        #[serde(rename = "messageSuffix")]
        message_suffix: String,
    },
    #[serde(rename = "array-non-empty")]
    ArrayNonEmpty {
        paths: Vec<String>,
        #[serde(rename = "messagePaths")]
        message_paths: Vec<String>,
    },
    #[serde(rename = "field-present")]
    FieldPresent {
        paths: Vec<String>,
        #[serde(rename = "messagePaths")]
        message_paths: Vec<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuccessProofSpec {
    #[serde(rename = "allowedStatuses")]
    pub allowed_statuses: Vec<u16>,
    #[serde(rename = "emptyBodyPolicy")]
    pub empty_body_policy: String,
    #[serde(rename = "bodyProof")]
    pub body_proof: BodyProofSpec,
    #[serde(rename = "errorIn200")]
    pub error_in_200: Vec<ErrorIn200Rule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum ErrorRule {
    #[serde(rename = "body-field-in")]
    BodyFieldIn {
        #[serde(rename = "httpStatuses")]
        http_statuses: Vec<u16>,
        path: String,
        values: Vec<Value>,
        code: String,
        retryable: bool,
    },
    #[serde(rename = "body-array-any-in")]
    BodyArrayAnyIn {
        #[serde(rename = "httpStatuses")]
        http_statuses: Vec<u16>,
        #[serde(rename = "arrayPath")]
        array_path: String,
        #[serde(rename = "itemPath")]
        item_path: String,
        values: Vec<Value>,
        code: String,
        retryable: bool,
    },
    #[serde(rename = "header-equals")]
    HeaderEquals {
        #[serde(rename = "httpStatuses")]
        http_statuses: Vec<u16>,
        #[serde(rename = "headerName")]
        header_name: String,
        equals: String,
        code: String,
        retryable: bool,
        #[serde(rename = "retryAfterSecondsHeader")]
        retry_after_seconds_header: Option<String>,
        #[serde(rename = "defaultRetryAfterSeconds")]
        default_retry_after_seconds: Option<u64>,
        #[serde(rename = "messageTemplate")]
        message_template: Option<String>,
    },
    #[serde(rename = "http-status")]
    HttpStatus {
        #[serde(rename = "httpStatuses")]
        http_statuses: Vec<u16>,
        code: String,
        retryable: bool,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorsSpec {
    #[serde(rename = "messagePaths")]
    pub message_paths: Vec<String>,
    #[serde(rename = "retryAfterHeader")]
    pub retry_after_header: String,
    pub rules: Vec<ErrorRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum IdempotentProof {
    #[serde(rename = "idempotency-key")]
    IdempotencyKey {
        #[serde(rename = "headerName")]
        header_name: String,
        #[serde(rename = "fromInput")]
        from_input: String,
    },
    #[serde(rename = "documented-reason")]
    DocumentedReason {
        reason: String,
        #[serde(rename = "sourceUrl")]
        source_url: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum SafetySpec {
    #[serde(rename = "read-only")]
    ReadOnly {
        #[serde(rename = "methodReason")]
        method_reason: Option<String>,
    },
    #[serde(rename = "write-idempotent")]
    WriteIdempotent { proof: IdempotentProof },
    #[serde(rename = "write-unsafe")]
    WriteUnsafe,
    #[serde(rename = "by-method")]
    ByMethod {
        #[serde(rename = "idempotentMethods")]
        idempotent_methods: Vec<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputFieldSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    pub required: bool,
    pub default: Option<Value>,
    pub info: String,
    pub advanced: bool,
    pub options: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapArrayFieldSpec {
    pub paths: Vec<String>,
    pub default: Option<Value>,
    #[serde(rename = "requiredNonEmpty")]
    pub required_non_empty: bool,
    #[serde(rename = "allowedValues")]
    pub allowed_values: Option<Vec<String>>,
    #[serde(rename = "omitIfNotType")]
    pub omit_if_not_type: Option<String>,
    #[serde(rename = "keepNull", default)]
    pub keep_null: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputProjection {
    pub name: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(rename = "type")]
    pub output_type: String,
    pub nullable: bool,
    #[serde(rename = "keepNull", default)]
    pub keep_null: bool,
    pub from: String,
    pub paths: Vec<String>,
    pub value: Option<Value>,
    #[serde(rename = "fallbackCountOf")]
    pub fallback_count_of: Option<String>,
    #[serde(rename = "countOf")]
    pub count_of: bool,
    pub default: Option<Value>,
    #[serde(rename = "mapArray")]
    pub map_array: Option<BTreeMap<String, MapArrayFieldSpec>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSpec {
    #[serde(rename = "timeoutMs")]
    pub timeout_ms: u64,
    #[serde(rename = "maxResponseBytes")]
    pub max_response_bytes: usize,
    #[serde(rename = "maxJsonValues")]
    pub max_json_values: usize,
    #[serde(rename = "maxRedirects")]
    pub max_redirects: usize,
    #[serde(rename = "sameOriginOnly")]
    pub same_origin_only: bool,
}

impl ConnectorDescriptionV1 {
    pub fn parse_and_validate(json_text: &str) -> Result<Self, String> {
        let desc: Self = serde_json::from_str(json_text).map_err(|e| e.to_string())?;
        desc.validate()?;
        Ok(desc)
    }

    fn validate_paths(paths: &[String], label: &str) -> Result<(), String> {
        if paths.is_empty() {
            return Err(format!("{label} must contain at least one path"));
        }
        for p in paths {
            validate_data_path(p).map_err(|e| format!("{label}: {e}"))?;
        }
        Ok(())
    }

    fn validate_leaf_signin(leaf: &LeafSignInSpec) -> Result<(), String> {
        match leaf {
            LeafSignInSpec::TokenExchange {
                token_mint,
                token_url,
                method,
                access_token_path,
                ..
            } => {
                if !token_mint {
                    return Err("signIn.tokenMint must be true".into());
                }
                if !token_url.starts_with("https://") {
                    return Err("signIn.tokenUrl must use https://".into());
                }
                if method != "POST" {
                    return Err("signIn.method must be POST".into());
                }
                validate_data_path(access_token_path)?;
            }
            LeafSignInSpec::Basic {
                password_field,
                password_literal,
                ..
            } => {
                if password_field.is_some() == password_literal.is_some() {
                    return Err("basic signIn requires exactly one of passwordField or passwordLiteral to be non-null".into());
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.format_version != 1 {
            return Err(format!("unsupported formatVersion {}", self.format_version));
        }
        if let Some(status) = &self.format_status {
            if status != FORMAT_V1_STATUS {
                return Err(format!("unsupported formatStatus '{status}' (format v1 is '{FORMAT_V1_STATUS}')"));
            }
        }
        if self.category != "CONNECTOR" || self.kind != "ACTION" {
            return Err("category must be CONNECTOR and kind must be ACTION".into());
        }
        if self.credential_auth_types.is_empty() {
            return Err("credentialAuthTypes must be non-empty".into());
        }
        if self.icon.is_empty() || self.vendor_icon.is_empty() || self.vendor_display_name.is_empty() {
            return Err("editor metadata (vendorDisplayName, vendorIcon, icon) must be non-empty".into());
        }
        if !matches!(self.request.method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "PASSTHROUGH") {
            return Err(format!("unsupported HTTP method '{}'", self.request.method));
        }
        if !self.request.path_template.starts_with('/') {
            return Err("request.pathTemplate must start with /".into());
        }
        // H5.4: host checks
        match &self.host {
            HostSpec::Static { base_url } => {
                if !base_url.starts_with("https://") {
                    return Err("host.baseUrl must use https://".into());
                }
            }
            HostSpec::SubdomainTemplate { template, .. } => {
                static SUB_TPL_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
                let re = SUB_TPL_RE.get_or_init(|| {
                    Regex::new(
                        r"(?i)^https://\{subdomain\}\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?(?:/.*)?$",
                    )
                    .unwrap()
                });
                if !re.is_match(template) {
                    return Err("subdomain-template must be https://{subdomain}.<domain>.<tld> with a fixed ending at a label boundary".into());
                }
            }
            HostSpec::HostSelector { hosts, default_key, .. } => {
                if !hosts.contains_key(default_key) {
                    return Err(format!("defaultKey '{default_key}' must exist in host.hosts"));
                }
                for u in hosts.values() {
                    if !u.starts_with("https://") {
                        return Err("host.hosts values must use https://".into());
                    }
                }
            }
            HostSpec::CredentialUrl { default_url, .. } => {
                if let Some(u) = default_url {
                    if !u.starts_with("https://") {
                        return Err("host.defaultUrl must use https://".into());
                    }
                }
            }
        }
        if let RequestHeadersSpec::List(items) = &self.request.headers {
            for item in items {
                match item {
                    RequestHeaderItem::Static { name, .. } => {
                        if name.is_empty() {
                            return Err("request.headers static item name must be non-empty".into());
                        }
                    }
                    RequestHeaderItem::Credential { name, credential_field, .. } => {
                        if name.is_empty() || credential_field.is_empty() {
                            return Err("request.headers credential item name and credentialField must be non-empty".into());
                        }
                    }
                }
            }
        }
        // H5.6: signIn checks
        match &self.sign_in {
            SignInSpec::ByAuth { select_from, field, default_key, modes, retry_401_mode } => {
                if modes.is_empty() {
                    return Err("by-auth.modes must contain at least one mode".into());
                }
                if !matches!(select_from.as_str(), "authType" | "credentialField") {
                    return Err("by-auth.selectFrom must be authType or credentialField".into());
                }
                if select_from == "credentialField" && field.as_deref().unwrap_or("").is_empty() {
                    return Err("by-auth.field is required when selectFrom is credentialField".into());
                }
                if let Some(dk) = default_key {
                    if !modes.contains_key(dk) {
                        return Err(format!("by-auth.defaultKey '{dk}' must exist in signIn.modes"));
                    }
                }
                if let Some(rk) = retry_401_mode {
                    if !modes.contains_key(rk) {
                        return Err(format!("by-auth.retry401Mode '{rk}' must exist in signIn.modes"));
                    }
                }
                for leaf in modes.values() {
                    Self::validate_leaf_signin(leaf)?;
                }
            }
            other => {
                if let Some(leaf) = other.as_single_leaf() {
                    Self::validate_leaf_signin(&leaf)?;
                }
            }
        }
        // J1: PASSTHROUGH invariants
        let is_passthrough = self.request.method == "PASSTHROUGH";
        if is_passthrough != self.request.passthrough.is_some() {
            return Err("request.passthrough must be non-null if and only if request.method is PASSTHROUGH".into());
        }
        if is_passthrough != matches!(self.safety, SafetySpec::ByMethod { .. }) {
            return Err("safety.kind must be by-method if and only if request.method is PASSTHROUGH".into());
        }
        if let (true, Some(pt)) = (is_passthrough, &self.request.passthrough) {
            if !pt.allowed_methods.iter().any(|m| m == &pt.default_method) {
                return Err("passthrough.defaultMethod must be in passthrough.allowedMethods".into());
            }
            if !matches!(pt.path_charset.as_str(), "default" | "extended-colon-at") {
                return Err(format!("unsupported passthrough.pathCharset '{}'", pt.path_charset));
            }
            if !matches!(self.request.body, RequestBodySpec::None) {
                return Err("PASSTHROUGH request must have body.kind = none".into());
            }
            if !matches!(self.pages, PagesSpec::None) {
                return Err("PASSTHROUGH request must have pages.kind = none".into());
            }
        }
        // J1: offset-loop invariants
        if let PagesSpec::OffsetLoop {
            items_path,
            default_max_items,
            max_items_hard_limit,
            stop_mode,
            next_offset_path,
            ..
        } = &self.pages
        {
            if !matches!(self.safety, SafetySpec::ReadOnly { .. }) {
                return Err("offset-loop pagination is only allowed for read-only steps".into());
            }
            if default_max_items > max_items_hard_limit {
                return Err("offset-loop defaultMaxItems must not exceed maxItemsHardLimit".into());
            }
            if !matches!(stop_mode.as_str(), "lookahead" | "exact") {
                return Err(format!("unsupported offset-loop stopMode '{stop_mode}'"));
            }
            validate_data_path(items_path)?;
            if let Some(np) = next_offset_path {
                validate_data_path(np)?;
            }
        }
        // J1: error rules checks
        for rule in &self.errors.rules {
            let (code, retryable) = match rule {
                ErrorRule::BodyFieldIn { path, code, retryable, .. } => {
                    validate_data_path(path)?;
                    (code.as_str(), *retryable)
                }
                ErrorRule::BodyArrayAnyIn { array_path, item_path, code, retryable, .. } => {
                    validate_data_path(array_path)?;
                    validate_data_path(item_path)?;
                    (code.as_str(), *retryable)
                }
                ErrorRule::HeaderEquals { code, retryable, .. }
                | ErrorRule::HttpStatus { code, retryable, .. } => (code.as_str(), *retryable),
            };
            if !matches!(
                code,
                "CONNECTOR_AUTH_FAILED"
                    | "CONNECTOR_RATE_LIMITED"
                    | "CONNECTOR_NETWORK_ERROR"
                    | "CONNECTOR_API_ERROR"
            ) {
                return Err(format!("unsupported error rule code '{code}'"));
            }
            if matches!(self.safety, SafetySpec::WriteUnsafe)
                && retryable
                && code != "CONNECTOR_RATE_LIMITED"
            {
                return Err("write-unsafe error rule may only set retryable=true for CONNECTOR_RATE_LIMITED".into());
            }
        }
        // H5.1 + remark (a): GraphQL operation scanning & safety invariants
        if let RequestBodySpec::Graphql { query, .. } = &self.request.body {
            let ops = scan_graphql_operations(query);
            if ops.len() != 1 {
                return Err(format!(
                    "GraphQL request must contain exactly one operation, found {}",
                    ops.len()
                ));
            }
            if matches!(self.safety, SafetySpec::ReadOnly { .. }) && ops[0] != "query" {
                return Err(format!("GraphQL {} can never be declared read-only", ops[0]));
            }
        }
        match &self.safety {
            SafetySpec::ReadOnly { method_reason } => {
                if self.request.method != "GET" && self.request.method != "HEAD"
                    && method_reason.as_deref().unwrap_or("").trim().is_empty()
                {
                    return Err(format!(
                        "read-only step using HTTP {} requires a non-empty methodReason",
                        self.request.method
                    ));
                }
            }
            SafetySpec::WriteIdempotent { proof: IdempotentProof::DocumentedReason { reason, source_url } } => {
                if reason.len() < 10 || !source_url.starts_with("https://") {
                    return Err("documented-reason requires reason (>=10 chars) and https:// sourceUrl".into());
                }
            }
            _ => {}
        }
        // H5.5: validate all paths against dataPath.ts grammar
        match &self.pages {
            PagesSpec::SinglePageCursor { next_cursor_paths, .. } => {
                Self::validate_paths(next_cursor_paths, "pages.nextCursorPaths")?;
            }
            PagesSpec::SinglePageLinkHeader { .. } | PagesSpec::OffsetLoop { .. } | PagesSpec::None => {}
        }
        match &self.success_proof.body_proof {
            BodyProofSpec::WrittenId { paths } | BodyProofSpec::FoundId { paths } | BodyProofSpec::ListIn { paths } => {
                Self::validate_paths(paths, "successProof.bodyProof.paths")?;
            }
            BodyProofSpec::ListOrLeftOut { path, .. } => validate_data_path(path)?,
            BodyProofSpec::StatusOnly => {}
        }
        for rule in &self.success_proof.error_in_200 {
            match rule {
                ErrorIn200Rule::GraphqlErrors { errors_paths } => {
                    Self::validate_paths(errors_paths, "errorIn200.errorsPaths")?;
                }
                ErrorIn200Rule::FieldEquals { paths, message_paths, .. }
                | ErrorIn200Rule::ArrayNonEmpty { paths, message_paths }
                | ErrorIn200Rule::FieldPresent { paths, message_paths } => {
                    Self::validate_paths(paths, "errorIn200.paths")?;
                    for mp in message_paths {
                        validate_data_path(mp)?;
                    }
                }
            }
        }
        for ep in &self.errors.message_paths {
            validate_data_path(ep)?;
        }
        for out in &self.outputs {
            if out.from != "header" {
                Self::validate_paths(&out.paths, &format!("outputs.{}.paths", out.name))?;
            }
            if let Some(fc) = &out.fallback_count_of {
                validate_data_path(fc)?;
            }
            if let Some(ma) = &out.map_array {
                for (mk, mv) in ma {
                    Self::validate_paths(&mv.paths, &format!("outputs.{}.mapArray.{mk}.paths", out.name))?;
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Path reader (dataPath.ts grammar)
// ---------------------------------------------------------------------------

fn read_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    if path == "$" {
        return Some(root);
    }
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'$') {
        return None;
    }
    let mut cur = root;
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'.' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    i += 1;
                }
                cur = cur.as_object()?.get(&path[start..i])?;
            }
            b'[' => {
                i += 1;
                if bytes.get(i) == Some(&b'\'') {
                    i += 1;
                    let mut key = String::new();
                    while i < bytes.len() && bytes[i] != b'\'' {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 1;
                        }
                        let ch = path[i..].chars().next().unwrap();
                        key.push(ch);
                        i += ch.len_utf8();
                    }
                    i += 2;
                    cur = cur.as_object()?.get(&key)?;
                } else {
                    let start = i;
                    while i < bytes.len() && bytes[i] != b']' {
                        i += 1;
                    }
                    let idx: usize = path[start..i].parse().ok()?;
                    i += 1;
                    cur = cur.as_array()?.get(idx)?;
                }
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn read_first_path<'a>(root: &'a Value, paths: &[String]) -> Option<&'a Value> {
    for p in paths {
        if let Some(v) = read_path(root, p) {
            return Some(v);
        }
    }
    None
}

fn value_to_plain_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn resolve_binding(binding: &ValueBinding, inputs: &Map<String, Value>, creds: &Map<String, Value>) -> Option<Value> {
    match binding {
        ValueBinding::Literal { value } => Some(value.clone()),
        ValueBinding::Credential { name } => creds.get(name).cloned(),
        ValueBinding::Input { name, default, omit_if_empty } => match inputs.get(name) {
            None | Some(Value::Null) => default.clone(),
            Some(Value::String(s)) if *omit_if_empty && s.is_empty() => None,
            Some(v) => Some(v.clone()),
        },
    }
}

fn eval_template_json(tpl: &JsonBodyTemplate, inputs: &Map<String, Value>, creds: &Map<String, Value>) -> Option<String> {
    match tpl {
        JsonBodyTemplate::Literal { value } => Some(serde_json::to_string(value).unwrap_or_else(|_| "null".into())),
        JsonBodyTemplate::Binding { binding } => {
            let v = resolve_binding(binding, inputs, creds)?;
            Some(serde_json::to_string(&v).unwrap_or_else(|_| "null".into()))
        }
        JsonBodyTemplate::WrappedInput { input, omit_if_empty, wrap } => match inputs.get(input) {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if *omit_if_empty && s.is_empty() => None,
            Some(_) => eval_template_json(wrap, inputs, creds),
        },
        JsonBodyTemplate::Array { items } => {
            let mut parts = Vec::new();
            for item in items {
                if let Some(s) = eval_template_json(item, inputs, creds) {
                    parts.push(s);
                }
            }
            Some(format!("[{}]", parts.join(",")))
        }
        JsonBodyTemplate::Object { entries } => {
            let mut parts = Vec::new();
            for (k, child) in &entries.0 {
                if let Some(s) = eval_template_json(child, inputs, creds) {
                    parts.push(format!("{}:{s}", format_js_string(k)));
                }
            }
            Some(format!("{{{}}}", parts.join(",")))
        }
    }
}

fn assert_hostname(vendor: &str, label: &str, value: &str) -> Result<(), DeclarativeError> {
    let host_part = value.split(':').next().unwrap_or("");
    static HOST_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = HOST_RE.get_or_init(|| {
        Regex::new(
            r"(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?$",
        )
        .unwrap()
    });
    if (1..=253).contains(&host_part.len()) && re.is_match(value) {
        return Ok(());
    }
    Err(DeclarativeError::plain(
        "CONNECTOR_AUTH_FAILED",
        vendor,
        format!(
            "Invalid {label}: expected a bare hostname (letters, digits, hyphens, dots — no scheme, path, query, or userinfo), got: {}",
            format_js_string(value)
        ),
        false,
        false,
        None,
    ))
}

fn check_path_segment(vendor: &str, name: &str, value: &str) -> Result<String, DeclarativeError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(DeclarativeError::plain("CONNECTOR_API_ERROR", vendor, format!("{name} must not be empty; no request was sent"), false, false, None));
    }
    static DOT_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let dot_re = DOT_RE.get_or_init(|| Regex::new(r"(?i)^(?:\.|%2e){1,2}$").unwrap());
    if dot_re.is_match(trimmed) {
        return Err(DeclarativeError::plain("CONNECTOR_API_ERROR", vendor, format!("{name} must not be \".\" or \"..\"; no request was sent"), false, false, None));
    }
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    Ok(out)
}

impl PathRulesSpec {
    fn is_empty(&self) -> bool {
        self.allowed_prefixes.is_empty() && self.refused_segments.is_empty()
    }

    fn check(&self, vendor: &str, path: &str) -> Result<(), String> {
        if !self.allowed_prefixes.is_empty() && !self.allowed_prefixes.iter().any(|prefix| path.starts_with(prefix)) {
            return Err(format!("Path \"{path}\" is not allowed for {vendor}"));
        }
        match path.split('/').find(|part| self.refused_segments.iter().any(|refused| refused == part)) {
            Some(part) => Err(format!("Path segment \"{part}\" is refused for {vendor}")),
            None => Ok(()),
        }
    }
}

fn check_path_rules(desc: &ConnectorDescriptionV1, built_path: &str) -> Result<(), DeclarativeError> {
    desc.path_rules
        .check(&desc.vendor_display_name, built_path)
        .map_err(|why| DeclarativeError::plain("CONNECTOR_API_ERROR", &desc.vendor, why, false, false, None))
}

fn sorted_query_string(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(&k, &v);
    }
    ser.finish()
}

fn cursor_of_header(vendor: &str, header: Option<&str>, asked_search: &str) -> Result<String, DeclarativeError> {
    let Some(hdr) = header else { return Ok(String::new()); };
    static LINK_NEXT_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = LINK_NEXT_RE.get_or_init(|| Regex::new(r#"(?i)<([^<>]+)>\s*;[^,<]*\brel=["']?next["']?"#).unwrap());
    let Some(caps) = re.captures(hdr) else { return Ok(String::new()); };
    let link = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    let base = Url::parse("https://next.invalid").unwrap();
    let cursor = base.join(link).ok().and_then(|u| u.query().map(|q| q.to_string())).unwrap_or_default();
    let asked = asked_search.strip_prefix('?').unwrap_or(asked_search);
    if !cursor.is_empty() && !asked.is_empty() && sorted_query_string(&cursor) == sorted_query_string(asked) {
        return Err(DeclarativeError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            "The answer names a page that was already read as the next page. Reading on would never end, so the step stopped.",
            false,
            false,
            None,
        ));
    }
    Ok(cursor)
}

fn resolve_base_url(
    desc: &ConnectorDescriptionV1,
    creds: &Map<String, Value>,
    base_url_override: Option<&str>,
) -> Result<String, DeclarativeError> {
    if let Some(ov) = base_url_override {
        return Ok(ov.trim_end_matches('/').to_string());
    }
    match &desc.host {
        HostSpec::Static { base_url } => Ok(base_url.trim_end_matches('/').to_string()),
        HostSpec::HostSelector { display_name, credential_field, hosts, default_key } => {
            let key = creds.get(credential_field).and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or(default_key.as_str());
            let Some(chosen) = hosts.get(key) else {
                let keys = hosts.keys().map(|k| format!("\"{k}\"")).collect::<Vec<_>>().join(" or ");
                return Err(DeclarativeError::plain(
                    "CONNECTOR_AUTH_FAILED",
                    &desc.vendor,
                    format!("The region of this {display_name} connection must be {keys}."),
                    false,
                    false,
                    None,
                ));
            };
            Ok(chosen.trim_end_matches('/').to_string())
        }
        HostSpec::CredentialUrl { credential_field, path_suffix, prepend_https, default_url } => {
            let raw = creds.get(credential_field).and_then(|v| v.as_str()).unwrap_or("");
            if raw.is_empty() {
                if let Some(def) = default_url {
                    return Ok(format!("{}{path_suffix}", def.trim_end_matches('/')));
                }
            }
            if *prepend_https {
                assert_hostname(&desc.vendor, credential_field, raw)?;
                Ok(format!("https://{raw}{path_suffix}").trim_end_matches('/').to_string())
            } else {
                if !raw.starts_with("https://") {
                    return Err(DeclarativeError::plain("CONNECTOR_AUTH_FAILED", &desc.vendor, format!("Invalid {credential_field}: must use https://"), false, false, None));
                }
                Ok(format!("{}{path_suffix}", raw.trim_end_matches('/')))
            }
        }
        HostSpec::SubdomainTemplate { credential_field, label, template } => {
            let sub = creds.get(credential_field).and_then(|v| v.as_str()).unwrap_or("");
            static SUB_LABEL_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
            let sub_re = SUB_LABEL_RE.get_or_init(|| Regex::new(r"(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$").unwrap());
            if !sub_re.is_match(sub) {
                return Err(DeclarativeError::plain("CONNECTOR_AUTH_FAILED", &desc.vendor, format!("Invalid {label}: expected a bare subdomain label"), false, false, None));
            }
            Ok(template.replace("{subdomain}", sub).trim_end_matches('/').to_string())
        }
    }
}

const FORBIDDEN_USER_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "keep-alive",
    "te",
    "trailer",
];
const ERROR_SNIPPET_CHARS: usize = 500;
const MAX_FORM_DEPTH: usize = 8;
const REPEATED_CURSOR_MSG: &str =
    "The answer names a page that was already read as the next page. Reading on would never end, so the step stopped.";

fn js_json_value_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => na.as_f64() == nb.as_f64(),
        _ => a == b,
    }
}

use crate::connectors::helpers::parse_retry_after_ms_at;

fn eval_error_rule(
    rule: &ErrorRule,
    status: u16,
    body: Option<&Value>,
    headers: &HashMap<String, String>,
) -> Option<(String, bool, Option<u64>, Option<String>)> {
    match rule {
        ErrorRule::HttpStatus { http_statuses, code, retryable } => {
            if !http_statuses.is_empty() && !http_statuses.contains(&status) {
                return None;
            }
            Some((code.clone(), *retryable, None, None))
        }
        ErrorRule::BodyFieldIn { http_statuses, path, values, code, retryable } => {
            if !http_statuses.is_empty() && !http_statuses.contains(&status) {
                return None;
            }
            let found = read_path(body?, path)?;
            if values.iter().any(|v| js_json_value_eq(v, found)) {
                Some((code.clone(), *retryable, None, None))
            } else {
                None
            }
        }
        ErrorRule::BodyArrayAnyIn { http_statuses, array_path, item_path, values, code, retryable } => {
            if !http_statuses.is_empty() && !http_statuses.contains(&status) {
                return None;
            }
            let arr = read_path(body?, array_path)?.as_array()?;
            for item in arr {
                if let Some(found) = read_path(item, item_path) {
                    if values.iter().any(|v| js_json_value_eq(v, found)) {
                        return Some((code.clone(), *retryable, None, None));
                    }
                }
            }
            None
        }
        ErrorRule::HeaderEquals {
            http_statuses,
            header_name,
            equals,
            code,
            retryable,
            retry_after_seconds_header,
            default_retry_after_seconds,
            message_template,
        } => {
            if !http_statuses.is_empty() && !http_statuses.contains(&status) {
                return None;
            }
            let hv = headers.get(&header_name.to_ascii_lowercase())?;
            if hv != equals {
                return None;
            }
            let retry_after_ms = if let Some(sec_hdr) = retry_after_seconds_header {
                headers
                    .get(&sec_hdr.to_ascii_lowercase())
                    .and_then(|s| s.parse::<f64>().ok())
                    .filter(|n| n.is_finite() && *n > 0.0)
                    .map(|n| (n * 1_000.0).round() as u64)
                    .or_else(|| default_retry_after_seconds.map(|s| s * 1_000))
            } else {
                default_retry_after_seconds.map(|s| s * 1_000)
            };
            let msg = message_template.as_ref().map(|tpl| {
                let mins = retry_after_ms.map(|ms| (ms + 59_999) / 60_000).unwrap_or(0);
                tpl.replace("{minutes}", &mins.to_string())
            });
            Some((code.clone(), *retryable, retry_after_ms, msg))
        }
    }
}

fn message_text_at(value: &Value, depth: usize) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Array(arr) => {
            if depth >= 10 {
                return "…".to_string();
            }
            arr.iter()
                .map(|one| message_text_at(one, depth + 1))
                .collect::<Vec<_>>()
                .join(", ")
        }
        Value::Object(map) => {
            if depth >= 10 {
                return "…".to_string();
            }
            for key in ["message", "description", "detail", "title"] {
                if let Some(nested) = map.get(key) {
                    if !nested.is_null() {
                        return message_text_at(nested, depth + 1);
                    }
                }
            }
            serde_json::to_string(value).unwrap_or_else(|_| "The message cannot be shown.".to_string())
        }
    }
}

fn message_text(value: &Value) -> String {
    message_text_at(value, 0)
}

/// H5.1 + H5.2 + J1: Classify HTTP error status using closed `errors.rules` first,
/// then standard status mapping, enforcing `safety` invariants.
fn classify_http_error(
    desc: &ConnectorDescriptionV1,
    status: u16,
    err_json: Option<&Value>,
    fallback: String,
    resp_headers: &HashMap<String, String>,
    method_override: Option<&str>,
    now_ms: i64,
) -> DeclarativeError {
    let mut msg = fallback;
    if let Some(ej) = err_json {
        for p in &desc.errors.message_paths {
            if let Some(v) = read_path(ej, p) {
                if !v.is_null() {
                    let s = message_text(v);
                    if !s.is_empty() {
                        msg = s;
                        break;
                    }
                }
            }
        }
    }

    let mut matched: Option<(String, bool, Option<u64>, Option<String>)> = None;
    for rule in &desc.errors.rules {
        if let Some(m) = eval_error_rule(rule, status, err_json, resp_headers) {
            matched = Some(m);
            break;
        }
    }

    let (code, mut retryable, mut retry_after_ms) = if let Some((c, r, ra, m_override)) = matched {
        if let Some(mo) = m_override {
            msg = mo;
        }
        (c, r, ra)
    } else if status == 401 || status == 403 {
        ("CONNECTOR_AUTH_FAILED".to_string(), false, None)
    } else if status == 429 {
        ("CONNECTOR_RATE_LIMITED".to_string(), true, None)
    } else if status >= 500 {
        ("CONNECTOR_NETWORK_ERROR".to_string(), true, None)
    } else {
        ("CONNECTOR_API_ERROR".to_string(), false, None)
    };

    if code == "CONNECTOR_RATE_LIMITED" && retry_after_ms.is_none() {
        retry_after_ms = parse_retry_after_ms_at(
            resp_headers.get(&desc.errors.retry_after_header.to_ascii_lowercase()).map(|s| s.as_str()),
            now_ms,
        );
    }

    let mut repeat_unsafe = false;
    if matches!(desc.safety, SafetySpec::WriteUnsafe) && code == "CONNECTOR_NETWORK_ERROR" {
        retryable = false;
        repeat_unsafe = true;
    } else if let (SafetySpec::ByMethod { idempotent_methods }, Some(m)) = (&desc.safety, method_override) {
        if code == "CONNECTOR_NETWORK_ERROR" && !idempotent_methods.iter().any(|im| im.eq_ignore_ascii_case(m)) {
            retryable = false;
            repeat_unsafe = true;
            msg = format!("{msg} (not retried automatically: {m} is not idempotent, so a retry could duplicate the effect)");
        }
    }

    DeclarativeError {
        code,
        vendor: desc.vendor.clone(),
        message: msg,
        retryable,
        repeat_unsafe,
        status: Some(status),
        retry_after_ms,
    }
}

fn validate_passthrough_path(raw_path: &str, vendor: &str, charset: &str) -> Result<String, DeclarativeError> {
    let p = raw_path.trim();
    if p.is_empty() {
        return Err(DeclarativeError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("path is required: {}", format_js_string(raw_path)),
            false,
            false,
            None,
        ));
    }
    let normalized = if p.starts_with('/') { p.to_string() } else { format!("/{p}") };
    let allow_ok = normalized.bytes().enumerate().all(|(idx, b)| {
        if idx == 0 {
            return b == b'/';
        }
        let base_ok = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/');
        if charset == "extended-colon-at" {
            base_ok || matches!(b, b':' | b'@')
        } else {
            base_ok
        }
    });
    if !allow_ok {
        return Err(DeclarativeError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("path contains disallowed characters: {}", format_js_string(raw_path)),
            false,
            false,
            None,
        ));
    }
    if normalized.contains("//") {
        return Err(DeclarativeError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("path may not contain '//' (protocol-relative host escape): {}", format_js_string(raw_path)),
            false,
            false,
            None,
        ));
    }
    let lower = normalized.to_ascii_lowercase();
    let has_dot_seg = normalized.split('/').any(|s| s == "." || s == "..");
    if normalized.contains("..") || lower.contains("%2e%2e") || lower.contains("%2f") || has_dot_seg {
        return Err(DeclarativeError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("path may not contain path traversal sequences: {}", format_js_string(raw_path)),
            false,
            false,
            None,
        ));
    }
    Ok(normalized)
}

fn rfc3986_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn encode_form_body(value: &Value, vendor: &str) -> Result<String, DeclarativeError> {
    fn walk(prefix: &str, node: &Value, depth: usize, vendor: &str, parts: &mut Vec<String>) -> Result<(), DeclarativeError> {
        if node.is_null() {
            return Ok(());
        }
        if depth > MAX_FORM_DEPTH {
            return Err(DeclarativeError::plain(
                "CONNECTOR_API_ERROR",
                vendor,
                format!("Form body nesting exceeds the maximum depth of {MAX_FORM_DEPTH}. Flatten the object, or send the request as JSON."),
                false,
                false,
                None,
            ));
        }
        match node {
            Value::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    walk(&format!("{prefix}[{i}]"), item, depth + 1, vendor, parts)?;
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    walk(&format!("{prefix}[{k}]"), v, depth + 1, vendor, parts)?;
                }
            }
            Value::String(s) => parts.push(format!("{}={}", rfc3986_encode_component(prefix), rfc3986_encode_component(s))),
            Value::Number(n) => parts.push(format!("{}={}", rfc3986_encode_component(prefix), rfc3986_encode_component(&n.to_string()))),
            Value::Bool(b) => parts.push(format!("{}={}", rfc3986_encode_component(prefix), rfc3986_encode_component(&b.to_string()))),
            Value::Null => {}
        }
        Ok(())
    }
    let Some(map) = value.as_object() else { return Ok(String::new()); };
    let mut parts = Vec::new();
    for (k, v) in map {
        walk(k, v, 1, vendor, &mut parts)?;
    }
    Ok(parts.join("&"))
}

fn is_json_content_type(ct: Option<&str>) -> bool {
    let Some(ct) = ct else { return false; };
    let media = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    media == "application/json" || (media.starts_with("application/") && media.ends_with("+json"))
}

fn is_form_content_type(ct: Option<&str>) -> bool {
    let Some(ct) = ct else { return false; };
    let media = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    media == "application/x-www-form-urlencoded"
}

fn parse_passthrough_body(text: &str, content_type: Option<&str>) -> Value {
    if text.is_empty() {
        return Value::Null;
    }
    if is_json_content_type(content_type) {
        if let Ok(v) = crate::raw_json::parse_json_value_js(text) {
            return v;
        }
    }
    Value::String(text.to_string())
}

fn written_too_large_msg(msg: &str) -> String {
    format!("{msg} The request may already have been carried out.")
}

fn has_exchange_creds(spec: &LeafSignInSpec, creds: &Map<String, Value>) -> bool {
    let LeafSignInSpec::TokenExchange { client_id_field, client_secret_field, extra_body_credential_fields, .. } = spec else {
        return false;
    };
    let ok = |k: &str| creds.get(k).and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty());
    if !ok(client_id_field) || !ok(client_secret_field) {
        return false;
    }
    extra_body_credential_fields.0.iter().all(|(_, ck)| ok(ck))
}

fn select_active_leaf_signin(
    desc: &ConnectorDescriptionV1,
    auth_type: &str,
    creds: &Map<String, Value>,
) -> Result<(LeafSignInSpec, Option<LeafSignInSpec>), DeclarativeError> {
    if let SignInSpec::ByAuth { select_from, field, default_key, modes, retry_401_mode } = &desc.sign_in {
        let key = if select_from == "authType" {
            Some(auth_type.to_string())
        } else {
            let f = field.as_deref().unwrap_or("");
            creds.get(f).and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()).or_else(|| default_key.clone())
        };
        let Some(k) = key else {
            let allowed = modes.keys().cloned().collect::<Vec<_>>().join(", ");
            return Err(DeclarativeError::plain("CONNECTOR_AUTH_FAILED", &desc.vendor, format!("Missing auth mode selector; expected one of [{allowed}]"), false, false, None));
        };
        let Some(active) = modes.get(&k).cloned() else {
            let allowed = modes.keys().cloned().collect::<Vec<_>>().join(", ");
            return Err(DeclarativeError::plain("CONNECTOR_AUTH_FAILED", &desc.vendor, format!("Expected auth mode to be one of [{allowed}], got {k}"), false, false, None));
        };
        let retry_leaf = retry_401_mode
            .as_deref()
            .and_then(|rk| modes.get(rk))
            .filter(|m| matches!(m, LeafSignInSpec::TokenExchange { retry_on_401: true, .. }) && has_exchange_creds(m, creds))
            .cloned();
        Ok((active, retry_leaf))
    } else {
        let active = desc.sign_in.as_single_leaf().unwrap();
        let retry_leaf = match &active {
            LeafSignInSpec::TokenExchange { retry_on_401: true, .. } => Some(active.clone()),
            _ => None,
        };
        Ok((active, retry_leaf))
    }
}

async fn mint_token(
    desc: &ConnectorDescriptionV1,
    spec: &LeafSignInSpec,
    creds: &Map<String, Value>,
    opts: &HttpGuardOptions,
    witness: &EffectWitness,
    token_url_override: Option<&str>,
) -> Result<String, DeclarativeError> {
    let LeafSignInSpec::TokenExchange {
        token_url,
        content_type,
        client_auth,
        client_id_field,
        client_secret_field,
        grant_type,
        extra_body,
        extra_body_credential_fields,
        access_token_path,
        ..
    } = spec
    else {
        unreachable!();
    };
    let url = token_url_override.unwrap_or(token_url.as_str());
    let client_id = creds.get(client_id_field).map(value_to_plain_string).unwrap_or_default();
    let client_secret = creds.get(client_secret_field).map(value_to_plain_string).unwrap_or_default();
    let mut headers = HashMap::new();
    headers.insert("Content-Type".into(), content_type.clone());
    let mut req_opts = opts.clone();

    let body_str = if content_type == "application/x-www-form-urlencoded" {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        ser.append_pair("grant_type", grant_type);
        if client_auth == "body-fields" {
            ser.append_pair("client_id", &client_id);
            ser.append_pair("client_secret", &client_secret);
        } else {
            let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{client_secret}"));
            let basic = format!("Basic {b64}");
            headers.insert("Authorization".into(), basic.clone());
            req_opts.credential_headers.insert("Authorization".into(), basic);
            ser.append_pair("client_id", &client_id);
        }
        for (k, v) in &extra_body.0 {
            ser.append_pair(k, v);
        }
        for (bk, ck) in &extra_body_credential_fields.0 {
            ser.append_pair(bk, &creds.get(ck).map(value_to_plain_string).unwrap_or_default());
        }
        ser.finish()
    } else {
        let mut obj = Map::new();
        obj.insert("grant_type".into(), Value::String(grant_type.clone()));
        if client_auth == "body-fields" {
            obj.insert("client_id".into(), Value::String(client_id));
            obj.insert("client_secret".into(), Value::String(client_secret));
        }
        for (k, v) in &extra_body.0 {
            obj.insert(k.clone(), Value::String(v.clone()));
        }
        for (bk, ck) in &extra_body_credential_fields.0 {
            obj.insert(bk.clone(), creds.get(ck).cloned().unwrap_or(Value::Null));
        }
        serde_json::to_string(&obj).unwrap_or_else(|_| "{}".into())
    };

    let resp = guarded_fetch(url, "POST", headers, Some(Bytes::from(body_str)), &req_opts, witness)
        .await
        .map_err(|e| DeclarativeError::plain("CONNECTOR_NETWORK_ERROR", &desc.vendor, e.to_string(), true, false, None))?;

    if resp.status < 200 || resp.status >= 300 {
        let ej: Option<Value> = crate::raw_json::parse_json_slice_js(&resp.body).ok();
        return Err(classify_http_error(
            desc,
            resp.status,
            ej.as_ref(),
            format!("{} token mint failed: HTTP {}", desc.vendor_display_name, resp.status),
            &resp.headers,
            None,
            chrono::Utc::now().timestamp_millis(),
        ));
    }

    let data: Value = crate::raw_json::parse_json_slice_js(&resp.body).map_err(|_| {
        DeclarativeError::plain("CONNECTOR_AUTH_FAILED", &desc.vendor, format!("{} token endpoint returned invalid JSON", desc.vendor_display_name), false, false, Some(resp.status))
    })?;
    let tok = read_path(&data, access_token_path)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DeclarativeError::plain("CONNECTOR_AUTH_FAILED", &desc.vendor, format!("{} token endpoint returned no access_token", desc.vendor_display_name), false, false, Some(resp.status)))?;
    Ok(tok.to_string())
}

pub async fn run_declarative_v1(
    desc: &ConnectorDescriptionV1,
    inputs: &Map<String, Value>,
    auth_type: &str,
    creds: &Map<String, Value>,
    opts: &HttpGuardOptions,
    witness: &EffectWitness,
    base_url_override: Option<&str>,
    token_url_override: Option<&str>,
) -> Result<Value, DeclarativeError> {
    run_declarative_v1_at(
        desc,
        inputs,
        auth_type,
        creds,
        opts,
        witness,
        base_url_override,
        token_url_override,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_declarative_v1_at(
    desc: &ConnectorDescriptionV1,
    inputs: &Map<String, Value>,
    auth_type: &str,
    creds: &Map<String, Value>,
    opts: &HttpGuardOptions,
    witness: &EffectWitness,
    base_url_override: Option<&str>,
    token_url_override: Option<&str>,
    now_ms_override: Option<i64>,
) -> Result<Value, DeclarativeError> {
    let now_ms = now_ms_override.unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
    let vendor_name = desc.vendor_display_name.as_str();

    if !desc.credential_auth_types.iter().any(|a| a == auth_type) {
        let msg = if desc.credential_auth_types.len() == 1 {
            format!(
                "Expected authType {}, but connector instance resolved to {auth_type}",
                desc.credential_auth_types[0]
            )
        } else {
            format!(
                "Expected authType to be one of [{}], but connector instance resolved to {auth_type}",
                desc.credential_auth_types.join(", ")
            )
        };
        return Err(DeclarativeError::plain(
            "CONNECTOR_AUTH_FAILED",
            &desc.vendor,
            msg,
            false,
            false,
            None,
        ));
    }

    let (mut active_leaf, retry_401_leaf) = select_active_leaf_signin(desc, auth_type, creds)?;
    let base_url = resolve_base_url(desc, creds, base_url_override)?;

    let writes = !matches!(desc.safety, SafetySpec::ReadOnly { .. });
    let is_unsafe_write = matches!(desc.safety, SafetySpec::WriteUnsafe);

    let mut active_token: Option<String> = None;
    if matches!(active_leaf, LeafSignInSpec::TokenExchange { .. }) {
        if !has_exchange_creds(&active_leaf, creds) {
            return Err(DeclarativeError::plain("CONNECTOR_AUTH_FAILED", &desc.vendor, format!("{vendor_name} credential is missing token-exchange fields."), false, false, None));
        }
        active_token = Some(mint_token(desc, &active_leaf, creds, opts, witness, token_url_override).await?);
    } else if let LeafSignInSpec::Bearer { credential_field } = &active_leaf {
        let missing = creds.get(credential_field).and_then(|v| v.as_str()).is_none_or(|s| s.is_empty());
        if missing {
            if let Some(r_leaf) = &retry_401_leaf {
                active_leaf = r_leaf.clone();
                active_token = Some(mint_token(desc, &active_leaf, creds, opts, witness, token_url_override).await?);
            }
        }
    }

    let path_check = {
        let (rules, vendor, base_path) = (desc.path_rules.clone(), vendor_name.to_string(), url::Url::parse(&base_url).map_or(String::new(), |base| base.path().trim_end_matches('/').to_string()));
        RedirectCheck::new(move |path| match path.strip_prefix(&base_path).filter(|rest| rest.starts_with('/')) {
            Some(rest) => rules.check(&vendor, rest),
            None => Err(format!("A redirect left the part of {vendor} that this step may use.")),
        })
    };
    let build_headers_and_opts = |leaf: &LeafSignInSpec,
                                  tok: Option<&str>,
                                  extra_user_headers: Option<&Map<String, Value>>,
                                  lowercase_keys: bool|
     -> (HashMap<String, String>, HttpGuardOptions) {
        let mut headers: HashMap<String, String> = HashMap::new();
        let mut req_opts = opts.clone();
        req_opts.same_origin_only = desc.limits.same_origin_only;
        req_opts.redirect_check = (!desc.path_rules.is_empty()).then(|| path_check.clone());
        let set_h = |h: &mut HashMap<String, String>, k: &str, v: String| {
            let key = if lowercase_keys { k.to_ascii_lowercase() } else { k.to_string() };
            h.insert(key, v);
        };
        let set_cred_h = |h: &mut HashMap<String, String>, o: &mut HttpGuardOptions, k: &str, v: String| {
            let key = if lowercase_keys { k.to_ascii_lowercase() } else { k.to_string() };
            h.insert(key, v.clone());
            o.credential_headers.insert(k.to_string(), v);
        };
        for (hk, hv) in &desc.default_headers {
            set_h(&mut headers, hk, hv.clone());
        }
        if let Some(uh) = extra_user_headers {
            for (hk, hv) in uh {
                let lower = hk.to_ascii_lowercase();
                if FORBIDDEN_USER_HEADERS.contains(&lower.as_str()) {
                    continue;
                }
                set_h(&mut headers, hk, value_to_plain_string(hv));
            }
        }
        match &desc.request.headers {
            RequestHeadersSpec::List(items) => {
                for item in items {
                    match item {
                        RequestHeaderItem::Static { name, value } => {
                            set_h(&mut headers, name, value.clone());
                        }
                        RequestHeaderItem::Credential { name, credential_field, prefix } => {
                            let cred_val = creds.get(credential_field).map(value_to_plain_string).unwrap_or_default();
                            let val = format!("{}{cred_val}", prefix.as_deref().unwrap_or(""));
                            set_cred_h(&mut headers, &mut req_opts, name, val);
                        }
                    }
                }
            }
            RequestHeadersSpec::Map(map) => {
                for (hk, hb) in map {
                    if let Some(v) = resolve_binding(hb, inputs, creds) {
                        if !v.is_null() {
                            set_h(&mut headers, hk, value_to_plain_string(&v));
                        }
                    }
                }
            }
        }
        if let SafetySpec::WriteIdempotent { proof: IdempotentProof::IdempotencyKey { header_name, from_input } } = &desc.safety {
            if let Some(s) = inputs.get(from_input).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                set_h(&mut headers, header_name, s.to_string());
            }
        }
        match leaf {
            LeafSignInSpec::None => {}
            LeafSignInSpec::Bearer { credential_field } => {
                let s = creds.get(credential_field).map(value_to_plain_string).unwrap_or_default();
                let val = format!("Bearer {s}");
                set_cred_h(&mut headers, &mut req_opts, "Authorization", val);
            }
            LeafSignInSpec::Basic {
                username_field,
                password_field,
                password_literal,
            } => {
                let user = creds.get(username_field).map(value_to_plain_string).unwrap_or_default();
                let pass = if let Some(pf) = password_field {
                    creds.get(pf).map(value_to_plain_string).unwrap_or_default()
                } else {
                    password_literal.clone().unwrap_or_default()
                };
                let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
                let val = format!("Basic {b64}");
                set_cred_h(&mut headers, &mut req_opts, "Authorization", val);
            }
            LeafSignInSpec::RawHeader { credential_field, header_name } => {
                let val = creds.get(credential_field).map(value_to_plain_string).unwrap_or_default();
                set_cred_h(&mut headers, &mut req_opts, header_name, val);
            }
            LeafSignInSpec::ApiKeyHeader { credential_field, header_name, prefix } => {
                let val = format!("{prefix}{}", creds.get(credential_field).map(value_to_plain_string).unwrap_or_default());
                set_cred_h(&mut headers, &mut req_opts, header_name, val);
            }
            LeafSignInSpec::TokenExchange { apply_as_header, apply_prefix, .. } => {
                let val = format!("{apply_prefix}{}", tok.unwrap_or(""));
                set_cred_h(&mut headers, &mut req_opts, apply_as_header, val);
            }
        }
        (headers, req_opts)
    };

    // -----------------------------------------------------------------------
    // J1.2 — PASSTHROUGH by method
    // -----------------------------------------------------------------------
    if desc.request.method == "PASSTHROUGH" {
        let pt = desc.request.passthrough.as_ref().expect("validated");
        let method = inputs
            .get(&pt.method_input)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_uppercase())
            .unwrap_or_else(|| pt.default_method.clone());
        if !pt.allowed_methods.iter().any(|m| m.eq_ignore_ascii_case(&method)) {
            return Err(DeclarativeError::plain(
                "CONNECTOR_API_ERROR",
                &desc.vendor,
                format!("Method \"{method}\" is not allowed for {vendor_name}"),
                false,
                false,
                None,
            ));
        }
        let raw_path = inputs.get(&pt.path_input).and_then(|v| v.as_str()).unwrap_or("");
        let validated_path = validate_passthrough_path(raw_path, &desc.vendor, &pt.path_charset)?;
        check_path_rules(desc, &validated_path)?;

        let user_headers = inputs.get(&pt.headers_input).and_then(|v| v.as_object());
        let (mut headers, mut req_opts) = build_headers_and_opts(&active_leaf, active_token.as_deref(), user_headers, true);
        for v in headers.values_mut() {
            let trimmed = crate::http_guard::normalize_header_value(v);
            if trimmed.len() != v.len() {
                *v = trimmed.to_string();
            }
        }
        for v in req_opts.credential_headers.values_mut() {
            let trimmed = crate::http_guard::normalize_header_value(v);
            if trimmed.len() != v.len() {
                *v = trimmed.to_string();
            }
        }
        if req_opts
            .credential_headers
            .values()
            .any(|v| !crate::http_guard::is_valid_header_value(v))
        {
            return Err(DeclarativeError::plain(
                "CONNECTOR_AUTH_FAILED",
                &desc.vendor,
                format!("A credential of the {vendor_name} connection has a line break or another character that cannot be sent. Enter it again in the connection."),
                false,
                false,
                None,
            ));
        }

        let pt_body: Option<Bytes> = if method == "GET" {
            None
        } else {
            match inputs.get(&pt.body_input) {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(Bytes::from(s.clone())),
                Some(val) => {
                    let ct = headers.get("content-type").map(|s| s.as_str());
                    if is_form_content_type(ct) {
                        Some(Bytes::from(encode_form_body(val, &desc.vendor)?))
                    } else {
                        let encoded = serde_json::to_string(val).map_err(|e| {
                            DeclarativeError::plain(
                                "CONNECTOR_API_ERROR",
                                &desc.vendor,
                                format!("Request body could not be JSON-encoded ({e})."),
                                false,
                                false,
                                None,
                            )
                        })?;
                        headers.entry("content-type".to_string()).or_insert_with(|| "application/json".to_string());
                        Some(Bytes::from(encoded))
                    }
                }
            }
        };

        let qs = {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(qm) = inputs.get(&pt.query_params_input).and_then(|v| v.as_object()) {
                for (qk, qv) in qm {
                    ser.append_pair(qk, &value_to_plain_string(qv));
                }
            }
            ser.finish()
        };
        let pt_url = if qs.is_empty() {
            format!("{base_url}{validated_path}")
        } else {
            format!("{base_url}{validated_path}?{qs}")
        };

        if let Some(sec) = inputs.get(&pt.timeout_seconds_input).and_then(|v| v.as_u64()) {
            if (1..=300).contains(&sec) {
                req_opts.timeout = std::time::Duration::from_millis(sec * 1_000);
            }
        } else {
            req_opts.timeout = std::time::Duration::from_millis(desc.limits.timeout_ms);
        }
        req_opts.max_response_bytes = desc.limits.max_response_bytes;
        req_opts.max_redirects = desc.limits.max_redirects;

        let raise_on_status = inputs
            .get(&pt.raise_on_status_input)
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let is_pt_idempotent = match &desc.safety {
            SafetySpec::ByMethod { idempotent_methods } => {
                idempotent_methods.iter().any(|m| m.eq_ignore_ascii_case(&method))
            }
            _ => false,
        };

        let resp = match guarded_fetch(&pt_url, &method, headers, pt_body, &req_opts, witness).await {
            Ok(r) => r,
            Err(e) => {
                let err_str = e.to_string();
                if err_str.to_ascii_lowercase().contains("exceed") || err_str.to_ascii_lowercase().contains("too large") {
                    let msg = format!(
                        "Response exceeded the {}-byte passthrough limit. Narrow the request, or use a paginated/streaming component.",
                        desc.limits.max_response_bytes
                    );
                    let final_msg = if matches!(method.as_str(), "GET" | "HEAD") {
                        msg
                    } else {
                        written_too_large_msg(&msg)
                    };
                    return Err(DeclarativeError::plain(
                        "CONNECTOR_API_ERROR",
                        &desc.vendor,
                        final_msg,
                        false,
                        !matches!(method.as_str(), "GET" | "HEAD"),
                        None,
                    ));
                }
                let final_msg = if is_pt_idempotent {
                    err_str
                } else {
                    format!("{err_str} (not retried automatically: {method} is not idempotent, so a retry could duplicate the effect)")
                };
                return Err(DeclarativeError::plain(
                    "CONNECTOR_NETWORK_ERROR",
                    &desc.vendor,
                    final_msg,
                    is_pt_idempotent,
                    !is_pt_idempotent,
                    None,
                ));
            }
        };

        let status = resp.status;
        let text = String::from_utf8_lossy(&resp.body).into_owned();
        let ct = resp.headers.get("content-type").map(|s| s.as_str());
        let parsed_body = parse_passthrough_body(&text, ct);

        if status >= 400 && raise_on_status {
            let snippet: String = text.chars().take(ERROR_SNIPPET_CHARS).collect();
            let fallback_msg = if snippet.is_empty() {
                format!(
                    "{} request failed ({status}): {vendor_name} {method} {validated_path} → {status}",
                    desc.vendor
                )
            } else {
                format!(
                    "{} request failed ({status}): {vendor_name} {method} {validated_path} → {status}: {snippet}",
                    desc.vendor
                )
            };
            let err_json_opt = match &parsed_body {
                Value::Object(_) | Value::Array(_) => Some(&parsed_body),
                _ => None,
            };
            return Err(classify_http_error(
                desc,
                status,
                err_json_opt,
                fallback_msg,
                &resp.headers,
                Some(&method),
                now_ms,
            ));
        }

        let mut headers_obj = Map::new();
        for (hk, hv) in &resp.headers {
            headers_obj.insert(hk.clone(), Value::String(hv.clone()));
        }
        let headers_val = Value::Object(headers_obj);

        let mut out = Map::new();
        for field in &desc.outputs {
            let val = match field.from.as_str() {
                "literal" => field.value.clone().unwrap_or(Value::Null),
                "status" => Value::Number(status.into()),
                "all-headers" => headers_val.clone(),
                "header" => resp
                    .headers
                    .get(&field.paths[0].to_ascii_lowercase())
                    .map(|s| Value::String(s.clone()))
                    .unwrap_or_else(|| field.default.clone().unwrap_or(Value::Null)),
                "raw-body" => parsed_body.clone(),
                _ => read_first_path(&parsed_body, &field.paths)
                    .cloned()
                    .unwrap_or_else(|| field.default.clone().unwrap_or(Value::Null)),
            };
            out.insert(field.name.clone(), val);
        }
        return Ok(Value::Object(out));
    }

    let mut built_path = desc.request.path_template.clone();
    for (param, binding) in &desc.request.path_params {
        let val = resolve_binding(binding, inputs, creds).map(|v| value_to_plain_string(&v)).unwrap_or_default();
        let seg = check_path_segment(&desc.vendor, param, &val).map_err(|mut e| {
            if matches!(binding, ValueBinding::Credential { .. }) {
                e.code = "CONNECTOR_AUTH_FAILED".to_string();
            }
            e
        })?;
        built_path = built_path.replace(&format!("{{{param}}}"), &seg);
    }
    check_path_rules(desc, &built_path)?;

    let mut first_query_pairs: Vec<(String, String)> = Vec::new();
    for (qk, binding) in &desc.request.query.0 {
        if let Some(v) = resolve_binding(binding, inputs, creds) {
            if !v.is_null() {
                first_query_pairs.push((qk.clone(), value_to_plain_string(&v)));
            }
        }
    }

    let body_bytes: Option<Bytes> = match &desc.request.body {
        RequestBodySpec::None => None,
        RequestBodySpec::Json { fields, omit_null_or_undefined } => {
            let mut parts = Vec::new();
            for (k, binding) in &fields.0 {
                if let Some(v) = resolve_binding(binding, inputs, creds) {
                    if *omit_null_or_undefined && v.is_null() {
                        continue;
                    }
                    parts.push(format!("{}:{}", format_js_string(k), serde_json::to_string(&v).unwrap_or_else(|_| "null".into())));
                }
            }
            Some(Bytes::from(format!("{{{}}}", parts.join(","))))
        }
        RequestBodySpec::JsonTemplate { template } => {
            Some(Bytes::from(eval_template_json(template, inputs, creds).unwrap_or_else(|| "null".into())))
        }
        RequestBodySpec::Graphql { query, variables, operation_name } => {
            let mut var_parts = Vec::new();
            for (k, binding) in variables {
                if let Some(v) = resolve_binding(binding, inputs, creds) {
                    var_parts.push(format!("{}:{}", format_js_string(k), serde_json::to_string(&v).unwrap_or_else(|_| "null".into())));
                }
            }
            let mut body = format!("{{\"query\":{},\"variables\":{{{}}}", format_js_string(query), var_parts.join(","));
            if let Some(op) = operation_name {
                body.push_str(&format!(",\"operationName\":{}", format_js_string(op)));
            }
            body.push('}');
            Some(Bytes::from(body))
        }
        RequestBodySpec::FormUrlencoded { fields } => {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, binding) in &fields.0 {
                if let Some(v) = resolve_binding(binding, inputs, creds) {
                    ser.append_pair(k, &value_to_plain_string(&v));
                }
            }
            Some(Bytes::from(ser.finish()))
        }
    };

    let check_error_in_200_and_proof = |parsed: &Value, status: u16| -> Result<(), DeclarativeError> {
        if !desc.success_proof.allowed_statuses.contains(&status) {
            return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, writes, false));
        }
        for rule in &desc.success_proof.error_in_200 {
            match rule {
                ErrorIn200Rule::GraphqlErrors { errors_paths } => {
                    if let Some(arr) = read_first_path(parsed, errors_paths).and_then(|v| v.as_array()) {
                        if !arr.is_empty() {
                            let msg = arr[0].get("message").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| format!("{vendor_name} GraphQL error"));
                            return Err(DeclarativeError::plain("CONNECTOR_API_ERROR", &desc.vendor, msg, false, false, Some(status)));
                        }
                    }
                }
                ErrorIn200Rule::FieldEquals { paths, equals, message_paths, default_message, message_prefix, message_suffix } => {
                    if read_first_path(parsed, paths) == Some(equals) {
                        let inner = read_first_path(parsed, message_paths).and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or(default_message.as_str());
                        return Err(DeclarativeError::plain("CONNECTOR_API_ERROR", &desc.vendor, format!("{message_prefix}{inner}{message_suffix}"), false, false, Some(status)));
                    }
                }
                ErrorIn200Rule::ArrayNonEmpty { paths, message_paths } => {
                    if let Some(arr) = read_first_path(parsed, paths).and_then(|v| v.as_array()) {
                        if !arr.is_empty() {
                            let msg = read_first_path(parsed, message_paths).and_then(|v| v.as_str()).unwrap_or("request rejected");
                            return Err(DeclarativeError::plain("CONNECTOR_API_ERROR", &desc.vendor, msg, false, false, Some(status)));
                        }
                    }
                }
                ErrorIn200Rule::FieldPresent { paths, message_paths } => {
                    if read_first_path(parsed, paths).is_some_and(|v| !v.is_null()) {
                        let msg = read_first_path(parsed, message_paths).and_then(|v| v.as_str()).unwrap_or("request rejected");
                        return Err(DeclarativeError::plain("CONNECTOR_API_ERROR", &desc.vendor, msg, false, false, Some(status)));
                    }
                }
            }
        }
        match &desc.success_proof.body_proof {
            BodyProofSpec::WrittenId { paths } => {
                let ok = match read_first_path(parsed, paths) {
                    None | Some(Value::Null) => false,
                    Some(Value::String(s)) => !s.is_empty(),
                    Some(_) => true,
                };
                if !ok {
                    return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, true, false));
                }
            }
            BodyProofSpec::FoundId { paths } => {
                let ok = match read_first_path(parsed, paths) {
                    None | Some(Value::Null) => false,
                    Some(Value::String(s)) => !s.is_empty(),
                    Some(_) => true,
                };
                if !ok {
                    return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, false, false));
                }
            }
            BodyProofSpec::ListIn { paths } => {
                let ok = matches!(read_first_path(parsed, paths), Some(Value::Array(_)) | Some(Value::Null));
                if !ok {
                    return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, false, false));
                }
            }
            BodyProofSpec::ListOrLeftOut { path, other_keys, allow_empty_object } => {
                let key = path.strip_prefix("$.").unwrap_or(path);
                let obj = parsed.as_object();
                let left_out = obj.is_some_and(|m| {
                    !m.contains_key(key) && if m.is_empty() { *allow_empty_object } else { other_keys.iter().any(|ok| m.contains_key(ok)) }
                });
                let ok = left_out || obj.and_then(|m| m.get(key)).is_some_and(|v| v.is_array() || v.is_null());
                if !ok {
                    return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, false, false));
                }
            }
            BodyProofSpec::StatusOnly => {}
        }
        Ok(())
    };

    // -----------------------------------------------------------------------
    // J1.4 — Bounded offset-loop pagination (read-only only)
    // -----------------------------------------------------------------------
    if let PagesSpec::OffsetLoop {
        items_path,
        offset_param,
        limit_param,
        start_offset,
        page_size,
        max_items_input,
        default_max_items,
        max_items_hard_limit,
        max_pages,
        max_total_bytes,
        stop_mode,
        next_offset_path,
    } = &desc.pages
    {
        let mut target_max_items = *default_max_items;
        if let Some(inp_name) = max_items_input {
            if let Some(v) = inputs.get(inp_name) {
                if !v.is_null() {
                    let Some(n) = v.as_u64() else {
                        return Err(DeclarativeError::plain(
                            "CONNECTOR_API_ERROR",
                            &desc.vendor,
                            format!("{inp_name} must be an integer between 1 and {max_items_hard_limit}"),
                            false,
                            false,
                            None,
                        ));
                    };
                    if n < 1 || n > *max_items_hard_limit as u64 {
                        return Err(DeclarativeError::plain(
                            "CONNECTOR_API_ERROR",
                            &desc.vendor,
                            format!("{inp_name} must be an integer between 1 and {max_items_hard_limit}"),
                            false,
                            false,
                            None,
                        ));
                    }
                    target_max_items = n as usize;
                }
            }
        }

        let mut collected: Vec<Value> = Vec::new();
        let mut seen_offsets: std::collections::HashSet<u64> = std::collections::HashSet::new();
        seen_offsets.insert(*start_offset);
        let mut offset = *start_offset;
        let mut total_bytes = 0usize;
        let mut has_more = false;
        let mut last_status = 200u16;
        let mut last_headers: HashMap<String, String> = HashMap::new();
        let mut last_parsed = Value::Object(Map::new());

        for page_idx in 0..*max_pages {
            let qs = {
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                ser.append_pair(offset_param, &offset.to_string());
                ser.append_pair(limit_param, &page_size.to_string());
                for (qk, qv) in &first_query_pairs {
                    ser.append_pair(qk, qv);
                }
                ser.finish()
            };
            let page_url = format!("{base_url}{built_path}?{qs}");

            let (h1, o1) = build_headers_and_opts(&active_leaf, active_token.as_deref(), None, false);
            let mut resp = guarded_fetch(&page_url, &desc.request.method, h1, body_bytes.clone(), &o1, witness)
                .await
                .map_err(|e| DeclarativeError::plain("CONNECTOR_NETWORK_ERROR", &desc.vendor, e.to_string(), true, false, None))?;

            if resp.status == 401 {
                if let Some(r_leaf) = &retry_401_leaf {
                    let new_tok = mint_token(desc, r_leaf, creds, opts, witness, token_url_override).await?;
                    active_token = Some(new_tok);
                    active_leaf = r_leaf.clone();
                    let (h2, o2) = build_headers_and_opts(&active_leaf, active_token.as_deref(), None, false);
                    resp = guarded_fetch(&page_url, &desc.request.method, h2, body_bytes.clone(), &o2, witness)
                        .await
                        .map_err(|e| DeclarativeError::plain("CONNECTOR_NETWORK_ERROR", &desc.vendor, e.to_string(), true, false, None))?;
                }
            }

            last_status = resp.status;
            last_headers = resp.headers.clone();
            total_bytes += resp.body.len();
            if total_bytes > *max_total_bytes {
                return Err(DeclarativeError::plain(
                    "CONNECTOR_API_ERROR",
                    &desc.vendor,
                    format!("Response exceeded the {max_total_bytes}-byte total pagination limit."),
                    false,
                    false,
                    Some(resp.status),
                ));
            }

            if resp.status < 200 || resp.status >= 300 {
                let ej: Option<Value> = crate::raw_json::parse_json_slice_js(&resp.body).ok();
                return Err(classify_http_error(
                    desc,
                    resp.status,
                    ej.as_ref(),
                    format!("{vendor_name} API error: HTTP {}", resp.status),
                    &resp.headers,
                    None,
                    now_ms,
                ));
            }
            if resp.status == 204 || resp.status == 205 {
                return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, false, false));
            }
            let text = std::str::from_utf8(&resp.body).map_err(|_| DeclarativeError::unreadable(&desc.vendor, vendor_name, false, false))?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, false, true));
            }
            let parsed: Value = crate::raw_json::parse_json_value_js(trimmed).map_err(|_| DeclarativeError::unreadable(&desc.vendor, vendor_name, false, false))?;
            check_error_in_200_and_proof(&parsed, resp.status)?;
            last_parsed = parsed.clone();

            let Some(page_items) = read_path(&parsed, items_path).and_then(|v| v.as_array()) else {
                return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, false, false));
            };
            collected.extend(page_items.iter().cloned());

            if stop_mode == "lookahead" {
                if page_items.len() < *page_size || collected.len() > target_max_items {
                    has_more = collected.len() > target_max_items;
                    if collected.len() > target_max_items {
                        collected.truncate(target_max_items);
                    }
                    break;
                }
            } else {
                if page_items.len() < *page_size {
                    has_more = false;
                    break;
                }
                if collected.len() >= target_max_items {
                    has_more = true;
                    if collected.len() > target_max_items {
                        collected.truncate(target_max_items);
                    }
                    break;
                }
            }

            let next_offset = if let Some(np) = next_offset_path {
                match read_path(&parsed, np) {
                    None | Some(Value::Null) => {
                        has_more = false;
                        break;
                    }
                    Some(v) => {
                        let Some(no) = v.as_u64() else {
                            return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, false, false));
                        };
                        if seen_offsets.contains(&no) {
                            return Err(DeclarativeError::plain(
                                "CONNECTOR_API_ERROR",
                                &desc.vendor,
                                REPEATED_CURSOR_MSG,
                                false,
                                false,
                                Some(resp.status),
                            ));
                        }
                        no
                    }
                }
            } else {
                let no = offset + page_items.len() as u64;
                if seen_offsets.contains(&no) {
                    if page_items.is_empty() {
                        has_more = false;
                        break;
                    }
                    return Err(DeclarativeError::plain(
                        "CONNECTOR_API_ERROR",
                        &desc.vendor,
                        REPEATED_CURSOR_MSG,
                        false,
                        false,
                        Some(resp.status),
                    ));
                }
                no
            };

            if page_idx + 1 == *max_pages {
                has_more = true;
                if collected.len() > target_max_items {
                    collected.truncate(target_max_items);
                }
                break;
            }
            seen_offsets.insert(next_offset);
            offset = next_offset;
        }

        let count_val = Value::Number((collected.len() as u64).into());
        let mut pg_map = Map::new();
        pg_map.insert("items".into(), Value::Array(collected));
        pg_map.insert("count".into(), count_val);
        pg_map.insert("hasMore".into(), Value::Bool(has_more));
        let pg_val = Value::Object(pg_map);

        let mut headers_obj = Map::new();
        for (hk, hv) in &last_headers {
            headers_obj.insert(hk.clone(), Value::String(hv.clone()));
        }
        let headers_val = Value::Object(headers_obj);

        let mut out = Map::new();
        for field in &desc.outputs {
            let val = match field.from.as_str() {
                "literal" => field.value.clone().unwrap_or(Value::Null),
                "status" => Value::Number(last_status.into()),
                "all-headers" => headers_val.clone(),
                "header" => last_headers
                    .get(&field.paths[0].to_ascii_lowercase())
                    .map(|s| Value::String(s.clone()))
                    .unwrap_or_else(|| field.default.clone().unwrap_or(Value::Null)),
                "raw-body" => last_parsed.clone(),
                "pagination" => {
                    let found = read_first_path(&pg_val, &field.paths);
                    if field.count_of {
                        Value::Number((found.and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0) as u64).into())
                    } else {
                        found.cloned().unwrap_or_else(|| field.default.clone().unwrap_or(Value::Null))
                    }
                }
                _ => match read_first_path(&last_parsed, &field.paths) {
                    Some(v) if !v.is_null() || field.keep_null || field.nullable || field.default.is_none() => v.clone(),
                    _ => field.default.clone().unwrap_or(Value::Null),
                },
            };
            out.insert(field.name.clone(), val);
        }
        return Ok(Value::Object(out));
    }

    let query_str = if let PagesSpec::SinglePageLinkHeader { cursor_input, .. } = &desc.pages {
        let cursor = inputs.get(cursor_input).and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty());
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        if let Some(c) = cursor {
            for (k, v) in url::form_urlencoded::parse(c.as_bytes()) {
                ser.append_pair(&k, &v);
            }
        } else {
            for (k, v) in &first_query_pairs {
                ser.append_pair(k, v);
            }
        }
        ser.finish()
    } else {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &first_query_pairs {
            ser.append_pair(k, v);
        }
        ser.finish()
    };

    let url = if query_str.is_empty() {
        format!("{base_url}{built_path}")
    } else {
        format!("{base_url}{built_path}?{query_str}")
    };

    let (h1, o1) = build_headers_and_opts(&active_leaf, active_token.as_deref(), None, false);
    let mut resp = guarded_fetch(&url, &desc.request.method, h1, body_bytes.clone(), &o1, witness)
        .await
        .map_err(|e| DeclarativeError::plain("CONNECTOR_NETWORK_ERROR", &desc.vendor, e.to_string(), !is_unsafe_write, is_unsafe_write, None))?;

    if resp.status == 401 {
        if let Some(r_leaf) = &retry_401_leaf {
            let new_tok = mint_token(desc, r_leaf, creds, opts, witness, token_url_override).await?;
            let (h2, o2) = build_headers_and_opts(r_leaf, Some(&new_tok), None, false);
            resp = guarded_fetch(&url, &desc.request.method, h2, body_bytes, &o2, witness)
                .await
                .map_err(|e| DeclarativeError::plain("CONNECTOR_NETWORK_ERROR", &desc.vendor, e.to_string(), !is_unsafe_write, is_unsafe_write, None))?;
        }
    }

    if resp.status < 200 || resp.status >= 300 {
        let ej: Option<Value> = crate::raw_json::parse_json_slice_js(&resp.body).ok();
        return Err(classify_http_error(
            desc,
            resp.status,
            ej.as_ref(),
            format!("{vendor_name} API error: HTTP {}", resp.status),
            &resp.headers,
            None,
            now_ms,
        ));
    }

    if resp.status == 204 || resp.status == 205 {
        return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, writes, false));
    }

    let text = std::str::from_utf8(&resp.body).map_err(|_| DeclarativeError::unreadable(&desc.vendor, vendor_name, writes, false))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, writes, true));
    }
    let parsed: Value = crate::raw_json::parse_json_value_js(trimmed).map_err(|_| DeclarativeError::unreadable(&desc.vendor, vendor_name, writes, false))?;
    if parsed.is_null() && writes {
        return Err(DeclarativeError::unreadable(&desc.vendor, vendor_name, writes, false));
    }
    check_error_in_200_and_proof(&parsed, resp.status)?;

    let mut pagination = Map::new();
    match &desc.pages {
        PagesSpec::None | PagesSpec::OffsetLoop { .. } => {}
        PagesSpec::SinglePageCursor { next_cursor_paths, empty_next_cursor_value } => {
            let next = read_first_path(&parsed, next_cursor_paths)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_string()))
                .unwrap_or_else(|| empty_next_cursor_value.clone());
            pagination.insert("nextCursor".into(), next);
        }
        PagesSpec::SinglePageLinkHeader { header_name, empty_next_cursor_value, .. } => {
            let link_hdr = resp.headers.get(&header_name.to_ascii_lowercase()).map(|s| s.as_str());
            let asked_search = Url::parse(&url).ok().and_then(|u| u.query().map(|q| format!("?{q}"))).unwrap_or_default();
            let nc = cursor_of_header(&desc.vendor, link_hdr, &asked_search)?;
            pagination.insert("nextCursor".into(), if nc.is_empty() { empty_next_cursor_value.clone() } else { Value::String(nc) });
        }
    }
    let pagination_val = Value::Object(pagination);

    let mut headers_obj = Map::new();
    for (hk, hv) in &resp.headers {
        headers_obj.insert(hk.clone(), Value::String(hv.clone()));
    }
    let headers_val = Value::Object(headers_obj);

    let mut out = Map::new();
    for field in &desc.outputs {
        let val = match field.from.as_str() {
            "literal" => field.value.clone().unwrap_or(Value::Null),
            "status" => Value::Number(resp.status.into()),
            "all-headers" => headers_val.clone(),
            "raw-body" => parsed.clone(),
            "pagination" => read_first_path(&pagination_val, &field.paths).cloned().unwrap_or_else(|| field.default.clone().unwrap_or(Value::Null)),
            "header" => resp.headers.get(&field.paths[0].to_ascii_lowercase()).map(|s| Value::String(s.clone())).unwrap_or_else(|| field.default.clone().unwrap_or(Value::Null)),
            _ => {
                let found = read_first_path(&parsed, &field.paths);
                if field.count_of {
                    Value::Number((found.and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0) as u64).into())
                } else if let Some(map_spec) = &field.map_array {
                    if let Some(arr) = found.and_then(|v| v.as_array()) {
                        let mut mapped = Vec::with_capacity(arr.len());
                        for item in arr {
                            let mut obj = Map::new();
                            for (out_key, spec) in map_spec {
                                let raw = read_first_path(item, &spec.paths);
                                if spec.required_non_empty && !raw.and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()) {
                                    return Err(DeclarativeError::plain("CONNECTOR_API_ERROR", &desc.vendor, format!("{vendor_name} folder listing returned a malformed entry: missing file/folder id"), false, false, Some(resp.status)));
                                }
                                if let Some(allowed) = &spec.allowed_values {
                                    if let Some(s) = raw.and_then(|v| v.as_str()) {
                                        if allowed.iter().any(|a| a == s) {
                                            obj.insert(out_key.clone(), Value::String(s.to_string()));
                                            continue;
                                        }
                                    }
                                    obj.insert(out_key.clone(), spec.default.clone().or_else(|| raw.cloned()).unwrap_or(Value::Null));
                                } else if let Some(omit_t) = &spec.omit_if_not_type {
                                    let keep = match omit_t.as_str() {
                                        "number" => raw.is_some_and(|v| v.is_number()),
                                        "string" => raw.is_some_and(|v| v.is_string()),
                                        "boolean" => raw.is_some_and(|v| v.is_boolean()),
                                        _ => false,
                                    };
                                    if keep {
                                        obj.insert(out_key.clone(), raw.unwrap().clone());
                                    }
                                } else {
                                    let val = match raw {
                                        None => spec.default.clone().unwrap_or(Value::Null),
                                        Some(Value::Null) => {
                                            if spec.keep_null {
                                                Value::Null
                                            } else {
                                                spec.default.clone().unwrap_or(Value::Null)
                                            }
                                        }
                                        Some(v) => v.clone(),
                                    };
                                    obj.insert(out_key.clone(), val);
                                }
                            }
                            mapped.push(Value::Object(obj));
                        }
                        Value::Array(mapped)
                    } else {
                        Value::Array(Vec::new())
                    }
                } else if let Some(count_path) = &field.fallback_count_of {
                    if let Some(num) = found.filter(|v| v.is_number()) {
                        num.clone()
                    } else {
                        Value::Number((read_path(&parsed, count_path).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0) as u64).into())
                    }
                } else {
                    match found {
                        Some(v) if !v.is_null() || field.keep_null || field.nullable || field.default.is_none() => v.clone(),
                        _ => field.default.clone().unwrap_or(Value::Null),
                    }
                }
            }
        };
        out.insert(field.name.clone(), val);
    }

    Ok(Value::Object(out))
}
