//! All 11 Google `*_api_request@2` raw-REST passthrough steps (Group G5).

use crate::connectors::groups::g2::common::cred_str;
use crate::connectors::groups::g5::common::{
    forget_google_oauth_token, google_oauth2_bearer_token,
};
use crate::connectors::helpers::{require_auth_type, ConnectorError};
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, run_passthrough_dynamic, validate_passthrough_path,
    PassthroughDescriptor,
};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::runtime_services::ResolvedConnectorCreds;

const GADS_PASSTHROUGH_SCOPES: &[&str] = &["https://www.googleapis.com/auth/adwords"];
const GANALYTICS_PASSTHROUGH_SCOPES: &[&str] = &["https://www.googleapis.com/auth/analytics.readonly"];
const GCAL_PASSTHROUGH_SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/calendar.events",
    "https://www.googleapis.com/auth/calendar.events.readonly",
];
const GCHAT_PASSTHROUGH_SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/chat.messages.readonly",
    "https://www.googleapis.com/auth/chat.spaces.readonly",
    "https://www.googleapis.com/auth/chat.messages.create",
];
const GCONTACTS_PASSTHROUGH_SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/contacts",
    "https://www.googleapis.com/auth/contacts.readonly",
];
const GDOCS_PASSTHROUGH_SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/documents",
    "https://www.googleapis.com/auth/documents.readonly",
];
const GDRIVE_PASSTHROUGH_SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/drive",
    "https://www.googleapis.com/auth/drive.readonly",
    "https://www.googleapis.com/auth/drive.file",
];
const GMAIL_PASSTHROUGH_SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.send",
];
const GSHEETS_PASSTHROUGH_SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/spreadsheets",
    "https://www.googleapis.com/auth/spreadsheets.readonly",
];
const GSLIDES_PASSTHROUGH_SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/presentations",
    "https://www.googleapis.com/auth/presentations.readonly",
];

fn noop_auth(
    _conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((Vec::new(), Vec::new()))
}

async fn run_google_passthrough(
    desc: &PassthroughDescriptor,
    required_scopes: &[&str],
    ctx: &ConnectorContext<'_>,
) -> Result<serde_json::Value, ConnectorError> {
    let raw_path = ctx.inputs.get("path").and_then(serde_json::Value::as_str).unwrap_or("");
    let _ = validate_passthrough_path(raw_path, desc.vendor, desc.path_allow_pattern)?;
    let conn_id = ctx
        .inputs
        .get("connectorInstanceId")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let conn = require_auth_type(desc.vendor, ctx.connection, conn_id, desc.auth_types)?;
    let mut auth_headers = Vec::new();
    if desc.vendor == "gads" {
        let dev_tok = crate::connectors::groups::g5::gads_ganalytics::require_gads_dev_token(conn)?;
        auth_headers.push(("developer-token".to_string(), dev_tok));
        let lcid = cred_str(conn, "loginCustomerId");
        if !lcid.is_empty() {
            auth_headers.push(("login-customer-id".to_string(), lcid.to_string()));
        }
    }
    let token = google_oauth2_bearer_token(ctx, conn, desc.display_name, conn_id, required_scopes).await?;
    auth_headers.insert(0, ("Authorization".to_string(), format!("Bearer {token}")));
    let res = run_passthrough_dynamic(
        ctx,
        desc.vendor,
        desc.display_name,
        desc.base_url,
        desc.default_headers,
        desc.path_allow_pattern,
        auth_headers,
        Vec::new(),
    )
    .await;
    if res.as_ref().is_err_and(|e| e.status == Some(401)) {
        forget_google_oauth_token(ctx);
    }
    res
}

fn apply_youtube_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("x-goog-api-key".to_string(), cred_str(conn, "apiKey").to_string())],
        Vec::new(),
    ))
}

const GADS_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: "gads",
    display_name: "Google Ads API Request",
    base_url: "https://googleads.googleapis.com/v26",
    auth_types: &["GOOGLE_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: Some(r"^/[A-Za-z0-9\-_./:]+$"),
    apply_auth: noop_auth,
};

const GANALYTICS_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: "ganalytics",
    display_name: "Google Analytics API Request",
    base_url: "https://analyticsdata.googleapis.com/v1beta",
    auth_types: &["GOOGLE_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: Some(r"^/[A-Za-z0-9\-_./:]+$"),
    apply_auth: noop_auth,
};

const GCAL_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: "gcal",
    display_name: "Google Calendar API Request",
    base_url: "https://www.googleapis.com/calendar/v3",
    auth_types: &["GOOGLE_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: noop_auth,
};

const GCHAT_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: "gchat",
    display_name: "Google Chat API Request",
    base_url: "https://chat.googleapis.com/v1",
    auth_types: &["GOOGLE_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: noop_auth,
};

const GCONTACTS_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: "gcontacts",
    display_name: "Google Contacts API Request",
    base_url: "https://people.googleapis.com/v1",
    auth_types: &["GOOGLE_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: Some(r"^/[A-Za-z0-9\-_./:]+$"),
    apply_auth: noop_auth,
};

const GDOCS_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: "gdocs",
    display_name: "Google Docs API Request",
    base_url: "https://docs.googleapis.com/v1",
    auth_types: &["GOOGLE_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: Some(r"^/[A-Za-z0-9\-_./:]+$"),
    apply_auth: noop_auth,
};

const GDRIVE_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: "gdrive",
    display_name: "Google Drive API Request",
    base_url: "https://www.googleapis.com/drive/v3",
    auth_types: &["GOOGLE_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: noop_auth,
};

const GMAIL_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: "gmail",
    display_name: "Gmail API Request",
    base_url: "https://gmail.googleapis.com/gmail/v1",
    auth_types: &["GOOGLE_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: noop_auth,
};

const GSHEETS_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: "gsheets",
    display_name: "Google Sheets API Request",
    base_url: "https://sheets.googleapis.com/v4",
    auth_types: &["GOOGLE_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: Some(r"^/[A-Za-z0-9\-_./:!]+$"),
    apply_auth: noop_auth,
};

const GSLIDES_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: "gslides",
    display_name: "Google Slides API Request",
    base_url: "https://slides.googleapis.com/v1",
    auth_types: &["GOOGLE_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: Some(r"^/[A-Za-z0-9\-_./:]+$"),
    apply_auth: noop_auth,
};

const YOUTUBE_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: "youtube",
    display_name: "YouTube API Request",
    base_url: "https://www.googleapis.com/youtube/v3",
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_youtube_auth,
};

fn run_gads<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_google_passthrough(&GADS_PT, GADS_PASSTHROUGH_SCOPES, ctx).await })
}
fn run_ganalytics<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_google_passthrough(&GANALYTICS_PT, GANALYTICS_PASSTHROUGH_SCOPES, ctx).await })
}
fn run_gcal<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_google_passthrough(&GCAL_PT, GCAL_PASSTHROUGH_SCOPES, ctx).await })
}
fn run_gchat<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_google_passthrough(&GCHAT_PT, GCHAT_PASSTHROUGH_SCOPES, ctx).await })
}
fn run_gcontacts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_google_passthrough(&GCONTACTS_PT, GCONTACTS_PASSTHROUGH_SCOPES, ctx).await })
}
fn run_gdocs<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_google_passthrough(&GDOCS_PT, GDOCS_PASSTHROUGH_SCOPES, ctx).await })
}
fn run_gdrive<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_google_passthrough(&GDRIVE_PT, GDRIVE_PASSTHROUGH_SCOPES, ctx).await })
}
fn run_gmail<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_google_passthrough(&GMAIL_PT, GMAIL_PASSTHROUGH_SCOPES, ctx).await })
}
fn run_gsheets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_google_passthrough(&GSHEETS_PT, GSHEETS_PASSTHROUGH_SCOPES, ctx).await })
}
fn run_gslides<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_google_passthrough(&GSLIDES_PT, GSLIDES_PASSTHROUGH_SCOPES, ctx).await })
}
fn run_youtube<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&YOUTUBE_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("gads.gads_api_request", 2, run_gads),
        passthrough_entry("ganalytics.ganalytics_api_request", 2, run_ganalytics),
        passthrough_entry("gcal.gcal_api_request", 2, run_gcal),
        passthrough_entry("gchat.gchat_api_request", 2, run_gchat),
        passthrough_entry("gcontacts.gcontacts_api_request", 2, run_gcontacts),
        passthrough_entry("gdocs.gdocs_api_request", 2, run_gdocs),
        passthrough_entry("gdrive.gdrive_api_request", 2, run_gdrive),
        passthrough_entry("gmail.gmail_api_request", 2, run_gmail),
        passthrough_entry("gsheets.gsheets_api_request", 2, run_gsheets),
        passthrough_entry("gslides.gslides_api_request", 2, run_gslides),
        passthrough_entry("youtube.youtube_api_request", 2, run_youtube),
    ]
}
