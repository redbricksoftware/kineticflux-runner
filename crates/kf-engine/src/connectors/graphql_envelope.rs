//! Shared GraphQL HTTP-200 error-envelope and identifier validation helpers.

use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

use crate::connectors::helpers::{message_text, ConnectorError};

/// Validate a GraphQL identifier (`^[A-Za-z][_0-9A-Za-z]*$`) so it can only be a name.
pub fn validate_graphql_identifier<'a>(vendor: &str, label: &str, raw: &'a str) -> Result<&'a str, ConnectorError> {
    static IDENT_RE: OnceLock<Regex> = OnceLock::new();
    let re = IDENT_RE.get_or_init(|| Regex::new(r"^[A-Za-z][_0-9A-Za-z]*$").unwrap());
    if !re.is_match(raw) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("Invalid {label}: expected a GraphQL identifier"),
        ));
    }
    Ok(raw)
}

/// Reject GraphQL HTTP-200 responses that contain a non-empty `errors[]` array.
pub fn check_graphql_errors(vendor: &str, body: &Value, writes_unsafe: bool) -> Result<(), ConnectorError> {
    let Some(errors) = body.get("errors").and_then(Value::as_array) else {
        return Ok(());
    };
    if errors.is_empty() {
        return Ok(());
    }
    let msg = errors
        .iter()
        .map(message_text)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("; ");
    let mut err = ConnectorError::plain(
        "CONNECTOR_API_ERROR",
        vendor,
        if msg.is_empty() {
            "GraphQL request failed".to_string()
        } else {
            msg
        },
    );
    err.status = Some(200);
    err.repeat_unsafe = writes_unsafe;
    Err(err)
}
