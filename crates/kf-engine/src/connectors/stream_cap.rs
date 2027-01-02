//! Cumulative byte-cap helper for connector downloads.
//! Rust counterpart of `runner/src/connectors/_streamCap.ts`.

use bytes::Bytes;

use crate::connectors::helpers::ConnectorError;

/// Verify downloaded bytes do not exceed `max_bytes`, returning a typed `ConnectorError` on breach.
/// Note: `http_guard::guarded_fetch` already enforces `max_response_bytes` incrementally while
/// reading the socket, destroying the connection before buffering exceeds the cap.
pub fn enforce_byte_cap(vendor: &str, body: Bytes, max_bytes: usize) -> Result<Bytes, ConnectorError> {
    if body.len() > max_bytes {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!(
                "Stream exceeded the {max_bytes}-byte cap (read {} bytes before aborting).",
                body.len()
            ),
        ));
    }
    Ok(body)
}
