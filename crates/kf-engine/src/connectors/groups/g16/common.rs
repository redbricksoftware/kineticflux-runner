//! Shared helpers for Group G16 (`bigquery`, `databricks`, `snowflake`).

use serde_json::Value;

use crate::connectors::helpers::ConnectorError;

pub const JS_MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
pub const MAX_RESULT_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_JSON_VALUES: usize = 5_000_000;

/// Incremental size/value tracker matching `runner/src/shared/resultSize.ts`.
#[derive(Debug, Default)]
pub struct ResultSizeTracker {
    bytes: usize,
    values: usize,
    rows: usize,
}

impl ResultSizeTracker {
    pub fn new() -> Self {
        Self::default()
    }

    fn walk(&mut self, root: &Value) -> Result<(), bool> {
        let mut stack = vec![root];
        while let Some(v) = stack.pop() {
            self.values = self.values.saturating_add(1);
            if self.values > MAX_JSON_VALUES {
                return Err(false); // true = bytes overflow, false = values overflow
            }
            match v {
                Value::Null | Value::Bool(_) | Value::Number(_) => {
                    self.bytes = self.bytes.saturating_add(8);
                }
                Value::String(s) => {
                    self.bytes = self.bytes.saturating_add(s.len());
                }
                Value::Array(arr) => {
                    self.bytes = self.bytes.saturating_add(8);
                    for el in arr {
                        stack.push(el);
                    }
                }
                Value::Object(map) => {
                    self.bytes = self.bytes.saturating_add(8);
                    for (k, val) in map {
                        self.bytes = self.bytes.saturating_add(k.len());
                        stack.push(val);
                    }
                }
            }
            if self.bytes > MAX_RESULT_BYTES {
                return Err(true);
            }
        }
        Ok(())
    }

    /// Add one row and fail cleanly if cumulative bytes > 128 MiB or values > 5,000,000.
    pub fn push_row(
        &mut self,
        vendor: &str,
        row: &Value,
        statement_applied_prefix: bool,
    ) -> Result<(), ConnectorError> {
        if let Err(bytes_overflow) = self.walk(row) {
            let what = if bytes_overflow {
                "are larger than 128 MB"
            } else {
                "have more than 5 million values"
            };
            let prefix = if statement_applied_prefix {
                "The statement has been carried out, but its rows could not be returned. "
            } else {
                ""
            };
            let msg = format!(
                "{prefix}The rows found {what} together. Lower Max Rows, or select fewer columns. {} rows had been read by then.",
                self.rows
            );
            return Err(ConnectorError::plain("CONNECTOR_API_ERROR", vendor, msg));
        }
        self.rows += 1;
        Ok(())
    }
}

/// Parse an integer text value as a JSON number if within JS safe integer range,
/// otherwise preserve the exact string.
pub fn parse_safe_i64_or_string(raw: &str) -> Value {
    if let Ok(n) = raw.parse::<i64>() {
        if (-JS_MAX_SAFE_INT..=JS_MAX_SAFE_INT).contains(&n) {
            return Value::Number(n.into());
        }
    }
    Value::String(raw.to_string())
}

/// Unreadable answer error helper matching `runner/src/shared/unreadableAnswer.ts`.
pub fn unreadable_g16(vendor: &str, display_name: &str, writes: bool, empty: bool) -> ConnectorError {
    if writes {
        let mut e = ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!(
                "The answer of {display_name} could not be read, so the request may have been carried out. Look in {display_name} before you run the step again."
            ),
        );
        e.repeat_unsafe = true;
        return e;
    }
    if empty {
        let mut e = ConnectorError::plain(
            "CONNECTOR_NETWORK_ERROR",
            vendor,
            format!("The answer of {display_name} could not be read: it is empty."),
        );
        e.retryable = true;
        return e;
    }
    ConnectorError::plain(
        "CONNECTOR_API_ERROR",
        vendor,
        format!(
            "The answer of {display_name} could not be read: it is not what {display_name} documents. Something between the runner and {display_name} may have answered instead."
        ),
    )
}
