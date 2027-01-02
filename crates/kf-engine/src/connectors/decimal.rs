//! Strict decimal parsing for connector inputs that carry a fractional quantity.
//! Direct port of `runner/src/connectors/_decimal.ts`.

use regex::Regex;
use std::sync::OnceLock;

use crate::connectors::helpers::ConnectorError;

pub struct ParseDecimalOptions<'a> {
    pub vendor: &'a str,
    pub field: &'a str,
    pub positive: bool,
    pub non_negative: bool,
    pub exact: bool,
}

fn significant_digits(decimal: &str) -> String {
    let stripped: String = decimal.chars().filter(|c| *c != '-' && *c != '.').collect();
    stripped.trim_matches('0').to_string()
}

/// Parse a user-supplied decimal string (`[-]digits[.digits]`) into a finite `f64`.
/// Rejects trailing garbage, scientific notation, currency symbols, and thousands separators.
pub fn parse_decimal_input(value: &str, opts: &ParseDecimalOptions<'_>) -> Result<f64, ConnectorError> {
    static STRICT_DECIMAL: OnceLock<Regex> = OnceLock::new();
    let re = STRICT_DECIMAL.get_or_init(|| Regex::new(r"^-?(\d+)(?:\.(\d+))?$").unwrap());
    let trimmed = value.trim();
    if !re.is_match(trimmed) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            opts.vendor,
            format!(
                "Invalid {} \"{value}\": must be a decimal number such as \"19.99\" (no scientific notation, currency symbols, or thousands separators)",
                opts.field
            ),
        ));
    }
    let parsed: f64 = trimmed.parse().unwrap_or(f64::NAN);
    if !parsed.is_finite() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            opts.vendor,
            format!("Invalid {} \"{value}\": value is out of range", opts.field),
        ));
    }
    if opts.positive && parsed <= 0.0 {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            opts.vendor,
            format!("Invalid {} \"{value}\": must be greater than zero", opts.field),
        ));
    }
    if opts.non_negative && parsed < 0.0 {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            opts.vendor,
            format!("Invalid {} \"{value}\": must not be negative", opts.field),
        ));
    }
    if opts.exact {
        let mut buf = ryu_js::Buffer::new();
        let js_str = buf.format(parsed);
        let mantissa = js_str.split(['e', 'E']).next().unwrap_or(js_str);
        if significant_digits(trimmed) != significant_digits(mantissa) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                opts.vendor,
                format!(
                    "Invalid {} \"{value}\": it has too many digits to be sent exactly",
                    opts.field
                ),
            ));
        }
    }
    Ok(parsed)
}

/// Validate a decimal string and return the trimmed text so every digit passes through.
pub fn decimal_text(value: &str, opts: &ParseDecimalOptions<'_>) -> Result<String, ConnectorError> {
    parse_decimal_input(value, opts)?;
    Ok(value.trim().to_string())
}
