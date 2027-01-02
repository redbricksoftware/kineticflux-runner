//! Exact port of `runner/src/shared/unreadableAnswer.ts`.
//!
//! When a vendor (or a proxy in front of it) answers with a 2xx status and an
//! unreadable body (or omits the documented ID), nobody knows whether a write
//! was carried out. Never return success or retry blindly.

use serde_json::Value;

/// Message for an unreadable answer after a write (always `retryable: false`, `repeat_unsafe: true`).
pub fn unreadable_answer_write_message(name: &str) -> String {
    format!(
        "The answer of {name} could not be read, so the request may have been carried out. Look in {name} before you run the step again."
    )
}

/// Message for an unreadable answer on a read (or a step marked `onlyReads`).
pub fn unreadable_answer_read_message(name: &str, empty: bool) -> String {
    if empty {
        format!("The answer of {name} could not be read: it is empty.")
    } else {
        format!(
            "The answer of {name} could not be read: it is not what {name} documents. Something between the runner and {name} may have answered instead."
        )
    }
}

/// Require a non-empty, non-null ID (matching TS `writtenId`).
/// Returns `Ok(id)` or `Err(unreadable_answer_write_message(name))`.
pub fn written_id_str<'a>(name: &str, id: Option<&'a str>) -> Result<&'a str, String> {
    match id {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(unreadable_answer_write_message(name)),
    }
}

/// Require a non-empty, non-null, non-NaN JSON ID value (matching TS `writtenId`).
pub fn written_id_value<'a>(name: &str, id: Option<&'a Value>) -> Result<&'a Value, String> {
    match id {
        None | Some(Value::Null) => Err(unreadable_answer_write_message(name)),
        Some(Value::String(s)) if s.is_empty() => Err(unreadable_answer_write_message(name)),
        Some(v) => Ok(v),
    }
}

/// Require an array (or `null` => empty slice) at the documented path for a read (matching TS `listIn`).
pub fn list_in<'a>(name: &str, entries: Option<&'a Value>) -> Result<&'a [Value], String> {
    match entries {
        Some(Value::Null) => Ok(&[]),
        Some(Value::Array(arr)) => Ok(arr.as_slice()),
        _ => Err(unreadable_answer_read_message(name, false)),
    }
}

/// Require a non-empty, non-null ID for a read object (matching TS `foundId`).
pub fn found_id_str<'a>(name: &str, id: Option<&'a str>) -> Result<&'a str, String> {
    match id {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(unreadable_answer_read_message(name, false)),
    }
}

/// Check that a write returned the documented success condition (matching TS `assertDone`).
pub fn assert_done(name: &str, done: bool) -> Result<(), String> {
    if done {
        Ok(())
    } else {
        Err(unreadable_answer_write_message(name))
    }
}

/// Check that a text-to-speech answer contains audio bytes and not text/JSON/XML (matching TS `assertSound`).
pub fn assert_sound(name: &str, bytes: usize, content_type: Option<&str>) -> Result<(), String> {
    if bytes == 0 {
        return Err(unreadable_answer_write_message(name));
    }
    if let Some(ct) = content_type {
        let lower = ct.trim().to_ascii_lowercase();
        if lower.starts_with("text/")
            || lower.starts_with("application/json")
            || lower.starts_with("application/xhtml")
            || lower.starts_with("application/xml")
        {
            return Err(unreadable_answer_write_message(name));
        }
    }
    Ok(())
}

/// Check that an AWS XML response body looks like an AWS Response/Result/Error document
/// (mirrors `runner/src/shared/awsAnswers.ts`).
pub fn looks_like_aws_xml(body: &str) -> bool {
    let mut s = body.strip_prefix('\u{FEFF}').unwrap_or(body).trim_start();
    loop {
        if let Some(rest) = s.strip_prefix("<?") {
            let Some(end) = rest.find("?>") else {
                return false;
            };
            s = rest[end + 2..].trim_start();
        } else if let Some(rest) = s.strip_prefix("<!--") {
            let Some(end) = rest.find("-->") else {
                return false;
            };
            s = rest[end + 3..].trim_start();
        } else {
            break;
        }
    }
    let Some(rest) = s.strip_prefix('<') else {
        return false;
    };
    let name_end = rest
        .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
        .unwrap_or(rest.len());
    let tag = &rest[..name_end];
    let local = match tag.split_once(':') {
        Some((prefix, local)) if !prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => local,
        Some(_) => return false,
        None => tag,
    };
    local.ends_with("Response") || local.ends_with("Result") || local.ends_with("Error")
}
