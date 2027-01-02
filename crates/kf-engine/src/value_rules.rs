//! What an empty or wrong value means for a step: port of `runner/src/engine/emptyInputs.ts` and of
//! the checks of `gatherInputsForVertex` (`executor.ts`) on values that a wire or a variable brings.
//!
//! `/customers/{{x}}` without its value names the whole folder, and a bucket that is left out is the
//! default one. So a step does not run without a value that says where or which.

use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

use crate::input_schema::{is_js_whitespace, js_trim, StepInput, StepInputs};
use crate::js_number::js_string_to_number;
use crate::template::{is_blank, EmptyRule};

/// What may not be in a JSON input that chooses what is changed or deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptyParts {
    Null,
    /// An empty text too: `?id=` is like no id.
    Blank,
}

const OTHER_PLACE: &str = "The step did not run, because without the value it could work on something else.";
const OTHER_RECORDS: &str = "The step did not run, because it would change or delete other records than you meant, or all of them.";

fn changes_by_method(inputs: &Map<String, Value>) -> bool {
    matches!(inputs.get("method").and_then(Value::as_str), Some("PUT" | "PATCH" | "DELETE"))
}

/// Does the step delete, or change, just what its address names?
pub(crate) fn changes_at_address(step: &StepInputs, component_id: &str, inputs: &Map<String, Value>) -> bool {
    if step.changes_at_by_method {
        return changes_by_method(inputs);
    }
    static DELETION: OnceLock<Regex> = OnceLock::new();
    DELETION
        .get_or_init(|| Regex::new(r"[._-](?:delete|purge|cancel|clear|trim)(?:[_-]|$)").unwrap())
        .is_match(component_id)
}

pub(crate) fn forbidden_parts(step: &StepInputs, input: &str, inputs: &Map<String, Value>) -> Option<EmptyParts> {
    if !step.changes_by_filter.iter().any(|name| name == input) {
        return None;
    }
    if !step.changes_at_by_method {
        return Some(EmptyParts::Null);
    }
    changes_by_method(inputs).then_some(EmptyParts::Blank)
}

/// Is this null, `{}` or `[]`, or is one of them in it?
pub fn has_empty_part(value: &Value, forbidden: EmptyParts) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => forbidden == EmptyParts::Blank && is_blank(s),
        Value::Array(list) => list.is_empty() || list.iter().any(|part| has_empty_part(part, forbidden)),
        Value::Object(map) => map.is_empty() || map.values().any(|part| has_empty_part(part, forbidden)),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

pub(crate) fn problem_of_filter(forbidden: Option<EmptyParts>) -> String {
    let blank = if forbidden == Some(EmptyParts::Blank) { ", an empty text" } else { "" };
    format!("brings null, {{}}{blank} or an empty list into it. {OTHER_RECORDS}")
}

pub(crate) fn problem_of_empty_variable(is_null: bool) -> String {
    let null = if is_null { " (null)" } else { "" };
    format!("is empty{null}. {OTHER_PLACE} If it may be empty, write default('') in the variable.")
}

/// What is wrong with a value that comes as a whole: by a wire, or from the model that calls the step as a tool.
pub(crate) fn problem_of_value(step: &StepInputs, input: &StepInput, value: Option<&Value>, inputs: &Map<String, Value>) -> Option<String> {
    if let Some(forbidden) = forbidden_parts(step, &input.name, inputs) {
        return value.is_none_or(|v| has_empty_part(v, forbidden)).then(|| problem_of_filter(Some(forbidden)));
    }
    if !input.kind.ends_with("STRING") || input.empty_rule() != EmptyRule::Strict {
        return None;
    }
    match value {
        None | Some(Value::Null) => Some(format!("brings nothing (null). {OTHER_PLACE}")),
        Some(Value::String(s)) if !step.read_only && is_blank(s) => Some(format!("brings an empty text. {OTHER_PLACE}")),
        Some(_) => None,
    }
}

fn empty_pieces(path: &str) -> usize {
    path.strip_prefix('/')
        .unwrap_or(path)
        .split('/')
        .filter(|piece| {
            let piece: String = piece.chars().filter(|c| !c.is_control()).collect();
            matches!(js_trim(&piece), "" | "." | "..")
        })
        .count()
}

/// The same for the finished inputs: a path to delete that lost a part, and an id without which the
/// step takes a default. `typed` is what the author wrote, with an `x` for each variable, and
/// nothing for an input that nothing brings. The answer is the input and its problem.
pub(crate) fn problem_of_place<'a>(
    step: &'a StepInputs,
    inputs: &Map<String, Value>,
    typed: impl Fn(&str) -> Option<String>,
) -> Option<(&'a str, String)> {
    for input in &step.deleted_paths {
        let (Some(shape), Some(value)) = (typed(input), inputs.get(input).and_then(Value::as_str)) else {
            continue;
        };
        if is_blank(value) || empty_pieces(value) > empty_pieces(&shape) {
            return Some((input, format!("came out as \"{value}\", which has an empty part, a dot as a part, or a slash at the end. Nothing was deleted, because a part of the path may be missing.")));
        }
    }
    for input in &step.never_emptied {
        let is_empty = match inputs.get(input) {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => is_blank(s),
            Some(_) => false,
        };
        if is_empty && typed(input).is_some() {
            return Some((input, "came out empty. The step did not run, because it would have used the default instead.".to_string()));
        }
    }
    None
}

/// `value` when it is whole, or the whole number that only rounding errors separate from it:
/// 19.99 * 100 is 1998.9999999999998. Anything else has none: cut off, 19.99 in the amount of a
/// payment charged 19.
pub(crate) fn whole_number(value: f64) -> Option<f64> {
    let whole = value.round();
    let distance = (value - whole).abs();
    if !whole.is_finite() || distance >= 1e-4 || distance > 1e-6 * value.abs().max(1.0) {
        return None;
    }
    Some(if whole == 0.0 { 0.0 } else { whole })
}

/// What is wrong with a value that a wire brought into a whole-number field.
pub(crate) fn problem_of_whole_number(value: Option<&Value>, label: &str) -> Option<String> {
    let (number, what) = match value {
        None | Some(Value::Null) => return None,
        Some(Value::Number(n)) => (n.as_f64(), "no number"),
        Some(Value::String(s)) => (js_string_to_number(s).filter(|_| !js_trim(s).is_empty()), "a text that is no whole number"),
        Some(Value::Array(_)) => (None, "a list"),
        Some(Value::Object(_)) => (None, "an object"),
        Some(Value::Bool(_)) => (None, "no number"),
    };
    if value.is_some_and(Value::is_number) && number.and_then(whole_number).is_some() {
        return None;
    }
    let Some(number) = number.filter(|n| n.is_finite()) else {
        return Some(format!("brings {what}. The step did not run."));
    };
    static SMALLEST_UNIT: OnceLock<Regex> = OnceLock::new();
    let unit = if SMALLEST_UNIT.get_or_init(|| Regex::new(r"(?i)smallest (?:currency )?unit|minor unit|cents").unwrap()).is_match(label) {
        " If it is an amount such as 19.99, convert it to the smallest currency unit first: 19.99 dollars are 1999 cents."
    } else {
        ""
    };
    Some(format!("brings {}. The step did not run. Round the number in a step before this one.{unit}", crate::hash::format_js_number(number)))
}

/// `coerceWiredInputValue`: the value of a wire in the type of the input.
pub fn coerce_wired_value(value: Value, kind: &str) -> Value {
    match (kind, &value) {
        ("STRING" | "MULTILINE_STRING", Value::Bool(b)) => Value::String(b.to_string()),
        ("STRING" | "MULTILINE_STRING", Value::Number(_) | Value::Array(_) | Value::Object(_)) => {
            let mut text = String::new();
            crate::js_number::json_stringify_js(&value, &mut text);
            Value::String(text)
        }
        ("INTEGER", Value::Number(n)) => n.as_f64().and_then(whole_number).and_then(whole_json_number).unwrap_or(value),
        ("INTEGER", Value::String(s)) if !js_trim(s).is_empty() => {
            js_string_to_number(s).and_then(whole_number).and_then(whole_json_number).unwrap_or(value)
        }
        ("BOOLEAN", Value::String(s)) => match s.to_lowercase().trim_matches(is_js_whitespace) {
            "true" | "1" | "yes" => Value::Bool(true),
            "false" | "0" | "no" => Value::Bool(false),
            _ => value,
        },
        _ => value,
    }
}

/// A whole number without `.0`, as JavaScript writes it.
fn whole_json_number(n: f64) -> Option<Value> {
    if (0.0..18_446_744_073_709_551_616.0).contains(&n) {
        return Some(Value::from(n as u64));
    }
    if (-9_223_372_036_854_775_808.0..0.0).contains(&n) {
        return Some(Value::from(n as i64));
    }
    serde_json::Number::from_f64(n).map(Value::Number)
}
