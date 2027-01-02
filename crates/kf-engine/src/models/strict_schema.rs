use std::collections::{HashMap, HashSet};

use serde_json::{json, Map, Value};

#[derive(Debug, Clone, Copy)]
struct StrictProfile {
    constraints: bool,
    max_depth: usize,
    max_properties: usize,
}

const OPENAI_PROFILE: StrictProfile = StrictProfile {
    constraints: true,
    max_depth: 10,
    max_properties: 5000,
};

const RESTRICTED_PROFILE: StrictProfile = StrictProfile {
    constraints: false,
    max_depth: 5,
    max_properties: 100,
};

const MAX_ENUM_VALUES: usize = 1000;
const MAX_TEXT: usize = 120_000;
const LONG_ENUM: usize = 250;
const MAX_LONG_ENUM_TEXT: usize = 15_000;
const MAX_MATCH_STEPS: usize = 100_000;

const GROQ_STRICT_MODELS: &[&str] = &[
    "openai/gpt-oss-20b",
    "openai/gpt-oss-120b",
    "qwen/qwen3.8-27b",
    "meta-models/muse-spark-open",
];

const STRUCTURE: &[&str] = &[
    "type", "properties", "required", "additionalProperties", "items", "enum", "const", "anyOf", "$ref", "$defs",
];
const LABELS: &[&str] = &["title", "description"];
const DROPPED: &[&str] = &[
    "$schema", "$id", "$comment", "default", "example", "examples", "deprecated", "readOnly", "writeOnly",
];
const CONSTRAINTS: &[&str] = &[
    "minLength", "maxLength", "pattern", "format",
    "multipleOf", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
    "minItems", "maxItems",
];
const FORMATS: &[&str] = &[
    "date-time", "time", "date", "duration", "email", "hostname", "ipv4", "ipv6", "uuid",
];
const TYPES: &[&str] = &["string", "number", "integer", "boolean", "object", "array", "null"];

#[derive(Debug, Clone)]
pub struct ExtractionFormat {
    pub name: String,
    pub schema: Value,
    pub strict: bool,
    original_schema: Value,
    is_strict_converted: bool,
}

impl ExtractionFormat {
    pub fn to_json_schema_wire(&self) -> Value {
        json!({
            "name": self.name,
            "schema": self.schema,
            "strict": self.strict,
        })
    }

    pub fn restore(&self, data: Value) -> Value {
        if !self.is_strict_converted {
            return data;
        }
        let mut conv = Converter::new(self.original_schema.clone(), OPENAI_PROFILE);
        conv.restore(&self.original_schema, data)
    }
}

fn type_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn is_integer_value(v: &Value) -> bool {
    match v {
        Value::Number(n) => {
            n.as_i64().is_some()
                || n.as_u64().is_some()
                || n.as_f64().is_some_and(|f| f.is_finite() && f.fract() == 0.0)
        }
        _ => false,
    }
}

fn types_of(node: &Map<String, Value>) -> Vec<String> {
    if let Some(t) = node.get("type") {
        if let Some(arr) = t.as_array() {
            return arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
        }
        if let Some(s) = t.as_str() {
            return vec![s.to_string()];
        }
        return Vec::new();
    }
    if node.contains_key("properties") {
        return vec!["object".to_string()];
    }
    let mut seen = Vec::new();
    if let Some(arr) = node.get("enum").and_then(|v| v.as_array()) {
        for v in arr {
            let ty = type_of(v).to_string();
            if !seen.contains(&ty) {
                seen.push(ty);
            }
        }
    } else if let Some(v) = node.get("const") {
        seen.push(type_of(v).to_string());
    }
    seen
}

fn required_of(node: &Map<String, Value>) -> HashSet<String> {
    node.get("required")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default()
}

fn absent_schema() -> Value {
    json!({
        "type": "null",
        "description": "Use null when the input does not give this value."
    })
}

fn text_len_strings<'a>(iter: impl Iterator<Item = &'a str>) -> usize {
    iter.map(|s| s.chars().count()).sum()
}

struct Converter {
    root: Value,
    profile: StrictProfile,
    nullable: HashMap<String, Option<bool>>, // None = resolving
    properties: usize,
    enum_values: usize,
    text: usize,
    steps: usize,
}

impl Converter {
    fn new(root: Value, profile: StrictProfile) -> Self {
        Self {
            root,
            profile,
            nullable: HashMap::new(),
            properties: 0,
            enum_values: 0,
            text: 0,
            steps: 0,
        }
    }

    fn convert_root(&mut self) -> Option<Value> {
        let obj = self.root.as_object()?.clone();
        if obj.get("type").and_then(|v| v.as_str()) != Some("object") {
            return None;
        }
        self.convert(&obj, 0, true)
    }

    fn count_text<'a>(&mut self, iter: impl Iterator<Item = &'a str>) -> Option<usize> {
        let len = text_len_strings(iter);
        self.text += len;
        if self.text > MAX_TEXT {
            return None;
        }
        Some(len)
    }

    fn convert(&mut self, node: &Map<String, Value>, depth: usize, is_root: bool) -> Option<Value> {
        for key in node.keys() {
            let known = STRUCTURE.contains(&key.as_str())
                || LABELS.contains(&key.as_str())
                || DROPPED.contains(&key.as_str());
            if !known && !(self.profile.constraints && CONSTRAINTS.contains(&key.as_str())) {
                return None;
            }
        }
        if node.contains_key("$defs") && !is_root {
            return None;
        }
        if let Some(fmt) = node.get("format") {
            let ok = fmt.as_str().is_some_and(|s| FORMATS.contains(&s));
            if !ok {
                return None;
            }
        }
        if node.contains_key("$ref") || node.contains_key("anyOf") {
            return self.convert_reference(node, depth);
        }

        let types = types_of(node);
        if types.is_empty() || types.iter().any(|t| !TYPES.contains(&t.as_str())) {
            return None;
        }
        let nested = if types.iter().any(|t| t == "object" || t == "array") {
            depth + 1
        } else {
            depth
        };
        if nested > self.profile.max_depth {
            return None;
        }

        let mut out = Map::new();
        out.insert(
            "type".to_string(),
            if types.len() == 1 {
                Value::String(types[0].clone())
            } else {
                Value::Array(types.iter().cloned().map(Value::String).collect())
            },
        );
        for key in LABELS.iter().chain(CONSTRAINTS.iter()).chain(["const"].iter()) {
            if let Some(val) = node.get(*key) {
                out.insert((*key).to_string(), val.clone());
            }
        }
        if let Some(enum_arr) = node.get("enum").and_then(|v| v.as_array()) {
            self.enum_values += enum_arr.len();
            let txt = self.count_text(enum_arr.iter().filter_map(|v| v.as_str()))?;
            if self.enum_values > MAX_ENUM_VALUES {
                return None;
            }
            if enum_arr.len() > LONG_ENUM && txt > MAX_LONG_ENUM_TEXT {
                return None;
            }
            out.insert("enum".to_string(), Value::Array(enum_arr.clone()));
        }
        if let Some(c) = node.get("const").and_then(|v| v.as_str()) {
            self.count_text(std::iter::once(c))?;
        }
        if types.iter().any(|t| t == "array") {
            let items = node.get("items")?.as_object()?;
            let converted_items = self.convert(items, nested, false)?;
            out.insert("items".to_string(), converted_items);
        }
        if types.iter().any(|t| t == "object") {
            let obj_fields = self.convert_object(node, nested)?;
            for (k, v) in obj_fields {
                out.insert(k, v);
            }
        }
        if is_root {
            if let Some(defs) = node.get("$defs").and_then(|v| v.as_object()) {
                self.count_text(defs.keys().map(|s| s.as_str()))?;
                let mut out_defs = Map::new();
                for (name, def_val) in defs {
                    let def_obj = def_val.as_object()?;
                    out_defs.insert(name.clone(), self.convert(def_obj, 0, false)?);
                }
                out.insert("$defs".to_string(), Value::Object(out_defs));
            }
        }
        Some(Value::Object(out))
    }

    fn convert_reference(&mut self, node: &Map<String, Value>, depth: usize) -> Option<Value> {
        let other = if node.contains_key("$ref") { "$ref" } else { "anyOf" };
        for k in node.keys() {
            if k != other && !LABELS.contains(&k.as_str()) && !DROPPED.contains(&k.as_str()) {
                return None;
            }
        }
        let _ = self.allows_null_checked(node)?;
        if other == "$ref" {
            let mut m = Map::new();
            m.insert("$ref".to_string(), node.get("$ref")?.clone());
            return Some(Value::Object(m));
        }
        let branches = node.get("anyOf")?.as_array()?;
        if branches.is_empty() {
            return None;
        }
        let mut out_branches = Vec::with_capacity(branches.len());
        for b in branches {
            out_branches.push(self.convert(b.as_object()?, depth, false)?);
        }
        let mut m = Map::new();
        if let Some(desc) = node.get("description") {
            m.insert("description".to_string(), desc.clone());
        }
        m.insert("anyOf".to_string(), Value::Array(out_branches));
        Some(Value::Object(m))
    }

    fn convert_object(&mut self, node: &Map<String, Value>, depth: usize) -> Option<Map<String, Value>> {
        if let Some(ap) = node.get("additionalProperties") {
            if ap.as_bool() != Some(false) {
                return None;
            }
        }
        if !node.contains_key("properties") && node.get("additionalProperties").and_then(|v| v.as_bool()) != Some(false) {
            return None;
        }
        let empty = Map::new();
        let props = node.get("properties").and_then(|v| v.as_object()).unwrap_or(&empty);
        if node.contains_key("properties") && !node.get("properties").is_some_and(|v| v.is_object()) {
            return None;
        }
        self.properties += props.len();
        if self.properties > self.profile.max_properties {
            return None;
        }
        let names: Vec<String> = props.keys().cloned().collect();
        self.count_text(names.iter().map(|s| s.as_str()))?;
        let req = required_of(node);
        if req.iter().any(|r| !props.contains_key(r)) {
            return None;
        }
        let mut out_props = Map::new();
        for (name, val) in props {
            let prop_obj = val.as_object()?;
            let converted = self.convert(prop_obj, depth, false)?;
            let keep = req.contains(name) || self.allows_null_checked(prop_obj)?;
            let final_prop = if keep {
                converted
            } else {
                json!({ "anyOf": [converted, absent_schema()] })
            };
            out_props.insert(name.clone(), final_prop);
        }
        let mut out = Map::new();
        out.insert("properties".to_string(), Value::Object(out_props));
        out.insert("required".to_string(), Value::Array(names.into_iter().map(Value::String).collect()));
        out.insert("additionalProperties".to_string(), Value::Bool(false));
        Some(out)
    }

    fn resolve(&self, r: &str) -> Option<Map<String, Value>> {
        if r == "#" {
            return self.root.as_object().cloned();
        }
        let name = r.strip_prefix("#/$defs/")?;
        if name.is_empty() || name.contains('/') || name.contains('~') || name.contains('%') {
            return None;
        }
        self.root.get("$defs")?.as_object()?.get(name)?.as_object().cloned()
    }

    fn allows_null_checked(&mut self, node: &Map<String, Value>) -> Option<bool> {
        if let Some(r) = node.get("$ref").and_then(|v| v.as_str()) {
            if let Some(cached) = self.nullable.get(r) {
                return *cached;
            }
            self.nullable.insert(r.to_string(), None);
            let target = self.resolve(r)?;
            let res = self.allows_null_checked(&target)?;
            self.nullable.insert(r.to_string(), Some(res));
            return Some(res);
        }
        if let Some(branches) = node.get("anyOf").and_then(|v| v.as_array()) {
            let mut any_null = false;
            for b in branches {
                if self.allows_null_checked(b.as_object()?)? {
                    any_null = true;
                }
            }
            return Some(any_null);
        }
        if let Some(enum_arr) = node.get("enum").and_then(|v| v.as_array()) {
            if !enum_arr.iter().any(|v| v.is_null()) {
                return Some(false);
            }
        }
        Some(types_of(node).iter().any(|t| t == "null"))
    }

    fn restore(&mut self, node: &Value, value: Value) -> Value {
        let Some(node_obj) = node.as_object() else { return value; };
        if !matches!(value, Value::Object(_) | Value::Array(_)) {
            return value;
        }
        if let Some(r) = node_obj.get("$ref").and_then(|v| v.as_str()) {
            if let Some(target) = self.resolve(r) {
                return self.restore(&Value::Object(target), value);
            }
            return value;
        }
        if let Some(branches) = node_obj.get("anyOf").and_then(|v| v.as_array()) {
            let mut chosen = None;
            for b in branches {
                if let Some(bo) = b.as_object() {
                    if self.matches(bo, &value) {
                        chosen = Some(b.clone());
                        break;
                    }
                }
            }
            return match chosen {
                Some(b) => self.restore(&b, value),
                None => value,
            };
        }
        match value {
            Value::Array(arr) => {
                if let Some(items) = node_obj.get("items") {
                    Value::Array(arr.into_iter().map(|v| self.restore(items, v)).collect())
                } else {
                    Value::Array(arr)
                }
            }
            Value::Object(map) => {
                let empty = Map::new();
                let props = node_obj.get("properties").and_then(|v| v.as_object()).unwrap_or(&empty);
                let req = required_of(node_obj);
                let mut out = Map::new();
                for (name, v) in map {
                    let Some(prop) = props.get(&name) else {
                        out.insert(name, v);
                        continue;
                    };
                    if v.is_null() && !req.contains(&name) {
                        if let Some(po) = prop.as_object() {
                            if !self.allows_null_checked(po).unwrap_or(false) {
                                continue;
                            }
                        }
                    }
                    out.insert(name, self.restore(prop, v));
                }
                Value::Object(out)
            }
            other => other,
        }
    }

    fn matches(&mut self, node: &Map<String, Value>, value: &Value) -> bool {
        self.steps += 1;
        if self.steps > MAX_MATCH_STEPS {
            return false;
        }
        if let Some(r) = node.get("$ref").and_then(|v| v.as_str()) {
            return match self.resolve(r) {
                Some(target) => self.matches(&target, value),
                None => false,
            };
        }
        if let Some(branches) = node.get("anyOf").and_then(|v| v.as_array()) {
            return branches.iter().any(|b| b.as_object().is_some_and(|bo| self.matches(bo, value)));
        }
        if let Some(enum_arr) = node.get("enum").and_then(|v| v.as_array()) {
            if !enum_arr.iter().any(|e| e == value) {
                return false;
            }
        }
        if let Some(c) = node.get("const") {
            if c != value {
                return false;
            }
        }
        let types = types_of(node);
        let ty = type_of(value);
        if !types.iter().any(|t| t == ty) && !(types.iter().any(|t| t == "integer") && is_integer_value(value)) {
            return false;
        }
        if let Value::Array(arr) = value {
            let Some(items) = node.get("items").and_then(|v| v.as_object()) else { return false; };
            return arr.iter().all(|v| self.matches(items, v));
        }
        let Some(obj) = value.as_object() else { return true; };
        let empty = Map::new();
        let props = node.get("properties").and_then(|v| v.as_object()).unwrap_or(&empty);
        let req = required_of(node);
        if obj.len() != props.len() {
            return false;
        }
        for (name, v) in obj {
            let Some(prop) = props.get(name).and_then(|x| x.as_object()) else { return false; };
            if v.is_null() && !req.contains(name) {
                continue;
            }
            if !self.matches(prop, v) {
                return false;
            }
        }
        true
    }
}

pub fn extraction_format(schema: &Value, provider: &str, model: &str) -> ExtractionFormat {
    let as_written = |strict: bool| ExtractionFormat {
        name: "extract".to_string(),
        schema: schema.clone(),
        strict,
        original_schema: schema.clone(),
        is_strict_converted: false,
    };
    if provider == "perplexity" {
        return as_written(true);
    }
    if provider == "groq" && !GROQ_STRICT_MODELS.contains(&model) {
        return as_written(false);
    }
    let profile = if provider == "openai" { OPENAI_PROFILE } else { RESTRICTED_PROFILE };
    let mut conv = Converter::new(schema.clone(), profile);
    match conv.convert_root() {
        Some(converted) => ExtractionFormat {
            name: "extract".to_string(),
            schema: converted,
            strict: true,
            original_schema: schema.clone(),
            is_strict_converted: true,
        },
        None => as_written(false),
    }
}
