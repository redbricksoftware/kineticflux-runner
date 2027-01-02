use std::io::Write;
use std::process::{Command, Stdio};

use kf_engine::components::core_steps::run_json_transform_step;
use kf_engine::schema_validate::validate_json_schema;
use serde_json::{json, Value};

fn run_node_schema_oracle(cases: &[Value]) -> Vec<Value> {
    let script = r#"
import { createRequire } from 'node:module';
const req = createRequire(process.env.KF_NODE_RUNNER_DIST + '/../package.json');
const { Ajv } = req('ajv');
const { Ajv2019 } = req('ajv/dist/2019.js');
const { Ajv2020 } = req('ajv/dist/2020.js');
const ajvFormats = req('ajv-formats');
const { assertSafeJsonSchema } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/shared/jsonSchemaSafety.js');

const ANNOTATIONS = ['example', 'externalDocs', 'xml', 'markdownDescription', 'enumNames', 'enumDescriptions', 'propertyOrdering'];
function extensionKeys(schema, found = new Set()) {
  if (typeof schema !== 'object' || schema === null) return found;
  for (const [k, v] of Object.entries(schema)) {
    if (/^x-[\w-]+$/i.test(k)) found.add(k);
    extensionKeys(v, found);
  }
  return found;
}
function runOne(schema, data) {
  assertSafeJsonSchema(schema);
  if (typeof schema !== 'object' || schema === null) {
    const ajv = new Ajv({ allErrors: true });
    const validate = ajv.compile(schema);
    const valid = validate(data);
    return { ok: true, valid, errors: (validate.errors ?? []).map((e) => ({ path: e.instancePath || '/', message: e.message ?? 'invalid' })) };
  }
  const { $schema: named, ...rest } = schema;
  const draft = named === undefined ? 'draft-07' : /^https?:\/\/json-schema\.org\/(draft-07|draft\/2019-09|draft\/2020-12)\/schema#?$/.exec(typeof named === 'string' ? named : '')?.[1];
  if (!draft) throw new Error(`the $schema ${JSON.stringify(named).slice(0, 200)} is not supported`);
  const ajv = draft === 'draft-07' ? new Ajv({ allErrors: true }) : draft === 'draft/2019-09' ? new Ajv2019({ allErrors: true }) : new Ajv2020({ allErrors: true });
  (ajvFormats.default ?? ajvFormats)(ajv);
  ajv.addVocabulary([...ANNOTATIONS, ...extensionKeys(rest)]);
  const validate = ajv.compile(rest);
  const valid = validate(data);
  return { ok: true, valid, errors: (validate.errors ?? []).map((e) => ({ path: e.instancePath || '/', message: e.message ?? 'invalid' })) };
}

let raw = '';
process.stdin.setEncoding('utf8');
for await (const chunk of process.stdin) raw += chunk;
const cases = JSON.parse(raw);
const out = cases.map(({ schema, data }) => {
  try { return runOne(schema, data); }
  catch (e) { return { ok: false, error: e instanceof Error ? e.message : String(e) }; }
});
process.stdout.write(JSON.stringify(out));
"#;

    let mut child = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node schema oracle");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(Value::Array(cases.to_vec()).to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "node schema oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[tokio::test]
async fn json_schema_parity_against_real_node_ajv() {
    let cases: Vec<(&str, Value, Value)> = vec![
        // Basic types & objects
        ("obj_ok", json!({"type":"object","required":["id"],"additionalProperties":false,"properties":{"id":{"type":"integer"},"name":{"type":"string","minLength":2}}}), json!({"id":1,"name":"ok"})),
        ("obj_bad_req", json!({"type":"object","required":["id","name"],"properties":{"id":{"type":"integer"},"name":{"type":"string"}}}), json!({"id":"not-int"})),
        ("obj_addl", json!({"type":"object","properties":{"a":{"type":"number"}},"additionalProperties":false}), json!({"a":1,"b":2})),
        ("num_bounds_ok", json!({"type":"number","minimum":0,"exclusiveMaximum":10,"multipleOf":0.5}), json!(9.5)),
        ("num_excl_fail", json!({"type":"number","exclusiveMinimum":0,"maximum":10}), json!(0)),
        ("const_ok", json!({"const":"fixed"}), json!("fixed")),
        ("const_fail", json!({"const":42}), json!("42")),
        ("enum_ok", json!({"enum":["a","b",null,3]}), json!(null)),
        ("enum_fail", json!({"enum":["a","b"]}), json!("c")),
        // Arrays
        ("arr_unique_ok", json!({"type":"array","uniqueItems":true,"minItems":2,"maxItems":4,"items":{"type":"integer"}}), json!([1,2,3])),
        ("arr_unique_fail", json!({"type":"array","uniqueItems":true}), json!([1,2,1])),
        ("arr_contains_ok", json!({"type":"array","contains":{"type":"string","minLength":3}}), json!([1,"abc",2])),
        ("arr_contains_fail", json!({"type":"array","contains":{"type":"string","minLength":3}}), json!([1,"a",2])),
        // Combinators & conditionals
        ("oneof_ok", json!({"oneOf":[{"type":"integer"},{"type":"string"}]}), json!(7)),
        ("oneof_none", json!({"oneOf":[{"type":"integer"},{"type":"string"}]}), json!(true)),
        ("oneof_multi", json!({"oneOf":[{"type":"number","minimum":0},{"type":"integer","maximum":10}]}), json!(5)),
        ("anyof_ok", json!({"anyOf":[{"type":"null"},{"type":"string","minLength":2}]}), json!("hi")),
        ("anyof_fail", json!({"anyOf":[{"type":"null"},{"type":"string","minLength":2}]}), json!("x")),
        ("allof_ok", json!({"allOf":[{"type":"object","required":["a"]},{"type":"object","required":["b"]}]}), json!({"a":1,"b":2})),
        ("allof_fail", json!({"allOf":[{"type":"object","required":["a"]},{"type":"object","required":["b"]}]}), json!({"a":1})),
        ("not_ok", json!({"not":{"type":"string"}}), json!(123)),
        ("not_fail", json!({"not":{"type":"string"}}), json!("abc")),
        ("if_then_else_then", json!({"if":{"properties":{"kind":{"const":"a"}},"required":["kind"]},"then":{"required":["valA"]},"else":{"required":["valB"]}}), json!({"kind":"a","valA":1})),
        ("if_then_else_fail", json!({"if":{"properties":{"kind":{"const":"a"}},"required":["kind"]},"then":{"required":["valA"]},"else":{"required":["valB"]}}), json!({"kind":"b"})),
        // $ref / definitions / $defs across drafts
        ("draft07_ref_ok", json!({"$schema":"http://json-schema.org/draft-07/schema#","definitions":{"addr":{"type":"object","required":["zip"]}},"type":"object","properties":{"home":{"$ref":"#/definitions/addr"}}}), json!({"home":{"zip":"12345"}})),
        ("draft07_ref_fail", json!({"$schema":"http://json-schema.org/draft-07/schema#","definitions":{"addr":{"type":"object","required":["zip"]}},"type":"object","properties":{"home":{"$ref":"#/definitions/addr"}}}), json!({"home":{}})),
        ("draft2019_defs_ok", json!({"$schema":"https://json-schema.org/draft/2019-09/schema","$defs":{"pos":{"type":"integer","minimum":1}},"type":"array","items":{"$ref":"#/$defs/pos"}}), json!([1,2,3])),
        ("draft2019_defs_fail", json!({"$schema":"https://json-schema.org/draft/2019-09/schema","$defs":{"pos":{"type":"integer","minimum":1}},"type":"array","items":{"$ref":"#/$defs/pos"}}), json!([0])),
        ("draft2020_prefix_ok", json!({"$schema":"https://json-schema.org/draft/2020-12/schema","type":"array","prefixItems":[{"type":"string"},{"type":"integer"}],"items":false}), json!(["a",1])),
        ("draft2020_prefix_fail", json!({"$schema":"https://json-schema.org/draft/2020-12/schema","type":"array","prefixItems":[{"type":"string"},{"type":"integer"}],"items":false}), json!(["a",1,true])),
        ("draft2020_uneval_fail", json!({"$schema":"https://json-schema.org/draft/2020-12/schema","allOf":[{"properties":{"a":{"type":"string"}}}],"unevaluatedProperties":false}), json!({"a":"ok","extra":1})),
        // Formats (must be enforced on all 3 drafts)
        ("fmt_email_ok", json!({"type":"string","format":"email"}), json!("alice@example.org")),
        ("fmt_email_fail", json!({"type":"string","format":"email"}), json!("not-an-email")),
        ("fmt_uri_ok", json!({"type":"string","format":"uri"}), json!("https://example.org/a?b=1")),
        ("fmt_uri_fail", json!({"type":"string","format":"uri"}), json!("not a uri")),
        ("fmt_uuid_ok", json!({"type":"string","format":"uuid"}), json!("550e8400-e29b-41d4-a716-446655440000")),
        ("fmt_uuid_fail", json!({"type":"string","format":"uuid"}), json!("550e8400-bad")),
        ("fmt_datetime_ok", json!({"$schema":"https://json-schema.org/draft/2020-12/schema","type":"string","format":"date-time"}), json!("2026-12-31T12:00:00Z")),
        ("fmt_datetime_fail", json!({"$schema":"https://json-schema.org/draft/2020-12/schema","type":"string","format":"date-time"}), json!("2026-13-45")),
        ("fmt_ipv4_ok", json!({"type":"string","format":"ipv4"}), json!("192.0.2.1")),
        ("fmt_ipv4_fail", json!({"type":"string","format":"ipv4"}), json!("999.0.2.1")),
        // Pattern & patternProperties
        ("pattern_ok", json!({"type":"string","pattern":"^[a-z]{3}-[0-9]+$"}), json!("abc-42")),
        ("pattern_fail", json!({"type":"string","pattern":"^[a-z]{3}-[0-9]+$"}), json!("ABC-42")),
        ("pattern_props_ok", json!({"type":"object","patternProperties":{"^S_":{"type":"string"}},"additionalProperties":false}), json!({"S_a":"ok"})),
        ("pattern_props_fail", json!({"type":"object","patternProperties":{"^S_":{"type":"string"}},"additionalProperties":false}), json!({"S_a":1,"X":2})),
        // Annotations & x- extensions allowed
        ("annotations_ok", json!({"type":"object","example":{"a":1},"x-custom-meta":true,"properties":{"a":{"type":"integer","markdownDescription":"doc","x-order":1}}}), json!({"a":1})),
        // Boolean schemas
        ("bool_true", json!(true), json!({"any":123})),
        ("bool_false", json!(false), json!({"any":123})),
        // Schema errors (must reject)
        ("err_unknown_kw", json!({"type":"string","typoMinLength":3}), json!("hi")),
        ("err_unknown_fmt", json!({"type":"string","format":"made-up-format"}), json!("hi")),
        ("err_bad_draft", json!({"$schema":"http://json-schema.org/draft-04/schema#","type":"string"}), json!("hi")),
        ("err_slow_pattern", json!({"type":"string","pattern":"(a+)+$"}), json!("aaaaaaaaaaaaaaaaaaaa!")),
    ];

    let payload: Vec<Value> = cases
        .iter()
        .map(|(_, s, d)| json!({ "schema": s, "data": d }))
        .collect();
    let node_out = run_node_schema_oracle(&payload);

    let mut diffs = Vec::new();
    for ((name, schema, data), n) in cases.iter().zip(node_out.iter()) {
        let r = run_json_transform_step(&json!({
            "operation": "validate",
            "schema": schema,
            "data": data,
        }), None, None, None).await;
        let node_ok = n["ok"] == true;
        let rust_ok = r.is_ok();
        if node_ok != rust_ok {
            diffs.push(format!("{name}: ok mismatch node={n} rust={r:?}"));
            continue;
        }
        if !node_ok {
            continue;
        }
        let r_out = r.unwrap();
        let node_valid = n["valid"].as_bool().unwrap();
        if r_out.valid != node_valid {
            diffs.push(format!("{name}: valid mismatch node={n} rust={r_out:?}"));
            continue;
        }
        if !node_valid && r_out.errors.is_empty() {
            diffs.push(format!("{name}: invalid result had empty errors"));
        }
        for e in &r_out.errors {
            assert!(
                e.path.starts_with('/'),
                "{name}: error path must be JSON pointer starting with '/': {e:?}"
            );
            assert!(!e.message.is_empty(), "{name}: empty error message");
        }
    }

    assert!(diffs.is_empty(), "JSON Schema parity diffs:\n{}", diffs.join("\n"));
}

#[tokio::test]
async fn json_schema_rejects_external_ref_and_formats_error_texts() {
    // External HTTP $ref must fail (no outbound HTTP retrieval compiled in).
    let ext = validate_json_schema(
        &json!({ "$ref": "https://example.invalid/remote.json" }),
        &json!({}),
        None, None, None).await;
    assert!(ext.is_err(), "external $ref must be rejected: {ext:?}");

    // Bad draft text matches Node's contract.
    let bad_draft = validate_json_schema(
        &json!({ "$schema": "http://json-schema.org/draft-04/schema#", "type": "string" }),
        &json!("a"),
        None, None, None).await
    .unwrap_err()
    .into_message();
    assert!(bad_draft.contains("not supported"), "got: {bad_draft}");

    // Unknown format text matches Node's contract.
    let bad_fmt = validate_json_schema(
        &json!({ "type": "string", "format": "banana" }),
        &json!("a"),
        None, None, None).await
    .unwrap_err()
    .into_message();
    assert!(
        bad_fmt.contains("the format \"banana\" is not known"),
        "got: {bad_fmt}"
    );
}

#[tokio::test]
async fn job2b_rest_draft07_defs_ascii_word_boundary_and_original_pattern_error() {
    // 1. Draft-07 (implicit and explicit) accepts `$defs` and resolves `#/$defs/...`.
    for schema in [
        json!({
            "$defs": { "addr": { "type": "object", "required": ["zip"] } },
            "type": "object",
            "properties": { "home": { "$ref": "#/$defs/addr" } }
        }),
        json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "$defs": { "addr": { "type": "object", "required": ["zip"] } },
            "type": "object",
            "properties": { "home": { "$ref": "#/$defs/addr" } }
        }),
    ] {
        let ok = validate_json_schema(&schema, &json!({ "home": { "zip": "12345" } }), None, None, None).await
            .expect("draft-07 $defs must compile");
        assert!(ok.valid, "expected valid: {ok:?}");
        let bad = validate_json_schema(&schema, &json!({ "home": {} }), None, None, None).await
            .expect("draft-07 $defs must compile");
        assert!(!bad.valid, "expected invalid: {bad:?}");
    }

    // 2. Pattern error message keeps original schema pattern `\d{10}`, not rewritten `[0-9]{10}`.
    let pat_err = validate_json_schema(
        &json!({ "type": "string", "pattern": r"^\d{10}$" }),
        &json!("abc"),
        None, None, None).await
    .expect("pattern schema compiles");
    assert!(!pat_err.valid);
    assert_eq!(
        pat_err.errors[0].message,
        r#"must match pattern "^\d{10}$""#
    );

    // 3. `\B` and `\b` treat only ASCII `[0-9A-Za-z_]` as word characters (JS `u` flag).
    let non_word = json!({ "type": "string", "pattern": r"^\B.\B$" });
    for ch in ["é", "٣", "ſ"] {
        let r = validate_json_schema(&non_word, &json!(ch), None, None, None).await.unwrap();
        assert!(r.valid, "expected {ch:?} to match ^\\B.\\B$: {r:?}");
    }
    for ch in ["a", "Z", "5", "_"] {
        let r = validate_json_schema(&non_word, &json!(ch), None, None, None).await.unwrap();
        assert!(!r.valid, "expected {ch:?} NOT to match ^\\B.\\B$: {r:?}");
    }
}
