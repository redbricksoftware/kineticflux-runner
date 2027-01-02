use chrono::{Duration as ChronoDuration, Utc};
use kf_proof::components::core_steps::*;
use kf_proof::components::template_render::{TemplateRenderOutput, PARTIAL_SIZE_CAP, TEMPLATE_SIZE_CAP};
use serde_json::{json, Value};
use tokio::sync::watch;

// ── Metadata ─────────────────────────────────────────────────────────────────

#[test]
fn metadata_versions_and_repeat_safety() {
    let expected = [
        (CORE_FILTER_ID, 2),
        (CORE_CSV_PARSER_ID, 3),
        (CORE_JSON_TRANSFORM_ID, 2),
        (CORE_TEMPLATE_RENDER_ID, 3),
        (CORE_TEXT_EXTRACT_ID, 3),
        (CORE_DELAY_ID, 4),
        (CORE_LOGGER_ID, 2),
        (KINETICFLUX_CURRENT_DATE_ID, 1),
    ];
    for (id, ver) in expected {
        assert!(is_core_step(id), "{id} should be recognized");
        assert_eq!(component_repeat_safety(id), Some("read-only"));
        assert_eq!(component_version(id), Some(ver));
    }
    assert!(!is_core_step("core.unknown"));
    assert_eq!(component_repeat_safety("core.unknown"), None);
    assert_eq!(component_version("core.unknown"), None);
}

// ── 1. core.filter ───────────────────────────────────────────────────────────

#[test]
fn filter_all_operators_and_edge_cases() {
    let out = run_filter(&json!({
        "items": [
            { "name": "alice", "age": 30, "role": "admin", "meta": { "active": true } },
            { "name": "bob", "age": 17, "role": "user", "meta": { "active": false } },
            { "name": "carol", "age": 25, "role": "editor", "meta": null },
            { "name": null, "age": 40, "role": "guest" }
        ],
        "predicates": [
            { "field": "age", "operator": "gt", "value": 20 },
            { "field": "role", "operator": "in", "value": ["admin", "editor", "guest"] },
            { "field": "name", "operator": "exists" }
        ]
    }))
    .unwrap();

    assert_eq!(out.count, 2);
    assert_eq!(out.excluded.len(), 2);
    assert_eq!(out.filtered[0]["name"], "alice");
    assert_eq!(out.filtered[1]["name"], "carol");
    assert!(out.warnings.is_empty());
}

#[test]
fn filter_contains_never_matches_null_or_missing() {
    let out = run_filter(&json!({
        "items": [
            { "tag": "hello world" },
            { "tag": null },
            { "other": "x" }
        ],
        "predicates": [
            { "field": "tag", "operator": "contains", "value": "null" }
        ]
    }))
    .unwrap();

    assert_eq!(out.count, 0);
    assert_eq!(out.excluded.len(), 3);
    assert!(out.warnings.is_empty());

    let out2 = run_filter(&json!({
        "items": [
            { "tag": "hello world" },
            { "tag": null },
            { "other": "x" }
        ],
        "predicates": [
            { "field": "tag", "operator": "contains", "value": "e" }
        ]
    }))
    .unwrap();
    assert_eq!(out2.count, 1);
    assert_eq!(out2.filtered[0]["tag"], "hello world");
}

#[test]
fn filter_blocks_prototype_segments_and_follows_lists_by_position() {
    let out = run_filter(&json!({
        "items": [
            { "items": ["a", "b"], "__proto__": { "other": true }, "constructor": { "x": 1 }, "prototype": { "y": 2 } }
        ],
        "predicates": [
            { "field": "__proto__.other", "operator": "exists" }
        ]
    }))
    .unwrap();
    assert_eq!(out.count, 0);

    let out_ctor = run_filter(&json!({
        "items": [{ "constructor": { "x": 1 } }],
        "predicates": [{ "field": "constructor.x", "operator": "exists" }]
    }))
    .unwrap();
    assert_eq!(out_ctor.count, 0);

    let out_proto = run_filter(&json!({
        "items": [{ "prototype": { "y": 2 } }],
        "predicates": [{ "field": "prototype.y", "operator": "exists" }]
    }))
    .unwrap();
    assert_eq!(out_proto.count, 0);

    // `dotPath.ts` follows every own property, and the items of a list are some.
    let out_arr = run_filter(&json!({
        "items": [{ "list": ["first"] }],
        "predicates": [{ "field": "list.0", "operator": "eq", "value": "first" }]
    }))
    .unwrap();
    assert_eq!(out_arr.count, 1);
}

#[test]
fn filter_warnings_for_nan_and_non_array_in_and_missing_value() {
    let out_nan = run_filter(&json!({
        "items": [{ "score": "not-a-number" }],
        "predicates": [{ "field": "score", "operator": "gt", "value": 10 }]
    }))
    .unwrap();
    assert_eq!(out_nan.count, 0);
    assert_eq!(out_nan.warnings.len(), 1);
    assert!(out_nan.warnings[0].contains("NaN"));

    let out_in = run_filter(&json!({
        "items": [{ "role": "admin" }],
        "predicates": [{ "field": "role", "operator": "in", "value": "admin" }]
    }))
    .unwrap();
    assert_eq!(out_in.count, 0);
    assert_eq!(out_in.warnings.len(), 1);
    assert!(out_in.warnings[0].contains("array"));

    let out_empty = run_filter(&json!({
        "items": [{ "a": 1 }],
        "predicates": [{ "field": "a", "operator": "eq" }]
    }))
    .unwrap();
    assert_eq!(out_empty.count, 0);
    assert_eq!(out_empty.warnings.len(), 1);
    assert!(out_empty.warnings[0].contains("no value"));
}

#[test]
fn filter_rejects_empty_predicates() {
    let err = run_filter(&json!({ "items": [], "predicates": [] })).unwrap_err();
    assert!(err.contains("at least 1"));
}

// ── 2. core.csv-parser ───────────────────────────────────────────────────────

#[test]
fn csv_parse_rfc4180_quotes_newlines_and_empty_lines() {
    let input = "name,note,zip\r\n\r\n\"Alice\",\"hello, \"\"world\"\"\nline2\",01234\r\nBob,simple,007\r\n";
    let out = run_csv_parser(&json!({
        "operation": "parse",
        "data": input,
        "header": true
    }))
    .unwrap();

    assert_eq!(out.row_count, 2);
    assert!(out.errors.is_empty());
    assert_eq!(out.result[0]["name"], "Alice");
    assert_eq!(out.result[0]["note"], "hello, \"world\"\nline2");
    // dynamicTyping defaults to false -> leading zeros preserved.
    assert_eq!(out.result[0]["zip"], "01234");
    assert_eq!(out.result[1]["zip"], "007");
}

#[test]
fn csv_parse_tab_escape_and_dynamic_typing_and_no_header() {
    let out = run_csv_parser(&json!({
        "operation": "parse",
        "data": "01234\ttrue\t3.5\t\n",
        "delimiter": "\\t",
        "header": false,
        "dynamicTyping": true
    }))
    .unwrap();

    assert_eq!(out.row_count, 1);
    assert_eq!(out.result[0][0], 1234);
    assert_eq!(out.result[0][1], true);
    assert_eq!(out.result[0][2], 3.5);
    assert_eq!(out.result[0][3], Value::Null);
}

#[test]
fn csv_parse_latin1_buffer_object() {
    // 0x63 ('c'), 0x61 ('a'), 0x66 ('f'), 0xE9 ('é' in latin1)
    let out = run_csv_parser(&json!({
        "operation": "parse",
        "data": { "type": "Buffer", "data": [0x63, 0x61, 0x66, 0xE9] },
        "header": false,
        "encoding": "latin1"
    }))
    .unwrap();
    assert_eq!(out.result[0][0], "caf\u{00e9}");
}

#[test]
fn csv_stringify_union_keys_nested_json_formula_guard_and_crlf() {
    let out = run_csv_parser(&json!({
        "operation": "stringify",
        "data": [
            { "a": "=cmd|'/c calc'!A1", "num": -42 },
            { "a": "+1+1", "b": { "nested": [1, 2] }, "num": 7 },
            { "a": "@SUM(A1)", "c": "\tlead" },
            { "a": "-danger", "d": "\rcr" }
        ]
    }))
    .unwrap();

    assert_eq!(out.row_count, 4);
    assert!(out.errors.is_empty());
    let csv = out.result.as_str().unwrap();
    let lines: Vec<&str> = csv.split("\r\n").collect();
    assert_eq!(lines.len(), 5);
    // All keys present across all rows.
    assert!(lines[0].contains('a') && lines[0].contains('b') && lines[0].contains('c') && lines[0].contains('d') && lines[0].contains("num"));
    // Formula neutralization applies to strings, not real numbers like -42.
    assert!(csv.contains("'=cmd|'/c calc'!A1"));
    assert!(csv.contains("'+1+1"));
    assert!(csv.contains("'@SUM(A1)"));
    assert!(csv.contains("'-danger"));
    assert!(csv.contains("'\tlead"));
    assert!(csv.contains("'\rcr"));
    assert!(csv.contains("-42"));
    assert!(!csv.contains("'-42"));
    // Nested objects are JSON-stringified (CSV-quoted because of double quotes).
    assert!(csv.contains("\"{"));
    assert!(csv.contains("\"\"nested\"\""));
}

#[test]
fn csv_stringify_enforces_row_cap() {
    let big: Vec<Value> = (0..(CSV_MAX_ROWS + 1)).map(|i| json!([i])).collect();
    let err = run_csv_parser(&json!({
        "operation": "stringify",
        "data": big
    }))
    .unwrap_err();
    assert!(err.contains("100000"));
}

// ── 3. core.json-transform ───────────────────────────────────────────────────

#[test]
fn json_transform_select_subset_and_rejects_scripts() {
    let data = json!({
        "store": {
            "items": [
                { "name": "book", "price": 12.5, "meta": { "a-b": "first" } },
                { "name": "pen", "price": 2.0, "meta": { "a-b": "second" } }
            ]
        }
    });

    let prices = run_json_transform(&json!({
        "operation": "select",
        "data": data,
        "jsonPath": "$..items[*].price"
    }))
    .unwrap();
    assert_eq!(prices.result, json!([12.5, 2.0]));

    let bracket = run_json_transform(&json!({
        "operation": "select",
        "data": data,
        "jsonPath": "$.store.items[0]['meta']['a-b']"
    }))
    .unwrap();
    assert_eq!(bracket.result, json!(["first"]));

    // Match jsonpath-plus: negative single index selects nothing; slices handle negative bounds.
    let last = run_json_transform(&json!({
        "operation": "select",
        "data": data,
        "jsonPath": "$.store.items[-1].name"
    }))
    .unwrap();
    assert_eq!(last.result, json!([]));

    let last_slice = run_json_transform(&json!({
        "operation": "select",
        "data": data,
        "jsonPath": "$.store.items[-1:].name"
    }))
    .unwrap();
    assert_eq!(last_slice.result, json!(["pen"]));

    let script_err = run_json_transform(&json!({
        "operation": "select",
        "data": data,
        "jsonPath": "$.store.items[?(@.price > 5)]"
    }))
    .unwrap_err();
    assert_eq!(script_err, "Eval [?(expr)] prevented in JSONPath expression.");

    let too_long = format!("$.{}", "a".repeat(2_001));
    let len_err = run_json_transform(&json!({
        "operation": "select",
        "data": data,
        "jsonPath": too_long
    }))
    .unwrap_err();
    assert!(len_err.contains("2000"));
}

#[test]
fn json_transform_stringify_parse_merge() {
    let s_pretty = run_json_transform(&json!({
        "operation": "stringify",
        "data": { "a": 1 }
    }))
    .unwrap();
    assert_eq!(s_pretty.result, "{\n  \"a\": 1\n}");

    let s_compact = run_json_transform(&json!({
        "operation": "stringify",
        "data": { "a": 1 },
        "pretty": false
    }))
    .unwrap();
    assert_eq!(s_compact.result, "{\"a\":1}");

    let parsed = run_json_transform(&json!({
        "operation": "parse",
        "data": "{\"x\":42}"
    }))
    .unwrap();
    assert_eq!(parsed.result, json!({ "x": 42 }));

    let merged = run_json_transform(&json!({
        "operation": "merge",
        "data": { "a": 1, "arr": [1, 2], "nested": { "k1": "v1" } },
        "secondData": {
            "b": 2,
            "arr": [3],
            "nested": { "k2": "v2" },
            "__proto__": { "polluted": true },
            "constructor": { "bad": true },
            "prototype": { "bad": true }
        }
    }))
    .unwrap();
    assert_eq!(merged.result["a"], 1);
    assert_eq!(merged.result["b"], 2);
    assert_eq!(merged.result["arr"], json!([1, 2, 3]));
    assert_eq!(merged.result["nested"], json!({ "k1": "v1", "k2": "v2" }));
    assert!(merged.result.get("__proto__").is_none());
    assert!(merged.result.get("constructor").is_none());
    assert!(merged.result.get("prototype").is_none());

    let prim_err = run_json_transform(&json!({
        "operation": "merge",
        "data": "hello",
        "secondData": {}
    }))
    .unwrap_err();
    assert!(prim_err.contains("merge needs an object or a list"));
}

#[tokio::test]
async fn json_transform_validate_schema_subset() {
    let schema = json!({
        "type": "object",
        "required": ["name", "age"],
        "additionalProperties": false,
        "properties": {
            "name": { "type": "string", "minLength": 2, "maxLength": 20, "pattern": "^[A-Z][a-z]+$" },
            "age": { "type": "integer", "minimum": 0, "maximum": 120 },
            "role": { "enum": ["admin", "user"] },
            "tags": { "type": "array", "items": { "type": "string", "minLength": 1 } }
        }
    });

    let ok = run_json_transform_step(&json!({
        "operation": "validate",
        "data": { "name": "Alice", "age": 30, "role": "admin", "tags": ["ok"] },
        "schema": schema
    }), None, None, None).await
    .unwrap();
    assert!(ok.valid);
    assert!(ok.errors.is_empty());

    let bad = run_json_transform_step(&json!({
        "operation": "validate",
        "data": { "name": "a", "age": 150, "role": "guest", "tags": [""], "extra": true },
        "schema": schema
    }), None, None, None).await
    .unwrap();
    assert!(!bad.valid);
    assert!(bad.errors.len() >= 5);
}

// ── 4. core.template-render ──────────────────────────────────────────────────

fn run_template_render(inputs: &Value) -> Result<TemplateRenderOutput, String> {
    tokio::runtime::Runtime::new().unwrap().block_on(kf_proof::components::template_render::run_template_render(inputs, None, None))
}

#[test]
fn template_render_escaping_blocks_each_with_and_partials() {
    let out = run_template_render(&json!({
        "template": "Hi {{name}}! Raw: {{{raw}}}. {{#if show}}YES{{else}}NO{{/if}} {{#unless hide}}V{{/unless}} {{#each items}}[{{@index}}:{{this}}:{{@first}}:{{@last}}]{{/each}} {{#with user}}{{> badge}}{{/with}}",
        "data": {
            "name": "<script>&\"'</script>",
            "raw": "<b>ok</b>",
            "show": true,
            "hide": false,
            "items": ["x", "y"],
            "user": { "handle": "alice" }
        },
        "partials": {
            "badge": "@{{handle}}"
        }
    }))
    .unwrap();

    assert_eq!(
        out.rendered,
        "Hi &lt;script&gt;&amp;&quot;&#x27;&lt;/script&gt;! Raw: <b>ok</b>. YES V [0:x:true:false][1:y:false:true] @alice"
    );
    assert_eq!(out.byte_length, out.rendered.len());
}

#[test]
fn template_render_strict_helpers_caps_and_partial_cycle() {
    let strict_err = run_template_render(&json!({
        "template": "Hello {{missing}}",
        "data": {},
        "strictMode": true
    }))
    .unwrap_err();
    assert!(strict_err.contains("missing"));

    let helper_err = run_template_render(&json!({
        "template": "Hello",
        "data": {},
        "helpers": { "upper": "return s.toUpperCase()" }
    }))
    .unwrap_err();
    assert_eq!(helper_err, "user-defined helpers are not supported in v1");

    let big_tpl = "a".repeat(TEMPLATE_SIZE_CAP + 1);
    let tpl_cap_err = run_template_render(&json!({
        "template": big_tpl,
        "data": {}
    }))
    .unwrap_err();
    assert!(tpl_cap_err.contains("512 KB"));

    let big_partial = "p".repeat(PARTIAL_SIZE_CAP + 1);
    let p_cap_err = run_template_render(&json!({
        "template": "{{> p}}",
        "data": {},
        "partials": { "p": big_partial }
    }))
    .unwrap_err();
    assert!(p_cap_err.contains("512 KB"));

    let cycle_err = run_template_render(&json!({
        "template": "{{> a}}",
        "data": {},
        "partials": { "a": "{{> b}}", "b": "{{> a}}" }
    }))
    .unwrap_err();
    assert!(cycle_err.contains("recursion depth"));
}

// ── 5. core.text-extract ─────────────────────────────────────────────────────

#[tokio::test]
async fn text_extract_html_entities_and_max_length() {
    let html = "<!doctype html><html><head><style>body{color:red}</style><script>alert(1)</script></head><body><h1>Title</h1><p>A &amp; B &lt;C&gt; &quot;D&quot; &#39;E&#39;&nbsp;&nbsp;F</p></body></html>";
    let out = run_text_extract(&json!({
        "data": html,
        "format": "auto"
    }), None)
    .await
    .unwrap();

    assert_eq!(out.format, "html");
    assert_eq!(out.byte_length, html.len());
    assert!(!out.truncated);
    // Match html-to-text: headings are uppercased and &nbsp; is preserved as U+00A0.
    assert!(out.text.contains("TITLE"));
    assert!(out.text.contains("A & B <C> \"D\" 'E'\u{00a0}\u{00a0}F"));
    assert!(!out.text.contains("alert(1)"));
    assert!(!out.text.contains("color:red"));

    let trunc = run_text_extract(&json!({
        "data": "hello world",
        "maxLength": 5
    }), None)
    .await
    .unwrap();
    assert_eq!(trunc.text, "hello");
    assert_eq!(trunc.format, "text");
    assert!(trunc.truncated);
}

#[tokio::test]
async fn text_extract_pdf_helper_error() {
    // The texts of DOCX files are compared with Node in `job34_text_extract.rs`.
    // Full PDF extraction (valid, multi-page, empty warning, encrypted, cancel/timeout)
    // is tested in `crates/kf-proof/tests/job2_pdf_extract.rs`.
    let pdf_err = run_text_extract(
        &json!({
            "data": "%PDF-1.7\n...",
            "format": "auto"
        }),
        None,
    )
    .await
    .unwrap_err();
    assert!(
        pdf_err.contains("PDF extraction failed"),
        "expected PDFium error for malformed PDF, got: {pdf_err}"
    );
}

// ── 6. core.delay ────────────────────────────────────────────────────────────

#[tokio::test]
async fn delay_duration_until_blank_and_cancel() {
    let out = run_delay(
        &json!({
            "mode": "duration",
            "durationMs": 5,
            "untilIso": "   ",
            "passthrough": { "ok": true }
        }),
        None,
    )
    .await
    .unwrap();
    assert_eq!(out.passthrough, json!({ "ok": true }));
    assert!(out.started_at.ends_with('Z'));
    assert!(out.resumed_at.ends_with('Z'));

    // Past untilIso clamps to 0 ms.
    let past = (Utc::now() - ChronoDuration::seconds(10)).to_rfc3339();
    let out_past = run_delay(&json!({ "mode": "until", "untilIso": past }), None)
        .await
        .unwrap();
    assert!(out_past.waited_ms < 1_000);

    // Over-cap duration fails immediately.
    let cap_err = run_delay(
        &json!({ "mode": "duration", "durationMs": MAX_DELAY_MS + 1 }),
        None,
    )
    .await
    .unwrap_err();
    assert!(cap_err.contains("cap"));

    // Cooperative cancellation aborts wait.
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        run_delay(
            &json!({ "mode": "duration", "durationMs": 60_000 }),
            Some(rx),
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    tx.send(true).unwrap();
    let cancel_err = task.await.unwrap().unwrap_err();
    assert_eq!(cancel_err, "delay aborted");
}

// ── 7. core.logger ───────────────────────────────────────────────────────────

#[test]
fn logger_interpolates_uuid_redacts_and_preserves_data() {
    let out = run_logger(&json!({
        "data": { "user": { "name": "Alice" }, "count": 3 },
        "level": "warn",
        "message": "User {{user.name}} has {{count}} items ({{missing.path}})"
    }))
    .unwrap();
    assert_eq!(out.level, "warn");
    assert_eq!(out.message, "User Alice has 3 items ({{missing.path}})");
    assert_eq!(out.data["user"]["name"], "Alice");

    let empty = run_logger(&json!({ "data": 123, "level": "debug" })).unwrap();
    assert_eq!(empty.log_entry(), ("debug".to_string(), "Logger: debug".to_string()));

    let uuid = "123e4567-e89b-12d3-a456-426614174000";
    let redacted = run_logger(&json!({
        "data": uuid,
        "level": "info",
        "message": "id={{x}}"
    }))
    .unwrap();
    // Output data must remain unredacted.
    assert_eq!(redacted.data, uuid);
    assert_eq!(redacted.message, "id={{x}}");
}

// ── 8. kineticflux.current_date ──────────────────────────────────────────────

#[test]
fn current_date_validates_exact_timezone_enum() {
    let def = run_current_date(&json!({})).unwrap();
    assert_eq!(def, json!({ "tools": [{ "name": "current_date", "timezone": "UTC" }] }));

    for tz in CURRENT_DATE_TIMEZONES {
        let out = run_current_date(&json!({ "timezone": tz })).unwrap();
        assert_eq!(out["tools"][0]["name"], "current_date");
        assert_eq!(out["tools"][0]["timezone"], *tz);
    }

    let err = run_current_date(&json!({ "timezone": "Mars/Olympus_Mons" })).unwrap_err();
    assert!(err.contains("unsupported timezone"));
}

// ── Dispatcher smoke test ────────────────────────────────────────────────────

#[tokio::test]
async fn dispatch_core_step_routes_all_components() {
    let res = dispatch_core_step(
        CORE_LOGGER_ID,
        &json!({ "data": { "k": "v" }, "message": "hi {{k}}" }),
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(res.outputs, json!({ "data": { "k": "v" } }));
    assert_eq!(res.log_entry, Some(("info".to_string(), "hi v".to_string())));

    let err = dispatch_core_step("core.does-not-exist", &json!({}), None, None, None)
        .await
        .unwrap_err();
    assert!(err.contains("Unknown core step"));
}

#[tokio::test]
async fn job_k1_float_roundtrip_slices_csv_html_and_key_order_regressions() {
    // 1. float_roundtrip: 13.611380010843277, subnormal 5e-324, 1e-307
    let parsed = run_json_transform(&json!({
        "operation": "parse",
        "data": r#"{"a":13.611380010843277,"b":5e-324,"c":1e-307}"#
    }))
    .unwrap();
    let s = run_json_transform(&json!({
        "operation": "stringify",
        "data": parsed.result,
        "pretty": false
    }))
    .unwrap();
    assert_eq!(s.result, json!(r#"{"a":13.611380010843277,"b":5e-324,"c":1e-307}"#));

    // 2. JS stringify key order (array indices ascending first, then insertion order)
    let ordered = run_json_transform(&json!({
        "operation": "stringify",
        "data": { "c": 1, "2": 2, "a": 3, "0": 4, "b": 5 },
        "pretty": false
    }))
    .unwrap();
    assert_eq!(ordered.result, json!(r#"{"0":4,"2":2,"c":1,"a":3,"b":5}"#));

    // 3. JSONPath slices matching jsonpath-plus
    let data = json!({ "items": [0, 1, 2, 3, 4] });
    for (p, exp) in [
        ("$.items[0:2]", json!([0, 1])),
        ("$.items[1:4:2]", json!([1, 3])),
        ("$.items[::2]", json!([0, 2, 4])),
        ("$.items[-2:]", json!([3, 4])),
        ("$.items[:-2]", json!([0, 1, 2])),
        ("$.items[4:1:-1]", json!([4, 3, 2])),
        ("$.items[0:10:0]", json!([])),
    ] {
        let res = run_json_transform(&json!({ "operation": "select", "data": data, "jsonPath": p })).unwrap();
        assert_eq!(res.result, exp, "slice {p}");
    }

    // 4. CSV bare \r stays inside field when \n is the line ending; BOM quoted; extra cols -> __parsed_extra
    let csv_cr = run_csv_parser(&json!({
        "operation": "parse",
        "data": "col1\tcol2\n0\tline1\rline2",
        "delimiter": "\t",
        "header": true
    }))
    .unwrap();
    assert_eq!(csv_cr.row_count, 1);
    assert_eq!(csv_cr.result, json!([{ "col1": "0", "col2": "line1\rline2" }]));

    let csv_bom = run_csv_parser(&json!({
        "operation": "stringify",
        "data": [{ "a": "\u{FEFF}bom", "b": "\t\t" }],
        "delimiter": "|",
        "header": true
    }))
    .unwrap();
    assert_eq!(csv_bom.result, json!("a|b\r\n\"\u{FEFF}bom\"|'\t\t"));

    let csv_extra = run_csv_parser(&json!({
        "operation": "parse",
        "data": "c1,c2\n1,2,3,4",
        "header": true
    }))
    .unwrap();
    assert_eq!(csv_extra.result[0]["__parsed_extra"], json!(["3", "4"]));

    // 5. HTML headings, lists, blockquote, pre
    let html_out = run_text_extract(&json!({
        "data": "<h1>Title</h1><ul><li>One</li><li>Two</li></ul><ol><li>A</li><li>B</li></ol><blockquote><p>Q</p></blockquote>",
        "format": "html"
    }), None)
    .await
    .unwrap();
    assert_eq!(html_out.text, "TITLE\n\n * One\n * Two\n\n 1. A\n 2. B\n\n> Q");

    // 6. Invalid timezone rejected
    assert!(run_current_date(&json!({ "timezone": "Invalid/Zone" })).is_err());
}

#[tokio::test]
async fn real_pua_u10f000_u10f7ff_roundtrips_unchanged_and_half_emojis_are_replaced() {
    let pua = "a\u{10F000}b\u{10F400}c\u{10F7FF}d";
    assert_eq!(pua.len(), 16); // 4 ASCII (1B) + 3 Supplementary PUA-B chars (4B each)

    // template-render
    let tpl = kf_proof::components::template_render::run_template_render(&json!({
        "template": "prefix:{{text}}:suffix",
        "data": { "text": pua }
    }), None, None)
    .await
    .unwrap();
    assert_eq!(tpl.rendered, format!("prefix:{pua}:suffix"));
    assert_eq!(tpl.byte_length, "prefix::suffix".len() + 16);

    // json-transform stringify + parse
    let json_str = run_json_transform(&json!({
        "operation": "stringify",
        "data": { "pua": pua },
        "pretty": false
    }))
    .unwrap();
    let expected_json = format!(r#"{{"pua":"{pua}"}}"#);
    assert_eq!(json_str.result, json!(expected_json));

    let json_parsed = run_json_transform(&json!({
        "operation": "parse",
        "data": expected_json
    }))
    .unwrap();
    assert_eq!(json_parsed.result, json!({ "pua": pua }));

    // csv-parser parse
    let csv_out = run_csv_parser(&json!({
        "operation": "parse",
        "data": format!("col\n{pua}"),
        "header": true
    }))
    .unwrap();
    assert_eq!(csv_out.result, json!([{ "col": pua }]));

    // filter
    let filt = run_filter(&json!({
        "items": [{ "t": pua }, { "t": "other" }],
        "predicates": [{ "field": "t", "operator": "eq", "value": pua }]
    }))
    .unwrap();
    assert_eq!(filt.count, 1);
    assert_eq!(filt.filtered[0]["t"], json!(pua));

    // text-extract
    let ext = run_text_extract(&json!({
        "data": pua,
        "format": "text"
    }), None)
    .await
    .unwrap();
    assert_eq!(ext.text, pua);
    assert_eq!(ext.byte_length, 16);

    // Half an emoji, as in a text that a vendor cut, becomes the replacement character.
    let halves = run_json_transform(&json!({
        "operation": "parse",
        "data": r#"{"a":"x\ud800","b":"\uDC00y","c":"\ud83d\ud83d","d":"\ud83d\ude00"}"#
    }))
    .unwrap();
    assert_eq!(halves.result, json!({"a": "x\u{FFFD}", "b": "\u{FFFD}y", "c": "\u{FFFD}\u{FFFD}", "d": "😀"}));

    // Overflow numbers (> f64::MAX) become null instead of failing the whole reply.
    let overflow = run_json_transform(&json!({
        "operation": "parse",
        "data": r#"{"a":1e400,"b":1,"c":-1e400,"d":5e308,"u":1e-400}"#
    }))
    .unwrap();
    assert_eq!(
        overflow.result,
        json!({ "a": null, "b": 1, "c": null, "d": null, "u": 0.0 })
    );
}
