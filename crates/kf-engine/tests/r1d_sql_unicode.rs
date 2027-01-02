use std::collections::{HashMap, HashSet};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use kf_engine::components::core_steps::{run_csv_parser, select_json_path};
use kf_engine::components::data_mapper::parse_data_path;
use kf_engine::components::declarative_v1::{scan_graphql_operations, validate_data_path};
use kf_engine::components::r2a_steps::run_xml_parse;
use kf_engine::redact::SecretTexts;
use kf_engine::repeat_safety::{
    changes_one_row, may_apply_in_part, may_write_with_get, repeat_safety_of_sql,
    step_reads_only_http, RepeatSafety,
};
use kf_engine::template::{parse_template, resolve_template, InputKind, ResolverContext};
use serde_json::{json, Map, Value};

#[test]
fn r1d_3_sql_nbsp_does_not_hang() {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let a = repeat_safety_of_sql("select a from\u{00a0}t");
        let b = repeat_safety_of_sql("select foo\u{00a0}(1)");
        let c = may_apply_in_part("insert into\u{00a0}t values (1)");
        let _ = tx.send((a, b, c));
    });
    let (a, b, c) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("repeat_safety_of_sql hung on non-breaking space (U+00A0)!");
    assert_eq!(a, RepeatSafety::ReadOnly);
    assert_eq!(b, RepeatSafety::Unsafe);
    assert!(!c);
}

#[test]
fn r1d_3_scanners_terminate_on_random_unicode() {
    let tokens = [
        "select",
        "from",
        "insert into t",
        "values (1)",
        "count(",
        "foo(",
        "safe.sum(",
        "\u{00a0}",
        "\u{2003}",
        "\u{feff}",
        "\u{200b}",
        "\u{00e9}",
        "😀",
        "e\u{0301}",
        "İ",
        "ſ",
        "\u{212a}",
        "'a'",
        "\"qé\"",
        "`b`",
        "\\",
        "\\é",
        "[c'é]",
        "-- hi\n",
        "/* c */",
        "#",
        "$$",
        "$a$",
        "{{",
        "}}",
        "{{n.x}}",
        "<aé b=\"1\" bare>",
        "</a>",
        ",",
        ";",
        "$.a['é'].b[0]",
        "query q { a }",
        "\"secret-val\"",
        "\"k\": \"\\é\"",
    ];

    let mut state: u64 = 0x2026_1231_cafe_babe;
    let mut next_usize = |bound: usize| -> usize {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((state >> 33) as usize) % bound
    };

    let mut samples = Vec::with_capacity(500);
    for _ in 0..500 {
        let len = 1 + next_usize(12);
        let mut s = String::new();
        for _ in 0..len {
            s.push_str(tokens[next_usize(tokens.len())]);
        }
        samples.push(s);
    }

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let start = Instant::now();
        let mut secrets = SecretTexts::default();
        secrets.add("secret-val");
        let empty_headers = HashMap::new();
        let empty_up: HashMap<String, HashMap<String, Value>> = HashMap::new();
        let refs_none: HashSet<String> = HashSet::new();
        let _ = refs_none;

        for (idx, s) in samples.iter().enumerate() {
            let _ = repeat_safety_of_sql(s);
            let _ = may_apply_in_part(s);
            let _ = changes_one_row(s);
            let _ = may_write_with_get(s, &empty_headers);

            let mut m = Map::new();
            m.insert("method".into(), Value::String("GET".into()));
            m.insert("url".into(), Value::String(s.clone()));
            let _ = step_reads_only_http(&m);

            let _ = validate_data_path(s);
            let _ = parse_data_path(s);
            let _ = scan_graphql_operations(s);
            let _ = secrets.redact_raw_json_str(s);
            let _ = parse_template(s);
            let ctx = ResolverContext {
                vertex_id: "v",
                input_name: "x",
                input_type: InputKind::String,
                empty_rule: None,
                must_not_be_blank: false,
                is_address_of_change: false,
                forbidden_parts: None,
                upstream_outputs: &empty_up,
                loop_frame: None,
                now: "2026-12-31T00:00:00.000Z",
            };
            let _ = resolve_template(s, &ctx);
            let _ = select_json_path(s, &json!({"a": 1, "é": 2}));
            let _ = run_csv_parser(&json!({ "csv": s, "hasHeader": true }));
            let _ = run_xml_parse(&json!({ "xml": s }));

            if idx % 50 == 49 && start.elapsed() > Duration::from_secs(5) {
                let _ = tx.send(Err(format!("exceeded 5s budget at sample {idx}")));
                return;
            }
        }
        let _ = tx.send(Ok(start.elapsed()));
    });

    match rx.recv_timeout(Duration::from_secs(6)) {
        Ok(Ok(elapsed)) => {
            assert!(
                elapsed <= Duration::from_secs(5),
                "unicode scanner sweep took too long: {elapsed:?}"
            );
        }
        Ok(Err(msg)) => panic!("{msg}"),
        Err(_) => panic!("unicode scanner sweep hung beyond 6s!"),
    }
}
