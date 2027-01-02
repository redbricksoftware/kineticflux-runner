use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use kf_engine::generic_http_auth::{
    assert_safe_api_key_header_name, build_generic_http_headers, overlay_extra_headers,
};
use kf_engine::repeat_safety::{
    explain_outcome, is_refusal_status, repeat_safety_of_http_method, repeat_safety_of_sql,
    EffectScope, ErrorEvidence, RepeatSafety, RepeatWhen, RequestKind, MAY_HAVE_CHANGED_NOTICE,
    NOT_REPEATED_NOTICE,
};
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Map};

#[test]
fn refusal_status_set_matches_ts_rfc_list() {
    for s in [
        307, 308, 400, 401, 403, 404, 405, 406, 407, 409, 410, 411, 412, 413, 414, 415, 416,
        417, 421, 422, 423, 425, 426, 428, 429, 431, 451,
    ] {
        assert!(is_refusal_status(s), "expected {s} to be refusal");
    }
    for s in [200, 201, 301, 302, 402, 408, 424, 499, 500, 502, 503, 504] {
        assert!(!is_refusal_status(s), "expected {s} NOT to be refusal");
    }
}

#[test]
fn unsafe_write_with_unknown_outcome_is_not_repeated() {
    let cases = [
        ErrorEvidence {
            is_transient_transport: true,
            is_lost_answer: true,
            ..Default::default()
        },
        ErrorEvidence {
            http_status: Some(503),
            is_transient_transport: true,
            ..Default::default()
        },
        ErrorEvidence {
            is_repeat_unsafe_mark: true,
            ..Default::default()
        },
    ];
    for ev in cases {
        let root = EffectScope::root();
        let (child, guard) = root.begin_step("s", RepeatSafety::Unsafe);
        let applies = child.record_http_start(RequestKind::Write, false);
        if let Some(code) = ev.http_status {
            child.record_http_status(RequestKind::Write, code, applies);
        } else {
            child.record_http_error(RequestKind::Write, &ev, applies);
        }
        assert!(!child.may_repeat_after(&ev, RepeatWhen::Now));
        guard.finish_err(&ev);
        assert!(root.unsafe_steps().contains("s"));
    }
}

#[test]
fn rate_limit_after_accepted_write_stays_unsafe() {
    let root = EffectScope::root();
    let (child, guard) = root.begin_step("s", RepeatSafety::Unsafe);
    let a1 = child.record_http_start(RequestKind::Write, false);
    child.record_http_status(RequestKind::Write, 201, a1);
    let a2 = child.record_http_start(RequestKind::Write, false);
    child.record_http_status(RequestKind::Write, 429, a2);
    let ev = ErrorEvidence {
        is_rate_limited_or_auth_failed: true,
        http_status: Some(429),
        ..Default::default()
    };
    assert!(!child.may_repeat_after(&ev, RepeatWhen::Later));
    guard.finish_err(&ev);
    assert!(root.unsafe_steps().contains("s"));
}

#[test]
fn refused_or_unsent_write_stays_repeatable() {
    // 1. Pre-connect failure (not sent).
    let root = EffectScope::root();
    let (child, guard) = root.begin_step("s", RepeatSafety::Unsafe);
    let a = child.record_http_start(RequestKind::Write, false);
    let ev = ErrorEvidence {
        is_not_sent_connect: true,
        is_transient_transport: true,
        ..Default::default()
    };
    child.record_http_error(RequestKind::Write, &ev, a);
    assert!(child.may_repeat_after(&ev, RepeatWhen::Later));
    guard.finish_err(&ev);
    assert!(root.unsafe_steps().is_empty());

    // 2. HTTP 422 refusal.
    let root = EffectScope::root();
    let (child, guard) = root.begin_step("s", RepeatSafety::Unsafe);
    let a = child.record_http_start(RequestKind::Write, false);
    child.record_http_status(RequestKind::Write, 422, a);
    let ev = ErrorEvidence {
        http_status: Some(422),
        ..Default::default()
    };
    assert!(child.may_repeat_after(&ev, RepeatWhen::Later));
    guard.finish_err(&ev);
    assert!(root.unsafe_steps().is_empty());

    // 3. SDK write followed by plain error -> NOT repeatable.
    let root = EffectScope::root();
    let (child, guard) = root.begin_step("s", RepeatSafety::Unsafe);
    child.note_sdk_request(RequestKind::Write);
    assert!(!child.may_repeat_after(&ErrorEvidence::default(), RepeatWhen::Later));
    guard.finish_err(&ErrorEvidence::default());
    assert!(root.unsafe_steps().contains("s"));

    // 4. Write 409 marks conflicted -> may_have_changed is true even though refusal lets retry.
    let root = EffectScope::root();
    let (child, _g) = root.begin_step("s", RepeatSafety::Unsafe);
    let a = child.record_http_start(RequestKind::Write, false);
    child.record_http_status(RequestKind::Write, 409, a);
    assert!(child.may_have_changed(&ErrorEvidence {
        http_status: Some(409),
        ..Default::default()
    }));
}

#[test]
fn read_only_and_idempotent_stay_repeatable_and_track_inner_writes() {
    // Nested unsafe write inside a read-only loop/agent marks the outer step unsafe.
    let root = EffectScope::root();
    let (loop_scope, loop_guard) = root.begin_step("l1", RepeatSafety::ReadOnly);
    let (_post, post_guard) = loop_scope.begin_step("post", RepeatSafety::Unsafe);
    post_guard.finish_ok();
    let (_get, get_guard) = loop_scope.begin_step("get", RepeatSafety::ReadOnly);
    get_guard.finish_err(&ErrorEvidence {
        http_status: Some(503),
        is_transient_transport: true,
        ..Default::default()
    });
    assert!(loop_scope.unsafe_steps().contains("post"));
    assert!(!loop_scope.may_repeat_after(&ErrorEvidence::default(), RepeatWhen::Later));
    loop_guard.finish_err(&ErrorEvidence {
        http_status: Some(503),
        is_transient_transport: true,
        ..Default::default()
    });
    assert!(root.unsafe_steps().contains("l1"));

    // Outer step whose inner step only READ stays clean.
    let root = EffectScope::root();
    let (outer, outer_guard) = root.begin_step("agent", RepeatSafety::ReadOnly);
    let (_tool, tool_guard) = outer.begin_step("tool", RepeatSafety::ReadOnly);
    tool_guard.finish_ok();
    outer_guard.finish_err(&ErrorEvidence {
        is_transient_transport: true,
        ..Default::default()
    });
    assert!(root.unsafe_steps().is_empty());

    // Idempotent PUT stays repeatable unless nested unsafe write ran.
    let root = EffectScope::root();
    let (put, put_guard) = root.begin_step("put", RepeatSafety::Idempotent);
    assert!(put.may_repeat_after(&ErrorEvidence::default(), RepeatWhen::Later));
    put_guard.finish_ok();
    assert!(root.unsafe_steps().is_empty());
    assert!(root.changing_steps().contains("put"));
}

#[test]
fn open_and_left_behind_writes_are_listed() {
    let root = EffectScope::root();
    let (_open_write, open_guard) = root.begin_step("hang", RepeatSafety::Unsafe);
    let (_open_read, read_guard) = root.begin_step("read", RepeatSafety::ReadOnly);
    let (lb_step, lb_guard) = root.begin_step("lb", RepeatSafety::Unsafe);
    lb_step.set_running(true);
    let expected: HashSet<String> = ["hang", "lb"].into_iter().map(str::to_string).collect();
    lb_guard.finish_ok();
    let got = root.unsafe_steps();
    assert_eq!(got, expected);

    // Once finished, open read drops out while lb (still running!) remains unsafe.
    read_guard.finish_ok();
    open_guard.finish_ok();
    assert!(root.unsafe_steps().contains("lb"));
    lb_step.set_running(false);
    // lb already succeeded as unsafe, so it remains in `written`.
    assert!(root.unsafe_steps().contains("lb"));
}

#[test]
fn explain_outcome_matches_ts_dedup() {
    let s = explain_outcome("lost connection", NOT_REPEATED_NOTICE);
    assert_eq!(s, format!("lost connection. {NOT_REPEATED_NOTICE}"));
    let already = explain_outcome("Statement may have been applied", NOT_REPEATED_NOTICE);
    assert_eq!(
        already,
        "Statement may have been applied. Not repeated automatically."
    );
    let already_user = explain_outcome("Query may have been carried out.", MAY_HAVE_CHANGED_NOTICE);
    assert_eq!(already_user, "Query may have been carried out.");
}

#[test]
fn http_and_sql_safety_helpers() {
    assert_eq!(repeat_safety_of_http_method("GET"), RepeatSafety::ReadOnly);
    assert_eq!(repeat_safety_of_http_method("PUT"), RepeatSafety::Idempotent);
    assert_eq!(repeat_safety_of_http_method("POST"), RepeatSafety::Unsafe);
    assert_eq!(repeat_safety_of_sql("SELECT * FROM users"), RepeatSafety::ReadOnly);
    assert_eq!(
        repeat_safety_of_sql("INSERT INTO users VALUES (1)"),
        RepeatSafety::Unsafe
    );
}

#[test]
fn generic_http_auth_fails_closed_on_missing_or_unknown() {
    let mk = |vendor: Option<&str>, auth_type: &str, creds: serde_json::Value| {
        ResolvedConnectorCreds {
            vendor: vendor.map(str::to_string),
            auth_type: auth_type.to_string(),
            creds,
        }
    };

    // NONE ok
    let (h, _) = build_generic_http_headers(&mk(Some("generic_http"), "NONE", json!({})), true).unwrap();
    assert!(h.is_empty());

    // Wrong vendor rejected
    assert!(build_generic_http_headers(&mk(Some("slack"), "NONE", json!({})), true).is_err());

    // BEARER ok vs missing token
    let (h, _) = build_generic_http_headers(&mk(None, "BEARER", json!({"token":"abc"})), true).unwrap();
    assert_eq!(h.get("authorization").map(String::as_str), Some("Bearer abc"));
    assert!(build_generic_http_headers(&mk(None, "BEARER", json!({})), true).is_err());
    assert!(build_generic_http_headers(&mk(None, "BEARER", json!({"token":""})), true).is_err());

    // BASIC ok vs missing user/pass
    assert!(build_generic_http_headers(&mk(None, "BASIC", json!({"username":"u","password":"p"})), true).is_ok());
    assert!(build_generic_http_headers(&mk(None, "BASIC", json!({"username":"u"})), true).is_err());
    assert!(build_generic_http_headers(&mk(None, "BASIC", json!({"password":"p"})), true).is_err());

    // API_KEY ok vs reserved header
    let (h, ch) = build_generic_http_headers(&mk(None, "API_KEY", json!({"headerName":"X-Api-Key","value":"k"})), true).unwrap();
    assert_eq!(h.get("x-api-key").map(String::as_str), Some("k"));
    assert_eq!(ch.get("x-api-key").map(String::as_str), Some("k"));
    assert!(assert_safe_api_key_header_name("Authorization").is_err());
    assert!(assert_safe_api_key_header_name("Host").is_err());
    assert!(assert_safe_api_key_header_name("X-Bad\r\nHeader").is_err());

    // OAUTH2_CLIENT_CREDENTIALS allowed for http-request, refused for poke trio
    let (h, _) = build_generic_http_headers(&mk(None, "OAUTH2_CLIENT_CREDENTIALS", json!({"accessToken":"oat"})), true).unwrap();
    assert_eq!(h.get("authorization").map(String::as_str), Some("Bearer oat"));
    assert!(build_generic_http_headers(&mk(None, "OAUTH2_CLIENT_CREDENTIALS", json!({})), true).is_err());
    assert!(build_generic_http_headers(&mk(None, "OAUTH2_CLIENT_CREDENTIALS", json!({"accessToken":"oat"})), false).is_err());

    // Unknown authType fails closed
    assert!(build_generic_http_headers(&mk(None, "SOMETHING_NEW", json!({})), true).is_err());

    // Case-insensitive overlay removes original casing
    let mut auth = HashMap::new();
    auth.insert("authorization".into(), "Bearer old".into());
    let mut extra = Map::new();
    extra.insert("Authorization".into(), json!("Bearer override"));
    let merged = overlay_extra_headers(&auth, Some(&extra));
    assert_eq!(merged.len(), 1);
    assert_eq!(merged.get("authorization").map(String::as_str), Some("Bearer override"));

    // Arc import check keeps EffectScope Send+Sync
    let _arc: Arc<EffectScope> = EffectScope::root();
}
