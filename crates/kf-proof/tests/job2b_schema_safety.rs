//! Full port of Node's `runner/tests/components/shared/jsonSchemaSafety.test.ts`
//! against `kf_engine::schema_safety`.

use std::time::Instant;

use kf_engine::schema_safety::{assert_safe_json_schema, is_dangerous_regex_pattern, RegexWorkBudget};
use serde_json::{json, Map, Value};

fn dangerous(pattern: &str) -> bool {
    let mut budget = RegexWorkBudget::default();
    is_dangerous_regex_pattern(pattern, &mut budget)
}

#[test]
fn job2b_catastrophic_and_safe_corpora() {
    let nested_30 = format!("{}a+{}+", "(".repeat(30), ")".repeat(30));
    let cox_100 = format!("{}{}", "a?".repeat(100), "a".repeat(100));

    let catastrophic: Vec<(&str, &str)> = vec![
        ("^[ab]+b+[^a]+~", "three classes that overlap"),
        ("^[ab]{1,}[ab](b+[^a]{1,}(ab-*.-))$", "the same, with a group"),
        (r"^(.*\w{0,3}[ab]*.+|\w{1,}.{0,3})\w$", "inside an alternative"),
        (r"[^\s@]+@?[^\s@]+$", "two loops, and a match can begin anywhere"),
        (r"^(?:\d\.|\d[.,]){40}$", "two ways to read each round"),
        (r"^(?:ab|a[bc]){30}$", "two ways to read each round"),
        (r"^(?:a-|[ab]-){50}$", "two ways to read each round"),
        (r"^(?=(?:ab|a[bc]){30})", "the same in a lookahead"),
        ("^a*(?=a*(?=a*(?=a*b)))", "lookaheads in lookaheads"),
        ("^a*(?=a*(?=a*b))", "a loop, and two in lookaheads"),
        (r"^(?:(?:\s?)+\w)+$", "optional space in a loop in a loop"),
        (r"^(?:(?:-?)+b)+$", "optional dash in a loop in a loop"),
        (r"^(?:(?:|-)+b){30}$", "an empty alternative in a loop"),
        ("((a+))+", "reviewer: nested capture, plus-plus"),
        ("((a+))*", "reviewer: nested capture, plus-star"),
        ("((a+)){2,}", "reviewer: nested capture, plus-{2,}"),
        ("((?:a+))+", "reviewer: nested non-capturing, plus-plus"),
        ("((a+|b+))+", "reviewer: nested alternation of quantifiers"),
        ("(((a+)))+", "reviewer: triple-nested capture"),
        ("(a+)+", "single-level nested quantifier"),
        ("(a*)*", "star-star"),
        ("(a|a)*", "alternation of equal branches, quantified"),
        ("(a|aa)+", "alternation of overlapping branches, quantified"),
        ("([a-zA-Z]+)*", "char-class plus inside star group"),
        (r"(\d+)*$", "escape-class plus inside star group, anchored"),
        ("(.*a){10}", "wildcard-star group, bounded repeat"),
        ("(x+x+)+y", "two inner pluses inside a plus group"),
        (r"(\w+)+", "word-class plus inside plus group"),
        ("(.+)+", "wildcard plus inside plus group"),
        ("(a?){20}a{20}", "nullable inner group, bounded outer repeat"),
        ("((ab)+)+", "nested benign-then-quantified group"),
        (r"\s*\s*\s*$", "three adjacent whitespace stars"),
        (".*.*.*=", "three adjacent wildcard stars"),
        ("a*a*$", "plain-literal adjacent unbounded stars"),
        ("a+a+$", "plain-literal adjacent unbounded pluses"),
        ("7*7*x", "plain-digit-literal adjacent unbounded"),
        ("(a)*(a)*$", "grouped single-literal adjacent unbounded"),
        ("(.)*(.)*X$", "grouped wildcard adjacent unbounded"),
        ("(ab)*(ab)*$", "grouped multi-literal adjacent unbounded"),
        ("(a*)(a*)b", "grouped internal-star adjacent -> QQ"),
        ("(.*)(.*)=", "grouped internal-wildcard-star adjacent -> QQ"),
        ("a*(?:)a*b", "empty-group see-through separator"),
        ("a*(abc)?a*b", "optional-group nullable separator"),
        ("a*b*a*x", "star separator between the same literal"),
        ("a*b*c*a*x", "two-element star separator"),
        ("a*(b*)a*x", "grouped star separator"),
        (r"a*\ba*b", "zero-width \\b is not a separator"),
        (".*a*x", "wildcard star beside literal star"),
        ("a*.*x", "literal star beside wildcard star"),
        ("[ab]*a*x", "class star beside a literal it contains"),
        (r"\w*a*x", "escape-class star beside literal star"),
        (r"\d*7*x", "digit-class star beside digit literal"),
        (".+a+x", "wildcard plus beside literal plus"),
        ("a{0,99}a{0,99}x", "bounded zero-permitting same-literal"),
        ("[^](a+)+", "empty negated class then nested quantifier"),
        ("a[^]b(x+x+)+y", "mid-pattern [^] swallowing the rest"),
        ("[](a+)+", "empty class then nested quantifier"),
        ("[^]*[^]*x", "two match-anything stars"),
        ("a*aa*b", "required same-literal pivot"),
        ("^a*aa*$", "required same-literal pivot, anchored"),
        (r"\d*\d\d*[A-Z]", "required same-escape pivot"),
        (".*a.*x", "wildcard repeats bridged by any required atom"),
        ("a*a{2}a*b", "required same-literal pivot under a bounded repeat"),
        ("a*(a)a*x", "required same-literal pivot wrapped in a group"),
        ("[a-z]*[a-z][a-z]*9", "required same-class pivot"),
        ("a*aaa*b", "three-copy same-literal pivot"),
        ("a*aaaa*b", "four-copy same-literal pivot"),
        (r"\d*\d\d\d*x", "three-copy same-escape pivot"),
        ("[a-z]*[a-z][a-z][a-z]*9", "three-copy same-class pivot"),
        (r"\d*\w\d*", "every digit is a word char"),
        ("a*[a]a*", "literal repeated, class pivot containing it"),
        (r"\d*.\d*", "UNESCAPED dot pivot matches digits"),
        (r"a*\wa*", "literal repeated, \\w pivot containing it"),
        (r"[a-z]*\w[a-z]*", "class repeated, \\w pivot containing it"),
        (r"\d*[0-9]\d*", "class pivot equal to the repeated escape"),
        ("a*(aa)a*b", "two-atom group hiding a same-literal pivot"),
        ("a*(aaa)a*b", "three-atom group hiding a pivot"),
        (r"\d*(\d\d)\d*x", "group hiding a same-escape pivot"),
        (r"\w*(\w\w)\w*x", "group hiding an overlapping-kind pivot"),
        ("a*((aa))a*b", "NESTED group hiding a pivot"),
        ("a*(?:aa)a*b", "non-capturing group hiding a pivot"),
        (r"a*\x61a*b", "\\x61 is `a`"),
        (r"\d*\x31\d*x", "\\x31 is `1`"),
        (r"a*\u0061a*b", "\\u0061 is `a`"),
        (r"a*\u{61}a*b", "\\u{61} is `a`"),
        (r"[\x61-\x7a]*[a-z][\x61-\x7a]*9", "decoded class range a-z overlaps [a-z]"),
        (r"a*(a)\1a*b", "numeric backreference"),
        (r"a*(?<n>a)\k<n>a*b", "NAMED backreference"),
        (r"a*(a)\1\1a*b", "repeated backreference"),
        (r"a*\p{Ll}a*b", "\\p{Ll} could be `a`"),
        (r"a*\p{L}a*b", "\\p{L} could be `a`"),
        (r"\d*\p{Nd}\d*x", "\\p{Nd} could be a digit"),
        (r"\d*\p{Nd}\p{Nd}\d*x", "two property-escape pivots"),
        (r"a*\P{L}a*b", "NEGATED property escape"),
        (r"a*\141a*b", "legacy octal"),
        (r"a*\qa*b", "unrecognised escape"),
        (r"\S*é\S*!", "complement of \\s overlaps non-ASCII pivot"),
        (r"[^\s]*é[^\s]*!", "same shape written as negated class"),
        ("[^é]*à[^é]*!", "negated non-ASCII class, non-ASCII pivot"),
        (r"\S*\u{1F600}\S*!", "astral-plane emoji pivot"),
        (r"[^\s]*ñ[^\s]*x", "negated class with Latin-1 pivot"),
        (r"\S*x\S*!", "ASCII pivot under complement"),
        ("[^a]*é[^a]*!", "ASCII-exclusion complement, non-ASCII pivot"),
        (r"[^\p{L}]*5[^\p{L}]*!", "complement of over-approximated class"),
        (r"[^\p{N}]*a[^\p{N}]*!", "same, negated numeric property"),
        (r"[^\p{L}\d]*5[^\p{L}\d]*!", "one inexact member taints class"),
        ("(ab)*ab(ab)*c", "group repeats around matching required run"),
        ("(abc)*abc(abc)*x", "three-character group repeats"),
        ("a?a?a?aaa", "canonical a?^n a^n Cox exponential"),
        ("a?a?x", "a?^n x"),
        ("a?a?aa", "two optionals + two required copies"),
        ("^a?a?a?aaa$", "Cox anchored"),
        ("a?a?a?aaaZ", "Cox weaponised"),
        (&cox_100, "a?x100 ax100"),
        ("a?a?a+", "optional run + unbounded required tail"),
        (r"\d?\d?9", "overlapping digit-class optionals"),
        (r"\w?\w?9", "overlapping word-class optionals"),
        ("a?b?a?b?x", "recurring overlapping optionals"),
        ("a?a?b?x", "adjacent overlapping pair + distinct optional"),
        (&nested_30, "30-deep nested quantified group"),
        ("^([a-z0-9-]+-)*x$", "separator in body too"),
        ("^(-?[a-z0-9]+)*$", "separator optional"),
        ("^(-[a-z]*[a-z]+)*$", "body divided in many ways"),
        ("^(-a*[ab]b*)*$", "body divided two ways"),
        (r"^(,\d+)*(,\d+)*(,\d+)*$", "same group three times"),
        (r"^(,\d+)*(,\d+)*$", "same group twice"),
        (r"^(,\d+)*(\.x)?(,\d+)*$", "with something optional between"),
        (r"^[,\d]*(,\d+)*$", "class matching what group can"),
        (r"^(,\d+)*,\d+(,\d+)*,\d+(,\d+)*$", "three groups with own form between"),
        ("^((-[a-z]+)*)+$", "repeat of repeats"),
        (r"^((-\d{2})*)+$", "repeat of repeats of fixed length"),
        (r"^\d+(-\d+)*\d+$", "without repeat of group, two digit runs meet"),
        ("^(a+)?a+$", "optional group competes with following"),
        ("^((a)*?)*x$", "lazy quantifier is no separator"),
        ("^((a|aa))+$", "alternatives in repeated group"),
        ("^((-a+)?-a+)+$", "optional group in repeated group"),
        ("^(?:[a-]*(?:[a-]+)?.*)x$", "repeats meet inside group"),
        ("^(?=(a+)+$).*$", "exponential inside lookahead"),
        (r"^(?=.*\d)(a+)+$", "exponential after lookahead"),
        // Documented conservative false-rejects
        (r"\S*\s\S*", "documented conservative false-reject"),
        ("^[A-Z]+a*$", "documented conservative false-reject"),
        ("^[A-Za-z0-9+/]+={0,2}$", "documented conservative false-reject"),
        ("(ab)*c(ab)*z", "documented conservative false-reject"),
        (r"\d?\d?\d", "documented conservative false-reject"),
    ];

    let safe: Vec<(&str, &str)> = vec![
        (r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$", "email"),
        (r"^\d{4}-\d{2}-\d{2}$", "iso-date"),
        ("^https?://", "url prefix"),
        ("^[A-Za-z0-9 _-]{1,64}$", "bounded label"),
        ("^[a-z0-9_-]{1,40}$", "bounded identifier"),
        ("[A-Z]+", "single quantified class"),
        (r"^\w+$", "single quantified word class"),
        ("(foo|bar)", "plain alternation"),
        ("(ab|cd)", "two-branch alternation"),
        ("(abc)+", "quantified group with required-literal body"),
        ("colou?r", "optional single char"),
        ("gr[ae]y", "char-class member"),
        (r"(\d{4})-(\d{2})", "bounded groups separated by literal"),
        (r"\((\d+)\)", "escaped literal parens around capture"),
        ("(https?|ftp)://", "protocol alternation"),
        ("^(GET|POST|PUT)$", "http-method alternation"),
        ("a*b*$", "different adjacent literals"),
        (r"\d+-\d+", "escape-atoms separated by literal"),
        ("a*b?c*$", "optional separator between non-overlapping"),
        ("a*b*c*$", "three different literals in a row"),
        (r"\(a*\)\(a*\)b", "escaped parens"),
        ("[(]a*[)]a*b", "class-wrapped parens"),
        (r"\bword\b", "zero-width boundaries"),
        ("^[^]{1,10}$", "bounded match-anything class"),
        ("[a-z]+-[a-z]+", "class repeats separated by literal"),
        ("a*ba*", "different-atom required pivot"),
        ("a*b+a*", "different-atom required pivot quantified"),
        ("a*(b)a*", "different-atom required pivot in group"),
        (r"\d*-\d*", "escape repeats around different atom"),
        ("^[A-Za-z0-9+/]+=?=?$", "base64 with optional tail"),
        (r"\d*\.\d*", "escaped dot pivot"),
        ("[a-z]+ [a-z]+", "literal space pivot"),
        (r"\d*[^0-9]\d*", "negated class excludes digits"),
        ("[a-z]*[0-9][a-z]*", "digit pivot never lowercase"),
        ("a*(xy)a*b", "multi-atom group pivot"),
        (r"\w+@\w+", "word repeats around at-sign"),
        ("a*(bc)a*b", "group disjoint from repeat"),
        (r"a*\x41a*b", "\\x41 is A"),
        (r"a*\u0041a*b", "\\u0041 is A"),
        (r"[\x41-\x5a]+_[\x41-\x5a]+", "decoded range A-Z around underscore"),
        ("(abc)+", "quantified multi-atom group"),
        ("((ab))+", "redundant wrapper around quantified group"),
        ("(((ab)))+", "triple-wrapped quantified group"),
        ("((a))+", "redundant wrapper around single atom"),
        (r"a*(x)\1a*b", "backreference to non-overlapping capture"),
        (r"^\{\{[a-z_]+\}\}$", "escaped braces"),
        (r"^\+?[0-9]{7,15}$", "escaped plus"),
        ("a?b?c", "disjoint adjacent optionals"),
        (r"\+?1?\s?\d{3}", "intl-phone prefix"),
        (r"\+?1?[-\s]?\(?\d{3}\)?", "phone with optional parts"),
        (r"\d?\.\d?", "digit optionals pinned by dot"),
        (r"\d?\.\d?x", "digit optionals pinned by dot + literal"),
        (r"[+-]?\d?\.\d+", "optional sign, digit, dot, decimals"),
        ("=?=?", "two overlapping optionals no consuming tail"),
        ("^a?a?$", "two overlapping optionals anchored"),
        (r"\d?\d?", "two overlapping optionals no tail"),
        ("^[a-z0-9]+(?:-[a-z0-9]+)*$", "slug"),
        ("^([a-z0-9]+-)*[a-z0-9]+$", "slug sep at end"),
        (r"^-?\d+(\.\d{1,2})?$", "decimal"),
        (r"^\d+\.\d+\.\d+(-[a-z]+)?$", "version"),
        (r"^(?=.*\d).+$", "at least one digit"),
        (r"^(?=.*[A-Z])(?=.*[a-z])(?=.*\d).{8,}$", "password"),
        (r"^\+?\d+( \d+)*$", "phone number in groups"),
        (r"^(\.\w+)*$", "dotted path"),
        (r"^\d+(\.\d+)*(-[a-z0-9]+)*(\+[a-z0-9]+)*$", "version with labels"),
        (r"^\w+([-+.']\w+)*@\w+([-.]\w+)*\.\w+([-.]\w+)*$", "usual email pattern"),
        ("^[a-z]+(-[a-z]+)*/[a-z]+(-[a-z]+)*$", "two slugs"),
        (r"^(\w+,)*(\w+;)*$", "two lists"),
        (r"^\d{1,3}(,\d{3})*(\.\d+)?$", "number with thousands separators"),
        // Manager's job 2b examples
        ("^[a-z0-9]+(-[a-z0-9]+)*$", "slug capturing"),
        (r"^(\d{1,3}\.){3}\d{1,3}$", "ipv4"),
        ("^([A-Z][a-z]+ ?)+$", "title words"),
        (r"^(?:[a-z]+\.)*[a-z]+$", "domain"),
        (r"^[\w.-]+(,[\w.-]+)*$", "csv tokens"),
        (r"^\S+( \S+)*$", "space separated"),
    ];

    let wrongly_allowed: Vec<_> = catastrophic
        .iter()
        .filter(|(p, _)| !dangerous(p))
        .collect();
    let wrongly_rejected: Vec<_> = safe.iter().filter(|(p, _)| dangerous(p)).collect();
    assert!(
        wrongly_allowed.is_empty(),
        "wrongly ALLOWED catastrophic patterns: {wrongly_allowed:?}"
    );
    assert!(
        wrongly_rejected.is_empty(),
        "wrongly REJECTED safe patterns: {wrongly_rejected:?}"
    );
}

#[test]
fn job2b_assert_safe_json_schema_and_limits() {
    assert!(dangerous(&"a".repeat(2000)));
    assert!(dangerous(&format!("{}a{}", "(".repeat(200), ")".repeat(200))));

    // Faulty deeply-nested input stays fast (no slow check of its own)
    let faulty = format!("{}a+{}+", "(".repeat(60), ")".repeat(60));
    let start = Instant::now();
    assert!(dangerous(&faulty));
    assert!(start.elapsed().as_millis() < 200);

    // Many long patterns do not hold up the process
    let make_schema = |salt: &str| {
        let mut props = Map::new();
        for i in 0..100 {
            props.insert(
                format!("p{i}"),
                json!({ "pattern": format!("^{salt}{i}{}$", r"\d".repeat(170)) }),
            );
        }
        Value::Object(Map::from_iter([("properties".to_string(), Value::Object(props))]))
    };
    let start = Instant::now();
    assert!(assert_safe_json_schema(&make_schema("x")).is_ok());
    assert!(start.elapsed().as_millis() < 500);

    // Deterministic across repeats
    let mut heavy = Map::new();
    for i in 0..60 {
        heavy.insert(
            format!("p{i}"),
            json!({ "pattern": format!("^k{i}{}$", r"\d".repeat(170)) }),
        );
    }
    heavy.insert("last".to_string(), json!({ "pattern": r"^[^\s@]+@[^\s@]+\.[^\s@]+$" }));
    let det_schema = json!({ "properties": Value::Object(heavy) });
    for _ in 0..8 {
        assert!(assert_safe_json_schema(&det_schema).is_err());
    }

    // Benign nested schema
    assert!(assert_safe_json_schema(&json!({
        "type": "object",
        "properties": {
            "slug": { "type": "string", "pattern": "^[a-z-]{1,30}$" },
            "items": { "type": "array", "items": { "type": "string", "pattern": r"^\w+$" } }
        }
    }))
    .is_ok());

    // Dangerous pattern nested deep
    assert!(assert_safe_json_schema(&json!({
        "type": "object",
        "properties": { "nested": { "type": "object", "properties": { "bad": { "type": "string", "pattern": "(x+)+$" } } } }
    }))
    .is_err());

    // RUN-SEC-066: property literally named "pattern"
    assert!(assert_safe_json_schema(&json!({
        "type": "object",
        "properties": { "pattern": { "type": "string", "pattern": "(a+)+$" } }
    }))
    .is_err());
    assert!(assert_safe_json_schema(&json!({
        "$defs": { "pattern": { "type": "object", "properties": { "inner": { "type": "string", "pattern": "(x*)*$" } } } }
    }))
    .is_err());
    assert!(assert_safe_json_schema(&json!({
        "type": "object",
        "properties": { "pattern": { "type": "string", "pattern": "^[a-z]{1,20}$" } }
    }))
    .is_ok());

    // Dangerous patternProperties key
    assert!(assert_safe_json_schema(&json!({
        "type": "object",
        "patternProperties": { "(a|aa)+": { "type": "number" } }
    }))
    .is_err());

    // Excessive number of patterns (>100)
    let mut many = Map::new();
    for i in 0..200 {
        many.insert(format!("p{i}"), json!({ "type": "string", "pattern": format!("^v{i}$") }));
    }
    let err = assert_safe_json_schema(&json!({ "type": "object", "properties": many })).unwrap_err();
    assert!(err.contains("more than 100 regex patterns"), "got: {err}");

    // Non-string pattern & arrays/primitives
    assert!(assert_safe_json_schema(&json!({ "type": "string", "pattern": 123 })).is_ok());
    assert!(assert_safe_json_schema(&json!({
        "anyOf": [{ "type": "string", "pattern": "^ok$" }, { "type": "null" }, "not-an-object", 42]
    }))
    .is_ok());
}
