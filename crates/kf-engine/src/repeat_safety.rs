use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

/// Exact port of `RepeatSafety` from `runner/src/engine/repeat-safety.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RepeatSafety {
    ReadOnly,
    Idempotent,
    IdempotentForMinutes,
    Unsafe,
}

fn pure_before_paren() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        const WORDS: &str = r#"
            select from where and or not in exists any all some on using as over by then else when case like ilike rlike regexp
            between union except intersect minus join lateral distinct filter within group partition having limit offset top
            values table with recursive materialized interval cube rollup sets is qualify window tablesample unnest flatten
            pivot unpivot row array struct map object order
            varchar nvarchar char nchar character varying numeric decimal number float time timestamp timestamptz datetime2 datetimeoffset
            binary varbinary vector
            count sum avg min max median mode stddev stddev_pop stddev_samp variance var_pop var_samp stdev var corr covar_pop covar_samp
            count_if countif sum_if any_value approx_count_distinct approx_quantiles percentile_cont percentile_disc
            array_agg string_agg listagg group_concat json_agg jsonb_agg json_object_agg jsonb_object_agg object_agg
            json_arrayagg json_objectagg bool_and bool_or every bit_and bit_or logical_and logical_or grouping
            row_number rank dense_rank ntile lag lead first_value last_value nth_value percent_rank cume_dist
            coalesce nullif ifnull isnull nvl nvl2 iif if decode greatest least cast try_cast safe_cast convert try_convert
            abs ceil ceiling floor round trunc mod power pow sqrt exp ln log log10 log2 sign sin cos tan asin acos atan atan2 pi
            degrees radians div width_bucket div0
            length len char_length character_length octet_length datalength upper lower initcap trim ltrim rtrim btrim lpad rpad
            left right substring substr position strpos charindex instr locate replace translate reverse repeat replicate space
            concat concat_ws split split_part starts_with startswith endswith contains format to_char to_varchar to_date to_timestamp
            to_number to_json to_jsonb to_variant ascii chr md5 sha1 sha2 sha256 sha512 hex unhex encode quote_literal
            regexp_replace regexp_matches regexp_match regexp_substr regexp_like regexp_extract regexp_extract_all regexp_contains
            regexp_instr regexp_count regexp_split_to_array regexp_split_to_table string_to_array array_to_string stuff string_split
            now current_timestamp current_date current_time localtime localtimestamp getdate getutcdate sysdate sysdatetime
            sysutcdatetime curdate curtime utc_timestamp date datetime year quarter month week day hour minute second dayofweek
            dayofmonth dayofyear weekday extract date_part date_trunc datepart datename datediff date_diff dateadd date_add date_sub
            timestampdiff timestampadd timestamp_diff timestamp_add timestamp_sub timestamp_trunc datetime_diff datetime_add
            datetime_sub datetime_trunc add_months months_between last_day eomonth date_format str_to_date parse_date
            parse_timestamp parse_datetime format_date format_timestamp format_datetime from_unixtime unix_timestamp unix_seconds
            unix_millis unix_micros timestamp_seconds timestamp_millis timestamp_micros make_date make_timestamp make_interval age
            generate_series generate_date_array generate_timestamp_array generate_array
            json_extract json_extract_scalar json_extract_path json_extract_path_text jsonb_extract_path jsonb_extract_path_text
            json_value json_query json_unquote json_object json_array json_build_object jsonb_build_object json_build_array
            jsonb_build_array json_array_elements jsonb_array_elements json_array_elements_text jsonb_array_elements_text json_each
            jsonb_each json_each_text jsonb_each_text json_array_length jsonb_array_length json_typeof jsonb_typeof
            jsonb_path_query jsonb_path_exists jsonb_strip_nulls json_contains json_length json_keys json_table openjson isjson
            parse_json try_parse_json get_path get_json_object to_json_string row_to_json
            array_length cardinality array_size array_contains array_position array_cat array_append array_concat array_to_json
            explode posexplode size collect_list collect_set
            uuid gen_random_uuid uuid_generate_v4 newid rand random generate_uuid hash version database current_database
            current_schema schema current_user session_user user object_id col_length
        "#;
        WORDS.split_whitespace().collect()
    })
}

fn harmless_before_paren() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        const WORDS: &str = r#"
            into conflict set insert update delete returning output nextval currval lastval last_insert_id scope_identity
            jsonb_set json_set json_insert json_replace to_tsvector to_tsquery hashbytes crypt gen_salt
        "#;
        WORDS.split_whitespace().collect()
    })
}

fn writing_words_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i-u)\b(?:",
            r"insert|update|delete|merge|replace(?u:[\s\u{feff}])+into|into|upsert|create|alter|drop|truncate|",
            r"grant|revoke|deny|call|exec|execute|copy|unload|export|analyze|begin|declare|",
            r"nextval|setval|next(?u:[\s\u{feff}])+value(?u:[\s\u{feff}])+for|backup|restore|dbcc|kill|shutdown|reconfigure|writetext|",
            r"updatetext|(?:dis|en)able(?u:[\s\u{feff}])+trigger|checkpoint|receive(?u:[\s\u{feff}])+top|(?:end|move)(?u:[\s\u{feff}])+conversation|send(?u:[\s\u{feff}])+on(?u:[\s\u{feff}])+conversation",
            r")\b"
        ))
        .expect("writing_words_re")
    })
}

fn starts_like_query_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i-u)^(?:[(]|(?u:[\s\u{feff}]))*(select|with|show|describe|desc|explain|values|table)\b")
            .expect("starts_like_query_re")
    })
}

fn one_piece_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i-u)^(?:[(]|(?u:[\s\u{feff}]))*(?:select|with|insert|update|delete|merge|replace|create|alter|drop|truncate|grant|revoke|comment)\b")
            .expect("one_piece_re")
    })
}

fn changes_structure_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i-u)^(?u:[\s\u{feff}])*(?:create|alter|drop|truncate|grant|revoke|comment)\b")
            .expect("changes_structure_re")
    })
}

fn may_commit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i-u)\b(?:call|exec|execute|begin|declare|transaction|commit|nocount|concurrently)\b|->>")
            .expect("may_commit_re")
    })
}

fn do_word_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i-u)\bdo\b").expect("do_word_re"))
}

fn do_allowed_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i-u)\A(?u:[\s\u{feff}])+(?:nothing|update)\b").expect("do_allowed_re"))
}

fn another_statement_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i-u)\b(?:select|insert|update|delete|merge|create|alter|drop|truncate|grant|revoke)\b")
            .expect("another_statement_re")
    })
}

/// Remove single-line `-- ...` comments that contain no quotes/brackets/`$`/`*/`.
fn strip_dash_comments(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len()
            && bytes[i] == b'-'
            && bytes[i + 1] == b'-'
            && (bytes[i + 2] == b' ' || bytes[i + 2] == b'\t')
        {
            let mut end = i + 3;
            while end < bytes.len() && bytes[end] != b'\n' && bytes[end] != b'\r' {
                end += 1;
            }
            let comment = &sql[i..end];
            let unsafe_char = comment.contains(['\'', '"', '`', ']', '$']) || comment.contains("*/");
            if unsafe_char {
                out.push_str(comment);
            } else {
                out.push(' ');
            }
            i = end;
        } else {
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Remove flat `/* ... */` block comments not starting with `/*!` or `/*+` and containing no quotes/`$`/nested `/*`.
fn strip_block_comments(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let third = bytes.get(i + 2).copied();
            if third == Some(b'!') || third == Some(b'+') {
                out.push_str("/*");
                i += 2;
                continue;
            }
            let mut j = i + 2;
            let mut ok = true;
            let mut closed = false;
            while j + 1 < bytes.len() {
                if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                    closed = true;
                    break;
                }
                if bytes[j] == b'/' && bytes[j + 1] == b'*' {
                    ok = false;
                    break;
                }
                if matches!(bytes[j], b'\'' | b'"' | b'`' | b'$') {
                    ok = false;
                    break;
                }
                j += 1;
            }
            if closed && ok {
                out.push(' ');
                i = j + 2;
                continue;
            }
            out.push_str("/*");
            i += 2;
        } else {
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn has_dollar_quote(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'$' {
                return true;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

fn has_bracket_with_quote(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b']' && bytes[j] != b'[' {
                if matches!(bytes[j], b'\'' | b'"' | b'`') {
                    return true;
                }
                j += 1;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

fn strip_quoted_literals(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => {
                let q = bytes[i];
                let mut j = i + 1;
                let mut closed = false;
                while j < bytes.len() {
                    if bytes[j] == q {
                        if j + 1 < bytes.len() && bytes[j + 1] == q {
                            j += 2;
                            continue;
                        }
                        closed = true;
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                if closed {
                    out.push_str(" x ");
                    i = j;
                } else {
                    out.push(q as char);
                    i += 1;
                }
            }
            b'`' => {
                let mut j = i + 1;
                let mut closed = false;
                while j < bytes.len() {
                    if bytes[j] == b'`' {
                        closed = true;
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                if closed {
                    out.push_str(" x ");
                    i = j;
                } else {
                    out.push('`');
                    i += 1;
                }
            }
            _ => {
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

/// Exact port of `withoutTextAndComments` from `runner/src/engine/sql-repeat-safety.ts`.
fn without_text_and_comments(sql: &str) -> String {
    let code = strip_dash_comments(sql);
    if code.contains("--") || code.contains('#') {
        return code;
    }
    let code = strip_block_comments(&code);
    if code.contains("/*")
        || code.contains('\\')
        || has_dollar_quote(&code)
        || code.contains("'''")
        || code.contains("\"\"\"")
        || has_bracket_with_quote(&code)
    {
        return code;
    }
    let bare = strip_quoted_literals(&code);
    if bare.contains(['\'', '"', '`']) {
        code
    } else {
        bare
    }
}

fn is_js_whitespace(ch: char) -> bool {
    crate::input_schema::is_js_whitespace(ch)
}

fn is_sql_sep(ch: char) -> bool {
    is_js_whitespace(ch)
        || matches!(
            ch,
            '(' | ')'
                | ','
                | '='
                | '<'
                | '>'
                | '+'
                | '*'
                | '/'
                | '%'
                | '|'
                | '&'
                | '!'
                | '~'
                | '^'
                | '-'
        )
}

/// O(N) scan returning every identifier token followed (ignoring whitespace and comments) by `(`.
/// Exact port of `namesBeforeParen` from `runner/src/engine/sql-repeat-safety.ts`.
fn names_before_paren(sql: &str) -> Vec<&str> {
    let chars: Vec<(usize, char)> = sql.char_indices().collect();
    let m = chars.len();
    let mut leads = vec![0u8; m + 2];
    let mut comment_leads = vec![0u8; m + 3];
    let mut newline = m;

    for i in (0..m).rev() {
        let ch = chars[i].1;
        let next = chars.get(i + 1).map(|&(_, c)| c);
        if ch == '\n' {
            newline = i;
        }
        let is_block_end = ch == '*' && next == Some('/');
        comment_leads[i] = comment_leads[i + 1] | if is_block_end { leads[i + 2] } else { 0 };
        if ch == '(' {
            leads[i] = 1;
        } else if is_js_whitespace(ch) {
            leads[i] = leads[i + 1];
        } else if ch == '#' || (ch == '-' && next == Some('-')) {
            leads[i] = leads[newline + 1];
        } else if ch == '/' && next == Some('*') {
            leads[i] = comment_leads[i + 2];
        }
    }

    let mut result = Vec::new();
    let mut p = 0;
    while p < m {
        if is_sql_sep(chars[p].1) {
            p += 1;
            continue;
        }
        let start = p;
        while p < m && !is_sql_sep(chars[p].1) {
            p += 1;
        }
        let tok_len = p - start;
        let start_byte = chars[start].0;
        for end in 1..=tok_len {
            if (end == tok_len || chars[start + end].1 == '#') && leads[start + end] != 0 {
                let end_byte = if start + end < m {
                    chars[start + end].0
                } else {
                    sql.len()
                };
                result.push(&sql[start_byte..end_byte]);
            }
        }
    }
    result
}

fn trim_trailing_semicolon(s: &str) -> &str {
    let t = s.trim_matches(is_js_whitespace);
    if let Some(without) = t.strip_suffix(';') {
        without.trim_end_matches(is_js_whitespace)
    } else {
        t
    }
}

/// Exact port of `repeatSafetyOfSql` from `runner/src/engine/sql-repeat-safety.ts`.
pub fn repeat_safety_of_sql(sql: &str) -> RepeatSafety {
    let code_full = without_text_and_comments(sql);
    let code = trim_trailing_semicolon(&code_full);
    if !starts_like_query_re().is_match(code) {
        return RepeatSafety::Unsafe;
    }
    if code.contains(';') || writing_words_re().is_match(code) {
        return RepeatSafety::Unsafe;
    }
    let pure = pure_before_paren();
    for name in names_before_paren(code) {
        let lower = name.to_lowercase();
        let stripped = lower.strip_prefix("safe.").unwrap_or(&lower);
        if !pure.contains(stripped) {
            return RepeatSafety::Unsafe;
        }
    }
    RepeatSafety::ReadOnly
}

/// Exact port of `mayApplyInPart` from `runner/src/engine/sql-repeat-safety.ts`.
pub fn may_apply_in_part(sql: &str) -> bool {
    static LEADING_WORD_RE: OnceLock<Regex> = OnceLock::new();
    static DROP_START_RE: OnceLock<Regex> = OnceLock::new();
    static INTO_CALL_RE: OnceLock<Regex> = OnceLock::new();
    let code_full = without_text_and_comments(sql);
    let code = trim_trailing_semicolon(&code_full);
    if !one_piece_re().is_match(code) || code.contains(';') || may_commit_re().is_match(code) {
        return true;
    }
    for m in do_word_re().find_iter(code) {
        if !do_allowed_re().is_match(&code[m.end()..]) {
            return true;
        }
    }
    if changes_structure_re().is_match(code) {
        let leading_re = LEADING_WORD_RE
            .get_or_init(|| Regex::new(r"(?-u)^(?u:[\s\u{feff}])*\w+").expect("leading_word_re"));
        let after_first = leading_re.replace(code, "");
        let drop_re = DROP_START_RE
            .get_or_init(|| Regex::new(r"(?i-u)^(?u:[\s\u{feff}])*drop\b").expect("drop_start_re"));
        return another_statement_re().is_match(&after_first)
            || (drop_re.is_match(code) && code.contains(','));
    }
    let into_re = INTO_CALL_RE.get_or_init(|| {
        Regex::new(r"(?i-u)\b(into)(?u:[\s\u{feff}])+(?u:[^\s\u{feff}(.])+(?:(?u:[\s\u{feff}])*\.(?u:[\s\u{feff}])*(?u:[^\s\u{feff}(.])+){0,3}(?u:[\s\u{feff}])*\(")
            .expect("into_re")
    });
    let calls = code.replace("::", " ");
    let calls = into_re.replace_all(&calls, "$1 (");
    let pure = pure_before_paren();
    let harmless = harmless_before_paren();
    for name in names_before_paren(&calls) {
        let lower = name.to_lowercase();
        if !pure.contains(lower.as_str()) && !harmless.contains(lower.as_str()) {
            return true;
        }
    }
    false
}

/// Exact port of `changesOneRow` from `runner/src/engine/sql-repeat-safety.ts`.
pub fn changes_one_row(sql: &str) -> bool {
    static SELECT_START: OnceLock<Regex> = OnceLock::new();
    static INTO_RE: OnceLock<Regex> = OnceLock::new();
    static INSERT_START: OnceLock<Regex> = OnceLock::new();
    static MULTI_ROW_RE: OnceLock<Regex> = OnceLock::new();
    let code = without_text_and_comments(sql);
    if SELECT_START
        .get_or_init(|| Regex::new(r"(?i-u)^(?:[(]|(?u:[\s\u{feff}]))*select\b").unwrap())
        .is_match(&code)
    {
        return !INTO_RE
            .get_or_init(|| Regex::new(r"(?i-u)\binto\b").unwrap())
            .is_match(&code);
    }
    INSERT_START
        .get_or_init(|| Regex::new(r"(?i-u)^(?u:[\s\u{feff}])*insert\b").unwrap())
        .is_match(&code)
        && !MULTI_ROW_RE
            .get_or_init(|| {
                Regex::new(r"(?i-u)\bselect\b|\)(?u:[\s\u{feff}])*,(?u:[\s\u{feff}])*\(")
                    .unwrap()
            })
            .is_match(&code)
}

/// Exact port of `repeatSafetyOfHttpMethod` from `runner/src/engine/repeat-safety.ts` (RFC 9110 §9.2).
pub fn repeat_safety_of_http_method(method: &str) -> RepeatSafety {
    match method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" | "TRACE" => RepeatSafety::ReadOnly,
        "PUT" | "DELETE" => RepeatSafety::Idempotent,
        _ => RepeatSafety::Unsafe,
    }
}

fn is_method_header(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^x-(?:http-)?method(?:-override)?$").unwrap())
        .is_match(name)
}

/// Exact port of `repeatSafetyOfHttpRequest` from `runner/src/engine/repeat-safety.ts`.
pub fn repeat_safety_of_http_request(
    method: &str,
    url: &str,
    headers: &HashMap<String, String>,
) -> RepeatSafety {
    let mut named: Vec<String> = Vec::new();
    if let Ok(parsed) = Url::parse(url) {
        for (k, v) in parsed.query_pairs() {
            if k.eq_ignore_ascii_case("_method") {
                named.push(v.into_owned());
            }
        }
    } else if let Some(q_start) = url.find('?') {
        let rest = &url[q_start + 1..];
        let query = rest.split('#').next().unwrap_or(rest);
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            if k.eq_ignore_ascii_case("_method") {
                named.push(v.into_owned());
            }
        }
    }
    for (k, v) in headers {
        if is_method_header(k) {
            named.push(v.clone());
        }
    }
    let all_read = named.iter().all(|other| {
        let t = other.trim();
        t.is_empty() || repeat_safety_of_http_method(t) == RepeatSafety::ReadOnly
    });
    if all_read {
        repeat_safety_of_http_method(method)
    } else {
        RepeatSafety::Unsafe
    }
}

/// Check `reads-only.ts` `mayWriteWithGet` rules (Slack/Telegram GET endpoints, encoded override params, etc.).
pub fn may_write_with_get(url: &str, headers: &HashMap<String, String>) -> bool {
    static NAMES_A_METHOD: OnceLock<Regex> = OnceLock::new();
    static IS_A_METHOD: OnceLock<Regex> = OnceLock::new();
    static WRITES: OnceLock<Regex> = OnceLock::new();
    static CALLS_BY_GET: OnceLock<Regex> = OnceLock::new();

    let names_re = NAMES_A_METHOD.get_or_init(|| {
        Regex::new(r"(?i)^_method$|\b(?:http|rest)[-_]method\b|\bmethod[-_]override\b|\bx-method\b").unwrap()
    });
    let is_re = IS_A_METHOD.get_or_init(|| Regex::new(r"(?i)^(?:http_?)?method$").unwrap());
    let writes_re = WRITES.get_or_init(|| Regex::new(r"(?i)^\s*(?:post|put|patch|delete|merge)\s*$").unwrap());
    let calls_re = CALLS_BY_GET
        .get_or_init(|| Regex::new(r"(?i)\bslack\.com\.?(?::\d+)?/+api/|\bapi\.telegram\.org\b").unwrap());

    let decode_pct = |text: &str| -> String {
        let mut cur = text.to_string();
        for _ in 0..5 {
            let mut next = String::with_capacity(cur.len());
            let b = cur.as_bytes();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'%' && i + 2 < b.len() {
                    if let (Some(h), Some(l)) = (
                        (b[i + 1] as char).to_digit(16),
                        (b[i + 2] as char).to_digit(16),
                    ) {
                        let code = (h * 16 + l) as u8;
                        if (0x20..=0x7f).contains(&code) {
                            next.push(code as char);
                            i += 3;
                            continue;
                        }
                    }
                }
                let ch = cur[i..].chars().next().unwrap();
                next.push(ch);
                i += ch.len_utf8();
            }
            if next == cur {
                break;
            }
            cur = next;
        }
        cur
    };

    let plain_addr = if let Ok(u) = Url::parse(url) {
        decode_pct(&format!("{}{}", u.host_str().unwrap_or(""), u.path()))
    } else {
        decode_pct(url)
    };
    if calls_re.is_match(&plain_addr) {
        return true;
    }

    let check_pair = |name: &str, val: &str| -> bool {
        let n = decode_pct(name).trim().to_string();
        if names_re.is_match(&n) && !val.trim().is_empty() {
            return true;
        }
        if is_re.is_match(&n) && writes_re.is_match(val) {
            return true;
        }
        false
    };

    for (k, v) in headers {
        if check_pair(k, v) {
            return true;
        }
    }
    let no_frag = url.split('#').next().unwrap_or(url);
    let dec = decode_pct(no_frag);
    for part in dec.split(['?', '&', '#']) {
        if let Some((k, v)) = part.split_once('=') {
            if check_pair(k, v) {
                return true;
            }
        }
    }
    false
}

/// Exact `REFUSALS` set from `runner/src/engine/repeat-safety.ts`.
pub fn is_refusal_status(status: u16) -> bool {
    matches!(
        status,
        307 | 308
            | 400 | 401 | 403 | 404 | 405 | 406 | 407 | 409 | 410 | 411 | 412 | 413 | 414 | 415
            | 416 | 417 | 421 | 422 | 423 | 425 | 426 | 428 | 429 | 431 | 451
    )
}

pub const NOT_REPEATED_NOTICE: &str =
    "Not repeated automatically: the step may already have changed something.";
pub const MAY_HAVE_CHANGED_NOTICE: &str = "The step may already have changed something.";

/// Exact port of `isVertexRetryEligible` from `runner/src/engine/retry-eligibility.ts`.
pub fn is_vertex_retry_eligible(repeat_unsafe: bool, code: Option<&str>, error_kind: Option<&str>) -> bool {
    if repeat_unsafe {
        return false;
    }
    if code == Some("ENGINE_VALIDATION_FAILED") {
        return false;
    }
    if error_kind == Some("OUTDATED_VERTEX") {
        return false;
    }
    true
}

fn masked_templates(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    while at < text.len() {
        let Some(rel_open) = text[at..].find("{{") else {
            out.push_str(&text[at..]);
            break;
        };
        let open = at + rel_open;
        let Some(rel_end) = text[open + 2..].find("}}") else {
            out.push_str(&text[at..]);
            break;
        };
        let end = open + 2 + rel_end;
        out.push_str(&text[at..open]);
        out.push_str("{{}}");
        at = end + 2;
    }
    out
}

/// Port of `stepReadsOnly` from `runner/src/engine/reads-only.ts` for HTTP and SQL steps.
pub fn step_reads_only_http(inputs: &serde_json::Map<String, serde_json::Value>) -> bool {
    let method_val = inputs.get("method");
    if let Some(serde_json::Value::String(m)) = method_val {
        if m.contains("{{") {
            return false;
        }
    }
    let method = method_val
        .and_then(|v| v.as_str())
        .unwrap_or("GET")
        .to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE") {
        return false;
    }
    // Check `url` and `headers` and `queryParams` for template ambiguity / method overrides / Slack/Telegram.
    let url = inputs.get("url").and_then(|v| v.as_str()).unwrap_or("");
    let masked_url = masked_templates(url);
    if let Some(qpos) = masked_url.find('?') {
        let before_hash = masked_url.split('#').next().unwrap_or(&masked_url);
        if before_hash.len() > qpos {
            let query = &before_hash[qpos + 1..];
            for part in query.split('&') {
                if let Some((k, _)) = part.split_once('=') {
                    if k.contains("{{}}") {
                        return false;
                    }
                } else if part.contains("{{}}") {
                    return false;
                }
            }
        }
    }
    let mut headers = HashMap::new();
    for hkey in ["headers", "queryParams", "query_params"] {
        if let Some(hv) = inputs.get(hkey) {
            match hv {
                serde_json::Value::Null => return false,
                serde_json::Value::String(s) if s.trim_start().starts_with("{{") => return false,
                serde_json::Value::Object(map) => {
                    for (k, v) in map {
                        if k.contains("{{") {
                            return false;
                        }
                        if let Some(vs) = v.as_str() {
                            if vs.contains("{{") && (k.eq_ignore_ascii_case("method") || k.eq_ignore_ascii_case("http_method") || k.to_ascii_lowercase().contains("override") || k.eq_ignore_ascii_case("_method")) {
                                return false;
                            }
                            headers.insert(k.clone(), vs.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    !may_write_with_get(url, &headers)
}

pub fn step_reads_only_sql(inputs: &serde_json::Map<String, serde_json::Value>) -> bool {
    let Some(sql) = inputs.get("sql").and_then(|v| v.as_str()) else {
        return false;
    };
    if sql.contains("{{") {
        return false;
    }
    repeat_safety_of_sql(sql) == RepeatSafety::ReadOnly
}

// ── EffectScope (exact port of runner/src/engine/repeat-safety.ts) ───────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    Read,
    Write,
    Token,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepeatWhen {
    Now,
    Later,
}

/// Evidence extracted from a step/transport error for `may_repeat_after` / `may_have_changed`.
#[derive(Debug, Clone, Default)]
pub struct ErrorEvidence {
    pub proven_not_applied: bool,
    pub no_proof: bool,
    pub statement_refused: bool,
    pub input_refused: bool,
    pub http_status: Option<u16>,
    pub is_transient_transport: bool,
    pub is_not_sent_connect: bool,
    pub is_rate_limited_or_auth_failed: bool,
    pub is_lost_answer: bool,
    pub is_repeat_unsafe_mark: bool,
}

impl ErrorEvidence {
    pub fn proves_not_applied(&self) -> bool {
        if self.no_proof {
            return false;
        }
        if self.proven_not_applied || self.is_rate_limited_or_auth_failed {
            return true;
        }
        if let Some(status) = self.http_status {
            if status >= 100 {
                return is_refusal_status(status);
            }
        }
        self.is_not_sent_connect
    }
}

pub fn repeatable_later(safety: RepeatSafety) -> bool {
    matches!(safety, RepeatSafety::ReadOnly | RepeatSafety::Idempotent)
}

pub fn explain_outcome(reason: &str, notice: &str) -> String {
    let trimmed = reason.trim();
    let short = if trimmed.chars().count() > 300 {
        format!("{}…", trimmed.chars().take(300).collect::<String>())
    } else {
        trimmed.to_string()
    };
    let lower = short.to_ascii_lowercase();
    let says_already = lower.contains("may have been applied")
        || lower.contains("may have been stored")
        || lower.contains("may have been carried out");
    let effective_notice = if says_already {
        if notice == NOT_REPEATED_NOTICE {
            "Not repeated automatically."
        } else {
            ""
        }
    } else {
        notice
    };
    let sep = if short.is_empty()
        || short.ends_with('.')
        || short.ends_with('!')
        || short.ends_with('?')
        || short.ends_with('…')
    {
        ""
    } else {
        "."
    };
    format!("{short}{sep} {effective_notice}").trim().to_string()
}

struct EffectScopeState {
    uncertain: usize,
    observed: bool,
    contacted: bool,
    sdk_observed: bool,
    sdk_uncertain: usize,
    conflicted: bool,
    changed_inside: bool,
    applied: bool,
    transient: bool,
    without_credentials: bool,
    running: bool,
    closed: bool,
    written: HashSet<String>,
    changed: HashSet<String>,
    open: Vec<std::sync::Arc<EffectScope>>,
    left_behind: Vec<std::sync::Arc<EffectScope>>,
}

/// Port of `EffectScope` from `runner/src/engine/repeat-safety.ts`.
///
/// Tracks what each step (and nested loop iterations / agent tools) has written to the
/// outside world so a retry can never apply an unsafe write twice, even when the failure
/// happens in a later step or iteration.
pub struct EffectScope {
    key: String,
    safety: RepeatSafety,
    parent: Option<std::sync::Arc<EffectScope>>,
    state: std::sync::Mutex<EffectScopeState>,
}

impl std::fmt::Debug for EffectScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectScope")
            .field("key", &self.key)
            .field("safety", &self.safety)
            .finish()
    }
}

impl EffectScope {
    pub fn root() -> std::sync::Arc<Self> {
        Self::new(String::new(), RepeatSafety::ReadOnly, None)
    }

    pub fn new(
        key: String,
        safety: RepeatSafety,
        parent: Option<std::sync::Arc<EffectScope>>,
    ) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            key,
            safety,
            parent,
            state: std::sync::Mutex::new(EffectScopeState {
                uncertain: 0,
                observed: false,
                contacted: false,
                sdk_observed: false,
                sdk_uncertain: 0,
                conflicted: false,
                changed_inside: false,
                applied: false,
                transient: false,
                without_credentials: false,
                running: false,
                closed: false,
                written: HashSet::new(),
                changed: HashSet::new(),
                open: Vec::new(),
                left_behind: Vec::new(),
            }),
        })
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn safety(&self) -> RepeatSafety {
        self.safety
    }

    pub fn only_reads(&self) -> bool {
        self.safety == RepeatSafety::ReadOnly
    }

    fn note_late_write(&self) {
        let should_mark_parent = {
            let st = self.state.lock().expect("effect scope lock");
            st.closed
        };
        if !should_mark_parent {
            return;
        }
        if let Some(ref p) = self.parent {
            {
                let mut pst = p.state.lock().expect("effect scope parent lock");
                pst.written.insert(self.key.clone());
            }
            p.note_late_write();
        }
    }

    pub fn note_observed(&self) {
        self.state.lock().expect("effect scope lock").observed = true;
    }

    pub fn note_contacted(&self) {
        self.state.lock().expect("effect scope lock").contacted = true;
    }

    pub fn note_write_applied(&self) {
        if self.safety == RepeatSafety::Unsafe {
            self.state.lock().expect("effect scope lock").applied = true;
        }
    }

    pub fn note_sdk_request(&self, kind: RequestKind) {
        let mut st = self.state.lock().expect("effect scope lock");
        if kind != RequestKind::Token {
            st.sdk_observed = true;
        }
        if kind == RequestKind::Write {
            st.sdk_uncertain += 1;
        }
    }

    pub fn note_refusal(&self, by_sdk: bool, status: Option<u16>) -> bool {
        let mut st = self.state.lock().expect("effect scope lock");
        if status == Some(409) && !repeatable_later(self.safety) {
            st.conflicted = true;
        }
        if by_sdk {
            st.sdk_uncertain = st.sdk_uncertain.saturating_sub(1);
        } else {
            st.uncertain = st.uncertain.saturating_sub(1);
        }
        st.sdk_uncertain + st.uncertain == 0
    }

    pub fn need_credentials(&self) {
        self.state.lock().expect("effect scope lock").without_credentials = true;
    }

    pub fn note_credentials(&self) {
        self.state.lock().expect("effect scope lock").without_credentials = false;
        if let Some(ref p) = self.parent {
            p.note_credentials();
        }
    }

    pub fn set_running(&self, running: bool) {
        self.state.lock().expect("effect scope lock").running = running;
    }

    pub fn record_http_start(&self, kind: RequestKind, names_write: bool) -> bool {
        let applies = names_write && self.only_reads();
        let mut st = self.state.lock().expect("effect scope lock");
        if kind != RequestKind::Token {
            st.observed = true;
        }
        if kind == RequestKind::Write {
            st.uncertain += 1;
        }
        let late_write = kind == RequestKind::Write && !repeatable_later(self.safety);
        drop(st);
        if late_write {
            self.note_late_write();
        }
        applies
    }

    pub fn record_http_status(&self, kind: RequestKind, status: u16, applies: bool) {
        {
            let mut st = self.state.lock().expect("effect scope lock");
            st.transient = status == 408 || status >= 500;
            if kind == RequestKind::Token && status >= 400 {
                st.observed = true;
            }
            if applies && !is_refusal_status(status) {
                st.applied = true;
            }
        }
        if kind == RequestKind::Write && is_refusal_status(status) {
            self.note_refusal(false, Some(status));
        }
    }

    pub fn record_http_error(&self, kind: RequestKind, ev: &ErrorEvidence, applies: bool) {
        let mut st = self.state.lock().expect("effect scope lock");
        st.transient = ev.is_transient_transport;
        if kind == RequestKind::Write && ev.proves_not_applied() {
            st.uncertain = st.uncertain.saturating_sub(1);
        } else if applies {
            st.applied = true;
        }
        st.observed = true;
    }

    pub fn may_have_written(&self) -> bool {
        let st = self.state.lock().expect("effect scope lock");
        self.safety != RepeatSafety::ReadOnly && st.uncertain > 0
    }

    pub fn may_repeat_after(&self, ev: &ErrorEvidence, when: RepeatWhen) -> bool {
        if !self.unsafe_steps().is_empty() {
            return false;
        }
        let st = self.state.lock().expect("effect scope lock");
        if st.applied || ev.is_repeat_unsafe_mark {
            return false;
        }
        if when == RepeatWhen::Now && st.running && self.safety != RepeatSafety::ReadOnly {
            return false;
        }
        if repeatable_later(self.safety)
            || (when == RepeatWhen::Now && self.safety != RepeatSafety::Unsafe)
        {
            return true;
        }
        if st.without_credentials && st.uncertain == 0 {
            return true;
        }
        if st.sdk_uncertain > 0 {
            return false;
        }
        if st.observed {
            return st.uncertain == 0;
        }
        ev.proves_not_applied()
    }

    pub fn may_have_changed(&self, ev: &ErrorEvidence) -> bool {
        let (has_open_write, st_snap) = {
            let st = self.state.lock().expect("effect scope lock");
            let open_w = st.open.iter().any(|c| c.safety != RepeatSafety::ReadOnly);
            (
                open_w,
                (
                    st.applied,
                    st.changed_inside,
                    st.uncertain,
                    st.without_credentials,
                    st.sdk_uncertain,
                    st.conflicted,
                    st.observed,
                    st.sdk_observed,
                    st.contacted,
                ),
            )
        };
        let (
            applied,
            changed_inside,
            uncertain,
            without_credentials,
            sdk_uncertain,
            conflicted,
            observed,
            sdk_observed,
            contacted,
        ) = st_snap;
        let may_have_w = self.safety != RepeatSafety::ReadOnly && uncertain > 0;
        if applied || changed_inside || may_have_w || has_open_write {
            return true;
        }
        if self.safety == RepeatSafety::ReadOnly || without_credentials {
            return false;
        }
        let refused = ev.statement_refused;
        let sdk_limit = if refused { 1 } else { 0 };
        if sdk_uncertain > sdk_limit || conflicted {
            return true;
        }
        if observed || sdk_observed {
            return false;
        }
        (contacted || ev.is_lost_answer)
            && !refused
            && !ev.input_refused
            && !ev.proves_not_applied()
    }

    /// The steps inside this scope that a repeat could apply a second time.
    pub fn unsafe_steps(&self) -> HashSet<String> {
        let (mut unsafe_set, open, left_behind) = {
            let st = self.state.lock().expect("effect scope lock");
            (st.written.clone(), st.open.clone(), st.left_behind.clone())
        };
        for child in open {
            let applied = child.state.lock().expect("effect scope lock").applied;
            if child.safety != RepeatSafety::ReadOnly || applied || !child.unsafe_steps().is_empty()
            {
                unsafe_set.insert(child.key.clone());
            }
        }
        for child in left_behind {
            let running = child.state.lock().expect("effect scope lock").running;
            if (running && child.safety != RepeatSafety::ReadOnly)
                || !child.unsafe_steps().is_empty()
            {
                unsafe_set.insert(child.key.clone());
            }
        }
        unsafe_set
    }

    pub fn changing_steps(&self) -> HashSet<String> {
        let mut set = self.state.lock().expect("effect scope lock").changed.clone();
        set.extend(self.unsafe_steps());
        set
    }

    /// Begin a child step inside this scope. Returns `(child, guard)`; dropping `guard`
    /// finalizes the child into `self.written` / `self.changed` / `self.left_behind` even on
    /// cancellation or panic.
    pub fn begin_step(
        self: &std::sync::Arc<Self>,
        key: impl Into<String>,
        safety: RepeatSafety,
    ) -> (std::sync::Arc<EffectScope>, EffectStepGuard) {
        let key = key.into();
        let child = EffectScope::new(key.clone(), safety, Some(std::sync::Arc::clone(self)));
        if !repeatable_later(safety) {
            self.note_late_write();
        }
        {
            let mut st = self.state.lock().expect("effect scope lock");
            st.open.push(std::sync::Arc::clone(&child));
        }
        (
            std::sync::Arc::clone(&child),
            EffectStepGuard {
                parent: std::sync::Arc::clone(self),
                child,
                key,
                safety,
                changed: safety != RepeatSafety::ReadOnly,
                finished: false,
            },
        )
    }

    /// Propagate a `succeeded` child step result.
    pub fn mark_child_ok(self: &std::sync::Arc<Self>, child: &std::sync::Arc<EffectScope>) {
        if !repeatable_later(child.safety) {
            child.state.lock().expect("effect scope lock").applied = true;
        }
        let child_changed_inside = child
            .state
            .lock()
            .expect("effect scope lock")
            .changed_inside;
        if child.safety != RepeatSafety::ReadOnly || child_changed_inside {
            self.state.lock().expect("effect scope lock").changed_inside = true;
        }
    }

    /// Propagate a `failed` child step result with its error evidence.
    pub fn mark_child_err(
        self: &std::sync::Arc<Self>,
        child: &std::sync::Arc<EffectScope>,
        ev: &ErrorEvidence,
    ) -> bool {
        if child.may_have_changed(ev) {
            self.state.lock().expect("effect scope lock").changed_inside = true;
        }
        let may_repeat = child.may_repeat_after(ev, RepeatWhen::Later);
        if !may_repeat {
            child.state.lock().expect("effect scope lock").applied = true;
        }
        let applied = child.state.lock().expect("effect scope lock").applied;
        if !applied && (child.safety != RepeatSafety::Idempotent || ev.proves_not_applied()) {
            return false;
        }
        true
    }
}

pub struct EffectStepGuard {
    parent: std::sync::Arc<EffectScope>,
    child: std::sync::Arc<EffectScope>,
    key: String,
    safety: RepeatSafety,
    changed: bool,
    finished: bool,
}

impl EffectStepGuard {
    pub fn finish_ok(mut self) {
        self.parent.mark_child_ok(&self.child);
        self.finished = true;
        self.finalize();
    }

    pub fn finish_err(mut self, ev: &ErrorEvidence) {
        self.changed = self.parent.mark_child_err(&self.child, ev);
        self.finished = true;
        self.finalize();
    }

    fn finalize(&mut self) {
        let (child_applied, child_has_written, child_has_changed, needs_left_behind) = {
            let mut cst = self.child.state.lock().expect("effect scope lock");
            cst.closed = true;
            let lb = cst.running || !cst.open.is_empty() || !cst.left_behind.is_empty();
            (
                cst.applied,
                !cst.written.is_empty(),
                !cst.changed.is_empty(),
                lb,
            )
        };
        let mut pst = self.parent.state.lock().expect("effect scope lock");
        if child_applied || child_has_written {
            pst.written.insert(self.key.clone());
        }
        if self.changed || child_has_changed {
            pst.changed.insert(self.key.clone());
        }
        pst.open.retain(|c| !std::sync::Arc::ptr_eq(c, &self.child));
        if needs_left_behind {
            pst.left_behind.push(std::sync::Arc::clone(&self.child));
        }
        let _ = self.safety;
    }
}

impl Drop for EffectStepGuard {
    fn drop(&mut self) {
        if !self.finished {
            // Cancelled or panicked mid-step: treat an unsafe/idempotent step conservatively.
            let ev = ErrorEvidence {
                is_lost_answer: true,
                ..ErrorEvidence::default()
            };
            self.changed = self.parent.mark_child_err(&self.child, &ev);
            self.finished = true;
            self.finalize();
        }
    }
}
