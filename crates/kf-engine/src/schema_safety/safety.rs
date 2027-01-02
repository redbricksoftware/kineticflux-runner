//! Structural check for patterns that would be slow, in JSON Schemas that users write.
//!
//! Ported from `runner/src/components/shared/jsonSchemaSafety.ts`.
//! All analysis operates on `&[char]` so PUA placeholders never collide with
//! literal characters and stay indexed identically to JS strings.

use std::collections::HashMap;

use serde_json::Value;

use super::char_sets::{
    char_set_is_empty, char_set_of_class, char_set_of_code, char_set_of_escape, escape_length,
    full_char_set, intersect_char_sets, union_char_sets, CharSet, ASCII_WORDS,
};
use super::cost::{is_cheap_regex, RegexWorkBudget};

pub const MAX_PATTERN_LENGTH: usize = 1_000;
pub const MAX_PATTERN_COUNT: usize = 100;
pub const MAX_SCHEMA_DEPTH: usize = 100;
const MAX_FLATTEN_ITERATIONS: usize = 64;
const MAX_REPEAT_VARIANTS: i64 = 64;
const MAX_REGEX_WORK: i64 = 120_000;

const PLACEHOLDER_FIRST: u32 = 0xe000;
const PLACEHOLDER_LAST: u32 = 0xe3ff;

const COLLAPSED_BENIGN: char = '\u{e000}';
const COLLAPSED_NULLABLE: char = '\u{e001}';
const COLLAPSED_DANGEROUS: char = '\u{e002}';
const MASK_OVERFLOW: char = '\u{e003}';
const GROUP_ATOM_FIRST: u32 = 0xe800;
const MASK_DYNAMIC_FIRST: u32 = 0xe010;

#[inline]
fn is_placeholder(c: char) -> bool {
    let code = c as u32;
    (PLACEHOLDER_FIRST..=PLACEHOLDER_LAST).contains(&code)
}

#[inline]
fn is_opaque_atom(c: char) -> bool {
    c == '.' || is_placeholder(c)
}

#[inline]
fn is_literal_atom(c: char) -> bool {
    !matches!(c, '.' | '*' | '+' | '?' | '{' | '}' | '(' | ')' | '|' | '^' | '$')
        && !is_placeholder(c)
}

#[inline]
fn is_group_atom(c: char) -> bool {
    matches!(c, COLLAPSED_BENIGN | COLLAPSED_NULLABLE | COLLAPSED_DANGEROUS)
}

fn has_property(source: &[char]) -> bool {
    let mut i = 0usize;
    while i < source.len() {
        if source[i] == '\\' {
            if let Some(&next) = source.get(i + 1) {
                if next == 'p' || next == 'P' {
                    return true;
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    false
}

/// Match a quantifier at `slice[0..]` returning its length in `char`s.
fn match_any_quant(slice: &[char]) -> Option<usize> {
    let first = *slice.first()?;
    if matches!(first, '*' | '+' | '?') {
        return Some(1);
    }
    if first == '{' {
        let mut j = 1usize;
        let d_start = j;
        while j < slice.len() && slice[j].is_ascii_digit() {
            j += 1;
        }
        if j == d_start {
            return None;
        }
        if slice.get(j) == Some(&',') {
            j += 1;
            while j < slice.len() && slice[j].is_ascii_digit() {
                j += 1;
            }
        }
        if slice.get(j) == Some(&'}') {
            return Some(j + 1);
        }
    }
    None
}

fn is_unbounded_quant(q: &[char]) -> bool {
    if q.len() == 1 && (q[0] == '*' || q[0] == '+') {
        return true;
    }
    if q.len() >= 4 && q[0] == '{' && q[q.len() - 1] == '}' {
        let inner = &q[1..q.len() - 1];
        if let Some(comma) = inner.iter().position(|&c| c == ',') {
            let left = &inner[..comma];
            let right = &inner[comma + 1..];
            return !left.is_empty()
                && left.iter().all(char::is_ascii_digit)
                && right.iter().all(char::is_ascii_digit);
        }
    }
    false
}

fn is_zero_quant(q: &[char]) -> bool {
    if q.len() == 1 && (q[0] == '?' || q[0] == '*') {
        return true;
    }
    if q.len() >= 3 && q[0] == '{' && q[1] == '0' && q[q.len() - 1] == '}' {
        if q.len() == 3 {
            return true;
        }
        if q[2] == ',' && q[3..q.len() - 1].iter().all(char::is_ascii_digit) {
            return true;
        }
    }
    false
}

fn is_bounded_optional(q: &[char]) -> bool {
    if q == ['?'] {
        return true;
    }
    if q.len() >= 5 && q[0] == '{' && q[1] == '0' && q[2] == ',' && q[q.len() - 1] == '}' {
        let right = &q[3..q.len() - 1];
        return !right.is_empty() && right.iter().all(char::is_ascii_digit);
    }
    false
}

fn is_exact_repeat(q: &[char]) -> bool {
    q.len() >= 3 && q[0] == '{' && q[q.len() - 1] == '}' && q[1..q.len() - 1].iter().all(char::is_ascii_digit)
}

fn mask_classes_and_escapes(pattern: &str) -> (Vec<char>, HashMap<char, CharSet>) {
    let chars: Vec<char> = pattern.chars().collect();
    let mut assigned: HashMap<String, char> = HashMap::new();
    let mut charsets: HashMap<char, CharSet> = HashMap::new();
    let mut next_code = MASK_DYNAMIC_FIRST;

    let mut placeholder_for = |source: &[char], charset: CharSet| -> char {
        let key: String = source.iter().collect();
        if let Some(&seen) = assigned.get(&key) {
            return seen;
        }
        let ch = if next_code <= PLACEHOLDER_LAST {
            let c = char::from_u32(next_code).unwrap_or(MASK_OVERFLOW);
            next_code += 1;
            c
        } else {
            MASK_OVERFLOW
        };
        assigned.insert(key, ch);
        charsets
            .entry(ch)
            .and_modify(|existing| *existing = union_char_sets(*existing, charset))
            .or_insert(charset);
        ch
    };

    let mut out = Vec::with_capacity(chars.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            let next_char = chars.get(i + 1).copied();
            let width = escape_length(&chars, i);
            let esc = &chars[i..(i + width).min(chars.len())];
            if matches!(next_char, Some('b' | 'B')) {
                out.push(COLLAPSED_NULLABLE);
            } else {
                let cs = if has_property(esc) {
                    full_char_set()
                } else {
                    char_set_of_escape(esc)
                };
                out.push(placeholder_for(esc, cs));
            }
            i += width;
            continue;
        }
        if c == '[' {
            // JS class semantics: immediate `]` after `[` or `[^` closes the class.
            let mut j = i + 1;
            if chars.get(j) == Some(&'^') {
                j += 1;
            }
            while j < chars.len() && chars[j] != ']' {
                if chars[j] == '\\' {
                    j += 1;
                }
                j += 1;
            }
            let end = (j + 1).min(chars.len());
            let cls = &chars[i..end];
            let cs = if has_property(cls) {
                full_char_set()
            } else {
                char_set_of_class(cls)
            };
            out.push(placeholder_for(cls, cs));
            i = end;
            continue;
        }
        out.push(c);
        i += 1;
    }
    (out, charsets)
}

fn body_amplifies_backtracking(body: &[char]) -> bool {
    for i in 0..body.len() {
        let c = body[i];
        if matches!(c, '*' | '+' | '?' | '|' | COLLAPSED_BENIGN | COLLAPSED_NULLABLE | COLLAPSED_DANGEROUS) {
            return true;
        }
        if c == '{' {
            if let Some(qlen) = match_any_quant(&body[i..]) {
                if qlen >= 3 {
                    return true;
                }
            }
        }
    }
    false
}

fn benign_body_is_nullable(body: &[char]) -> bool {
    body.iter().all(|&c| c == '^' || c == '$')
}

/// Find the leftmost innermost balanced group `(...)` matching JS regex group prefix rules.
/// Returns `(start, prefix_len, body_start, body_end, total_end)`.
fn find_innermost_group(s: &[char]) -> Option<(usize, usize, usize, usize)> {
    let mut last_open: Option<usize> = None;
    for (i, &c) in s.iter().enumerate() {
        if c == '(' {
            last_open = Some(i);
        } else if c == ')' {
            if let Some(open) = last_open {
                let prefix_len = if s.get(open + 1) == Some(&'?') {
                    match s.get(open + 2) {
                        Some(':') | Some('=') | Some('!') => 3,
                        Some('<') => match s.get(open + 3) {
                            Some('=') | Some('!') => 4,
                            _ => {
                                let mut k = open + 3;
                                let mut valid = k < i;
                                while k < i && s[k] != '>' {
                                    if !(s[k].is_ascii_alphanumeric() || s[k] == '_') {
                                        valid = false;
                                        break;
                                    }
                                    k += 1;
                                }
                                if valid && s.get(k) == Some(&'>') {
                                    k + 1 - open
                                } else {
                                    1
                                }
                            }
                        },
                        _ => 1,
                    }
                } else {
                    1
                };
                return Some((open, open + prefix_len, i, i + 1));
            }
        }
    }
    None
}

fn analyze_groups(masked: &[char]) -> (Vec<char>, bool) {
    let mut s = masked.to_vec();
    for _ in 0..MAX_FLATTEN_ITERATIONS {
        let Some((open, body_start, body_end, after_idx)) = find_innermost_group(&s) else {
            break;
        };
        let body = &s[body_start..body_end];
        let amplifies = body_amplifies_backtracking(body);
        let immediately_quantified = match_any_quant(&s[after_idx..]).is_some();
        if immediately_quantified && amplifies {
            return (s, true);
        }
        let single_atom = body.len() == 1
            && !matches!(body[0], '*' | '+' | '?' | '{' | '}' | '(' | ')' | '|');
        let inlinable = !amplifies && (single_atom || !immediately_quantified);
        let mut next = Vec::with_capacity(s.len());
        next.extend_from_slice(&s[..open]);
        if inlinable {
            next.extend_from_slice(body);
        } else if amplifies {
            next.push(COLLAPSED_DANGEROUS);
        } else if benign_body_is_nullable(body) {
            next.push(COLLAPSED_NULLABLE);
        } else {
            next.push(COLLAPSED_BENIGN);
        }
        next.extend_from_slice(&s[after_idx..]);
        s = next;
    }
    let has_parens = s.iter().any(|&c| c == '(' || c == ')');
    (s, has_parens)
}

fn strip_lazy(masked: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(masked.len());
    let mut i = 0usize;
    while i < masked.len() {
        if let Some(qlen) = match_any_quant(&masked[i..]) {
            out.extend_from_slice(&masked[i..i + qlen]);
            i += qlen;
            if masked.get(i) == Some(&'?') {
                i += 1;
            }
            continue;
        }
        out.push(masked[i]);
        i += 1;
    }
    out
}

#[derive(Clone)]
struct CollapsedElement {
    atom: char,
    quant: Vec<char>,
}

fn tokenize_collapsed(segment: &[char]) -> Vec<CollapsedElement> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < segment.len() {
        let c = segment[i];
        if matches!(c, '*' | '+' | '?' | '{' | '}' | '(' | ')' | '|') {
            out.push(CollapsedElement {
                atom: c,
                quant: Vec::new(),
            });
            i += 1;
            continue;
        }
        let qlen = match_any_quant(&segment[i + 1..]).unwrap_or(0);
        out.push(CollapsedElement {
            atom: c,
            quant: segment[i + 1..i + 1 + qlen].to_vec(),
        });
        i += 1 + qlen;
    }
    out
}

fn char_set_of_collapsed_atom(atom: char, charsets: &HashMap<char, CharSet>) -> Option<CharSet> {
    if atom == '.' {
        return Some(full_char_set());
    }
    if let Some(&known) = charsets.get(&atom) {
        return Some(known);
    }
    if is_placeholder(atom) {
        return None;
    }
    Some(char_set_of_code(atom as u32))
}

fn has_separator(body: &[char], charsets: &HashMap<char, CharSet>) -> bool {
    let elements = tokenize_collapsed(body);
    if elements.is_empty() {
        return false;
    }
    let sets: Vec<Option<CharSet>> = elements
        .iter()
        .map(|el| {
            if el.atom == '^' || el.atom == '$' {
                None
            } else {
                char_set_of_collapsed_atom(el.atom, charsets)
            }
        })
        .collect();
    let apart = |a: usize, b: usize| -> bool {
        match (sets[a], sets[b]) {
            (Some(x), Some(y)) => char_set_is_empty(intersect_char_sets(x, y)),
            _ => false,
        }
    };
    let apart_from_all = |i: usize| -> bool { (0..elements.len()).all(|o| o == i || apart(i, o)) };
    let last = elements.len() - 1;
    let has_end_sep = [0usize, last]
        .into_iter()
        .any(|i| elements[i].quant.is_empty() && apart_from_all(i));
    if !has_end_sep {
        return false;
    }
    let varying: Vec<usize> = elements
        .iter()
        .enumerate()
        .filter_map(|(i, el)| {
            if el.quant.is_empty() || is_exact_repeat(&el.quant) {
                None
            } else {
                Some(i)
            }
        })
        .collect();
    varying.len() <= 1 || varying.into_iter().all(apart_from_all)
}

fn repeats_of(body: &[char], quant: &[char], charsets: &HashMap<char, CharSet>) -> Option<Vec<Vec<char>>> {
    if body.iter().any(|&c| c == '|' || is_group_atom(c)) {
        return None;
    }
    if quant == ['?'] || quant == ['{', '0', ',', '1', '}'] {
        return Some(vec![Vec::new(), body.to_vec()]);
    }
    if !has_separator(body, charsets) {
        return None;
    }
    let mut doubled = Vec::with_capacity(body.len() * 2);
    doubled.extend_from_slice(body);
    doubled.extend_from_slice(body);
    if is_zero_quant(quant) {
        Some(vec![Vec::new(), body.to_vec(), doubled])
    } else {
        Some(vec![body.to_vec(), doubled])
    }
}

fn is_in_repeated_group(rest: &[char]) -> bool {
    let mut open = 0i32;
    for (i, &c) in rest.iter().enumerate() {
        if c == '(' {
            open += 1;
        } else if c == ')' {
            if open == 0 {
                if rest.get(i + 1).is_some_and(|ch| matches!(ch, '*' | '+' | '?' | '{')) {
                    return true;
                }
            } else {
                open -= 1;
            }
        }
    }
    false
}

fn group_atom(
    body: &[char],
    charsets: &mut HashMap<char, CharSet>,
    required: &mut HashMap<char, Vec<CharSet>>,
) -> char {
    let elements: Vec<CollapsedElement> = tokenize_collapsed(body)
        .into_iter()
        .filter(|el| !matches!(el.atom, '^' | '$' | COLLAPSED_NULLABLE))
        .collect();
    let set_of = |el: &CollapsedElement| -> CharSet {
        char_set_of_collapsed_atom(el.atom, charsets).unwrap_or_else(full_char_set)
    };
    let atom = char::from_u32(GROUP_ATOM_FIRST + required.len() as u32).unwrap_or(MASK_OVERFLOW);
    let union = elements.iter().map(set_of).fold(
        CharSet {
            ascii: [0; ASCII_WORDS],
            non_ascii: false,
            ascii_exact: true,
        },
        union_char_sets,
    );
    let req: Vec<CharSet> = elements
        .iter()
        .filter(|el| !is_zero_quant(&el.quant))
        .map(set_of)
        .collect();
    charsets.insert(atom, union);
    required.insert(atom, req);
    atom
}

fn write_out_groups(
    masked: &[char],
    charsets: &mut HashMap<char, CharSet>,
    budget: &mut i64,
    mut required: Option<&mut HashMap<char, Vec<CharSet>>>,
) -> Option<Vec<Vec<char>>> {
    let mut s = masked.to_vec();
    for _ in 0..MAX_FLATTEN_ITERATIONS {
        let Some((open, body_start, body_end, after_idx)) = find_innermost_group(&s) else {
            return if s.iter().any(|&c| c == '(' || c == ')') {
                None
            } else {
                Some(vec![s])
            };
        };
        let prefix = &s[open..body_start];
        let body = s[body_start..body_end].to_vec();
        let before = s[..open].to_vec();
        let after = &s[after_idx..];
        let qlen = match_any_quant(after).unwrap_or(0);
        let quant = after[..qlen].to_vec();
        let rest = after[qlen..].to_vec();
        let lookaround = prefix.len() >= 3
            && prefix[1] == '?'
            && matches!(prefix[prefix.len() - 1], '=' | '!');

        let forms: Vec<Vec<char>> = if lookaround {
            if !quant.is_empty() || collapsed_is_dangerous(&body, charsets) {
                return None;
            }
            vec![vec![COLLAPSED_NULLABLE]]
        } else if quant.is_empty() {
            body.split(|&c| c == '|').map(|seg| seg.to_vec()).collect()
        } else if required.is_some()
            && body.len() > 1
            && !body.contains(&'|')
            && is_unbounded_quant(&quant)
        {
            let req_map = required.as_deref_mut().unwrap();
            let mut v = vec![group_atom(&body, charsets, req_map)];
            v.extend_from_slice(&quant);
            vec![v]
        } else if body_amplifies_backtracking(&body) {
            repeats_of(&body, &quant, charsets)?
        } else {
            let mut v = if body.len() == 1 {
                body
            } else if benign_body_is_nullable(&body) {
                vec![COLLAPSED_NULLABLE]
            } else {
                vec![COLLAPSED_BENIGN]
            };
            v.extend_from_slice(&quant);
            vec![v]
        };

        if forms.len() == 1 {
            let mut next = before;
            next.extend_from_slice(&forms[0]);
            next.extend_from_slice(&rest);
            s = next;
            continue;
        }
        *budget -= forms.len() as i64;
        if is_in_repeated_group(&rest) || *budget < 0 {
            return None;
        }
        let mut all = Vec::new();
        for form in forms {
            let mut combined = before.clone();
            combined.extend_from_slice(&form);
            combined.extend_from_slice(&rest);
            let variants = write_out_groups(
                &combined,
                charsets,
                budget,
                required.as_deref_mut(),
            )?;
            all.extend(variants);
        }
        return Some(all);
    }
    None
}

fn have_competing_groups(
    variant: &[char],
    charsets: &HashMap<char, CharSet>,
    required: &HashMap<char, Vec<CharSet>>,
) -> bool {
    for segment in variant.split(|&c| c == '|') {
        let elements: Vec<(CharSet, Vec<CharSet>, bool, Vec<char>)> = tokenize_collapsed(segment)
            .into_iter()
            .filter(|el| !matches!(el.atom, '^' | '$' | COLLAPSED_NULLABLE))
            .map(|el| {
                let set = char_set_of_collapsed_atom(el.atom, charsets).unwrap_or_else(full_char_set);
                let is_group = required.contains_key(&el.atom);
                let needs = required.get(&el.atom).cloned().unwrap_or_else(|| vec![set]);
                (set, needs, is_group, el.quant)
            })
            .collect();
        let mut chain = vec![1usize; elements.len()];
        for j in 0..elements.len() {
            let (r_set, ref r_needs, r_is_group, ref r_quant) = elements[j];
            if !is_unbounded_quant(r_quant) {
                continue;
            }
            for k in (0..j).rev() {
                let (l_set, ref l_needs, l_is_group, ref l_quant) = elements[k];
                if !is_unbounded_quant(l_quant) || !(l_is_group || r_is_group) {
                    continue;
                }
                let shared = intersect_char_sets(l_set, r_set);
                let fits = |set: CharSet| -> bool { !char_set_is_empty(intersect_char_sets(set, shared)) };
                let between: Vec<&(CharSet, Vec<CharSet>, bool, Vec<char>)> = elements[k + 1..j]
                    .iter()
                    .filter(|el| !is_zero_quant(&el.3))
                    .collect();
                let all_fit = l_needs.iter().copied().all(fits)
                    && r_needs.iter().copied().all(fits)
                    && between.iter().all(|el| el.1.iter().copied().all(fits));
                if !all_fit {
                    continue;
                }
                chain[j] = chain[j].max(chain[k] + 1);
                if between.is_empty() || chain[j] > 2 {
                    return true;
                }
            }
        }
    }
    false
}

/// Skip zero or more see-through elements starting at `pos` (returns all reachable end indices).
/// For our linear checks (rules 1, 2, 3), every see-through element can be skipped; we simply
/// check whether two indices `a` (end of first atom) and `b` (start of second atom) have ONLY
/// see-through elements between them.
fn is_see_through_slice(segment: &[char], from: usize, to: usize) -> bool {
    let mut i = from;
    while i < to {
        let c = segment[i];
        if c == COLLAPSED_NULLABLE || c == '^' || c == '$' {
            i += 1;
            if let Some(qlen) = match_any_quant(&segment[i..to]) {
                i += qlen;
            }
            continue;
        }
        if matches!(c, '*' | '+' | '?' | '{' | '}' | '(' | ')' | '|') {
            return false;
        }
        if let Some(qlen) = match_any_quant(&segment[i + 1..to]) {
            if is_zero_quant(&segment[i + 1..i + 1 + qlen]) {
                i += 1 + qlen;
                continue;
            }
        }
        return false;
    }
    true
}

fn has_overlapping_pivot(collapsed: &[char], charsets: &HashMap<char, CharSet>) -> bool {
    for segment in collapsed.split(|&c| c == '|') {
        let elements = tokenize_collapsed(segment);
        for j in 0..elements.len() {
            let right = &elements[j];
            if !is_unbounded_quant(&right.quant) {
                continue;
            }
            let Some(right_set) = char_set_of_collapsed_atom(right.atom, charsets) else {
                continue;
            };
            let mut shared = right_set;
            for k in (0..j).rev() {
                let el = &elements[k];
                if el.atom == COLLAPSED_NULLABLE {
                    continue;
                }
                let Some(set) = char_set_of_collapsed_atom(el.atom, charsets) else {
                    break;
                };
                if is_unbounded_quant(&el.quant) && !char_set_is_empty(intersect_char_sets(shared, set)) {
                    return true;
                }
                if is_zero_quant(&el.quant) {
                    continue;
                }
                shared = intersect_char_sets(shared, set);
                if char_set_is_empty(shared) {
                    break;
                }
            }
        }
    }
    false
}

fn has_cox_optional_run(collapsed: &[char], charsets: &HashMap<char, CharSet>) -> bool {
    if !collapsed.contains(&'?') {
        return false;
    }
    let is_zero_width = |atom: char| matches!(atom, '^' | '$' | COLLAPSED_NULLABLE);
    for segment in collapsed.split(|&c| c == '|') {
        let elements = tokenize_collapsed(segment);
        for j in 0..elements.len() {
            let trigger = &elements[j];
            if is_zero_quant(&trigger.quant) || is_zero_width(trigger.atom) {
                continue;
            }
            let mut seen_ascii = [0u32; ASCII_WORDS];
            let mut seen_non_ascii = false;
            for k in (0..j).rev() {
                let el = &elements[k];
                if is_zero_width(el.atom) {
                    continue;
                }
                let Some(set) = char_set_of_collapsed_atom(el.atom, charsets) else {
                    break;
                };
                if is_bounded_optional(&el.quant) {
                    let mut overlaps = set.non_ascii && seen_non_ascii;
                    for w in 0..ASCII_WORDS {
                        if overlaps {
                            break;
                        }
                        overlaps = (set.ascii[w] & seen_ascii[w]) != 0;
                    }
                    if overlaps {
                        return true;
                    }
                    for w in 0..ASCII_WORDS {
                        seen_ascii[w] |= set.ascii[w];
                    }
                    seen_non_ascii = seen_non_ascii || set.non_ascii;
                    continue;
                }
                if is_zero_quant(&el.quant) {
                    continue;
                }
                break;
            }
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AtomKind {
    OpaqueRepeat,
    LiteralRepeat(char),
    Other,
}

/// The rules (1) to (7) of `isDangerousRegexPattern`, for a pattern without groups.
fn collapsed_is_dangerous(collapsed: &[char], charsets: &HashMap<char, CharSet>) -> bool {
    // Parse into (kind, start_idx, end_idx) atoms inside each alternation segment.
    for segment in collapsed.split(|&c| c == '|') {
        let mut atoms: Vec<(AtomKind, usize, usize)> = Vec::new();
        let mut i = 0usize;
        while i < segment.len() {
            let c = segment[i];
            let qlen = match_any_quant(&segment[i + 1..]).unwrap_or(0);
            let q = &segment[i + 1..i + 1 + qlen];
            let kind = if c == COLLAPSED_DANGEROUS || (is_opaque_atom(c) && is_unbounded_quant(q)) {
                AtomKind::OpaqueRepeat
            } else if is_literal_atom(c) && is_unbounded_quant(q) {
                AtomKind::LiteralRepeat(c)
            } else {
                AtomKind::Other
            };
            atoms.push((kind, i, i + 1 + qlen));
            i += 1 + qlen;
        }

        // Rules (1), (2), (3): check every ordered pair separated by a see-through gap.
        for a in 0..atoms.len() {
            let (ka, _, end_a) = atoms[a];
            if ka == AtomKind::Other {
                continue;
            }
            for b in (a + 1)..atoms.len() {
                let (kb, start_b, _) = atoms[b];
                if !is_see_through_slice(segment, end_a, start_b) {
                    break;
                }
                match (ka, kb) {
                    // (1) Two opaque repeats
                    (AtomKind::OpaqueRepeat, AtomKind::OpaqueRepeat) => return true,
                    // (2) Opaque beside literal repeat, either order
                    (AtomKind::OpaqueRepeat, AtomKind::LiteralRepeat(_))
                    | (AtomKind::LiteralRepeat(_), AtomKind::OpaqueRepeat) => return true,
                    // (3) Same literal repeated
                    (AtomKind::LiteralRepeat(x), AtomKind::LiteralRepeat(y)) if x == y => {
                        return true;
                    }
                    _ => {}
                }
            }
        }

        // Rule (6): two opaque-group repeats with anything between them.
        let mut group_repeats = 0usize;
        let mut j = 0usize;
        while j < segment.len() {
            let c = segment[j];
            let qlen = match_any_quant(&segment[j + 1..]).unwrap_or(0);
            if is_group_atom(c) && is_unbounded_quant(&segment[j + 1..j + 1 + qlen]) {
                group_repeats += 1;
                if group_repeats >= 2 {
                    return true;
                }
            }
            j += 1 + qlen;
        }

        // Rule (7): two wildcard repeats with anything between them (no parens).
        let mut wc_repeats = 0usize;
        let mut saw_paren = false;
        let mut k = 0usize;
        while k < segment.len() {
            let c = segment[k];
            if c == '(' || c == ')' {
                saw_paren = true;
                wc_repeats = 0;
                k += 1;
                continue;
            }
            let qlen = match_any_quant(&segment[k + 1..]).unwrap_or(0);
            if c == '.' && is_unbounded_quant(&segment[k + 1..k + 1 + qlen]) {
                if wc_repeats >= 1 && !saw_paren {
                    return true;
                }
                wc_repeats += 1;
                saw_paren = false;
            }
            k += 1 + qlen;
        }
    }

    // Rule (4): overlapping pivot.
    if has_overlapping_pivot(collapsed, charsets) {
        return true;
    }

    // Rule (5): Cox optional-run exponential family.
    if has_cox_optional_run(collapsed, charsets) {
        return true;
    }

    false
}

fn matches_dangerous_shape(pattern: &str) -> bool {
    let (masked, mut charsets) = mask_classes_and_escapes(pattern);
    let (collapsed, dangerous) = analyze_groups(&masked);
    if !dangerous && !collapsed_is_dangerous(&collapsed, &charsets) {
        return false;
    }

    let greedy = strip_lazy(&masked);
    let mut b1 = MAX_REPEAT_VARIANTS;
    let Some(variants) = write_out_groups(&greedy, &mut charsets, &mut b1, None) else {
        return true;
    };
    if variants.iter().any(|v| collapsed_is_dangerous(v, &charsets)) {
        return true;
    }

    let mut required = HashMap::new();
    let mut b2 = MAX_REPEAT_VARIANTS;
    let Some(whole) = write_out_groups(&greedy, &mut charsets, &mut b2, Some(&mut required)) else {
        return true;
    };
    whole
        .iter()
        .any(|v| have_competing_groups(v, &charsets, &required))
}

/// Structural + automaton detector for catastrophic-backtracking regex patterns.
pub fn is_dangerous_regex_pattern(pattern: &str, budget: &mut RegexWorkBudget) -> bool {
    if pattern.encode_utf16().count() > MAX_PATTERN_LENGTH {
        return true;
    }
    matches_dangerous_shape(pattern) || is_cheap_regex(pattern, budget) == Some(false)
}

/// Recursively walk a JSON Schema and assert every `pattern` / `patternProperties`
/// regex is bounded and free of catastrophic-backtracking structure.
/// Does NOT skip a property literally named `"pattern"` (RUN-SEC-066).
pub fn assert_safe_json_schema(schema: &Value) -> Result<(), String> {
    let mut budget = RegexWorkBudget {
        left: MAX_REGEX_WORK,
    };
    let mut pattern_count = 0usize;

    fn walk(
        node: &Value,
        depth: usize,
        pattern_count: &mut usize,
        budget: &mut RegexWorkBudget,
    ) -> Result<(), String> {
        if depth > MAX_SCHEMA_DEPTH {
            return Err("JSON Schema nesting is too deep".to_string());
        }
        match node {
            Value::Array(arr) => {
                for child in arr {
                    walk(child, depth + 1, pattern_count, budget)?;
                }
            }
            Value::Object(obj) => {
                let mut check_pattern = |p: &str| -> Result<(), String> {
                    *pattern_count += 1;
                    if *pattern_count > MAX_PATTERN_COUNT {
                        return Err(format!(
                            "JSON Schema declares more than {MAX_PATTERN_COUNT} regex patterns"
                        ));
                    }
                    if is_dangerous_regex_pattern(p, budget) {
                        return Err(
                            "JSON Schema contains a regex pattern with catastrophic-backtracking structure or excessive length; rewrite the pattern to avoid nested/adjacent unbounded quantifiers"
                                .to_string(),
                        );
                    }
                    Ok(())
                };

                if let Some(Value::String(pat)) = obj.get("pattern") {
                    check_pattern(pat)?;
                }
                if let Some(Value::Object(pp)) = obj.get("patternProperties") {
                    for key in pp.keys() {
                        check_pattern(key)?;
                    }
                }
                for value in obj.values() {
                    walk(value, depth + 1, pattern_count, budget)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    walk(schema, 0, &mut pattern_count, &mut budget)
}
