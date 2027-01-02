//! Automaton-based backtracking work estimator.
//!
//! Ported from `runner/src/components/shared/regexCost.ts`.
//!
//! Work is the number of ways to read the same text. Two ways part somewhere and
//! meet again at the same place of the pattern. When that can happen in a circle,
//! there are 2^n ways. When it can only happen a few times in a row, the work is
//! bounded by a small power of the length.

use std::collections::{HashMap, HashSet};

use super::char_sets::{
    char_set_is_empty, char_set_of_class, char_set_of_code, char_set_of_escape, escape_length,
    full_char_set, intersect_char_sets, CharSet,
};

const LOOPS_MEET: usize = 3;
const FEW_MEET: usize = 1;
const MAX_MEETINGS: usize = 3;
const MAX_READINGS: usize = 5_000;
const MAX_POSITIONS: usize = 250;
const MAX_DEPTH: usize = 64;
const MAX_COPIES: usize = 64;
const MAX_WORK: i64 = 60_000;

#[derive(Debug, Clone, Copy)]
struct Limits {
    meetings: usize,
    readings: usize,
}

const BEARABLE: Limits = Limits {
    meetings: MAX_MEETINGS,
    readings: MAX_READINGS,
};
const LINEAR: Limits = Limits {
    meetings: FEW_MEET,
    readings: 50,
};

struct NotFollowed;

pub struct RegexWorkBudget {
    pub left: i64,
}

impl Default for RegexWorkBudget {
    fn default() -> Self {
        Self { left: 120_000 }
    }
}

struct Work<'a> {
    budget: &'a mut RegexWorkBudget,
    left: i64,
}

impl<'a> Work<'a> {
    fn new(budget: &'a mut RegexWorkBudget) -> Self {
        let left = MAX_WORK.min(budget.left);
        Self { budget, left }
    }

    fn tick(&mut self) -> Result<(), NotFollowed> {
        self.budget.left -= 1;
        self.left -= 1;
        if self.left < 0 {
            Err(NotFollowed)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone)]
struct Part {
    first: Vec<usize>,
    last: Vec<usize>,
    empty: bool,
}

#[derive(Clone)]
enum Node {
    Char(CharSet),
    Nothing,
    Begin,
    All(Vec<Node>),
    Any(Vec<Node>),
    Repeat {
        body: Box<Node>,
        min: usize,
        max: Option<usize>, // None = Infinity
    },
    Ahead(Box<Node>),
}

fn begins_anywhere(tree: Node) -> Node {
    Node::All(vec![
        Node::Repeat {
            body: Box::new(Node::Char(full_char_set())),
            min: 0,
            max: None,
        },
        tree,
    ])
}

fn is_anchored(node: &Node) -> bool {
    match node {
        Node::Begin => true,
        Node::Any(parts) => parts.iter().all(is_anchored),
        Node::All(parts) => parts.first().is_some_and(is_anchored),
        Node::Repeat { body, min, .. } => *min > 0 && is_anchored(body),
        _ => false,
    }
}

fn parse_quantifier(slice: &[char]) -> Option<(usize, usize, Option<usize>)> {
    let first = *slice.first()?;
    match first {
        '*' => Some((1, 0, None)),
        '+' => Some((1, 1, None)),
        '?' => Some((1, 0, Some(1))),
        '{' => {
            let mut idx = 1usize;
            let limit = slice.len().min(40);
            let least_start = idx;
            while idx < limit && slice[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx == least_start {
                return None;
            }
            let least_str: String = slice[least_start..idx].iter().collect();
            let min = least_str.parse::<usize>().ok()?;
            if slice.get(idx) == Some(&'}') {
                return Some((idx + 1, min, Some(min)));
            }
            if slice.get(idx) != Some(&',') {
                return None;
            }
            idx += 1;
            let most_start = idx;
            while idx < limit && slice[idx].is_ascii_digit() {
                idx += 1;
            }
            if slice.get(idx) != Some(&'}') {
                return None;
            }
            let max = if idx == most_start {
                None
            } else {
                let most_str: String = slice[most_start..idx].iter().collect();
                Some(most_str.parse::<usize>().ok()?)
            };
            Some((idx + 1, min, max))
        }
        _ => None,
    }
}

fn parse_group_prefix(slice: &[char]) -> (usize, bool, bool) {
    // Returns (len, is_lookaround, is_lookbehind)
    if slice.get(1) != Some(&'?') {
        return (1, false, false);
    }
    match slice.get(2) {
        Some(':') => (3, false, false),
        Some('=') | Some('!') => (3, true, false),
        Some('<') => match slice.get(3) {
            Some('=') | Some('!') => (4, true, true),
            _ => {
                if let Some(rel) = slice[3..].iter().position(|&c| c == '>') {
                    (3 + rel + 1, false, false)
                } else {
                    (1, false, false)
                }
            }
        },
        _ => (1, false, false),
    }
}

struct Parser<'a> {
    pattern: &'a [char],
    i: usize,
    behind: Vec<Node>,
    lookarounds: usize,
    repeats: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn alternatives(&mut self) -> Result<Node, NotFollowed> {
        let mut options = vec![self.sequence()?];
        while self.pattern.get(self.i) == Some(&'|') {
            self.i += 1;
            options.push(self.sequence()?);
        }
        Ok(if options.len() == 1 {
            options.pop().unwrap()
        } else {
            Node::Any(options)
        })
    }

    fn sequence(&mut self) -> Result<Node, NotFollowed> {
        let mut parts = Vec::new();
        while self.i < self.pattern.len()
            && self.pattern[self.i] != '|'
            && self.pattern[self.i] != ')'
        {
            parts.push(self.quantified()?);
        }
        Ok(Node::All(parts))
    }

    fn quantified(&mut self) -> Result<Node, NotFollowed> {
        let before = self.lookarounds;
        let body = self.atom()?;
        let Some((qlen, min, max)) = parse_quantifier(&self.pattern[self.i..]) else {
            return Ok(body);
        };
        self.i += qlen;
        if self.pattern.get(self.i) == Some(&'?') {
            self.i += 1;
        }
        if self.lookarounds > before && max.is_none_or(|m| m > 1) {
            return Err(NotFollowed);
        }
        self.repeats += 1;
        if self.repeats > MAX_POSITIONS {
            return Err(NotFollowed);
        }
        Ok(Node::Repeat {
            body: Box::new(body),
            min,
            max,
        })
    }

    fn atom(&mut self) -> Result<Node, NotFollowed> {
        let Some(&ch) = self.pattern.get(self.i) else {
            return Err(NotFollowed);
        };
        if ch == '(' {
            let (kind_len, is_lookaround, is_lookbehind) = parse_group_prefix(&self.pattern[self.i..]);
            if self.pattern.get(self.i + 1) == Some(&'?') && kind_len == 1 {
                return Err(NotFollowed);
            }
            self.depth += 1;
            if self.depth > MAX_DEPTH {
                return Err(NotFollowed);
            }
            self.i += kind_len;
            let body = self.alternatives()?;
            self.depth -= 1;
            if self.pattern.get(self.i) != Some(&')') {
                return Err(NotFollowed);
            }
            self.i += 1;
            if !is_lookaround {
                return Ok(body);
            }
            self.lookarounds += 1;
            if !is_lookbehind {
                return Ok(Node::Ahead(Box::new(body)));
            }
            self.behind.push(body);
            return Ok(Node::Nothing);
        }
        if ch == '[' {
            let mut end = self.i + 1;
            while end < self.pattern.len() && self.pattern[end] != ']' {
                end += if self.pattern[end] == '\\' { 2 } else { 1 };
            }
            let slice_end = (end + 1).min(self.pattern.len());
            let source = &self.pattern[self.i..slice_end];
            self.i = slice_end;
            return Ok(Node::Char(char_set_of_class(source)));
        }
        if ch == '\\' {
            let w = escape_length(self.pattern, self.i);
            let source = &self.pattern[self.i..(self.i + w).min(self.pattern.len())];
            if source.len() >= 2 && (matches!(source[1], '1'..='9' | 'k')) {
                return Err(NotFollowed);
            }
            self.i += source.len();
            if source.len() == 2 && matches!(source[1], 'b' | 'B') {
                return Ok(Node::Nothing);
            }
            return Ok(Node::Char(char_set_of_escape(source)));
        }
        self.i += 1;
        if ch == '^' {
            return Ok(Node::Begin);
        }
        if ch == '$' {
            return Ok(Node::Nothing);
        }
        Ok(Node::Char(if ch == '.' {
            full_char_set()
        } else {
            char_set_of_code(ch as u32)
        }))
    }
}

fn parse(pattern: &str) -> Result<(Node, Vec<Node>), NotFollowed> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut parser = Parser {
        pattern: &chars,
        i: 0,
        behind: Vec::new(),
        lookarounds: 0,
        repeats: 0,
        depth: 0,
    };
    let tree = parser.alternatives()?;
    if parser.i < chars.len() {
        return Err(NotFollowed);
    }
    Ok((tree, parser.behind))
}

struct Automaton {
    sets: Vec<CharSet>,
    next: Vec<HashMap<usize, usize>>,
    start: Vec<usize>,
}

impl Automaton {
    fn build(tree: &Node, work: &mut Work<'_>) -> Result<Self, NotFollowed> {
        let mut a = Self {
            sets: Vec::new(),
            next: Vec::new(),
            start: Vec::new(),
        };
        let p = a.add(tree, work)?;
        a.start = p.first;
        Ok(a)
    }

    fn link(&mut self, from: &Part, to: &Part, work: &mut Work<'_>) -> Result<(), NotFollowed> {
        for &p in &from.last {
            for &q in &to.first {
                work.tick()?;
                *self.next[p].entry(q).or_insert(0) += 1;
            }
        }
        Ok(())
    }

    fn then(&mut self, a: Part, b: Part, work: &mut Work<'_>) -> Result<Part, NotFollowed> {
        self.link(&a, &b, work)?;
        let first = if a.empty {
            let mut v = a.first;
            v.extend(b.first);
            v
        } else {
            a.first
        };
        let last = if b.empty {
            let mut v = a.last;
            v.extend(b.last);
            v
        } else {
            b.last
        };
        Ok(Part {
            first,
            last,
            empty: a.empty && b.empty,
        })
    }

    fn add(&mut self, node: &Node, work: &mut Work<'_>) -> Result<Part, NotFollowed> {
        work.tick()?;
        match node {
            Node::Nothing | Node::Begin => Ok(Part {
                first: Vec::new(),
                last: Vec::new(),
                empty: true,
            }),
            Node::Char(set) => {
                self.sets.push(*set);
                if self.sets.len() > MAX_POSITIONS || char_set_is_empty(*set) {
                    return Err(NotFollowed);
                }
                self.next.push(HashMap::new());
                let at = self.sets.len() - 1;
                Ok(Part {
                    first: vec![at],
                    last: vec![at],
                    empty: false,
                })
            }
            Node::Any(parts) => {
                let mut first = Vec::new();
                let mut last = Vec::new();
                let mut empty = false;
                for p in parts {
                    let built = self.add(p, work)?;
                    first.extend(built.first);
                    last.extend(built.last);
                    empty = empty || built.empty;
                }
                Ok(Part { first, last, empty })
            }
            Node::Ahead(body) => {
                let built = self.add(body, work)?;
                Ok(Part {
                    first: built.first,
                    last: Vec::new(),
                    empty: true,
                })
            }
            Node::All(parts) => {
                let mut whole = Part {
                    first: Vec::new(),
                    last: Vec::new(),
                    empty: true,
                };
                for p in parts {
                    let built = self.add(p, work)?;
                    whole = self.then(whole, built, work)?;
                }
                Ok(whole)
            }
            Node::Repeat { body, min, max } => {
                let mut whole = Part {
                    first: Vec::new(),
                    last: Vec::new(),
                    empty: true,
                };
                let loops = max.is_none_or(|m| m > MAX_COPIES);
                let fixed = if loops {
                    min.saturating_sub(1).min(MAX_COPIES)
                } else {
                    (*min).min(MAX_COPIES)
                };
                for _ in 0..fixed {
                    let b = self.add(body, work)?;
                    whole = self.then(whole, b, work)?;
                }
                if loops {
                    let round = self.add(body, work)?;
                    self.link(&round, &round, work)?;
                    let r_empty = round.empty || *min == 0;
                    return self.then(
                        whole,
                        Part {
                            first: round.first,
                            last: round.last,
                            empty: r_empty,
                        },
                        work,
                    );
                }
                let count = max.unwrap().saturating_sub(*min);
                let mut optional = Vec::with_capacity(count);
                for _ in 0..count {
                    optional.push(self.add(body, work)?);
                }
                let mut rest = Part {
                    first: Vec::new(),
                    last: Vec::new(),
                    empty: true,
                };
                for round in optional.into_iter().rev() {
                    let t = self.then(round, rest, work)?;
                    rest = Part {
                        first: t.first,
                        last: t.last,
                        empty: true,
                    };
                }
                self.then(whole, rest, work)
            }
        }
    }
}

fn positions_in_loops(next: &[HashMap<usize, usize>], work: &mut Work<'_>) -> Result<Vec<bool>, NotFollowed> {
    let mut out = Vec::with_capacity(next.len());
    for (p, after) in next.iter().enumerate() {
        let mut reached = HashSet::new();
        let mut open: Vec<usize> = after.keys().copied().collect();
        let mut in_loop = false;
        while let Some(q) = open.pop() {
            work.tick()?;
            if q == p {
                in_loop = true;
                break;
            }
            if !reached.insert(q) {
                continue;
            }
            open.extend(next[q].keys().copied());
        }
        out.push(in_loop);
    }
    Ok(out)
}

fn meetings(
    automaton: &Automaton,
    overlap: &[Vec<bool>],
    work: &mut Work<'_>,
) -> Result<Option<usize>, NotFollowed> {
    // Returns Ok(None) for Infinity.
    let size = automaton.next.len();
    let in_loop = positions_in_loops(&automaton.next, work)?;
    let key = |p: usize, q: usize, loops: bool| -> usize {
        (p.min(q) * size + p.max(q)) * 2 + usize::from(loops)
    };
    let step = |from: &[(usize, usize)],
                to: &[(usize, usize)],
                apart: bool,
                loops: bool,
                work: &mut Work<'_>|
     -> Result<Vec<(usize, usize)>, NotFollowed> {
        let mut out = Vec::new();
        for (i, &(p, ways)) in from.iter().enumerate() {
            for (k, &(q, _)) in to.iter().enumerate() {
                work.tick()?;
                if (!apart && k < i) || !overlap[p][q] {
                    continue;
                }
                if p != q {
                    let l = (apart && loops) || (in_loop[p] && in_loop[q]);
                    out.push((key(p, q, l), 0));
                } else {
                    let cost = if apart {
                        if loops {
                            LOOPS_MEET
                        } else {
                            FEW_MEET
                        }
                    } else if ways > 1 {
                        FEW_MEET
                    } else {
                        0
                    };
                    out.push((key(p, p, false), cost));
                }
            }
        }
        Ok(out)
    };

    let after: Vec<Vec<(usize, usize)>> = automaton
        .next
        .iter()
        .map(|m| m.iter().map(|(&k, &v)| (k, v)).collect())
        .collect();
    let begin: Vec<(usize, usize)> = automaton.start.iter().map(|&p| (p, 1)).collect();

    let mut order: HashMap<usize, usize> = HashMap::new();
    let mut low: HashMap<usize, usize> = HashMap::new();
    let mut group: HashMap<usize, usize> = HashMap::new();
    let mut most: Vec<usize> = Vec::new();
    let mut members: Vec<usize> = Vec::new();
    let mut steps: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
    let mut path: Vec<(usize, usize)> = Vec::new();

    let enter = |node: usize,
                     order: &mut HashMap<usize, usize>,
                     low: &mut HashMap<usize, usize>,
                     members: &mut Vec<usize>,
                     steps: &mut HashMap<usize, Vec<(usize, usize)>>,
                     path: &mut Vec<(usize, usize)>,
                     work: &mut Work<'_>|
     -> Result<(), NotFollowed> {
        for _ in 0..4 {
            work.tick()?;
        }
        let ord = order.len();
        order.insert(node, ord);
        low.insert(node, ord);
        members.push(node);
        let pair = node >> 1;
        let p = pair / size;
        let q = pair % size;
        let st = step(&after[p], &after[q], p != q, (node & 1) == 1, work)?;
        steps.insert(node, st);
        path.push((node, 0));
        Ok(())
    };

    let from = step(&begin, &begin, false, false, work)?;
    for &(root, _) in &from {
        if order.contains_key(&root) {
            continue;
        }
        enter(
            root,
            &mut order,
            &mut low,
            &mut members,
            &mut steps,
            &mut path,
            work,
        )?;
        while let Some((top_node, top_at)) = path.last_mut() {
            let cur_node = *top_node;
            let cur_at = *top_at;
            *top_at += 1;
            if let Some(&(to, _)) = steps.get(&cur_node).and_then(|s| s.get(cur_at)) {
                if !order.contains_key(&to) {
                    enter(
                        to,
                        &mut order,
                        &mut low,
                        &mut members,
                        &mut steps,
                        &mut path,
                        work,
                    )?;
                } else if !group.contains_key(&to) {
                    let to_ord = order[&to];
                    if let Some(lv) = low.get_mut(&cur_node) {
                        *lv = (*lv).min(to_ord);
                    }
                }
                continue;
            }
            path.pop();
            let cur_low = low[&cur_node];
            if let Some(&(above, _)) = path.last() {
                if let Some(lv) = low.get_mut(&above) {
                    *lv = (*lv).min(cur_low);
                }
            }
            if cur_low != order[&cur_node] {
                continue;
            }
            let pos = members.iter().rposition(|&m| m == cur_node).unwrap();
            let found: Vec<usize> = members.drain(pos..).collect();
            let gid = most.len();
            for &m in &found {
                group.insert(m, gid);
            }
            let mut total = 0usize;
            for &m in &found {
                for &(target, cost) in &steps[&m] {
                    let tg = group[&target];
                    if tg != gid {
                        total = total.max(cost + most[tg]);
                    } else if cost > 0 {
                        return Ok(None); // Infinity
                    }
                }
            }
            most.push(total);
        }
    }

    let mut best = 0usize;
    for &(node, cost) in &from {
        best = best.max(cost + most[group[&node]]);
    }
    Ok(Some(best))
}

fn is_cheap(automaton: &Automaton, work: &mut Work<'_>, max: Limits) -> Result<bool, NotFollowed> {
    let size = automaton.sets.len();
    let mut kinds: HashMap<CharSet, CharSet> = HashMap::new();
    for &set in &automaton.sets {
        kinds.insert(set, set);
    }
    let kind_list: Vec<CharSet> = kinds.keys().copied().collect();
    let mut rows: HashMap<CharSet, Vec<bool>> = HashMap::new();
    for &a in &kind_list {
        let mut meets = HashSet::new();
        for &b in &kind_list {
            if !char_set_is_empty(intersect_char_sets(a, b)) {
                meets.insert(b);
            }
        }
        let row: Vec<bool> = automaton.sets.iter().map(|s| meets.contains(s)).collect();
        rows.insert(a, row);
    }
    let overlap: Vec<Vec<bool>> = automaton
        .sets
        .iter()
        .map(|s| rows[s].clone())
        .collect();
    match meetings(automaton, &overlap, work)? {
        None => return Ok(false),
        Some(m) if m > max.meetings => return Ok(false),
        Some(_) => {}
    }

    for row in rows.values() {
        let mut readings: HashMap<usize, usize> = automaton.start.iter().map(|&p| (p, 1)).collect();
        for _ in 0..size.min(60) {
            if readings.is_empty() {
                break;
            }
            let mut after: HashMap<usize, usize> = HashMap::new();
            let mut total = 0usize;
            for (&p, &ways) in &readings {
                if !row[p] {
                    continue;
                }
                total = total.saturating_add(ways);
                for (&q, &more) in &automaton.next[p] {
                    work.tick()?;
                    let entry = after.entry(q).or_insert(0);
                    *entry = entry.saturating_add(ways.saturating_mul(more));
                }
            }
            if total > max.readings {
                return Ok(false);
            }
            readings = after;
        }
    }
    Ok(true)
}

/// Is the work of this pattern bearable for a long text? `None`: not known (unmodelled or invalid).
pub fn is_cheap_regex(pattern: &str, budget: &mut RegexWorkBudget) -> Option<bool> {
    is_cheap_regex_with_limits(pattern, budget, BEARABLE)
}

fn is_cheap_regex_with_limits(
    pattern: &str,
    budget: &mut RegexWorkBudget,
    max: Limits,
) -> Option<bool> {
    // Reject malformed syntax just like `new RegExp(pattern, 'u')` does in Node.
    let (tree, behind) = parse(pattern).ok()?;
    let mut work = Work::new(budget);
    let mut parts = Vec::with_capacity(1 + behind.len());
    parts.push(tree);
    parts.extend(behind);
    for part in parts {
        let rooted = if is_anchored(&part) {
            part
        } else {
            begins_anywhere(part)
        };
        let automaton = Automaton::build(&rooted, &mut work).ok()?;
        match is_cheap(&automaton, &mut work, max) {
            Ok(true) => {}
            Ok(false) => return Some(false),
            Err(NotFollowed) => return None,
        }
    }
    Some(true)
}

/// Is it proven that this replacement ends soon?
pub fn is_quick_regex(pattern: &str, flags: &str, text_length: usize) -> bool {
    if flags.chars().any(|c| matches!(c, 'i' | 'm' | 's')) {
        return false;
    }
    let mut budget = RegexWorkBudget { left: MAX_WORK };
    let max = if text_length > 5_000 {
        LINEAR
    } else {
        BEARABLE
    };
    is_cheap_regex_with_limits(pattern, &mut budget, max) == Some(true)
}
