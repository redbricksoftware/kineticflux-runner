use std::collections::{HashMap, HashSet};

use serde::Deserialize;

const SEARCH_BUDGET: usize = 2_000;
const NARROW: usize = 8;

const NONE: u32 = 0;
const SUCCEEDED: u32 = 1;
const FAILED: u32 = 2;
const FIRST_OUTPUT: u32 = 3;

#[derive(Debug, Clone, Deserialize)]
pub struct JoinStep {
    pub id: String,
    #[serde(rename = "exclusiveOutputs", default)]
    pub exclusive_outputs: Vec<String>,
    #[serde(rename = "deadOutputs", default)]
    pub dead_outputs: Vec<String>,
    #[serde(default)]
    pub needs: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JoinEdge {
    pub from: String,
    pub output: String,
    pub to: String,
    pub input: String,
    #[serde(rename = "isError", default)]
    pub is_error: bool,
}

#[derive(Clone, Copy)]
struct Demand {
    node: usize,
    outcome: u32,
}

struct Choice {
    node: usize,
    next: usize,
    trail: usize,
    key: String,
}

fn combine(a: u32, b: u32) -> u32 {
    if a == b || b == NONE {
        return a;
    }
    if a == NONE {
        return b;
    }
    if a == FAILED || b == FAILED {
        return NONE;
    }
    if a == SUCCEEDED {
        return b;
    }
    if b == SUCCEEDED {
        a
    } else {
        NONE
    }
}

struct Search {
    options: Vec<Vec<Vec<Demand>>>,
    easy: Vec<bool>,
    known: HashMap<String, bool>,
    open: Vec<u32>,
    open_nodes: Vec<usize>,
    hard_count: usize,
}

impl Search {
    fn new() -> Self {
        Self {
            options: Vec::new(),
            easy: Vec::new(),
            known: HashMap::new(),
            open: Vec::new(),
            open_nodes: Vec::new(),
            hard_count: 0,
        }
    }

    fn is_easy(&self, node: usize, outcome: u32) -> bool {
        outcome == SUCCEEDED && self.easy[node]
    }

    fn add(&mut self, options: Vec<Vec<Demand>>) -> usize {
        let is_e = options.iter().any(|opt| opt.iter().all(|d| self.is_easy(d.node, d.outcome)));
        self.options.push(options);
        self.easy.push(is_e);
        self.open.push(NONE);
        self.options.len() - 1
    }

    fn set(&mut self, node: usize, outcome: u32, trail: Option<&mut Vec<(usize, u32)>>) {
        let before = self.open[node];
        if before == outcome {
            return;
        }
        if let Some(t) = trail {
            t.push((node, before));
        }
        if before != NONE && !self.is_easy(node, before) {
            self.hard_count -= 1;
        }
        if outcome != NONE && !self.is_easy(node, outcome) {
            self.hard_count += 1;
        }
        self.open[node] = outcome;
        if before != NONE && outcome != NONE {
            return;
        }
        let mut at = self.open_nodes.len();
        while at > 0 && self.open_nodes[at - 1] >= node {
            at -= 1;
        }
        if outcome == NONE {
            self.open_nodes.remove(at);
        } else {
            self.open_nodes.insert(at, node);
        }
    }

    fn demand_all(&mut self, demands: &[Demand], trail: &mut Vec<(usize, u32)>) -> bool {
        for d in demands {
            let combined = combine(self.open[d.node], d.outcome);
            if combined == NONE {
                return false;
            }
            self.set(d.node, combined, Some(trail));
        }
        true
    }

    fn undo(&mut self, trail: &mut Vec<(usize, u32)>, len: usize) {
        while trail.len() > len {
            let (node, outcome) = trail.pop().unwrap();
            self.set(node, outcome, None);
        }
    }

    fn state_key(&self) -> String {
        let mut s = String::new();
        for (i, &n) in self.open_nodes.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("{n}:{}", self.open[n]));
        }
        s
    }

    fn can_meet(&mut self, demands: &[Demand]) -> Option<bool> {
        let mut trail = Vec::new();
        let mut choices: Vec<Choice> = Vec::new();
        let mut steps = 0usize;
        let mut consistent = self.demand_all(demands, &mut trail);
        let mut result: Option<bool> = None;

        while result.is_none() {
            if consistent {
                if self.hard_count == 0 {
                    result = Some(true);
                    break;
                }
                let node = *self.open_nodes.last().unwrap();
                let opt_len = self.options[node].len();
                let remember = opt_len != 1 || self.open_nodes.len() <= NARROW;
                if !remember {
                    self.set(node, NONE, Some(&mut trail));
                    let first_opt = self.options[node][0].clone();
                    consistent = self.demand_all(&first_opt, &mut trail);
                    continue;
                }
                let key = self.state_key();
                match self.known.get(&key).copied() {
                    Some(true) => {
                        result = Some(true);
                        break;
                    }
                    None => {
                        if opt_len > 1 {
                            steps += 1;
                            if steps > SEARCH_BUDGET {
                                break;
                            }
                        }
                        choices.push(Choice { node, next: 0, trail: trail.len(), key });
                    }
                    Some(false) => {}
                }
            }
            loop {
                let Some(choice) = choices.last_mut() else {
                    result = Some(false);
                    break;
                };
                self.undo(&mut trail, choice.trail);
                let next_idx = choice.next;
                choice.next += 1;
                if next_idx < self.options[choice.node].len() {
                    let c_node = choice.node;
                    let opt = self.options[c_node][next_idx].clone();
                    self.set(c_node, NONE, Some(&mut trail));
                    consistent = self.demand_all(&opt, &mut trail);
                    break;
                }
                let key = choice.key.clone();
                self.known.insert(key, false);
                choices.pop();
            }
        }
        if result == Some(true) {
            for c in &choices {
                self.known.insert(c.key.clone(), true);
            }
        }
        self.undo(&mut trail, 0);
        result
    }
}

fn topological_order<'a>(steps: &'a [JoinStep], edges: &[JoinEdge], incoming: &HashMap<&str, Vec<&JoinEdge>>) -> Vec<&'a JoinStep> {
    let mut waiting: HashMap<&str, usize> = steps
        .iter()
        .map(|s| (s.id.as_str(), incoming.get(s.id.as_str()).map_or(0, Vec::len)))
        .collect();
    let mut outgoing: HashMap<&str, Vec<&JoinEdge>> = steps.iter().map(|s| (s.id.as_str(), Vec::new())).collect();
    for e in edges {
        if waiting.contains_key(e.to.as_str()) {
            if let Some(list) = outgoing.get_mut(e.from.as_str()) {
                list.push(e);
            }
        }
    }
    let by_id: HashMap<&str, &JoinStep> = steps.iter().map(|s| (s.id.as_str(), s)).collect();
    let mut order: Vec<&JoinStep> = steps
        .iter()
        .filter(|s| waiting.get(s.id.as_str()).copied().unwrap_or(0) == 0)
        .collect();
    let mut i = 0;
    while i < order.len() {
        let cur_id = order[i].id.as_str();
        i += 1;
        if let Some(outs) = outgoing.get(cur_id) {
            for e in outs {
                if let Some(left) = waiting.get_mut(e.to.as_str()) {
                    *left -= 1;
                    if *left == 0 {
                        if let Some(&s) = by_id.get(e.to.as_str()) {
                            order.push(s);
                        }
                    }
                }
            }
        }
    }
    order
}

/// Exact port of `analyzeJoins` from `shared-dto/src/flow-graph/joinAnalysis.ts`.
/// Returns the set of vertex IDs that are success joins (run on normal success even though they have error edges).
pub fn analyze_joins(steps: &[JoinStep], edges: &[JoinEdge]) -> HashSet<String> {
    let mut search = Search::new();
    let mut success_joins: HashSet<String> = HashSet::new();
    let by_id: HashMap<&str, &JoinStep> = steps.iter().map(|s| (s.id.as_str(), s)).collect();
    let mut incoming: HashMap<&str, Vec<&JoinEdge>> = steps.iter().map(|s| (s.id.as_str(), Vec::new())).collect();
    for e in edges {
        if by_id.contains_key(e.from.as_str()) {
            if let Some(list) = incoming.get_mut(e.to.as_str()) {
                list.push(e);
            }
        }
    }
    let mut error_only: HashSet<&str> = HashSet::new();
    let order = topological_order(steps, edges, &incoming);

    let deliver = |edge: &JoinEdge, node_of: &HashMap<&str, usize>| -> Vec<Vec<Demand>> {
        let Some(&node) = node_of.get(edge.from.as_str()) else {
            return Vec::new();
        };
        if edge.is_error {
            return vec![vec![Demand { node, outcome: FAILED }]];
        }
        let step = by_id[edge.from.as_str()];
        if step.dead_outputs.iter().any(|d| d == &edge.output) {
            return Vec::new();
        }
        if let Some(pos) = step.exclusive_outputs.iter().position(|o| o == &edge.output) {
            vec![vec![Demand { node, outcome: FIRST_OUTPUT + pos as u32 }]]
        } else {
            vec![vec![Demand { node, outcome: SUCCEEDED }]]
        }
    };

    let all_of = |list: &[&JoinEdge], node_of: &HashMap<&str, usize>| -> Option<Vec<Demand>> {
        let mut flat = Vec::new();
        for e in list {
            let opts = deliver(e, node_of);
            if opts.is_empty() {
                return None;
            }
            flat.extend_from_slice(&opts[0]);
        }
        Some(flat)
    };

    let mut starts: HashMap<&str, usize> = HashMap::new();
    for step in order {
        let into = &incoming[step.id.as_str()];
        let errors: Vec<&JoinEdge> = into
            .iter()
            .copied()
            .filter(|e| e.is_error || error_only.contains(e.from.as_str()))
            .collect();
        let data: Vec<&JoinEdge> = into
            .iter()
            .copied()
            .filter(|e| !e.is_error && !error_only.contains(e.from.as_str()))
            .collect();
        let all_data = all_of(&data, &starts);

        let ways = if errors.is_empty() {
            match all_data {
                Some(d) => vec![d],
                None => Vec::new(),
            }
        } else {
            let any_err_opts: Vec<Vec<Demand>> = errors.iter().flat_map(|e| deliver(e, &starts)).collect();
            let any_err = Demand { node: search.add(any_err_opts), outcome: SUCCEEDED };
            let mut runs_on_success = false;
            if !data.is_empty() {
                if let Some(ref ad) = all_data {
                    if search.can_meet(ad) == Some(true) {
                        let mut both = ad.clone();
                        both.push(any_err);
                        if search.can_meet(&both) == Some(false) {
                            runs_on_success = true;
                        }
                    }
                }
            }
            if runs_on_success {
                success_joins.insert(step.id.clone());
            } else {
                error_only.insert(step.id.as_str());
            }

            let mut out_ways: Vec<Vec<Demand>> = Vec::new();
            if runs_on_success {
                if let Some(ad) = all_data {
                    out_ways.push(ad);
                }
            }
            let stands_in = data.iter().any(|d| errors.iter().any(|e| e.input == d.input));
            if !runs_on_success || stands_in {
                let mut seen_inputs: Vec<&str> = Vec::new();
                for d in &data {
                    if !seen_inputs.contains(&d.input.as_str()) {
                        seen_inputs.push(d.input.as_str());
                    }
                }
                let mut err_way = vec![any_err];
                for inp in seen_inputs {
                    let own_data: Vec<&JoinEdge> = data.iter().copied().filter(|e| e.input == inp).collect();
                    let own_err: Vec<&JoinEdge> = errors.iter().copied().filter(|e| e.input == inp).collect();
                    let mut inp_opts: Vec<Vec<Demand>> = Vec::new();
                    if let Some(od) = all_of(&own_data, &starts) {
                        inp_opts.push(od);
                    }
                    for oe in own_err {
                        inp_opts.extend(deliver(oe, &starts));
                    }
                    err_way.push(Demand { node: search.add(inp_opts), outcome: SUCCEEDED });
                }
                out_ways.push(err_way);
            }
            out_ways
        };

        let nid = search.add(ways);
        starts.insert(step.id.as_str(), nid);
    }

    success_joins
}
