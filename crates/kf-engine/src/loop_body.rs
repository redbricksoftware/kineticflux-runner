//! Exact port of `shared-dto/src/flow-graph/loopBody.ts` and the scope/topological-sort
//! logic of `runner/src/engine/graph.ts`.
//!
//! Computes:
//! - which scopes (outer flow `None` or loop body `Some(loop_id)`) each vertex runs in
//! - which incoming edges count for each vertex in each scope
//! - the body vertex set of each loop (including nested loops)
//! - `sources_of(loop_id)`: outer steps whose outputs a loop's body reads (must run before the loop)
//! - late error-handler detection & `is_beside_loops`
//! - `iteration_path` disambiguation (`L{sha256(scope)[..12]}.{path}`) for dual-loop / late steps
//! - `is_failure_unseen`
//! - Kahn topological sort with cycle detection (`ENGINE_CYCLE_DETECTED`)

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::engine::{SnapshotEdge, SnapshotNode};

/// The id of a Loop for its body, `None` for the outer flow itself.
pub type Scope = Option<String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopPair {
    pub loop_id: String,
    pub end_id: String,
}

#[derive(Debug, Clone)]
pub struct LoopGraphEdge {
    pub edge_idx: usize,
    pub from: String,
    pub output: String,
    pub to: String,
    pub input: String,
    pub is_error: bool,
}

#[derive(Debug, Clone)]
pub struct GraphError {
    pub code: &'static str,
    pub message: String,
}

impl GraphError {
    pub fn invalid_graph(message: impl Into<String>) -> Self {
        Self {
            code: "ENGINE_INVALID_GRAPH",
            message: message.into(),
        }
    }
    pub fn cycle(message: impl Into<String>) -> Self {
        Self {
            code: "ENGINE_CYCLE_DETECTED",
            message: message.into(),
        }
    }
}

/// Ordered set helper preserving insertion order (matching JS `Set`).
#[derive(Debug, Clone, Default)]
pub struct OrderedSet<T: Eq + std::hash::Hash + Clone> {
    items: Vec<T>,
    seen: HashSet<T>,
}

impl<T: Eq + std::hash::Hash + Clone> OrderedSet<T> {
    fn insert(&mut self, value: T) -> bool {
        if self.seen.insert(value.clone()) {
            self.items.push(value);
            true
        } else {
            false
        }
    }

    pub fn contains<Q>(&self, value: &Q) -> bool
    where
        T: std::borrow::Borrow<Q>,
        Q: Eq + std::hash::Hash + ?Sized,
    {
        self.seen.contains(value)
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.items.iter()
    }
}

fn reach<F>(from: Vec<String>, next: F) -> OrderedSet<String>
where
    F: Fn(&str) -> Vec<String>,
{
    let mut seen = OrderedSet::default();
    for id in from {
        seen.insert(id);
    }
    let mut idx = 0;
    while idx < seen.items.len() {
        let cur = seen.items[idx].clone();
        idx += 1;
        for other in next(&cur) {
            seen.insert(other);
        }
    }
    seen
}

#[derive(Debug, Clone)]
struct Source {
    edge_idx: usize,
    /// The scope the value comes from: the one asked for, or one around it.
    scope: Scope,
}

#[derive(Debug, Clone)]
pub struct LoopScopes {
    scopes: HashMap<String, Vec<Scope>>,
    /// Per step -> per scope -> list of edge indices (matching JS `Map<string, Map<Scope, readonly E[]>>`).
    kept: HashMap<String, Vec<(Scope, Vec<usize>)>>,
    /// In the order in which the steps were placed: it decides the order in which they are visited.
    bodies: HashMap<String, OrderedSet<String>>,
    sources: HashMap<String, Vec<String>>,
}

const DEFAULT_SCOPE: [Scope; 1] = [None];

impl LoopScopes {
    /// Exact port of `loopScopes()` from `shared-dto/src/flow-graph/loopBody.ts`.
    pub fn compute(loops: &[LoopPair], edges: &[LoopGraphEdge]) -> Self {
        let mut incoming: HashMap<String, Vec<usize>> = HashMap::new();
        let mut outgoing: HashMap<String, Vec<usize>> = HashMap::new();
        for (pos, e) in edges.iter().enumerate() {
            incoming.entry(e.to.clone()).or_default().push(pos);
            outgoing.entry(e.from.clone()).or_default().push(pos);
        }
        let loop_ids: HashSet<String> = loops.iter().map(|l| l.loop_id.clone()).collect();
        let loop_of_end: HashMap<String, String> = loops
            .iter()
            .map(|l| (l.end_id.clone(), l.loop_id.clone()))
            .collect();

        let mut scopes: HashMap<String, Vec<Scope>> = HashMap::new();
        let mut kept: HashMap<String, Vec<(Scope, Vec<usize>)>> = HashMap::new();
        let mut sources: HashMap<String, OrderedSet<String>> = loops
            .iter()
            .map(|l| (l.loop_id.clone(), OrderedSet::default()))
            .collect();
        // Per scope: what comes after what, with a loop in place of the steps in its body.
        let mut later: HashMap<Scope, HashMap<String, OrderedSet<String>>> = HashMap::new();
        let mut behind_of: HashMap<String, HashMap<Scope, HashSet<String>>> = HashMap::new();

        let is_item = |e: &LoopGraphEdge| -> bool {
            loop_ids.contains(&e.from) && e.output == "item"
        };

        let around = |scopes: &HashMap<String, Vec<Scope>>, scope: &str| -> Scope {
            scopes.get(scope).and_then(|v| v.first()).cloned().flatten()
        };

        let chain = |scopes: &HashMap<String, Vec<Scope>>, scope: &Scope| -> Vec<Scope> {
            let mut list = vec![scope.clone()];
            let mut cur = scope.clone();
            while let Some(s) = cur {
                if list.len() > loops.len() {
                    break;
                }
                let next = around(scopes, &s);
                list.push(next.clone());
                cur = next;
            }
            list
        };

        let loop_in = |scopes: &HashMap<String, Vec<Scope>>, outer: &Scope, scope: &Scope| -> String {
            let c = chain(scopes, scope);
            let pos = c.iter().position(|s| s == outer).expect("outer in chain");
            c[pos - 1].clone().expect("loop inside outer")
        };

        let comes_after =
            |later: &HashMap<Scope, HashMap<String, OrderedSet<String>>>,
             scope: &Scope,
             first: &str,
             then: &str|
             -> bool {
                let Some(next) = later.get(scope) else {
                    return false;
                };
                reach(vec![first.to_string()], |id| {
                    next.get(id)
                        .map(|s| s.items.clone())
                        .unwrap_or_default()
                })
                .contains(&then.to_string())
            };

        let order =
            |later: &mut HashMap<Scope, HashMap<String, OrderedSet<String>>>,
             scope: Scope,
             first: String,
             then: String| {
                later
                    .entry(scope)
                    .or_default()
                    .entry(first)
                    .or_default()
                    .insert(then);
            };

        let delivers_in = |scopes: &HashMap<String, Vec<Scope>>, e: &LoopGraphEdge| -> Vec<Scope> {
            if is_item(e) {
                vec![Some(e.from.clone())]
            } else {
                scopes
                    .get(&e.from)
                    .cloned()
                    .unwrap_or_else(|| vec![None])
            }
        };

        let source_in = |scopes: &HashMap<String, Vec<Scope>>,
                         later: &HashMap<Scope, HashMap<String, OrderedSet<String>>>,
                         pos: usize,
                         scope: &Scope,
                         all: &[Scope]|
         -> Option<Source> {
            let edge = &edges[pos];
            let from = delivers_in(scopes, edge);
            let src = all.iter().find(|s| from.contains(s)).cloned();
            if src.is_none() && !from.contains(&None) {
                return None;
            }
            let src_scope = src.unwrap_or(None);
            if src_scope == *scope || is_item(edge) {
                return Some(Source {
                    edge_idx: pos,
                    scope: src_scope,
                });
            }
            let li = loop_in(scopes, &src_scope, scope);
            if comes_after(later, &src_scope, &li, &edge.from) {
                None
            } else {
                Some(Source {
                    edge_idx: pos,
                    scope: src_scope,
                })
            }
        };

        // The loops whose Item and Loop End a step is between.
        let mut within: HashMap<String, Vec<String>> = HashMap::new();
        for lp in loops {
            let items: Vec<String> = outgoing
                .get(&lp.loop_id)
                .map(|list| {
                    list.iter()
                        .filter(|&&pos| edges[pos].output == "item")
                        .map(|&pos| edges[pos].to.clone())
                        .collect()
                })
                .unwrap_or_default();
            let forward = reach(items, |id| {
                if id == lp.end_id {
                    Vec::new()
                } else {
                    outgoing
                        .get(id)
                        .map(|list| list.iter().map(|&pos| edges[pos].to.clone()).collect())
                        .unwrap_or_default()
                }
            });
            let back = reach(vec![lp.end_id.clone()], |id| {
                incoming
                    .get(id)
                    .map(|list| list.iter().map(|&pos| edges[pos].from.clone()).collect())
                    .unwrap_or_default()
            });
            for id in forward.iter() {
                if back.contains(id) && id != &lp.end_id && id != &lp.loop_id {
                    within
                        .entry(id.clone())
                        .or_default()
                        .push(lp.loop_id.clone());
                }
            }
        }

        let loops_behind = |scopes: &HashMap<String, Vec<Scope>>,
                            behind_of: &HashMap<String, HashMap<Scope, HashSet<String>>>,
                            src: &Source|
         -> Vec<String> {
            let edge = &edges[src.edge_idx];
            let loop_id = loop_of_end.get(&edge.from).cloned().or_else(|| {
                if loop_ids.contains(&edge.from) && !is_item(edge) {
                    Some(edge.from.clone())
                } else {
                    None
                }
            });
            let lookup_scope = if is_item(edge) {
                around(scopes, &edge.from)
            } else {
                src.scope.clone()
            };
            let mut out: Vec<String> = behind_of
                .get(&edge.from)
                .and_then(|m| m.get(&lookup_scope))
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            if let Some(lid) = loop_id {
                out.push(lid);
            }
            out
        };

        let mut place = |id: &str| {
            let into = incoming.get(id).cloned().unwrap_or_default();
            if let Some(loop_of_this_end) = loop_of_end.get(id).cloned() {
                let scope = around(&scopes, &loop_of_this_end);
                let into_edge_idxs: Vec<usize> = into.iter().map(|&pos| edges[pos].edge_idx).collect();
                scopes.insert(id.to_string(), vec![scope.clone()]);
                kept.insert(id.to_string(), vec![(scope.clone(), into_edge_idxs)]);
                order(&mut later, scope, loop_of_this_end, id.to_string());
                return;
            }
            let must_be_in = within.get(id).cloned().unwrap_or_default();
            let mut cand_set = OrderedSet::default();
            for &pos in &into {
                for s in delivers_in(&scopes, &edges[pos]) {
                    cand_set.insert(s);
                }
            }
            let mut candidates: Vec<(Scope, Vec<Scope>)> = cand_set
                .items
                .into_iter()
                .map(|s| {
                    let all = chain(&scopes, &s);
                    (s, all)
                })
                .filter(|(_, all)| {
                    must_be_in
                        .iter()
                        .all(|lid| all.contains(&Some(lid.clone())))
                })
                .collect();
            candidates.sort_by_key(|(_, all)| all.len());

            let mut chosen: Vec<(Scope, Vec<usize>)> = Vec::new();
            let mut chosen_keys: HashSet<Scope> = HashSet::new();
            let mut behind: HashSet<String> = HashSet::new();

            for (scope, all) in candidates {
                if all
                    .iter()
                    .any(|s| s.as_ref().is_some_and(|name| behind.contains(name)))
                {
                    continue;
                }
                let seen: Vec<Source> = into
                    .iter()
                    .filter_map(|&pos| source_in(&scopes, &later, pos, &scope, &all))
                    .collect();
                let own: Vec<&Source> = seen.iter().filter(|s| s.scope == scope).collect();
                if own.is_empty() {
                    continue;
                }
                let loops_before: Vec<String> = own
                    .iter()
                    .flat_map(|s| loops_behind(&scopes, &behind_of, s))
                    .filter(|lid| around(&scopes, lid) == scope)
                    .collect();
                // An error that this scope cannot see: of a loop that is over, or of one next to it.
                let cannot_come = |edge: &LoopGraphEdge| -> bool {
                    delivers_in(&scopes, edge).iter().all(|s| {
                        let c = chain(&scopes, s);
                        !all.contains(s)
                            && (!c.contains(&scope)
                                || c.iter().any(|x| {
                                    x.as_ref().is_some_and(|name| loops_before.contains(name))
                                }))
                    })
                };
                let has = |input: &str| -> bool {
                    seen.iter().any(|s| edges[s.edge_idx].input == input)
                };
                let errors: Vec<&LoopGraphEdge> = into
                    .iter()
                    .map(|&pos| &edges[pos])
                    .filter(|e| e.is_error)
                    .collect();
                let startable = into
                    .iter()
                    .map(|&pos| &edges[pos])
                    .all(|e| e.is_error || has(&e.input))
                    && (errors.is_empty()
                        || seen.iter().any(|s| edges[s.edge_idx].is_error)
                        || errors.iter().all(|e| cannot_come(e)));
                if !startable {
                    continue;
                }
                for lid in loops_before {
                    behind.insert(lid);
                }
                let kept_here: Vec<usize> = seen
                    .iter()
                    .filter(|s| {
                        let edge = &edges[s.edge_idx];
                        s.scope == scope
                            || !chosen_keys.contains(&s.scope)
                            || !(edge.is_error
                                || seen.iter().any(|other| {
                                    edges[other.edge_idx].input == edge.input
                                        && chain(&scopes, &other.scope).len()
                                            > chain(&scopes, &s.scope).len()
                                }))
                    })
                    .map(|s| edges[s.edge_idx].edge_idx)
                    .collect();
                chosen_keys.insert(scope.clone());
                chosen.push((scope, kept_here));
                if loop_ids.contains(id) {
                    break;
                }
            }

            if chosen.is_empty() {
                let mut deliv_set = OrderedSet::default();
                for &pos in &into {
                    for s in delivers_in(&scopes, &edges[pos]) {
                        deliv_set.insert(s);
                    }
                }
                let chains: Vec<Vec<Scope>> = deliv_set
                    .items
                    .iter()
                    .map(|s| chain(&scopes, s))
                    .collect();
                let first_chain = chains.first().cloned().unwrap_or_else(|| vec![None]);
                let shared: Vec<Scope> = first_chain
                    .into_iter()
                    .filter(|s| chains.iter().all(|c| c.contains(s)))
                    .collect();
                let mut inner_chains: Vec<Vec<Scope>> = must_be_in
                    .iter()
                    .map(|lid| chain(&scopes, &Some(lid.clone())))
                    .collect();
                inner_chains.sort_by(|a, b| b.len().cmp(&a.len()));
                let fallback_scope = inner_chains
                    .first()
                    .filter(|inner| !inner.iter().all(|s| shared.contains(s)))
                    .map(|inner| inner[0].clone())
                    .unwrap_or_else(|| shared.first().cloned().unwrap_or(None));
                let all = chain(&scopes, &fallback_scope);
                let kept_here: Vec<usize> = into
                    .iter()
                    .copied()
                    .filter(|&pos| {
                        delivers_in(&scopes, &edges[pos])
                            .iter()
                            .any(|s| chain(&scopes, s).contains(&fallback_scope))
                            || source_in(&scopes, &later, pos, &fallback_scope, &all).is_some()
                    })
                    .map(|pos| edges[pos].edge_idx)
                    .collect();
                chosen.push((fallback_scope, kept_here));
            }

            let scope_keys: Vec<Scope> = chosen.iter().map(|(s, _)| s.clone()).collect();
            scopes.insert(id.to_string(), scope_keys);
            kept.insert(id.to_string(), chosen.clone());

            for (scope, list) in chosen {
                let all = chain(&scopes, &scope);
                let found: Vec<(usize, Option<Source>)> = list
                    .into_iter()
                    .filter_map(|orig_idx| {
                        let pos = edges.iter().position(|e| e.edge_idx == orig_idx)?;
                        Some((pos, source_in(&scopes, &later, pos, &scope, &all)))
                    })
                    .collect();
                let mut behind_set = HashSet::new();
                for (_, src_opt) in &found {
                    if let Some(src) = src_opt {
                        for lid in loops_behind(&scopes, &behind_of, src) {
                            behind_set.insert(lid);
                        }
                    }
                }
                behind_of
                    .entry(id.to_string())
                    .or_default()
                    .insert(scope.clone(), behind_set);
                for (pos, src_opt) in found {
                    let edge = &edges[pos];
                    match src_opt {
                        None => {
                            // Only for a step that nothing can start: it waits for the loop its source is in.
                            for s in delivers_in(&scopes, edge) {
                                if s != scope && chain(&scopes, &s).contains(&scope) {
                                    let li = loop_in(&scopes, &scope, &s);
                                    order(&mut later, scope.clone(), li, id.to_string());
                                }
                            }
                        }
                        Some(src) if src.scope == scope => {
                            if !is_item(edge) {
                                order(&mut later, scope.clone(), edge.from.clone(), id.to_string());
                            }
                        }
                        Some(src) => {
                            if !is_item(edge) {
                                let li = loop_in(&scopes, &src.scope, &scope);
                                order(
                                    &mut later,
                                    src.scope,
                                    edge.from.clone(),
                                    li.clone(),
                                );
                                if let Some(set) = sources.get_mut(&li) {
                                    set.insert(edge.from.clone());
                                }
                            }
                        }
                    }
                }
            }
        };

        // Every step after its sources, and a Loop End after its Loop. Steps on a cycle stay in the flow.
        let mut waiting_order: OrderedSet<String> = OrderedSet::default();
        let mut waiting: HashMap<String, usize> = HashMap::new();
        for e in edges {
            if !waiting.contains_key(&e.from) {
                waiting.insert(e.from.clone(), 0);
                waiting_order.insert(e.from.clone());
            }
            if !waiting.contains_key(&e.to) {
                waiting.insert(e.to.clone(), 0);
                waiting_order.insert(e.to.clone());
            }
            *waiting.get_mut(&e.to).unwrap() += 1;
        }
        for lp in loops {
            if !waiting.contains_key(&lp.loop_id) {
                waiting.insert(lp.loop_id.clone(), 0);
                waiting_order.insert(lp.loop_id.clone());
            }
            if !waiting.contains_key(&lp.end_id) {
                waiting.insert(lp.end_id.clone(), 0);
                waiting_order.insert(lp.end_id.clone());
            }
            *waiting.get_mut(&lp.end_id).unwrap() += 1;
        }
        let mut ready: Vec<String> = waiting_order
            .items
            .iter()
            .filter(|id| waiting.get(*id).copied().unwrap_or(0) == 0)
            .cloned()
            .collect();
        let mut ridx = 0;
        while ridx < ready.len() {
            let id = ready[ridx].clone();
            ridx += 1;
            place(&id);
            let mut next: Vec<String> = outgoing
                .get(&id)
                .map(|list| list.iter().map(|&pos| edges[pos].to.clone()).collect())
                .unwrap_or_default();
            for lp in loops {
                if lp.loop_id == id {
                    next.push(lp.end_id.clone());
                }
            }
            for to in next {
                if let Some(left) = waiting.get_mut(&to) {
                    *left -= 1;
                    if *left == 0 {
                        ready.push(to);
                    }
                }
            }
        }

        let mut bodies: HashMap<String, OrderedSet<String>> = loops
            .iter()
            .map(|l| (l.loop_id.clone(), OrderedSet::default()))
            .collect();
        // `ready` holds the placed steps in order; iterating `scopes` would be random.
        for id in &ready {
            for scope in &scopes[id] {
                for s in chain(&scopes, scope).into_iter().flatten() {
                    if let Some(b) = bodies.get_mut(&s) {
                        b.insert(id.clone());
                    }
                }
            }
        }

        let sources_vec: HashMap<String, Vec<String>> = sources
            .into_iter()
            .map(|(k, v)| (k, v.items))
            .collect();

        Self {
            scopes,
            kept,
            bodies,
            sources: sources_vec,
        }
    }

    pub fn scopes_of(&self, step_id: &str) -> &[Scope] {
        self.scopes
            .get(step_id)
            .map(Vec::as_slice)
            .unwrap_or(&DEFAULT_SCOPE)
    }

    /// Returns the original `edge_idx` values for the edges that count for `step_id` in `scope`.
    pub fn edges_into(&self, step_id: &str, scope: &Scope, fallback_edges: &[LoopGraphEdge]) -> Vec<usize> {
        if let Some(entries) = self.kept.get(step_id) {
            if let Some((_, list)) = entries.iter().find(|(s, _)| s == scope) {
                return list.clone();
            }
        }
        fallback_edges
            .iter()
            .filter(|e| e.to == step_id)
            .map(|e| e.edge_idx)
            .collect()
    }

    pub fn body_of(&self, loop_id: &str) -> Option<&OrderedSet<String>> {
        self.bodies.get(loop_id)
    }

    pub fn loops_around(&self, scope: &Scope) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = scope.clone();
        let mut limit = self.bodies.len() + 1;
        while let Some(s) = cur {
            if limit == 0 {
                break;
            }
            limit -= 1;
            out.push(s.clone());
            cur = self.scopes.get(&s).and_then(|v| v.first()).cloned().flatten();
        }
        out
    }

    pub fn sources_of(&self, loop_id: &str) -> &[String] {
        self.sources
            .get(loop_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

/// Rust port of the scope/scheduling half of `runner/src/engine/graph.ts`.
#[derive(Debug, Clone)]
pub struct ScopeGraph {
    scope: Scope,
    vertices: Vec<String>,
    vertex_set: HashSet<String>,
    loop_pairs: Vec<LoopPair>,
    /// All edges in the underlying scope (indexed 0..len; `edge_idx` points into `snapshot.edges`).
    all_edges: Vec<LoopGraphEdge>,
    /// Map `edge_idx` (index in `snapshot.edges`) -> position in `all_edges`.
    pos_by_edge_idx: HashMap<usize, usize>,
    by_source: HashMap<String, Vec<usize>>,
    by_target: HashMap<String, Vec<usize>>,
    plan: Arc<LoopScopes>,
    to_end: Option<HashSet<String>>,
    loop_tags: Arc<Mutex<HashMap<String, String>>>,
}

impl ScopeGraph {
    pub fn for_flow(
        node_ids: &[String],
        loop_pairs: Vec<LoopPair>,
        edges: &[SnapshotEdge],
    ) -> Self {
        let all_edges: Vec<LoopGraphEdge> = edges
            .iter()
            .enumerate()
            .map(|(edge_idx, e)| LoopGraphEdge {
                edge_idx,
                from: e.source.clone(),
                output: e.source_handle.clone(),
                to: e.target.clone(),
                input: e.target_handle.clone(),
                is_error: e.is_error_edge(),
            })
            .collect();
        let plan = Arc::new(LoopScopes::compute(&loop_pairs, &all_edges));
        Self::build(None, node_ids.to_vec(), loop_pairs, all_edges, plan, None)
    }

    fn build(
        scope: Scope,
        vertices: Vec<String>,
        loop_pairs: Vec<LoopPair>,
        all_edges: Vec<LoopGraphEdge>,
        plan: Arc<LoopScopes>,
        to_end: Option<HashSet<String>>,
    ) -> Self {
        let vertex_set: HashSet<String> = vertices.iter().cloned().collect();
        let mut pos_by_edge_idx = HashMap::with_capacity(all_edges.len());
        let mut by_source: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_target: HashMap<String, Vec<usize>> = HashMap::new();
        for (pos, e) in all_edges.iter().enumerate() {
            pos_by_edge_idx.insert(e.edge_idx, pos);
            by_source.entry(e.from.clone()).or_default().push(e.edge_idx);
            by_target.entry(e.to.clone()).or_default().push(e.edge_idx);
        }

        let mut g = Self {
            scope,
            vertices,
            vertex_set,
            loop_pairs,
            all_edges,
            pos_by_edge_idx,
            by_source,
            by_target,
            plan,
            to_end,
            loop_tags: Arc::new(Mutex::new(HashMap::new())),
        };

        // Match `graph.ts:100-112`: when in a loop body or when the flow has any loops,
        // restrict `by_target[v]` to the edges that count in this vertex's active scopes here.
        if g.scope.is_some() || !g.loop_pairs.is_empty() {
            let mut filtered_target: HashMap<String, Vec<usize>> = HashMap::new();
            for v in &g.vertices {
                let scopes: Vec<Scope> = if g.runs_here(v) {
                    vec![g.scope.clone()]
                } else {
                    g.loops_here_of(v)
                };
                let mut into = OrderedSet::default();
                for s in &scopes {
                    for edge_idx in g.plan.edges_into(v, s, &g.all_edges) {
                        into.insert(edge_idx);
                    }
                }
                filtered_target.insert(v.clone(), into.items);
            }
            g.by_target = filtered_target;
        }
        g
    }

    /// Exact port of `Graph::subGraphFrom` (`runner/src/engine/graph.ts:355-466`).
    pub fn for_body(
        &self,
        loop_id: &str,
        end_id: &str,
        nodes_in_order: &[SnapshotNode],
        snapshot_edges: &[SnapshotEdge],
    ) -> Result<Self, GraphError> {
        if !self.vertex_set.contains(loop_id) {
            return Err(GraphError::invalid_graph(format!(
                "subGraphFrom: unknown start vertex '{loop_id}'"
            )));
        }
        if !self.vertex_set.contains(end_id) {
            return Err(GraphError::invalid_graph(format!(
                "subGraphFrom: unknown end vertex '{end_id}'"
            )));
        }

        // Step 1+2: BFS forward from `loop_id.item`.
        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        if let Some(out) = self.by_source.get(loop_id) {
            for &edge_idx in out {
                let e = &self.all_edges[self.pos_by_edge_idx[&edge_idx]];
                if e.output == "item" {
                    queue.push_back(e.to.clone());
                }
            }
        }
        let mut reached_end = false;
        while let Some(id) = queue.pop_front() {
            if id == end_id {
                reached_end = true;
                continue;
            }
            if id == loop_id {
                return Err(GraphError::cycle(format!(
                    "subGraphFrom: body cannot loop back through start vertex '{loop_id}'"
                )));
            }
            if !visited.insert(id.clone()) {
                continue;
            }
            if let Some(out) = self.by_source.get(&id) {
                for &edge_idx in out {
                    let e = &self.all_edges[self.pos_by_edge_idx[&edge_idx]];
                    queue.push_back(e.to.clone());
                }
            }
        }

        let directly_reaches_end = self.by_source.get(loop_id).is_some_and(|out| {
            out.iter().any(|&edge_idx| {
                let e = &self.all_edges[self.pos_by_edge_idx[&edge_idx]];
                e.output == "item" && e.to == end_id
            })
        });
        if !reached_end && !directly_reaches_end {
            return Err(GraphError::invalid_graph(format!(
                "subGraphFrom: end vertex '{end_id}' is not reachable from start '{loop_id}'.item"
            )));
        }

        // Step 6: orphan-LoopEnd check.
        let node_by_id: HashMap<&str, &SnapshotNode> =
            nodes_in_order.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut body_loop_ids = HashSet::new();
        for id in &visited {
            if let Some(n) = node_by_id.get(id.as_str()) {
                if n.component_id == "core.loop" {
                    body_loop_ids.insert(id.clone());
                }
            }
        }
        for id in &visited {
            if let Some(n) = node_by_id.get(id.as_str()) {
                if n.component_id == "core.loop-end" {
                    let target_loop = n.data.get("loopId").and_then(|v| v.as_str());
                    if target_loop != Some(loop_id)
                        && target_loop.is_none_or(|tl| !body_loop_ids.contains(tl))
                    {
                        return Err(GraphError::invalid_graph(format!(
                            "subGraphFrom: body of loop '{loop_id}' contains orphan LoopEnd '{id}' (loopId={:?})",
                            target_loop
                        )));
                    }
                }
            }
        }

        // Step 4: ensure enclosing scope has no cycles.
        self.topological_order(snapshot_edges).map_err(GraphError::cycle)?;

        let paired = self
            .loop_pairs
            .iter()
            .any(|l| l.loop_id == loop_id && l.end_id == end_id);
        let plan = if paired {
            Arc::clone(&self.plan)
        } else {
            let mut pairs = self.loop_pairs.clone();
            pairs.push(LoopPair {
                loop_id: loop_id.to_string(),
                end_id: end_id.to_string(),
            });
            Arc::new(LoopScopes::compute(&pairs, &self.all_edges))
        };

        let body_set = plan.body_of(loop_id).cloned().unwrap_or_default();
        let mut to_end_set = OrderedSet::default();
        to_end_set.insert(end_id.to_string());
        let mut ti = 0;
        while ti < to_end_set.items.len() {
            let cur = to_end_set.items[ti].clone();
            ti += 1;
            for &edge_idx in self.incoming_edge_indices(&cur) {
                to_end_set.insert(snapshot_edges[edge_idx].source.clone());
            }
        }

        let sub_vertices: Vec<String> = nodes_in_order
            .iter()
            .filter(|n| body_set.contains(&n.id))
            .map(|n| n.id.clone())
            .collect();
        let sub_loop_pairs: Vec<LoopPair> = nodes_in_order
            .iter()
            .filter(|n| body_set.contains(&n.id) && n.component_id == "core.loop")
            .filter_map(|n| {
                let eid = n.data.get("endVertexId").and_then(|v| v.as_str())?;
                if !eid.is_empty() && body_set.contains(eid) {
                    Some(LoopPair {
                        loop_id: n.id.clone(),
                        end_id: eid.to_string(),
                    })
                } else {
                    None
                }
            })
            .collect();

        // Include ALL snapshot edges touching body vertices (both body-internal and outside edges)
        // so `plan.edges_into` can resolve outside sources directly, matching `graph.ts:104-112`.
        let sub_edges: Vec<LoopGraphEdge> = self
            .all_edges
            .iter()
            .filter(|e| {
                (body_set.contains(&e.from) && body_set.contains(&e.to))
                    || body_set.contains(&e.to)
            })
            .cloned()
            .collect();

        let child_scope = Some(loop_id.to_string());
        Ok(Self::build(
            child_scope,
            sub_vertices,
            sub_loop_pairs,
            sub_edges,
            plan,
            Some(to_end_set.seen),
        ))
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn vertices(&self) -> &[String] {
        &self.vertices
    }

    pub fn contains_vertex(&self, id: &str) -> bool {
        self.vertex_set.contains(id)
    }

    pub fn loop_pairs(&self) -> &[LoopPair] {
        &self.loop_pairs
    }

    pub fn body_of(&self, loop_id: &str) -> Option<&OrderedSet<String>> {
        self.plan.body_of(loop_id)
    }

    pub fn sources_of(&self, loop_id: &str) -> &[String] {
        self.plan.sources_of(loop_id)
    }

    pub fn runs_here(&self, vertex_id: &str) -> bool {
        self.plan.scopes_of(vertex_id).contains(&self.scope)
    }

    fn loops_here_of(&self, vertex_id: &str) -> Vec<Scope> {
        self.plan
            .scopes_of(vertex_id)
            .iter()
            .filter(|s| {
                s.as_ref().is_some_and(|name| {
                    *s != &self.scope && self.vertex_set.contains(name)
                })
            })
            .cloned()
            .collect()
    }

    pub fn runs_in_loop(&self, vertex_id: &str) -> bool {
        !self.loops_here_of(vertex_id).is_empty()
    }

    pub fn is_outside(&self, vertex_id: &str) -> bool {
        if self.scope.is_none() || self.runs_here(vertex_id) {
            return false;
        }
        let scopes = self.plan.scopes_of(vertex_id);
        let mut cur = self.scope.clone();
        let mut limit = self.plan.bodies.len() + 1;
        while let Some(s) = cur {
            if limit == 0 {
                break;
            }
            limit -= 1;
            let parent = self
                .plan
                .scopes
                .get(&s)
                .and_then(|v| v.first())
                .cloned()
                .flatten();
            if scopes.contains(&parent) {
                return true;
            }
            cur = parent;
        }
        false
    }

    pub fn outside_sources(&self, snapshot_edges: &[SnapshotEdge]) -> HashSet<String> {
        let mut out = HashSet::new();
        for v in &self.vertices {
            for &edge_idx in self.incoming_edge_indices(v) {
                let src = &snapshot_edges[edge_idx].source;
                if self.is_outside(src) {
                    out.insert(src.clone());
                }
            }
        }
        out
    }

    pub fn is_from_outside_loops(&self, edge: &SnapshotEdge) -> bool {
        (self.runs_here(&edge.source) || !self.runs_in_loop(&edge.source))
            && !self
                .plan
                .body_of(&edge.source)
                .is_some_and(|b| b.contains(&edge.target))
    }

    pub fn incoming_edge_indices(&self, vertex_id: &str) -> &[usize] {
        self.by_target
            .get(vertex_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Port of `Graph::withEdgesInto` (`graph.ts:261-269`) for late error handlers.
    pub fn incoming_edge_indices_with_extra(
        &self,
        vertex_id: &str,
        pred: impl Fn(&LoopGraphEdge) -> bool,
    ) -> Vec<usize> {
        let mut out = OrderedSet::default();
        for &idx in self.incoming_edge_indices(vertex_id) {
            out.insert(idx);
        }
        for e in &self.all_edges {
            if e.to == vertex_id && !out.contains(&e.edge_idx) && pred(e) {
                out.insert(e.edge_idx);
            }
        }
        out.items
    }

    /// All edges targeting `vertex_id` in the graph (used for `asWired` check in `executor.ts:2537`).
    pub fn all_incoming_edge_indices(&self, vertex_id: &str) -> Vec<usize> {
        self.all_edges
            .iter()
            .filter(|e| e.to == vertex_id)
            .map(|e| e.edge_idx)
            .collect()
    }

    fn behind_errors(&self) -> HashSet<String> {
        let mut steps = OrderedSet::default();
        for e in &self.all_edges {
            if e.is_error {
                steps.insert(e.to.clone());
            }
        }
        let mut i = 0;
        while i < steps.items.len() {
            let cur = steps.items[i].clone();
            i += 1;
            if let Some(out) = self.by_source.get(&cur) {
                for &edge_idx in out {
                    let e = &self.all_edges[self.pos_by_edge_idx[&edge_idx]];
                    steps.insert(e.to.clone());
                }
            }
        }
        steps.seen
    }

    fn is_late_handler_with(
        &self,
        vertex_id: &str,
        behind_errors: &HashSet<String>,
        snapshot_edges: &[SnapshotEdge],
    ) -> bool {
        if self.runs_here(vertex_id) {
            return false;
        }
        self.incoming_edge_indices(vertex_id).iter().any(|&edge_idx| {
            let e = &snapshot_edges[edge_idx];
            (e.is_error_edge() || behind_errors.contains(&e.source))
                && self.is_from_outside_loops(e)
        })
    }

    pub fn has_late_handlers(&self, loop_id: &str, snapshot_edges: &[SnapshotEdge]) -> bool {
        let Some(body) = self.plan.body_of(loop_id) else {
            return false;
        };
        let behind = self.behind_errors();
        body.iter()
            .any(|id| self.is_late_handler_with(id, &behind, snapshot_edges))
    }

    pub fn steps_that_may_run_late(&self, snapshot_edges: &[SnapshotEdge]) -> HashSet<String> {
        let behind = self.behind_errors();
        let mut steps = OrderedSet::default();
        for v in &self.vertices {
            if self.is_late_handler_with(v, &behind, snapshot_edges) {
                steps.insert(v.clone());
            }
        }
        let mut i = 0;
        while i < steps.items.len() {
            let cur = steps.items[i].clone();
            i += 1;
            if let Some(out) = self.by_source.get(&cur) {
                for &edge_idx in out {
                    let e = &self.all_edges[self.pos_by_edge_idx[&edge_idx]];
                    if !self.runs_here(&e.to) {
                        steps.insert(e.to.clone());
                    }
                }
            }
        }
        steps.seen
    }

    pub fn is_beside_loops(&self, edge: &SnapshotEdge, loops: &HashSet<String>) -> bool {
        self.plan.scopes_of(&edge.target).iter().any(|s| {
            let mut cur = s.clone();
            let mut limit = self.plan.bodies.len() + 1;
            while let Some(name) = cur {
                if limit == 0 {
                    break;
                }
                limit -= 1;
                if loops.contains(&name)
                    && !self
                        .plan
                        .body_of(&name)
                        .is_some_and(|b| b.contains(&edge.source))
                {
                    return false;
                }
                cur = self
                    .plan
                    .scopes
                    .get(&name)
                    .and_then(|v| v.first())
                    .cloned()
                    .flatten();
            }
            true
        })
    }

    /// Exact port of `Graph::iterationPath` (`graph.ts:154-166`).
    pub fn iteration_path(&self, vertex_id: &str, path: &str) -> String {
        let mut guard = self.loop_tags.lock().expect("loop_tags lock");
        if let Some(tag) = guard.get(vertex_id) {
            return format!("{tag}{path}");
        }
        let is_in_several = self
            .plan
            .scopes_of(vertex_id)
            .iter()
            .filter(|s| s.is_some())
            .count()
            > 1;
        let depth = self.plan.loops_around(&self.scope).len();
        let is_late = path.split('.').count() < depth;
        let tag = match &self.scope {
            Some(s) if is_in_several || is_late => {
                let digest = Sha256::digest(s.as_bytes());
                let mut hex12 = String::with_capacity(12);
                for b in digest.iter().take(6) {
                    use std::fmt::Write as _;
                    let _ = write!(hex12, "{b:02x}");
                }
                format!("L{hex12}.")
            }
            _ => String::new(),
        };
        guard.insert(vertex_id.to_string(), tag.clone());
        format!("{tag}{path}")
    }

    /// Exact port of `Graph::isFailureUnseen` (`graph.ts:279-283`).
    pub fn is_failure_unseen(&self, vertex_id: &str, ran: &HashSet<String>) -> bool {
        let Some(ref to_end) = self.to_end else {
            return false;
        };
        let handlers: Vec<String> = self
            .by_source
            .get(vertex_id)
            .map(|out| {
                out.iter()
                    .filter_map(|&edge_idx| {
                        let e = &self.all_edges[self.pos_by_edge_idx[&edge_idx]];
                        if e.is_error {
                            Some(e.to.clone())
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        if handlers.is_empty() {
            return false;
        }
        !handlers.iter().any(|id| {
            ran.contains(id)
                || (to_end.contains(id)
                    && !self.incoming_edge_indices(id).iter().any(|&edge_idx| {
                        let e = &self.all_edges[self.pos_by_edge_idx[&edge_idx]];
                        self.scope.as_deref() != Some(e.from.as_str()) && self.is_outside(&e.from)
                    }))
        })
    }

    /// Exact port of `Graph::sort()` (`runner/src/engine/graph.ts:304-340`).
    pub fn topological_order(&self, snapshot_edges: &[SnapshotEdge]) -> Result<Vec<String>, String> {
        let mut in_degree: HashMap<String, usize> =
            self.vertices.iter().map(|v| (v.clone(), 0)).collect();
        let mut next: HashMap<String, Vec<String>> = HashMap::new();

        let after = |in_degree: &mut HashMap<String, usize>,
                     next: &mut HashMap<String, Vec<String>>,
                     first: &str,
                     then: &str| {
            if !in_degree.contains_key(first) || !in_degree.contains_key(then) {
                return;
            }
            next.entry(first.to_string())
                .or_default()
                .push(then.to_string());
            *in_degree.get_mut(then).unwrap() += 1;
        };

        for v in &self.vertices {
            if self.runs_here(v) {
                for &edge_idx in self.incoming_edge_indices(v) {
                    let from = &snapshot_edges[edge_idx].source;
                    after(&mut in_degree, &mut next, from, v);
                }
            }
        }
        for lp in &self.loop_pairs {
            if !self.runs_here(&lp.loop_id) {
                continue;
            }
            after(&mut in_degree, &mut next, &lp.loop_id, &lp.end_id);
            for src in self.plan.sources_of(&lp.loop_id) {
                after(&mut in_degree, &mut next, src, &lp.loop_id);
            }
            if let Some(body) = self.plan.body_of(&lp.loop_id) {
                for bid in body.iter() {
                    if !self.runs_here(bid) {
                        after(&mut in_degree, &mut next, &lp.loop_id, bid);
                    }
                }
            }
        }

        // Steps that may run late come after what feeds them, and before what they feed.
        let may_run_late = self.steps_that_may_run_late(snapshot_edges);
        let after_if_possible = |in_degree: &mut HashMap<String, usize>,
                                 next: &mut HashMap<String, Vec<String>>,
                                 first: &str,
                                 then: &str| {
            let seen = reach(vec![then.to_string()], |id| {
                next.get(id).cloned().unwrap_or_default()
            });
            if !seen.contains(&first.to_string()) {
                after(in_degree, next, first, then);
            }
        };
        for e in &self.all_edges {
            if may_run_late.contains(&e.to) {
                after_if_possible(&mut in_degree, &mut next, &e.from, &e.to);
            }
        }
        for lp in &self.loop_pairs {
            if may_run_late.contains(&lp.loop_id) {
                for src in self.plan.sources_of(&lp.loop_id) {
                    after_if_possible(&mut in_degree, &mut next, src, &lp.loop_id);
                }
            }
        }
        for e in &self.all_edges {
            if may_run_late.contains(&e.from) && self.runs_here(&e.to) {
                after_if_possible(&mut in_degree, &mut next, &e.from, &e.to);
            }
        }

        let mut queue: Vec<String> = self
            .vertices
            .iter()
            .filter(|id| in_degree.get(*id).copied().unwrap_or(0) == 0)
            .cloned()
            .collect();
        let mut order: Vec<String> = Vec::with_capacity(self.vertices.len());
        let mut qi = 0;
        while qi < queue.len() {
            let cur = queue[qi].clone();
            qi += 1;
            order.push(cur.clone());
            if let Some(list) = next.get(&cur) {
                for m in list {
                    if let Some(left) = in_degree.get_mut(m) {
                        *left -= 1;
                        if *left == 0 {
                            queue.push(m.clone());
                        }
                    }
                }
            }
        }
        if order.len() != self.vertices.len() {
            let stuck: Vec<&str> = self
                .vertices
                .iter()
                .filter(|id| in_degree.get(*id).copied().unwrap_or(0) > 0)
                .map(String::as_str)
                .collect();
            return Err(format!(
                "cycle detected, vertices still pending: {}",
                stuck.join(", ")
            ));
        }
        Ok(order)
    }

    /// Notice: helper for callers without `snapshot_edges` inside unit checks.
    pub fn topological_order_self(&self) -> Result<Vec<String>, String> {
        let mut in_degree: HashMap<String, usize> =
            self.vertices.iter().map(|v| (v.clone(), 0)).collect();
        let mut next: HashMap<String, Vec<String>> = HashMap::new();
        let after = |in_degree: &mut HashMap<String, usize>,
                     next: &mut HashMap<String, Vec<String>>,
                     first: &str,
                     then: &str| {
            if !in_degree.contains_key(first) || !in_degree.contains_key(then) {
                return;
            }
            next.entry(first.to_string())
                .or_default()
                .push(then.to_string());
            *in_degree.get_mut(then).unwrap() += 1;
        };
        for v in &self.vertices {
            if self.runs_here(v) {
                for &edge_idx in self.incoming_edge_indices(v) {
                    let from = &self.all_edges[self.pos_by_edge_idx[&edge_idx]].from;
                    after(&mut in_degree, &mut next, from, v);
                }
            }
        }
        for lp in &self.loop_pairs {
            if !self.runs_here(&lp.loop_id) {
                continue;
            }
            after(&mut in_degree, &mut next, &lp.loop_id, &lp.end_id);
            for src in self.plan.sources_of(&lp.loop_id) {
                after(&mut in_degree, &mut next, src, &lp.loop_id);
            }
            if let Some(body) = self.plan.body_of(&lp.loop_id) {
                for bid in body.iter() {
                    if !self.runs_here(bid) {
                        after(&mut in_degree, &mut next, &lp.loop_id, bid);
                    }
                }
            }
        }
        let mut queue: Vec<String> = self
            .vertices
            .iter()
            .filter(|id| in_degree.get(*id).copied().unwrap_or(0) == 0)
            .cloned()
            .collect();
        let mut order: Vec<String> = Vec::with_capacity(self.vertices.len());
        let mut qi = 0;
        while qi < queue.len() {
            let cur = queue[qi].clone();
            qi += 1;
            order.push(cur.clone());
            if let Some(list) = next.get(&cur) {
                for m in list {
                    if let Some(left) = in_degree.get_mut(m) {
                        *left -= 1;
                        if *left == 0 {
                            queue.push(m.clone());
                        }
                    }
                }
            }
        }
        if order.len() != self.vertices.len() {
            let stuck: Vec<&str> = self
                .vertices
                .iter()
                .filter(|id| in_degree.get(*id).copied().unwrap_or(0) > 0)
                .map(String::as_str)
                .collect();
            return Err(format!(
                "cycle detected, vertices still pending: {}",
                stuck.join(", ")
            ));
        }
        Ok(order)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn se(from: &str, out: &str, to: &str, inp: &str, err: bool) -> SnapshotEdge {
        SnapshotEdge {
            source: from.to_string(),
            source_handle: out.to_string(),
            target: to.to_string(),
            target_handle: inp.to_string(),
            kind: if err { Some("ERROR".to_string()) } else { None },
        }
    }

    #[test]
    fn rule2_outside_source_ordered_before_loop() {
        let nodes = vec!["src", "l1", "h", "le1", "zz"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>();
        let loops = vec![LoopPair {
            loop_id: "l1".into(),
            end_id: "le1".into(),
        }];
        let edges = vec![
            se("src", "body", "l1", "items", false),
            se("src", "body", "zz", "trigger", false),
            se("l1", "item", "h", "trigger", false),
            se("zz", "body", "h", "body", false),
            se("h", "body", "le1", "bodyResult", false),
        ];
        let g = ScopeGraph::for_flow(&nodes, loops, &edges);
        assert_eq!(g.sources_of("l1"), &["zz".to_string()]);
        let order = g.topological_order(&edges).unwrap();
        let pos = |id: &str| order.iter().position(|x| x == id).unwrap();
        assert!(pos("zz") < pos("l1"), "zz must precede l1: {order:?}");
        assert!(pos("l1") < pos("le1"), "l1 must precede le1: {order:?}");
        assert!(!g.runs_here("h"));
        assert!(g.runs_here("zz"));
    }

    #[test]
    fn rule3_error_handler_runs_in_outer_and_body() {
        let nodes = vec!["a", "src", "l1", "h", "le1", "alert"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>();
        let loops = vec![LoopPair {
            loop_id: "l1".into(),
            end_id: "le1".into(),
        }];
        let edges = vec![
            se("src", "body", "l1", "items", false),
            se("l1", "item", "h", "trigger", false),
            se("h", "body", "le1", "bodyResult", false),
            se("a", "error", "alert", "trigger", true),
            se("h", "error", "alert", "trigger", true),
        ];
        let g = ScopeGraph::for_flow(&nodes, loops, &edges);
        assert!(g.runs_here("alert"));
        assert!(g.body_of("l1").unwrap().contains("alert"));
        assert!(!g.runs_here("h"));
        // Outer scope only keeps the outer error edge into alert.
        let outer_into: Vec<&str> = g
            .incoming_edge_indices("alert")
            .iter()
            .map(|&i| edges[i].source.as_str())
            .collect();
        assert_eq!(outer_into, vec!["a"]);
    }

    #[test]
    fn rule4_step_fed_by_two_loops_gets_tagged_iteration_path() {
        let nodes = vec!["src", "l1", "h1", "le1", "l2", "h2", "le2", "s"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>();
        let loops = vec![
            LoopPair {
                loop_id: "l1".into(),
                end_id: "le1".into(),
            },
            LoopPair {
                loop_id: "l2".into(),
                end_id: "le2".into(),
            },
        ];
        let edges = vec![
            se("src", "body", "l1", "items", false),
            se("l1", "item", "h1", "trigger", false),
            se("h1", "body", "le1", "bodyResult", false),
            se("src", "body", "l2", "items", false),
            se("l2", "item", "h2", "trigger", false),
            se("h2", "body", "le2", "bodyResult", false),
            se("h1", "body", "s", "x", false),
            se("h2", "body", "s", "x", false),
        ];
        let g = ScopeGraph::for_flow(&nodes, loops, &edges);
        assert!(g.body_of("l1").unwrap().contains("s"));
        assert!(g.body_of("l2").unwrap().contains("s"));
        assert!(!g.runs_here("s"));
        let snap_nodes: Vec<SnapshotNode> = nodes
            .iter()
            .map(|id| SnapshotNode {
                id: id.clone(),
                component_id: if id == "l1" || id == "l2" {
                    "core.loop".into()
                } else if id == "le1" || id == "le2" {
                    "core.loop-end".into()
                } else {
                    "core.logger".into()
                },
                component_version: serde_json::json!(1),
                data: if id == "l1" {
                    serde_json::json!({"endVertexId": "le1"})
                } else if id == "l2" {
                    serde_json::json!({"endVertexId": "le2"})
                } else if id == "le1" {
                    serde_json::json!({"loopId": "l1"})
                } else if id == "le2" {
                    serde_json::json!({"loopId": "l2"})
                } else {
                    serde_json::json!({})
                },
            })
            .collect();
        let b1 = g.for_body("l1", "le1", &snap_nodes, &edges).unwrap();
        let b2 = g.for_body("l2", "le2", &snap_nodes, &edges).unwrap();
        let p1 = b1.iteration_path("s", "0");
        let p2 = b2.iteration_path("s", "0");
        assert_ne!(p1, p2);
        assert!(p1.starts_with('L') && p1.ends_with(".0"));
        assert!(p2.starts_with('L') && p2.ends_with(".0"));
    }

    #[test]
    fn cycle_detected_in_flow_sort() {
        let nodes = vec!["a", "b"].into_iter().map(String::from).collect::<Vec<_>>();
        let edges = vec![
            se("a", "out", "b", "in", false),
            se("b", "out", "a", "in", false),
        ];
        let g = ScopeGraph::for_flow(&nodes, vec![], &edges);
        let err = g.topological_order(&edges).unwrap_err();
        assert!(err.contains("cycle detected"), "got: {err}");
    }
}
