//! What telemetry costs while it is off: nothing is allocated for a span, and the allocations and
//! the time of a whole run are shown, to compare them with another state of the engine.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_engine::telemetry;
use serde_json::json;

struct Counting;
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
thread_local! {
    /// Of this thread, since tests run beside each other.
    static MINE: Cell<u64> = const { Cell::new(0) };
}

fn count() {
    ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
    MINE.set(MINE.get() + 1);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        unsafe { System.dealloc(at, layout) }
    }
    unsafe fn realloc(&self, at: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count();
        unsafe { System.realloc(at, layout, size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

#[test]
fn a_span_allocates_nothing_while_telemetry_is_off() {
    let url = url::Url::parse("http://127.0.0.1/").unwrap();
    let mut headers = HashMap::new();
    let mut polled = std::task::Context::from_waker(std::task::Waker::noop());
    let before = MINE.get();
    for index in 0..1_000 {
        let step = telemetry::step_span("s");
        let item = telemetry::iteration_span(index);
        let mut request = telemetry::request_span("GET", &url, &headers);
        request.add_headers(&mut headers);
        let work = telemetry::here().around(step.around(item.around(request.around(std::future::ready(())))));
        assert!(std::future::Future::poll(std::pin::pin!(work), &mut polled).is_ready());
        telemetry::connected_to([127, 0, 0, 1].into(), 1);
        request.answered(500);
        step.fail("Error");
    }
    assert_eq!(MINE.get() - before, 0);
    drop(vec![1]);
    assert_eq!(MINE.get() - before, 1, "an allocation would have been seen");
}

const ITEMS: u64 = 200;

fn snapshot() -> RunSnapshot {
    let node = |id: &str, component: &str, version: u64, data: serde_json::Value| json!({"id": id, "componentId": component, "componentVersion": version, "data": data});
    let edge = |from: &str, out: &str, to: &str, input: &str| json!({"source": from, "sourceHandle": out, "target": to, "targetHandle": input});
    let items: Vec<_> = (0..ITEMS).map(|n| json!({"n": n})).collect();
    serde_json::from_value(json!({
        "runId": "cost",
        "nodes": [
            node("trig", "generic.webhook_trigger", 1, json!({})),
            node("each", "core.loop", 3, json!({"itemsPath": "", "errorMode": "fail-fast", "endVertexId": "end", "concurrency": 1})),
            node("text", "core.template-render", 3, json!({"template": "hi"})),
            node("end", "core.loop-end", 2, json!({"loopId": "each"})),
        ],
        "edges": [edge("trig", "body", "each", "items"), edge("each", "item", "text", "data"), edge("text", "result", "end", "bodyResult")],
        "inputs": {"trig": {"body": items}},
    }))
    .expect("snapshot")
}

#[test]
fn shows_what_a_run_costs() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let (snapshot, options) = (snapshot(), EngineOptions { collect_events: false, ..Default::default() });
    let run = || {
        let (before, started) = (ALLOCATIONS.load(Ordering::Relaxed), Instant::now());
        let result = runtime.block_on(execute_run(&snapshot, &HashMap::new(), &options));
        assert_eq!(result.status, "SUCCEEDED", "{:?}", result.error);
        (ALLOCATIONS.load(Ordering::Relaxed) - before, started.elapsed())
    };
    run();
    let mut runs: Vec<_> = (0..30).map(|_| run()).collect();
    runs.sort_by_key(|(_, time)| *time);
    let allocations = runs.iter().map(|(count, _)| *count).min().unwrap();
    println!("one run with {ITEMS} items: {allocations} allocations, median {:?}, fastest {:?}", runs[15].1, runs[0].1);
}
