use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use opentelemetry::metrics::{Counter, Histogram, UpDownCounter};
use opentelemetry::{global, KeyValue};
use serde_json::{json, Value};

#[derive(Debug, Default)]
struct DurationBucket {
    count: u64,
    sum_seconds: f64,
}

/// The same numbers for the collector. Labels are few: a label for each flow would make a series for each.
#[derive(Debug)]
struct Instruments {
    worker_id: String,
    run_duration: Histogram<f64>,
    active_runs: UpDownCounter<i64>,
    job_processed: Counter<u64>,
    step_upgrades: Counter<u64>,
    vertex_payload_lost: Counter<u64>,
    budget_check_fail_open: Counter<u64>,
}

/// As those above, of the reaper.
#[derive(Debug)]
struct ReaperInstruments {
    runs_lost: Counter<u64>,
}

fn label(name: &'static str, value: &str) -> KeyValue {
    KeyValue::new(name, value.to_string())
}

#[derive(Debug, Default)]
struct MetricsInner {
    /// Set when OpenTelemetry is on.
    instruments: OnceLock<Instruments>,
    reaper_instruments: OnceLock<ReaperInstruments>,
    active_runs: AtomicI64,
    worker_places: AtomicI64,
    worker_places_busy: AtomicI64,
    run_duration_seconds: Mutex<BTreeMap<String, DurationBucket>>,
    job_processed_total: Mutex<BTreeMap<String, u64>>,
    job_dropped_total: Mutex<BTreeMap<String, u64>>,
    step_upgrade_total: Mutex<BTreeMap<String, u64>>,
    vertex_payload_lost_total: Mutex<BTreeMap<String, u64>>,
    budget_check_fail_open_total: Mutex<BTreeMap<String, u64>>,
    runs_lost_total: Mutex<BTreeMap<String, u64>>,
    runs_waiting: Mutex<BTreeMap<String, i64>>,
    runs_unserviceable: Mutex<BTreeMap<String, i64>>,
}

/// Worker metrics matching `KFMetrics` names and bounded-cardinality labels.
/// Never label `run_duration_seconds` by `flow_id`.
#[derive(Clone, Default)]
pub struct WorkerMetrics {
    inner: Arc<MetricsInner>,
}

impl WorkerMetrics {
    pub fn new(worker_places: i64) -> Self {
        let m = Self::default();
        m.set_worker_places(worker_places);
        m
    }

    /// From now on the collector gets them too, with the names and labels of Node.
    pub fn report(&self, worker_id: &str, tiers: &[String]) {
        let meter = global::meter("kf-runner");
        let labels = [label("tiers", &tiers.join(",")), label("worker_id", worker_id)];
        let gauge = |name: &'static str, description: &'static str, number: fn(&MetricsInner) -> &AtomicI64| {
            let (inner, labels) = (Arc::clone(&self.inner), labels.clone());
            meter
                .i64_observable_gauge(name)
                .with_description(description)
                .with_callback(move |seen| seen.observe(number(&inner).load(Ordering::Relaxed), &labels))
                .build();
        };
        gauge("kf.worker.places", "Runs that this worker takes at once (0 while it is stopping)", |inner| &inner.worker_places);
        gauge("kf.worker.places_busy", "Runs that this worker works on, also while it is stopping", |inner| &inner.worker_places_busy);
        let counter = |name: &'static str, description: &'static str| meter.u64_counter(name).with_description(description).build();
        let _ = self.inner.instruments.set(Instruments {
            worker_id: worker_id.to_string(),
            run_duration: meter.f64_histogram("kf.run.duration_seconds").with_description("Flow run wall-clock duration").with_unit("s").build(),
            active_runs: meter.i64_up_down_counter("kf.run.active").with_description("Currently executing runs on this worker").build(),
            job_processed: counter("kf.worker.job_processed_total", "Runs executed by this worker (success or failure)"),
            step_upgrades: counter("kf.worker.step_upgrade_total", "Saved steps of another component version, by outcome"),
            vertex_payload_lost: counter("kf.worker.vertex_payload_lost_total", "Vertex payloads that could not be sent to svc"),
            budget_check_fail_open: counter("kf.budget.check_fail_open_total", "Budget checks admitted without enforcement because svc was unavailable"),
        });
    }

    /// The same for the numbers of the reaper, by itself or in a worker.
    pub fn report_reaper(&self) {
        let meter = global::meter("kf-runner");
        let gauge = |name: &'static str, description: &'static str, numbers: fn(&MetricsInner) -> &Mutex<BTreeMap<String, i64>>| {
            let inner = Arc::clone(&self.inner);
            meter
                .i64_observable_gauge(name)
                .with_description(description)
                .with_callback(move |seen| numbers(&inner).lock().expect("metrics lock").iter().for_each(|(tier, &runs)| seen.observe(runs, &[label("tier", tier)])))
                .build();
        };
        gauge("kf.run.waiting", "Queued runs that would start now if a worker had a free place", |inner| &inner.runs_waiting);
        gauge("kf.run.unserviceable", "Queued runs that no living worker can start, because none of the tier knows all their steps", |inner| &inner.runs_unserviceable);
        let runs_lost = meter.u64_counter("kf.run.lost_total").with_description("Runs whose worker was lost, by outcome (retried/failed)").build();
        let _ = self.inner.reaper_instruments.set(ReaperInstruments { runs_lost });
    }

    fn change_active_runs(&self, by: i64, org_id: &str) {
        self.inner.active_runs.fetch_add(by, Ordering::Relaxed);
        self.inner.worker_places_busy.fetch_add(by, Ordering::Relaxed);
        if let Some(to) = self.inner.instruments.get() {
            to.active_runs.add(by, &[label("org_id", org_id), label("worker_id", &to.worker_id)]);
        }
    }

    pub fn set_worker_places(&self, n: i64) {
        self.inner.worker_places.store(n, Ordering::Relaxed);
    }

    pub fn worker_places(&self) -> i64 {
        self.inner.worker_places.load(Ordering::Relaxed)
    }

    pub fn inc_active_runs(&self, org_id: &str) {
        self.change_active_runs(1, org_id);
    }

    pub fn dec_active_runs(&self, org_id: &str) {
        self.change_active_runs(-1, org_id);
    }

    pub fn active_runs(&self) -> i64 {
        self.inner.active_runs.load(Ordering::Relaxed)
    }

    /// Labels stay strictly bounded to `status` and `org_id` (NEVER `flow_id`).
    pub fn record_run_duration(&self, status: &str, org_id: &str, duration_seconds: f64) {
        if let Some(to) = self.inner.instruments.get() {
            to.run_duration.record(duration_seconds.max(0.0), &[label("status", status), label("org_id", org_id)]);
        }
        let key = format!("status={status},org_id={org_id}");
        let mut guard = self.inner.run_duration_seconds.lock().expect("metrics lock");
        let entry = guard.entry(key).or_default();
        entry.count += 1;
        entry.sum_seconds += duration_seconds.max(0.0);
    }

    pub fn inc_job_processed(&self, outcome: &str) {
        if let Some(to) = self.inner.instruments.get() {
            to.job_processed.add(1, &[label("status", outcome)]);
        }
        let mut guard = self.inner.job_processed_total.lock().expect("metrics lock");
        *guard.entry(outcome.to_string()).or_insert(0) += 1;
    }

    pub fn inc_job_dropped(&self, reason: &str) {
        let mut guard = self.inner.job_dropped_total.lock().expect("metrics lock");
        *guard.entry(reason.to_string()).or_insert(0) += 1;
    }

    pub fn inc_step_upgrade(&self, component_id: &str, from: u64, to: u64, status: &str) {
        if let Some(out) = self.inner.instruments.get() {
            let version = |name, version| KeyValue::new(name, i64::try_from(version).unwrap_or(i64::MAX));
            out.step_upgrades.add(1, &[label("componentId", component_id), version("from", from), version("to", to), label("status", status)]);
        }
        let key = format!("componentId={component_id},from={from},to={to},status={status}");
        let mut guard = self.inner.step_upgrade_total.lock().expect("metrics lock");
        *guard.entry(key).or_insert(0) += 1;
    }

    pub fn inc_vertex_payload_lost(&self, status: u16) {
        let key = status.to_string();
        if let Some(to) = self.inner.instruments.get() {
            to.vertex_payload_lost.add(1, &[label("status", &key)]);
        }
        let mut guard = self.inner.vertex_payload_lost_total.lock().expect("metrics lock");
        *guard.entry(key).or_insert(0) += 1;
    }

    pub fn inc_budget_check_fail_open(&self, reason: &str) {
        if let Some(to) = self.inner.instruments.get() {
            to.budget_check_fail_open.add(1, &[label("reason", reason)]);
        }
        let mut guard = self.inner.budget_check_fail_open_total.lock().expect("metrics lock");
        *guard.entry(reason.to_string()).or_insert(0) += 1;
    }

    /// `outcome`: `retried` (the run waits for another attempt) or `failed` (it has ended).
    pub fn inc_runs_lost(&self, outcome: &str) {
        if let Some(to) = self.inner.reaper_instruments.get() {
            to.runs_lost.add(1, &[label("outcome", outcome)]);
        }
        *self.inner.runs_lost_total.lock().expect("metrics lock").entry(outcome.to_string()).or_insert(0) += 1;
    }

    /// By tier, also those where nothing waits: without a 0 nobody could scale in. Each reaper reports the same number for
    /// all of them: take the highest, not the sum.
    pub fn set_runs_waiting(&self, by_tier: BTreeMap<String, i64>) {
        *self.inner.runs_waiting.lock().expect("metrics lock") = by_tier;
    }

    /// By tier, as above: the wait of these ends only with another worker.
    pub fn set_runs_unserviceable(&self, by_tier: BTreeMap<String, i64>) {
        *self.inner.runs_unserviceable.lock().expect("metrics lock") = by_tier;
    }

    pub fn budget_check_fail_open_count(&self, reason: &str) -> u64 {
        self.inner
            .budget_check_fail_open_total
            .lock()
            .expect("metrics lock")
            .get(reason)
            .copied()
            .unwrap_or(0)
    }

    pub fn job_processed_count(&self, outcome: &str) -> u64 {
        self.inner
            .job_processed_total
            .lock()
            .expect("metrics lock")
            .get(outcome)
            .copied()
            .unwrap_or(0)
    }

    pub fn snapshot(&self) -> Value {
        let durations: BTreeMap<String, Value> = self
            .inner
            .run_duration_seconds
            .lock()
            .expect("metrics lock")
            .iter()
            .map(|(k, b)| (k.clone(), json!({ "count": b.count, "sumSeconds": b.sum_seconds })))
            .collect();
        let processed = self.inner.job_processed_total.lock().expect("metrics lock").clone();
        let dropped = self.inner.job_dropped_total.lock().expect("metrics lock").clone();
        let upgrades = self.inner.step_upgrade_total.lock().expect("metrics lock").clone();
        let payload_lost = self.inner.vertex_payload_lost_total.lock().expect("metrics lock").clone();
        let budget_fail_open = self
            .inner
            .budget_check_fail_open_total
            .lock()
            .expect("metrics lock")
            .clone();
        let lost = self.inner.runs_lost_total.lock().expect("metrics lock").clone();
        let waiting = self.inner.runs_waiting.lock().expect("metrics lock").clone();
        let unserviceable = self.inner.runs_unserviceable.lock().expect("metrics lock").clone();
        json!({
            "kf.run.active": self.inner.active_runs.load(Ordering::Relaxed),
            "kf.worker.places": self.inner.worker_places.load(Ordering::Relaxed),
            "kf.worker.places_busy": self.inner.worker_places_busy.load(Ordering::Relaxed),
            "kf.run.duration_seconds": durations,
            "kf.worker.job_processed_total": processed,
            "kf.worker.job_dropped_total": dropped,
            "kf.worker.step_upgrade_total": upgrades,
            "kf.worker.vertex_payload_lost_total": payload_lost,
            "kf.budget.check_fail_open_total": budget_fail_open,
            "kf.run.lost_total": lost,
            "kf.run.waiting": waiting,
            "kf.run.unserviceable": unserviceable,
        })
    }
}

/// Simple counter helper for internal diagnostics.
#[allow(dead_code)]
pub struct AtomicCounter(AtomicU64);
