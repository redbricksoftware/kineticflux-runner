//! Numbers that a run seldom has: what the reaper counts, and a large answer that waited for memory. Names and labels are
//! those of Node (`worker/metrics.ts`, `net/largeAnswers.ts`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use kf_engine::memory_budget::MemoryBudget;
use kf_worker::metrics::WorkerMetrics;
use opentelemetry::{global, KeyValue};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, SdkMeterProvider};

fn text<'a>(labels: impl Iterator<Item = &'a KeyValue>) -> String {
    labels.map(|label| format!("{}={}", label.key, label.value)).collect::<Vec<_>>().join(",")
}

/// Each point as `name{labels} number`; of a histogram the number of values.
fn sent(provider: &SdkMeterProvider, exporter: &InMemoryMetricExporter) -> BTreeSet<String> {
    exporter.reset();
    provider.force_flush().unwrap();
    let mut points = BTreeSet::new();
    for resource in exporter.get_finished_metrics().unwrap() {
        for metric in resource.scope_metrics().flat_map(|scope| scope.metrics()) {
            let name = metric.name();
            let mut add = |labels: String, number: u64| points.insert(format!("{name}{{{labels}}} {number}"));
            match metric.data() {
                AggregatedMetrics::I64(MetricData::Gauge(gauge)) => gauge.data_points().for_each(|point| { add(text(point.attributes()), point.value() as u64); }),
                AggregatedMetrics::U64(MetricData::Sum(sum)) => sum.data_points().for_each(|point| { add(text(point.attributes()), point.value()); }),
                AggregatedMetrics::F64(MetricData::Histogram(times)) => times.data_points().for_each(|point| { add(text(point.attributes()), point.count()); }),
                _ => panic!("{name} is of another kind"),
            }
        }
    }
    points
}

#[tokio::test]
async fn have_the_names_and_labels_of_node() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder().with_periodic_exporter(exporter.clone()).build();
    global::set_meter_provider(provider.clone());
    kf_engine::telemetry::switch_on(None);

    let metrics = WorkerMetrics::default();
    metrics.report_reaper();
    metrics.inc_runs_lost("retried");
    metrics.inc_runs_lost("failed");
    metrics.inc_runs_lost("failed");
    let by_tier = |high, low| BTreeMap::from([("HIGH".to_string(), high), ("LOW".to_string(), low)]);
    metrics.set_runs_waiting(by_tier(7, 0));
    metrics.set_runs_unserviceable(by_tier(0, 2));

    // One run holds all. The first waiter gets its place after 3.3 s, the second gives up after 3.1 s, the third after 1 s.
    let budget = MemoryBudget::new(1_000);
    let (holder, one, two, three) = (1, 2, 3, 4);
    let _runs = [holder, one, two, three].map(|run| budget.register_run(run));
    let held = budget.acquire_for_answer(holder, 1_000, None, Duration::from_secs(1)).await.unwrap();
    let (got, too_late, soon) = tokio::join!(
        budget.acquire_for_answer(one, 100, None, Duration::from_secs(20)),
        budget.acquire_for_answer(two, 100, None, Duration::from_millis(3_100)),
        async {
            let refused = budget.acquire_for_answer(three, 100, None, Duration::from_secs(1)).await;
            tokio::time::sleep(Duration::from_millis(2_300)).await;
            drop(held);
            refused
        },
    );
    assert!(got.is_ok() && too_late.is_err() && soon.is_err());

    let wanted = [
        "kf.run.waiting{tier=HIGH} 7",
        "kf.run.waiting{tier=LOW} 0",
        "kf.run.unserviceable{tier=HIGH} 0",
        "kf.run.unserviceable{tier=LOW} 2",
        "kf.run.lost_total{outcome=retried} 1",
        "kf.run.lost_total{outcome=failed} 2",
        "kf.answer.wait_seconds{outcome=read} 1",
        "kf.answer.wait_seconds{outcome=busy} 1",
    ];
    assert_eq!(sent(&provider, &exporter), wanted.map(String::from).into());
}
