//! Group G13 connectors (4 vendors, 17 native steps).

pub mod braintree;
pub mod monday;
pub mod newrelic;
pub mod weaviate;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::new();
    out.extend(braintree::entries());
    out.extend(monday::entries());
    out.extend(newrelic::entries());
    out.extend(weaviate::entries());
    out
}
