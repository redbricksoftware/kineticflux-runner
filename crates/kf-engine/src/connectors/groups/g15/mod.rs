//! Group G15 — Azure Blob, Azure Cosmos DB, and Google Cloud Storage (3 vendors, 14 actions), and Google Cloud Pub/Sub (1 action).

pub mod azure_blob;
pub mod azure_cosmos_db;
pub mod common;
pub mod gcs;
pub mod pubsub;
pub mod pubsub_poll;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::new();
    out.extend(azure_blob::entries());
    out.extend(azure_cosmos_db::entries());
    out.extend(gcs::entries());
    out.extend(pubsub::entries());
    out
}
