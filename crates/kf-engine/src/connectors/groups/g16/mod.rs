//! Group G16 — Cloud Data Warehouses (3 vendors, 9 actions):
//!   - `bigquery` (3 actions, exact Node recording parity)
//!   - `databricks` (3 actions: passthrough parity + B2 Statement Execution API)
//!   - `snowflake` (3 actions: B1 SQL API v2 with `SNOWFLAKE_KEYPAIR` only)

pub mod bigquery;
pub mod common;
pub mod databricks;
pub mod snowflake;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::new();
    out.extend(bigquery::entries());
    out.extend(databricks::entries());
    out.extend(snowflake::entries());
    out
}
