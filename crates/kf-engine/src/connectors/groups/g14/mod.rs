//! Group G14 — AWS connectors (8 vendors, 26 actions).

pub mod check;
pub mod common;
pub mod comprehend;
pub mod dynamodb;
pub mod kinesis;
pub mod lambda;
pub mod redshift;
pub mod s3;
pub mod sns;
pub mod sqs;
pub mod sqs_poll;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::new();
    out.extend(comprehend::entries());
    out.extend(dynamodb::entries());
    out.extend(kinesis::entries());
    out.extend(lambda::entries());
    out.extend(redshift::entries());
    out.extend(sns::entries());
    out.extend(s3::entries());
    out.extend(sqs::entries());
    out
}
