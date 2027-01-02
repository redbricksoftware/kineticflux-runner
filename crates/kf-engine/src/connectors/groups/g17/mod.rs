//! Group G17 — databases, queues, SFTP, LDAP, ADP, MCP (added one vendor at a time).

pub mod adp;
pub mod kafka;
pub mod kafka_stream;
pub mod ldap;
pub mod mcp;
pub mod mongodb;
pub mod pinned_socket;
pub mod rabbitmq;
pub mod redis_streams;
pub mod sftp;

use crate::connectors::registry::ConnectorStepEntry;

pub(crate) use crate::connectors::groups::g2::common::{js_whole_i64, js_whole_u64};

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::new();
    out.extend(redis_streams::entries());
    out.extend(adp::entries());
    out.extend(mcp::entries());
    out.extend(mongodb::entries());
    out.extend(rabbitmq::entries());
    out.extend(kafka::entries());
    out.extend(ldap::entries());
    out.extend(sftp::entries());
    out
}

#[cfg(test)]
mod tests {
    use super::{js_whole_i64, js_whole_u64};
    use serde_json::json;

    #[test]
    fn js_whole_number_helpers_accept_whole_floats_and_reject_fractions() {
        let one_f: serde_json::Value = serde_json::from_str("1.0").unwrap();
        let neg_f: serde_json::Value = serde_json::from_str("-2.0").unwrap();
        let zero_neg: serde_json::Value = serde_json::from_str("-0.0").unwrap();
        let frac: serde_json::Value = serde_json::from_str("1.5").unwrap();
        assert_eq!(js_whole_i64(&one_f), Some(1));
        assert_eq!(js_whole_i64(&neg_f), Some(-2));
        assert_eq!(js_whole_i64(&zero_neg), Some(0));
        assert_eq!(js_whole_i64(&frac), None);
        assert_eq!(js_whole_i64(&json!(42)), Some(42));
        assert_eq!(js_whole_i64(&json!("1")), None);
        assert_eq!(js_whole_u64(&one_f), Some(1));
        assert_eq!(js_whole_u64(&neg_f), None);
        assert_eq!(js_whole_u64(&zero_neg), Some(0));
        assert_eq!(js_whole_u64(&frac), None);
        assert_eq!(js_whole_u64(&json!(42)), Some(42));
    }
}
