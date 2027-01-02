//! Group G6a connectors (10 vendors, 54 steps: 4 declarative + 50 native).

pub mod chargebee;
pub mod common;
pub mod connectwise;
pub mod elasticsearch;
pub mod freshdesk;
pub mod freshservice;
pub mod maxio;
pub mod servicenow;
pub mod woocommerce;
pub mod wufoo;
pub mod zendesk;

use crate::connectors::registry::{
    ConnectorKind, ConnectorRunner, ConnectorStepEntry, RepeatSafetyRule,
};
use crate::repeat_safety::RepeatSafety;

fn decl_static(
    component_id: &'static str,
    version: u64,
    safety: RepeatSafety,
    spec_json: &'static str,
) -> ConnectorStepEntry {
    ConnectorStepEntry {
        component_id,
        version,
        kind: ConnectorKind::Action,
        repeat_safety: RepeatSafetyRule::Static(safety),
        event_filter: None,
        runner: ConnectorRunner::Declarative(spec_json),
    }
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = vec![
        // ── Freshservice (2 declarative) ──
        decl_static(
            "freshservice.freshservice_create_ticket",
            1,
            RepeatSafety::Unsafe,
            include_str!("../../../../../kf-proof/declarative/g6a/freshservice.freshservice_create_ticket.json"),
        ),
        decl_static(
            "freshservice.freshservice_get_ticket",
            1,
            RepeatSafety::ReadOnly,
            include_str!("../../../../../kf-proof/declarative/g6a/freshservice.freshservice_get_ticket.json"),
        ),
        // ── Maxio (1 declarative) ──
        decl_static(
            "maxio.maxio_get_subscription",
            1,
            RepeatSafety::ReadOnly,
            include_str!("../../../../../kf-proof/declarative/g6a/maxio.maxio_get_subscription.json"),
        ),
        // ── WooCommerce (1 declarative) ──
        decl_static(
            "woocommerce.woocommerce_get_product",
            1,
            RepeatSafety::ReadOnly,
            include_str!("../../../../../kf-proof/declarative/g6a/woocommerce.woocommerce_get_product.json"),
        ),
    ];
    out.extend(chargebee::entries());
    out.extend(connectwise::entries());
    out.extend(elasticsearch::entries());
    out.extend(freshdesk::entries());
    out.extend(freshservice::entries());
    out.extend(maxio::entries());
    out.extend(servicenow::entries());
    out.extend(woocommerce::entries());
    out.extend(wufoo::entries());
    out.extend(zendesk::entries());
    out
}
