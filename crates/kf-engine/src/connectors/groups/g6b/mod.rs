//! Group G6b connectors (11 vendors, 54 steps: 1 declarative + 53 native).

pub mod auth0;
pub mod canvas;
pub mod docusign;
pub mod gitlab;
pub mod magento;
pub mod mailchimp;
pub mod okta;
pub mod shopify;
pub mod shopware;
pub mod splunk;
pub mod workable;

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
        // ── Auth0 (1 declarative) ──
        decl_static(
            "auth0.auth0_get_user",
            1,
            RepeatSafety::ReadOnly,
            include_str!("../../../../../kf-proof/declarative/g6b/auth0.auth0_get_user.json"),
        ),
    ];
    out.extend(auth0::entries());
    out.extend(canvas::entries());
    out.extend(docusign::entries());
    out.extend(gitlab::entries());
    out.extend(magento::entries());
    out.extend(mailchimp::entries());
    out.extend(okta::entries());
    out.extend(shopify::entries());
    out.extend(shopware::entries());
    out.extend(splunk::entries());
    out.extend(workable::entries());
    out
}
