//! Group G3: Flagship everyday SaaS connectors (9 vendors, 62 actions).

pub mod common;
pub mod confluence;
pub mod github;
pub mod hubspot;
pub mod intercom;
pub mod jira;
pub mod linear;
pub mod linear_queries;
pub mod notion;
pub mod slack;
pub mod stripe;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::with_capacity(62);
    out.extend(confluence::entries());
    out.extend(github::entries());
    out.extend(hubspot::entries());
    out.extend(intercom::entries());
    out.extend(jira::entries());
    out.extend(linear::entries());
    out.extend(notion::entries());
    out.extend(slack::entries());
    out.extend(stripe::entries());
    out
}
