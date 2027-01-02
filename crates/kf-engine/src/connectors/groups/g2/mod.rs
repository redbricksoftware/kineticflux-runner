//! Group G2: 85 Tier-1 static-host Bearer / single-header REST actions across 18 vendors.

pub mod airtable;
pub mod asana;
pub mod calendly;
pub mod clickup;
pub mod cloudflare;
pub mod coda;
pub mod common;
pub mod digitalocean;
pub mod klaviyo;
pub mod pagerduty;
pub mod pandadoc;
pub mod postmark;
pub mod render;
pub mod sentry;
pub mod todoist;
pub mod typeform;
pub mod vercel;
pub mod webflow;
pub mod wrike;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::new();
    out.extend(airtable::entries());
    out.extend(asana::entries());
    out.extend(calendly::entries());
    out.extend(clickup::entries());
    out.extend(cloudflare::entries());
    out.extend(coda::entries());
    out.extend(digitalocean::entries());
    out.extend(klaviyo::entries());
    out.extend(pagerduty::entries());
    out.extend(pandadoc::entries());
    out.extend(postmark::entries());
    out.extend(render::entries());
    out.extend(sentry::entries());
    out.extend(todoist::entries());
    out.extend(typeform::entries());
    out.extend(vercel::entries());
    out.extend(webflow::entries());
    out.extend(wrike::entries());
    out
}
