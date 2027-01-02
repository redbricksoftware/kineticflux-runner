//! Group G9: 18 Basic/API-key REST vendors (78 actions).

pub mod aircall;
pub mod amplitude;
pub mod bamboohr;
pub mod bitbucket;
pub mod campaign_monitor;
pub mod chartmogul;
pub mod circleci;
pub mod common;
pub mod docparser;
pub mod lever;
pub mod mailgun;
pub mod mixpanel;
pub mod qualaroo;
pub mod recurly;
pub mod segment;
pub mod shipstation;
pub mod toggl;
pub mod twilio;
pub mod unbounce;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::with_capacity(78);
    out.extend(aircall::entries());
    out.extend(amplitude::entries());
    out.extend(bamboohr::entries());
    out.extend(bitbucket::entries());
    out.extend(campaign_monitor::entries());
    out.extend(chartmogul::entries());
    out.extend(circleci::entries());
    out.extend(docparser::entries());
    out.extend(lever::entries());
    out.extend(mailgun::entries());
    out.extend(mixpanel::entries());
    out.extend(qualaroo::entries());
    out.extend(recurly::entries());
    out.extend(segment::entries());
    out.extend(shipstation::entries());
    out.extend(toggl::entries());
    out.extend(twilio::entries());
    out.extend(unbounce::entries());
    out
}
