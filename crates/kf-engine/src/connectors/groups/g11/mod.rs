//! Group G11: 11 API-key/AdRoll/Telegram/Trello REST vendors (49 actions).

pub mod adroll;
pub mod algolia;
pub mod copper;
pub mod datadog;
pub mod harvest;
pub mod jobvite;
pub mod quickbase;
pub mod serpapi;
pub mod telegram;
pub mod trello;
pub mod zerobounce;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::with_capacity(49);
    out.extend(adroll::entries());
    out.extend(algolia::entries());
    out.extend(copper::entries());
    out.extend(datadog::entries());
    out.extend(harvest::entries());
    out.extend(jobvite::entries());
    out.extend(quickbase::entries());
    out.extend(serpapi::entries());
    out.extend(telegram::entries());
    out.extend(trello::entries());
    out.extend(zerobounce::entries());
    out
}
