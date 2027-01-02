//! Group G5: Google Workspace and Google APIs (11 vendors, 52 actions).

pub mod common;
pub mod gads_ganalytics;
pub mod gcal_gchat_gcontacts;
pub mod gdocs_gsheets_gslides;
pub mod gdrive_gmail;
pub mod passthroughs;
pub mod youtube;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::with_capacity(52);
    out.extend(passthroughs::entries());
    out.extend(gads_ganalytics::entries());
    out.extend(gcal_gchat_gcontacts::entries());
    out.extend(gdocs_gsheets_gslides::entries());
    out.extend(gdrive_gmail::entries());
    out.extend(youtube::entries());
    out
}
