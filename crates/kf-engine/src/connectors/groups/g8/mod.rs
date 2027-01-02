//! Group G8 connectors (15 vendors, 71 actions).

pub mod common;
pub mod dropbox;
pub mod facebook;
pub mod gusto;
pub mod instagram;
pub mod ironclad;
pub mod linkedin;
pub mod pinterest;
pub mod quickbooks;
pub mod ringcentral;
pub mod smartsheet;
pub mod square;
pub mod whatsapp;
pub mod xero;
pub mod zoom;
pub mod zuora;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::with_capacity(71);
    out.extend(dropbox::entries());
    out.extend(smartsheet::entries());
    out.extend(facebook::entries());
    out.extend(instagram::entries());
    out.extend(whatsapp::entries());
    out.extend(gusto::entries());
    out.extend(ironclad::entries());
    out.extend(ringcentral::entries());
    out.extend(square::entries());
    out.extend(quickbooks::entries());
    out.extend(xero::entries());
    out.extend(linkedin::entries());
    out.extend(pinterest::entries());
    out.extend(zoom::entries());
    out.extend(zuora::entries());
    out
}
