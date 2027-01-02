//! Group G12 connectors (14 vendors, 68 native steps).

pub mod anaplan;
#[path = "box.rs"]
pub mod box_conn;
pub mod common;
pub mod coupa;
pub mod cvent;
pub mod domo;
pub mod marketo;
pub mod onelogin;
pub mod paylocity;
pub mod paypal;
pub mod salesforce;
pub mod sfmc;
pub mod sugarcrm;
pub mod tableau;
pub mod zoominfo;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::new();
    out.extend(anaplan::entries());
    out.extend(box_conn::entries());
    out.extend(coupa::entries());
    out.extend(cvent::entries());
    out.extend(domo::entries());
    out.extend(marketo::entries());
    out.extend(onelogin::entries());
    out.extend(paylocity::entries());
    out.extend(paypal::entries());
    out.extend(salesforce::entries());
    out.extend(sfmc::entries());
    out.extend(sugarcrm::entries());
    out.extend(tableau::entries());
    out.extend(zoominfo::entries());
    out
}
