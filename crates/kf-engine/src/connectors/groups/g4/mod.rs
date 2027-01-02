//! Group G4: Microsoft Dynamics 365, Microsoft 365, and Power BI (28 actions, `MICROSOFT_OAUTH2`).

pub mod dynamics365;
pub mod m365;
pub mod power_bi;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::with_capacity(28);
    out.extend(dynamics365::entries());
    out.extend(m365::entries());
    out.extend(power_bi::entries());
    out
}
