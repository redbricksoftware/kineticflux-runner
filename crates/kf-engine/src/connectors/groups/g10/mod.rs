//! Group G10: 18 API-key/Zoho/vector REST vendors (81 actions).

pub mod activecampaign;
pub mod bigcommerce;
pub mod common;
pub mod deepgram;
pub mod elevenlabs;
pub mod iterable;
pub mod jumpcloud;
pub mod orderful;
pub mod ortto;
pub mod pendo;
pub mod pinecone;
pub mod pipedrive;
pub mod qdrant;
pub mod qualtrics;
pub mod smartrecruiters;
pub mod treasuredata;
pub mod zoho_books;
pub mod zoho_crm;
pub mod zoho_desk;

use crate::connectors::registry::ConnectorStepEntry;

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::with_capacity(81);
    out.extend(activecampaign::entries());
    out.extend(bigcommerce::entries());
    out.extend(deepgram::entries());
    out.extend(elevenlabs::entries());
    out.extend(iterable::entries());
    out.extend(jumpcloud::entries());
    out.extend(orderful::entries());
    out.extend(ortto::entries());
    out.extend(pendo::entries());
    out.extend(pinecone::entries());
    out.extend(pipedrive::entries());
    out.extend(qdrant::entries());
    out.extend(qualtrics::entries());
    out.extend(smartrecruiters::entries());
    out.extend(treasuredata::entries());
    out.extend(zoho_books::entries());
    out.extend(zoho_crm::entries());
    out.extend(zoho_desk::entries());
    out
}
