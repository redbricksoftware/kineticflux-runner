//! Registered connector groups.
//!
//! When adding a new group (for example in parallel R4 / A14 lanes):
//! add `pub mod <group>;` and `out.extend(<group>::entries());` below.

pub mod g1;
pub mod g2;
pub mod g3;
pub mod g4;
pub mod g5;
pub mod g6a;
pub mod g6b;
pub mod g7;
pub mod g8;
pub mod g9;
pub mod g10;
pub mod g11;
pub mod g12;
pub mod g13;
pub mod g14;
pub mod g15;
pub mod g16;
pub mod g17;

use crate::connectors::registry::ConnectorStepEntry;

pub fn all_entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::new();
    out.extend(g1::entries());
    out.extend(g2::entries());
    out.extend(g3::entries());
    out.extend(g4::entries());
    out.extend(g5::entries());
    out.extend(g6a::entries());
    out.extend(g6b::entries());
    out.extend(g7::entries());
    out.extend(g8::entries());
    out.extend(g9::entries());
    out.extend(g10::entries());
    out.extend(g11::entries());
    out.extend(g12::entries());
    out.extend(g13::entries());
    out.extend(g14::entries());
    out.extend(g15::entries());
    out.extend(g16::entries());
    out.extend(g17::entries());
    out
}
