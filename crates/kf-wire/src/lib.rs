//! Hand-written v1 wire contract types for KineticFlux.
//!
//! Writer types implement `Serialize + Deserialize` and have **no** `Unknown`
//! variant, so a writer can never emit an unrecognized enum value or event
//! variant. Reader types (`*Read`) implement `Deserialize` only (never
//! `Serialize`) and include an `Unknown` variant so older readers survive
//! additive enum/event evolution in future releases.
//!
//! `build.rs` generates `Schema*` enums from `contracts/schema/*.json` and
//! `schema_check.rs` matches them exhaustively with no wildcard, turning any
//! added/removed enum value or event variant into a compile error (Check C).

pub mod enums;
pub mod messages;
pub mod redis_keys;
pub mod schema_check;

pub use enums::*;
pub use messages::*;
pub use redis_keys::*;

pub const WIRE_CONTRACT_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("field `{field}`: {message}")]
    InvalidField { field: &'static str, message: String },
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}
