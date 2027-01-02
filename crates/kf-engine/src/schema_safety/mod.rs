//! check for patterns that would be slow, in JSON Schemas that users write.
//!
//! Faithful Rust port of Node's:
//! - `runner/src/components/shared/regexCharSets.ts`
//! - `runner/src/components/shared/regexCost.ts`
//! - `runner/src/components/shared/jsonSchemaSafety.ts`
//!
//! All guarantee comments are preserved. Both `schema_validate` (B7) and future
//! LLM-extract schemas share this single guard.

pub mod char_sets;
pub mod cost;
pub mod safety;

pub use cost::{is_cheap_regex, is_quick_regex, RegexWorkBudget};
pub use safety::{assert_safe_json_schema, is_dangerous_regex_pattern, MAX_PATTERN_COUNT, MAX_PATTERN_LENGTH, MAX_SCHEMA_DEPTH};
