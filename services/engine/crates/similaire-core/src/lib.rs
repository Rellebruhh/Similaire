//! Pure rules for the Similaire catalog: text cleaning, link checks, safety rules and merging.
//!
//! This crate has no network, clock or file access. Callers pass everything in, so the same input always gives the
//! same catalog and every decision can be replayed in a test.

pub mod gate;
pub mod link;
pub mod policy;
pub mod record;
pub mod text;
pub mod threat;

pub use gate::{Judged, Known, Reason, allow_clears, candidate_key, entry_id, judge};
pub use link::{BadLink, Link, parse_link};
pub use policy::{Policy, PolicyError, PolicyFiles};
pub use record::{Candidate, Entry, Pricing, Signals, SourceRef};
pub use text::{clean_line, hides_text, matchable};
pub use threat::Threats;

/// Version of the files described by `schema/app.schema.json` and `schema/manifest.schema.json`.
pub const SCHEMA_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    use super::SCHEMA_VERSION;

    #[test]
    fn schema_version_matches_the_manifest_schema() {
        let raw = include_str!("../../../../../schema/manifest.schema.json");
        let schema: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert_eq!(
            schema["properties"]["schema_version"]["const"],
            SCHEMA_VERSION
        );
    }
}
