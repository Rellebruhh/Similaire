//! The records that go in and out of the gate: what a source reports, and what the catalog publishes.

use jiff::Timestamp;
use serde::{Deserialize, Serialize, Serializer};

/// One listing of an app as one source wrote it. Every string is raw text from a stranger.
///
/// The JSON names are the same in the Go collector, so unknown fields are an error rather than silently dropped.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    /// A `name` from `policy/sources.json`. The order of that file is the order of trust.
    pub source: String,
    pub source_url: String,
    pub name: String,
    pub tagline: Option<String>,
    pub url: Option<String>,
    pub repo_url: Option<String>,
    pub license: Option<String>,
    /// Set when several products share one homepage. It is added to the key as `#part`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<String>,
    pub topics: Vec<String>,
    pub created_at: Option<Timestamp>,
    pub owner_created_at: Option<Timestamp>,
    pub last_activity_at: Option<Timestamp>,
    pub stars: Option<u64>,
    pub hn_points: Option<u64>,
    pub users: Option<u64>,
    pub archived: bool,
    /// True when this record was only fetched because something else named the repo. It speaks for the repo but is
    /// not a listing: it never appears in `sources`.
    #[serde(default)]
    pub lookup: bool,
}

/// What an entry says about the app's popularity and freshness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signals {
    pub stars: Option<u64>,
    pub hn_points: Option<u64>,
    pub users: Option<u64>,
    #[serde(serialize_with = "whole_seconds_option")]
    pub last_activity_at: Option<Timestamp>,
    pub archived: bool,
}

/// Where an entry was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    pub kind: String,
    pub url: String,
}

/// What the catalog knows about the price. Only `Unknown` is written today: the contract allows more, but a later
/// plan fills them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pricing {
    Free,
    Freemium,
    Paid,
    Unknown,
}

/// One line of `catalog.ndjson`: exactly `schema/app.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: String,
    pub key: String,
    pub name: String,
    pub tagline: Option<String>,
    pub problem: Option<String>,
    pub url: String,
    pub repo_url: Option<String>,
    pub categories: Vec<String>,
    pub tags: Vec<String>,
    pub open_source: Option<bool>,
    pub license: Option<String>,
    pub pricing: Pricing,
    pub signals: Signals,
    pub sources: Vec<SourceRef>,
    #[serde(serialize_with = "whole_seconds")]
    pub first_seen_at: Timestamp,
    #[serde(serialize_with = "whole_seconds")]
    pub checked_at: Timestamp,
}

/// The schema asks for `YYYY-MM-DDThh:mm:ssZ`, so fractions of a second are cut off.
pub(crate) fn whole_seconds<S: Serializer>(at: &Timestamp, out: S) -> Result<S::Ok, S::Error> {
    let cut = Timestamp::from_second(at.as_second()).map_err(serde::ser::Error::custom)?;
    out.collect_str(&cut)
}

pub(crate) fn whole_seconds_option<S: Serializer>(
    at: &Option<Timestamp>,
    out: S,
) -> Result<S::Ok, S::Error> {
    match at {
        Some(at) => whole_seconds(at, out),
        None => out.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_written_in_whole_seconds() {
        let at: Timestamp = "2026-12-25T10:20:30.987654Z".parse().unwrap();
        let signals = Signals {
            stars: None,
            hn_points: None,
            users: None,
            last_activity_at: Some(at),
            archived: false,
        };
        let json = serde_json::to_value(&signals).unwrap();
        assert_eq!(json["last_activity_at"], "2026-12-25T10:20:30Z");
        let none = Signals {
            last_activity_at: None,
            ..signals
        };
        assert!(serde_json::to_value(&none).unwrap()["last_activity_at"].is_null());
    }

    #[test]
    fn offsets_in_input_dates_become_utc() {
        let raw = r#"{"source":"a","source_url":"https://a.example/","name":"n","tagline":null,"url":null,
            "repo_url":null,"license":null,"topics":[],"created_at":"2026-12-25T02:00:00+02:00",
            "owner_created_at":null,"last_activity_at":null,"stars":null,"hn_points":null,"users":null,
            "archived":false}"#;
        let c: Candidate = serde_json::from_str(raw).unwrap();
        assert_eq!(c.created_at.unwrap().to_string(), "2026-12-25T00:00:00Z");
    }

    #[test]
    fn a_candidate_with_an_unknown_field_is_refused() {
        let raw = r#"{"source":"a","source_url":"https://a.example/","name":"n","tagline":null,"url":null,
            "repo_url":null,"license":null,"topics":[],"created_at":null,"owner_created_at":null,
            "last_activity_at":null,"stars":null,"hn_points":null,"users":null,"archived":false,"extra":1}"#;
        assert!(serde_json::from_str::<Candidate>(raw).is_err());
    }
}
