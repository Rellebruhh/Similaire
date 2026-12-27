//! What the run says about itself: `report.json` for the maintainers, and counts for the log.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;

use jiff::Timestamp;
use serde::Serialize;
use similaire_core::{Candidate, Outcome, Reason, Stop};

use crate::files::Skipped;

/// How many listings each source made today, without lookups.
pub fn listings_per_source(candidates: &[Candidate]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for c in candidates.iter().filter(|c| !c.lookup) {
        *counts.entry(c.source.clone()).or_default() += 1;
    }
    counts
}

#[derive(Serialize)]
struct Report<'a> {
    now: String,
    previous: usize,
    published: usize,
    new: usize,
    left: usize,
    waiting: usize,
    waiting_state_missing: bool,
    sources: BTreeMap<&'a str, SourceReport>,
    reasons: BTreeMap<Reason, usize>,
    doubted: Vec<DoubtReport<'a>>,
    skipped: &'a [Skipped],
    /// Repos whose stars look bought, sorted. The search counts for nothing for them, so no other list names them.
    bought_stars: &'a [String],
    left_apps: Vec<LeftApp<'a>>,
    held: Vec<HeldApp<'a>>,
}

#[derive(Serialize)]
struct SourceReport {
    listings: usize,
    published: usize,
    held: usize,
}

#[derive(Serialize)]
struct DoubtReport<'a> {
    source: &'a str,
    missing: usize,
    new: usize,
}

#[derive(Serialize)]
struct LeftApp<'a> {
    key: &'a str,
    reasons: Vec<Reason>,
}

#[derive(Serialize)]
struct HeldApp<'a> {
    key: Option<&'a str>,
    source_url: &'a str,
    reasons: Vec<Reason>,
}

/// The apps that are still waiting. An app that finished its wait stays on the list until a catalog that has it is the
/// last one, but it is in today's catalog and no longer waits.
fn waiting_count(outcome: &Outcome) -> usize {
    let published: HashSet<&str> = outcome.entries.iter().map(|e| e.key.as_str()).collect();
    outcome
        .waiting
        .keys()
        .filter(|key| !published.contains(key.as_str()))
        .count()
}

/// `report.json`. Every list is sorted, so the same input gives the same bytes.
pub fn report_text(
    outcome: &Outcome,
    previous: usize,
    now: Timestamp,
    waiting_state_missing: bool,
    skipped: &[Skipped],
) -> Result<String, serde_json::Error> {
    let report = Report {
        now: now.to_string(),
        previous,
        published: outcome.entries.len(),
        new: outcome.new,
        left: outcome.left.len(),
        waiting: waiting_count(outcome),
        waiting_state_missing,
        sources: outcome
            .sources
            .iter()
            .map(|(name, c)| {
                (
                    name.as_str(),
                    SourceReport {
                        listings: c.listings,
                        published: c.published,
                        held: c.held,
                    },
                )
            })
            .collect(),
        reasons: outcome.reasons.clone(),
        doubted: outcome
            .doubted
            .iter()
            .map(|d| DoubtReport {
                source: &d.source,
                missing: d.missing,
                new: d.new,
            })
            .collect(),
        skipped,
        bought_stars: &outcome.bought_stars,
        left_apps: outcome
            .left
            .iter()
            .map(|l| LeftApp {
                key: &l.key,
                reasons: l.reasons.iter().copied().collect(),
            })
            .collect(),
        held: outcome
            .held
            .iter()
            .map(|h| HeldApp {
                key: h.key.as_deref(),
                source_url: &h.source_url,
                reasons: h.reasons.iter().copied().collect(),
            })
            .collect(),
    };
    let mut text = serde_json::to_string_pretty(&report)?;
    text.push('\n');
    Ok(text)
}

/// Counts for the log after a success.
pub fn summary(outcome: &Outcome, previous: usize, skipped: usize) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "previous {previous}");
    let _ = writeln!(text, "published {}", outcome.entries.len());
    let _ = writeln!(text, "new {}", outcome.new);
    let _ = writeln!(text, "left {}", outcome.left.len());
    let _ = writeln!(text, "waiting {}", waiting_count(outcome));
    let _ = writeln!(text, "delisted {}", outcome.delisted.len());
    // A number only: the log is public and these are repos that nobody has cleared.
    let _ = writeln!(text, "bought_stars {}", outcome.bought_stars.len());
    let _ = writeln!(text, "skipped {skipped}");
    for (name, c) in &outcome.sources {
        let _ = writeln!(
            text,
            "source {name} listings {} published {} held {}",
            c.listings, c.published, c.held
        );
    }
    for d in &outcome.doubted {
        let _ = writeln!(
            text,
            "doubted {} missing {} new {}",
            d.source, d.missing, d.new
        );
    }
    text
}

/// What the log says when the run stops.
pub fn stopped(stop: &Stop, sources: &[String], listings: &BTreeMap<String, usize>) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "stopped: {stop}");
    // Every source, also those that sent nothing: they are the ones a maintainer looks for.
    for name in sources {
        let count = listings.get(name).copied().unwrap_or_default();
        let _ = writeln!(text, "source {name} listings {count}");
    }
    if let Stop::TooManyRemoved { by_source, .. } = stop {
        for (name, loss) in by_source {
            let _ = writeln!(
                text,
                "source {name} stored {} would leave {}",
                loss.stored, loss.left
            );
        }
    }
    text
}
