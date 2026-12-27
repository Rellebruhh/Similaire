//! Building the catalog: group today's listings by app, bring in what earlier runs know, decide what leaves and what is
//! remembered, and stop the run when something looks wrong.
//!
//! Nothing here reads a file or the clock. The caller passes in everything, `now` included.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::bought::bought_stars;
use crate::gate::{Judged, Known, Reason, candidate_key, entry_id, judge};
use crate::link::parse_link;
use crate::policy::Policy;
use crate::record::{Candidate, Entry, SourceRef, whole_seconds};
use crate::threat::Threats;

/// The source whose record proves a repo exists. It is never replaced by a stored copy of itself.
const GITHUB_SOURCE: &str = "github";
const SECONDS_PER_DAY: i64 = 86_400;
/// What takes an app into `delisted`, the first that applies being its reason.
const TAKEDOWN_REASONS: [Reason; 3] = [Reason::Denied, Reason::ThreatListed, Reason::Gone];

/// An address that was taken down, and what is below it (see `Takedowns`). It stays until an app with exactly this key is
/// published, which takes a line in `allow.txt` with a day that is not before `since`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delisted {
    pub key: String,
    pub reason: Reason,
    #[serde(serialize_with = "whole_seconds")]
    pub since: Timestamp,
}

/// An app that is not published, and why. `key` is `None` when no usable key could be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub key: Option<String>,
    pub source_url: String,
    pub reasons: BTreeSet<Reason>,
}

/// An app that is too young, and the first and last day it was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiting {
    #[serde(serialize_with = "whole_seconds")]
    pub first_seen: Timestamp,
    #[serde(serialize_with = "whole_seconds")]
    pub last_seen: Timestamp,
}

/// Everything one run knows. `answered` names the sources that were read in full today and `gone_pages` the launch-site
/// pages that were taken down.
#[derive(Debug, Clone, Default)]
pub struct Run {
    pub candidates: Vec<Candidate>,
    pub previous: Vec<Entry>,
    pub delisted: Vec<Delisted>,
    pub waiting: BTreeMap<String, Waiting>,
    pub answered: BTreeSet<String>,
    pub gone_pages: BTreeSet<String>,
    /// Skips the three size limits, for the day a source is added or removed.
    pub big_change: bool,
}

/// A source whose answer was not believed: it would have taken away too many apps (`missing`), or it brought too many
/// new ones (`new`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Doubt {
    pub source: String,
    pub missing: usize,
    pub new: usize,
}

/// A stored app that is not in the new catalog. Empty `reasons` means no source lists it any more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    pub key: String,
    pub reasons: BTreeSet<Reason>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceCount {
    /// Today's listings, without lookups.
    pub listings: usize,
    /// Published apps that name the source.
    pub published: usize,
    /// Held apps that name the source.
    pub held: usize,
}

/// How many of a source's stored apps would have left.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceLoss {
    pub stored: usize,
    pub left: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Sorted by id.
    pub entries: Vec<Entry>,
    pub held: Vec<Held>,
    /// Sorted by key.
    pub delisted: Vec<Delisted>,
    pub waiting: BTreeMap<String, Waiting>,
    pub doubted: Vec<Doubt>,
    pub left: Vec<Left>,
    /// Published apps that were not in the last catalog.
    pub new: usize,
    /// Every source of the policy.
    pub sources: BTreeMap<String, SourceCount>,
    /// How many held apps have each reason.
    pub reasons: BTreeMap<Reason, usize>,
    /// The repos whose stars look bought (`bought::bought_stars`), sorted. The GitHub search counts for nothing for
    /// them. They are not held, since they were never listed, so this is the only place that names them.
    pub bought_stars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Stop {
    #[error("{removed} of the {previous} apps in the last catalog would leave")]
    TooManyRemoved {
        removed: usize,
        previous: usize,
        by_source: BTreeMap<String, SourceLoss>,
    },
    /// The message holds the entry's id, which is no name or address, and a maintainer can look it up.
    #[error("a repo from the last catalog was not looked up today (entry {})", entry_id(.key))]
    NotRefreshed { key: String },
}

fn exceeds(count: usize, of: usize, ratio: f64) -> bool {
    count as f64 > ratio * of as f64
}

fn base_key(key: &str) -> &str {
    key.split_once('#').map_or(key, |(base, _)| base)
}

fn host_of(key: &str) -> &str {
    key.split(['/', '?', '#']).next().unwrap_or(key)
}

// --- the stored catalog meets today's listings -------------------------------------------------------------------------

/// What a source says about a stored app today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// Its page is listed today, or its source answered in full and lists the app.
    Named,
    /// It did not answer in full, so it still speaks through the stored entry.
    Silent,
    /// It answered in full without the app, its page is gone, or a maintainer ignores the page.
    Dropped,
    /// It is not in the policy any more.
    Removed,
    /// It is the GitHub search, and the stars of the repo look bought: the search counts for nothing. The app leaves
    /// without a word and is not remembered, unlike an app that no source lists any more.
    Bought,
}

impl Standing {
    fn is_kept(self) -> bool {
        matches!(self, Standing::Named | Standing::Silent)
    }
}

/// Today's candidates by key.
struct Today {
    keyed: BTreeMap<String, Vec<Candidate>>,
    /// Without a usable key, so no app can be named. Lookups among them are nothing.
    keyless: Vec<Candidate>,
}

fn group_by_key(candidates: Vec<Candidate>, policy: &Policy) -> Today {
    let mut today = Today {
        keyed: BTreeMap::new(),
        keyless: Vec::new(),
    };
    for c in candidates {
        match candidate_key(&c, policy) {
            Some(key) => today.keyed.entry(key).or_default().push(c),
            None if !c.lookup => today.keyless.push(c),
            None => {}
        }
    }
    today.keyless.sort();
    today
}

/// A key such as `github.com/owner/repo#tool` has no record of its own: the repo's record speaks for every product in
/// it, as a lookup.
fn add_part_copies<'a>(
    keyed: &mut BTreeMap<String, Vec<Candidate>>,
    stored: impl Iterator<Item = &'a str>,
) {
    let keys: BTreeSet<String> = keyed
        .keys()
        .cloned()
        .chain(stored.map(str::to_owned))
        .collect();
    let mut copies: Vec<(String, Vec<Candidate>)> = Vec::new();
    for key in &keys {
        let Some((base, part)) = key.split_once('#') else {
            continue;
        };
        if !key.starts_with("github.com/") {
            continue;
        }
        let records: Vec<Candidate> = keyed
            .get(base)
            .into_iter()
            .flatten()
            .filter(|c| c.source == GITHUB_SOURCE)
            .map(|c| Candidate {
                part: Some(part.to_owned()),
                lookup: true,
                ..c.clone()
            })
            .collect();
        if !records.is_empty() {
            copies.push((key.clone(), records));
        }
    }
    for (key, records) in copies {
        keyed.entry(key).or_default().extend(records);
    }
}

/// What today's listings say, for deciding whether a stored source still names an app.
struct Named<'a> {
    /// The pages listed today, by app. A source is its address, not its name: a stranger's page at the same site is not
    /// the page we know.
    pages: HashSet<(&'a str, &'a str)>,
    /// The sources that list the app on any page. The `github` source also counts when it is only a lookup.
    sources: HashSet<(&'a str, &'a str)>,
    /// The repos whose stars look bought, as `github.com/owner/repo`.
    bought: &'a BTreeSet<String>,
}

fn named_today<'a>(
    keyed: &'a BTreeMap<String, Vec<Candidate>>,
    bought: &'a BTreeSet<String>,
) -> Named<'a> {
    let mut named = Named {
        pages: HashSet::new(),
        sources: HashSet::new(),
        bought,
    };
    for (key, group) in keyed {
        for c in group {
            if !c.lookup {
                named.pages.insert((key.as_str(), c.source_url.as_str()));
            }
            if !c.lookup || c.source == GITHUB_SOURCE {
                named.sources.insert((key.as_str(), c.source.as_str()));
            }
        }
    }
    named
}

/// What each source of a stored entry says today, in the order of `entry.sources`.
///
/// A stored page is named when that very page is listed today, or when its source answered in full, is believed and
/// names the app on another page. Any other listing of the same source can be a stranger's: the stored page stays
/// silent, and speaks through its stand-in.
fn standings(
    entry: &Entry,
    named: &Named,
    policy: &Policy,
    answered: &BTreeSet<String>,
    gone_pages: &BTreeSet<String>,
    doubted: &BTreeSet<String>,
) -> Vec<Standing> {
    let key = entry.key.as_str();
    entry
        .sources
        .iter()
        .map(|source| {
            // A maintainer ignores this page: it is dropped, whatever its source says today.
            if policy.ignores(&source.url) {
                return Standing::Dropped;
            }
            let kind = source.kind.as_str();
            // The search is what the stars were the ticket for. A lookup of the repo still counts as one, but the
            // stored page of the search is not named by it.
            if kind == GITHUB_SOURCE && named.bought.contains(base_key(key)) {
                return Standing::Bought;
            }
            let believed = policy.is_complete(kind) && answered.contains(kind);
            let in_full = kind == GITHUB_SOURCE || (believed && !doubted.contains(kind));
            if named.pages.contains(&(key, source.url.as_str()))
                || (in_full && named.sources.contains(&(key, kind)))
            {
                Standing::Named
            } else if policy.source_rank(kind).is_none() {
                Standing::Removed
            } else if doubted.contains(kind) {
                Standing::Silent
            } else if believed || gone_pages.contains(&source.url) {
                Standing::Dropped
            } else {
                Standing::Silent
            }
        })
        .collect()
}

/// A source that would take away more than `max_source_loss_ratio` of its stored apps is not believed: its apps stay.
fn doubt_answers(
    previous: &[Entry],
    named: &Named,
    policy: &Policy,
    answered: &BTreeSet<String>,
    gone_pages: &BTreeSet<String>,
) -> BTreeMap<String, Doubt> {
    let mut stored: BTreeMap<&str, usize> = BTreeMap::new();
    let mut missing: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in previous {
        let states = standings(entry, named, policy, answered, gone_pages, &BTreeSet::new());
        let kinds: BTreeSet<&str> = entry.sources.iter().map(|s| s.kind.as_str()).collect();
        for kind in &kinds {
            *stored.entry(kind).or_default() += 1;
        }
        // A source has lost the app when it doesn't name it at all today and none of its stored pages is silent. One
        // gone page is no loss while the same site lists the app on another page.
        for kind in &kinds {
            let pages = || {
                entry
                    .sources
                    .iter()
                    .zip(&states)
                    .filter(|(source, _)| source.kind == *kind)
            };
            let all_dropped = pages().all(|(_, state)| *state == Standing::Dropped);
            if all_dropped && !named.sources.contains(&(entry.key.as_str(), *kind)) {
                *missing.entry(kind).or_default() += 1;
            }
        }
    }
    missing
        .into_iter()
        .filter(|(kind, lost)| {
            let of = stored.get(kind).copied().unwrap_or_default();
            exceeds(*lost, of, policy.limits.max_source_loss_ratio)
        })
        .map(|(kind, lost)| {
            (
                kind.to_owned(),
                Doubt {
                    source: kind.to_owned(),
                    missing: lost,
                    new: 0,
                },
            )
        })
        .collect()
}

/// A silent source still speaks, through the entry that was stored from it.
fn stand_in(entry: &Entry, source: &SourceRef) -> Candidate {
    Candidate {
        source: source.kind.clone(),
        source_url: source.url.clone(),
        name: entry.name.clone(),
        tagline: entry.tagline.clone(),
        url: Some(entry.url.clone()).filter(|url| entry.repo_url.as_ref() != Some(url)),
        repo_url: entry.repo_url.clone(),
        license: entry.license.clone(),
        part: entry.key.split_once('#').map(|(_, part)| part.to_owned()),
        topics: entry.tags.clone(),
        created_at: Some(entry.first_seen_at),
        owner_created_at: None,
        last_activity_at: None,
        stars: None,
        hn_points: None,
        users: None,
        archived: entry.signals.archived,
        lookup: false,
    }
}

/// While a source is silent nobody may make the numbers and categories worse than they were.
fn keep_stored_values(entry: &mut Entry, stored: &Entry, policy: &Policy) {
    let (today, before) = (&mut entry.signals, &stored.signals);
    today.stars = today.stars.or(before.stars);
    today.hn_points = today.hn_points.or(before.hn_points);
    today.users = today.users.or(before.users);
    today.last_activity_at = today.last_activity_at.max(before.last_activity_at);
    let kept: Vec<String> = stored
        .categories
        .iter()
        .filter(|slug| policy.categories.iter().any(|c| &c.slug == *slug))
        .cloned()
        .collect();
    if !kept.is_empty() {
        entry.categories = kept;
    }
}

// --- one app ------------------------------------------------------------------------------------------------------------

/// A stored entry and what its sources say today.
struct Stored<'a> {
    entry: &'a Entry,
    states: Vec<Standing>,
}

impl Stored<'_> {
    fn is_kept(&self) -> bool {
        self.states.iter().any(|s| s.is_kept())
    }

    fn has_silent_source(&self) -> bool {
        self.states.contains(&Standing::Silent)
    }

    /// The store that vouched for the app is gone, so its age has to hold on its own.
    fn lost_its_reviewed_sources(&self, policy: &Policy) -> bool {
        let (mut had, mut kept) = (false, false);
        for (source, state) in self.entry.sources.iter().zip(&self.states) {
            // A source that left the policy can't be asked any more, so it counts as one that vouched.
            if policy.is_reviewed(&source.kind) || policy.source_rank(&source.kind).is_none() {
                had = true;
                kept |= state.is_kept();
            }
        }
        had && !kept
    }
}

impl Stored<'_> {
    /// An app that leaves without a reason keeps its place in the waiting list, with the day it was first seen: one
    /// item that is missing from a long list must not cost an undated app a month. Not when a reviewed source dropped
    /// it, a page of it is gone, or its source left the policy: then nobody vouches for it any more.
    fn may_wait(&self, policy: &Policy, gone_pages: &BTreeSet<String>) -> bool {
        !self
            .entry
            .sources
            .iter()
            .zip(&self.states)
            .any(|(source, state)| {
                gone_pages.contains(&source.url)
                    || match state {
                        Standing::Removed | Standing::Bought => true,
                        Standing::Dropped => policy.is_reviewed(&source.kind),
                        Standing::Named | Standing::Silent => false,
                    }
            })
    }
}

/// The app's candidates and its stored entry as one group for `judge`.
fn group_for_judge(today: Vec<Candidate>, stored: Option<&Stored>) -> Vec<Candidate> {
    let mut group = today;
    let Some(stored) = stored.filter(|s| s.is_kept()) else {
        return group;
    };
    let has_github = stored
        .entry
        .sources
        .iter()
        .zip(&stored.states)
        .any(|(s, st)| s.kind == GITHUB_SOURCE && st.is_kept());
    if has_github {
        // The repo's record was only looked up, but the app was listed from there before, so it still is.
        for c in group.iter_mut().filter(|c| c.source == GITHUB_SOURCE) {
            c.lookup = false;
        }
    }
    for (source, state) in stored.entry.sources.iter().zip(&stored.states) {
        if *state == Standing::Silent && source.kind != GITHUB_SOURCE {
            group.push(stand_in(stored.entry, source));
        }
    }
    group
}

/// What `judge` said about one app, and what the run needs to know of it.
struct Decision {
    judged: Judged,
    /// The day it would start waiting from.
    first_seen: Timestamp,
    /// The entry itself moves to the catalog, so whether there was one is kept here.
    published: bool,
    /// The source whose flood this app would belong to, when it is new.
    new_for: Option<String>,
    /// Sources of today's listings and stand-ins, without lookups.
    listed_by: BTreeSet<String>,
    source_url: String,
}

impl Decision {
    fn is_published(&self) -> bool {
        self.published
    }
}

struct Context<'a> {
    policy: &'a Policy,
    threats: &'a Threats,
    waiting: &'a BTreeMap<String, Waiting>,
    now: Timestamp,
}

/// The one order of trust among listings: the more trusted source first, then its name and page.
fn listing_order(c: &Candidate, policy: &Policy) -> (usize, String, String) {
    (
        policy.source_rank(&c.source).unwrap_or(usize::MAX),
        c.source.clone(),
        c.source_url.clone(),
    )
}

/// The most trusted listing of an app. A lookup is no listing.
fn most_trusted_listing<'c>(group: &'c [Candidate], policy: &Policy) -> Option<&'c Candidate> {
    group
        .iter()
        .filter(|c| !c.lookup)
        .min_by_key(|c| listing_order(c, policy))
}

/// A stored app that no source lists any more is judged once more from its stored entry, as if all its sources were
/// silent. A store often takes malware down on the very day the lists learn of it, and the app must not come back as
/// soon as the lists have forgotten it. Only a takedown reason keeps it: otherwise it leaves without a word.
fn last_look(
    key: &str,
    mut group: Vec<Candidate>,
    stored: &Stored,
    cx: &Context,
) -> Option<Decision> {
    let entry = stored.entry;
    for source in entry.sources.iter().filter(|s| s.kind != GITHUB_SOURCE) {
        group.push(stand_in(entry, source));
    }
    let (reasons, gone_hosts) = if group.is_empty() {
        // Only the repo's own record listed it, and there is none today. What is known of the key still applies.
        let mut reasons = BTreeSet::new();
        if cx.threats.is_gone(key) {
            reasons.insert(Reason::Gone);
        }
        if cx.policy.denies(key) {
            reasons.insert(Reason::Denied);
        }
        // A file below the repo that the lists name makes the repo itself a listed place.
        let listed = parse_link(&format!("https://{}", base_key(key)), &[])
            .is_ok_and(|link| cx.threats.lists(&link));
        if listed {
            reasons.insert(Reason::ThreatListed);
        }
        (reasons, BTreeSet::new())
    } else {
        let known = Known {
            first_seen: Some(entry.first_seen_at),
            published: true,
            name: Some(entry.name.clone()),
            tagline: entry.tagline.clone(),
            lead: None,
        };
        let judged = judge(&group, &known, cx.policy, cx.threats, cx.now);
        (judged.reasons, judged.gone_hosts)
    };
    if !TAKEDOWN_REASONS.iter().any(|r| reasons.contains(r)) {
        return None;
    }
    Some(Decision {
        judged: Judged {
            key: Some(key.to_owned()),
            entry: None,
            reasons,
            gone_hosts,
        },
        published: false,
        first_seen: entry.first_seen_at,
        new_for: None,
        listed_by: BTreeSet::new(),
        source_url: entry
            .sources
            .first()
            .map(|s| s.url.clone())
            .unwrap_or_default(),
    })
}

fn decide(
    key: &str,
    today: Vec<Candidate>,
    previous: Option<&Stored>,
    cx: &Context,
) -> Option<Decision> {
    let kept = previous.filter(|s| s.is_kept());
    let group = group_for_judge(today, previous);
    let in_waiting = cx.waiting.get(key);

    if group.iter().all(|c| c.lookup) {
        // A lookup alone is nothing. A stored app that no source lists any more leaves, after a last look.
        return last_look(key, group, previous?, cx);
    }

    // The day the app was first seen counts whoever names it today. It is `published` only while one of its stored
    // sources is still there and the last store that vouched for it hasn't dropped it.
    let known = match (previous, in_waiting) {
        (Some(stored), _) => Known {
            first_seen: Some(stored.entry.first_seen_at),
            published: kept.is_some() && !stored.lost_its_reviewed_sources(cx.policy),
            name: Some(stored.entry.name.clone()),
            tagline: stored.entry.tagline.clone(),
            lead: stored.entry.sources.first().cloned(),
        },
        (None, Some(waiting)) => Known {
            first_seen: Some(waiting.first_seen),
            ..Known::default()
        },
        (None, None) => Known::default(),
    };
    let mut judged = judge(&group, &known, cx.policy, cx.threats, cx.now);

    let first_seen = previous
        .map(|s| s.entry.first_seen_at)
        .or(in_waiting.map(|w| w.first_seen))
        .unwrap_or(cx.now);
    if let Some(entry) = judged.entry.as_mut() {
        entry.first_seen_at = first_seen;
        if let Some(stored) = kept.filter(|s| s.has_silent_source()) {
            keep_stored_values(entry, stored.entry, cx.policy);
        }
    }

    let in_previous = previous.is_some();
    let would_be_remembered = judged.entry.is_some()
        || judged.reasons.contains(&Reason::TooNew)
        || TAKEDOWN_REASONS.iter().any(|r| judged.reasons.contains(r))
        // Dead hosts are remembered too, whatever else holds the app.
        || judged
            .gone_hosts
            .iter()
            .any(|h| !cx.policy.is_shared_host(h) && !cx.threats.is_delisted(h));
    let is_new = !in_previous
        && in_waiting.is_none()
        && !cx.threats.is_delisted(key)
        && judged.key.is_some()
        && would_be_remembered;
    let most_trusted = most_trusted_listing(&group, cx.policy);
    let new_for = is_new
        .then(|| most_trusted.map(|c| c.source.clone()))
        .flatten();
    Some(Decision {
        published: judged.entry.is_some(),
        // A repo that was registered again is another project: its wait starts today.
        first_seen: if key.starts_with("github.com/") {
            cx.now
        } else {
            first_seen
        },
        new_for,
        listed_by: group
            .iter()
            .filter(|c| !c.lookup)
            .map(|c| c.source.clone())
            .collect(),
        source_url: most_trusted
            .or_else(|| group.iter().min_by_key(|c| listing_order(c, cx.policy)))
            .map(|c| c.source_url.clone())
            .unwrap_or_default(),
        judged,
    })
}

// --- the whole run ------------------------------------------------------------------------------------------------------

/// A line of `deny.txt` or `blocked_links.txt` refuses the key.
fn is_refused(key: &str, policy: &Policy) -> bool {
    policy.denies(key)
        || parse_link(
            &format!("https://{}", base_key(key)),
            policy.blocked_links(),
        )
        .is_err()
}

/// The records of the search for repos whose stars look bought become what a lookup is: they still say what the repo
/// is, and the age and owner rules still read them, but they list nothing.
fn demote_bought(
    candidates: Vec<Candidate>,
    bought: &BTreeSet<String>,
    policy: &Policy,
) -> Vec<Candidate> {
    if bought.is_empty() {
        return candidates;
    }
    candidates
        .into_iter()
        .map(|c| {
            let is_bought = c.source == GITHUB_SOURCE
                && candidate_key(&c, policy).is_some_and(|key| bought.contains(base_key(&key)));
            Candidate {
                lookup: c.lookup || is_bought,
                ..c
            }
        })
        .collect()
}

/// A repo that waited for its thirty days and now has bought stars is not remembered, unless another source lists it.
fn forget_bought(
    mut waiting: BTreeMap<String, Waiting>,
    candidates: &[Candidate],
    bought: &BTreeSet<String>,
    policy: &Policy,
) -> BTreeMap<String, Waiting> {
    if bought.is_empty() {
        return waiting;
    }
    let listed: HashSet<String> = candidates
        .iter()
        .filter(|c| !c.lookup)
        .filter_map(|c| candidate_key(c, policy))
        .collect();
    waiting.retain(|key, _| !bought.contains(base_key(key)) || listed.contains(key));
    waiting
}

/// A stored repo has to be looked up again today, or be known to be gone. Otherwise our own collector didn't finish, and
/// a missing answer must not be read as a deleted app.
fn check_refreshed(
    previous: &[Entry],
    candidates: &[Candidate],
    policy: &Policy,
    threats: &Threats,
) -> Result<(), Stop> {
    let looked_up: HashSet<String> = candidates
        .iter()
        .filter(|c| c.source == GITHUB_SOURCE)
        .filter_map(|c| candidate_key(c, policy))
        .map(|key| base_key(&key).to_owned())
        .collect();
    let missing = previous
        .iter()
        .filter(|e| e.key.starts_with("github.com/"))
        .filter(|e| !looked_up.contains(base_key(&e.key)) && !threats.is_gone(&e.key))
        // GitHub refused to show it: it can't be told apart from a repo we never asked for, so the app leaves instead.
        .filter(|e| !threats.is_unread(&e.key))
        // A repo that a maintainer refuses needs no record: it leaves, or is held as denied.
        .filter(|e| !is_refused(&e.key, policy))
        .map(|e| &e.key)
        .min();
    match missing {
        Some(key) => Err(Stop::NotRefreshed { key: key.clone() }),
        None => Ok(()),
    }
}

fn first_takedown_reason(reasons: &BTreeSet<Reason>) -> Option<Reason> {
    TAKEDOWN_REASONS.into_iter().find(|r| reasons.contains(r))
}

/// Adds an address to `delisted`, unless a line already covers it, or it names a whole shared platform.
struct Remembering<'a> {
    policy: &'a Policy,
    now: Timestamp,
    lines: BTreeMap<String, Delisted>,
}

impl Remembering<'_> {
    /// A bare shared platform is never taken down as a whole: one bad page there says nothing about the rest.
    fn is_platform(&self, address: &str) -> bool {
        !address.contains('/') && self.policy.is_shared_host(address)
    }

    fn remember(&mut self, address: &str, reason: Reason, threats: &mut Threats) {
        if self.is_platform(address) || threats.is_delisted(address) {
            return;
        }
        self.write(address, reason, threats);
    }

    /// A line for the address with today's reason and day, in place of any line it has.
    fn write(&mut self, address: &str, reason: Reason, threats: &mut Threats) {
        threats.add_delisted(address, self.now);
        self.lines.insert(
            address.to_owned(),
            Delisted {
                key: address.to_owned(),
                reason,
                since: self.now,
            },
        );
    }

    /// A takedown today of something the last catalog used counts anew when a line covers `used` and `allow.txt` has
    /// cleared it. A maintainer's day only clears what they could have seen, and an older line that still covers the
    /// address must not hide today's takedown from them. Where no line covers it, `remember` decided: a dead shared
    /// platform is deliberately not remembered, and nothing is written here either.
    fn renew(&mut self, address: &str, used: &str, reason: Reason, threats: &mut Threats) {
        let cleared = threats
            .delisted_since(used)
            .is_some_and(|since| self.policy.clears_takedown(used, since));
        if cleared && !self.is_platform(address) {
            self.write(address, reason, threats);
        }
    }

    /// What one app adds: its own address, and every dead host it met. `before` is its entry in the last catalog.
    fn add_for(
        &mut self,
        key: &str,
        judged: &Judged,
        before: Option<&Entry>,
        threats: &mut Threats,
    ) {
        if let Some(reason) = first_takedown_reason(&judged.reasons) {
            let host = host_of(key);
            // A repo that is gone is named by its key. A dead host is named by itself: everything on it is gone.
            let address = if reason == Reason::Gone && judged.gone_hosts.contains(host) {
                host
            } else {
                key
            };
            self.remember(address, reason, threats);
            // An app that was not in the last catalog renews nothing: a day that a maintainer wrote while a list
            // still named it stays good.
            if before.is_some() {
                self.renew(key, key, reason, threats);
            }
        }
        for host in &judged.gone_hosts {
            self.remember(host, Reason::Gone, threats);
            let homepage = before
                .and_then(|e| parse_link(&e.url, &[]).ok())
                .filter(|link| &link.host == host);
            if let Some(link) = homepage {
                self.renew(host, &link.key, Reason::Gone, threats);
            }
        }
    }
}

/// Apps that are new today, per source, when more than `max_new_per_source` of them come from one source.
fn flooded_sources(decisions: &[(String, Decision)], policy: &Policy) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for source in decisions.iter().filter_map(|(_, d)| d.new_for.as_deref()) {
        *counts.entry(source).or_default() += 1;
    }
    let limit = usize::try_from(policy.limits.max_new_per_source).unwrap_or(usize::MAX);
    counts
        .into_iter()
        .filter(|(_, n)| *n > limit)
        .map(|(source, n)| (source.to_owned(), n))
        .collect()
}

/// The waiting list after today: who starts, who goes on, who is published, forgotten or taken down. A published app
/// leaves the list only when the last catalog already has it: a catalog that was built and never released must not
/// make the apps in it start their wait again.
fn update_waiting(
    waiting: &BTreeMap<String, Waiting>,
    decisions: &[(String, Decision)],
    leavers: Vec<(String, Waiting)>,
    previous_keys: &HashSet<&str>,
    policy: &Policy,
    delisted: &BTreeMap<String, Delisted>,
    now: Timestamp,
) -> BTreeMap<String, Waiting> {
    let mut out = waiting.clone();
    for (key, decision) in decisions {
        let reasons = &decision.judged.reasons;
        if decision.is_published() {
            if previous_keys.contains(key.as_str()) {
                out.remove(key);
            } else if let Some(w) = out.get_mut(key) {
                w.last_seen = now;
            }
        } else if reasons.contains(&Reason::TooNew) {
            out.entry(key.clone())
                .and_modify(|w| w.last_seen = now)
                .or_insert(Waiting {
                    first_seen: decision.first_seen,
                    last_seen: now,
                });
        } else if let Some(w) = out.get_mut(key) {
            // Held for another reason: it keeps its place, or an app with bait text would start over every 30 days.
            w.last_seen = now;
        }
    }
    for (key, w) in leavers {
        out.entry(key).or_insert(w);
    }
    let forget_after = i64::from(policy.limits.forget_waiting_after_days) * SECONDS_PER_DAY;
    let mut taken_down = policy.takedowns();
    for line in delisted.values() {
        taken_down.insert(&line.key, Some(line.since));
    }
    out.retain(|key, w| {
        now.as_second() - w.last_seen.as_second() <= forget_after && !taken_down.covers(key)
    });
    out
}

fn kinds(entry: &Entry) -> BTreeSet<&str> {
    entry.sources.iter().map(|s| s.kind.as_str()).collect()
}

/// What every stored entry's sources say today, and which sources are not believed because they would take away too
/// many of their apps.
fn stored_standings<'a>(
    previous: &'a [Entry],
    keyed: &BTreeMap<String, Vec<Candidate>>,
    policy: &Policy,
    run: (&BTreeSet<String>, &BTreeSet<String>),
    bought: &BTreeSet<String>,
    big_change: bool,
) -> (BTreeMap<&'a str, Stored<'a>>, BTreeMap<String, Doubt>) {
    let (answered, gone_pages) = run;
    let named = named_today(keyed, bought);
    let doubts = if big_change {
        BTreeMap::new()
    } else {
        doubt_answers(previous, &named, policy, answered, gone_pages)
    };
    let doubted: BTreeSet<String> = doubts.keys().cloned().collect();
    let mut stored: BTreeMap<&str, Stored> = BTreeMap::new();
    for entry in previous {
        let states = standings(entry, &named, policy, answered, gone_pages, &doubted);
        stored
            .entry(entry.key.as_str())
            .or_insert(Stored { entry, states });
    }
    (stored, doubts)
}

/// Every app of today and of the last catalog, judged, in the order of the keys.
fn decide_all(
    mut today: BTreeMap<String, Vec<Candidate>>,
    stored: &BTreeMap<&str, Stored>,
    cx: &Context,
) -> Vec<(String, Decision)> {
    let keys: BTreeSet<String> = today
        .keys()
        .cloned()
        .chain(stored.keys().map(|k| (*k).to_owned()))
        .collect();
    let mut decisions = Vec::new();
    for key in keys {
        let group = today.remove(&key).unwrap_or_default();
        if let Some(decision) = decide(&key, group, stored.get(key.as_str()), cx) {
            decisions.push((key, decision));
        }
    }
    decisions
}

/// A flood stays in its source: its new apps are ignored without a trace, and the rest of the run goes on.
fn ignore_floods(
    decisions: &mut Vec<(String, Decision)>,
    doubts: &mut BTreeMap<String, Doubt>,
    policy: &Policy,
) {
    for (source, new) in flooded_sources(decisions, policy) {
        doubts
            .entry(source.clone())
            .or_insert_with(|| Doubt {
                source,
                missing: 0,
                new: 0,
            })
            .new = new;
    }
    let flooded: BTreeSet<&str> = doubts
        .values()
        .filter(|d| d.new > 0)
        .map(|d| d.source.as_str())
        .collect();
    decisions.retain(|(_, d)| d.new_for.as_deref().is_none_or(|s| !flooded.contains(s)));
}

/// Writes every decision down, one app after the other in the order of the keys: the entries, what is held, and the
/// takedowns that follow.
fn write_down(
    decisions: &mut [(String, Decision)],
    keyless: &[Candidate],
    takedowns: &mut Remembering,
    threats: &mut Threats,
    sources: &mut BTreeMap<String, SourceCount>,
    stored: &BTreeMap<&str, Stored>,
) -> (Vec<Entry>, Vec<Held>) {
    let mut entries: Vec<Entry> = Vec::new();
    let mut held: Vec<Held> = Vec::new();
    for (key, decision) in decisions.iter_mut() {
        let judged = &mut decision.judged;
        match judged.entry.take() {
            Some(entry) => {
                if takedowns.lines.remove(&entry.key).is_some() {
                    // The line leaves today, and must not shield what is below it from today's takedowns either.
                    threats.remove_delisted(&entry.key);
                }
                for kind in kinds(&entry) {
                    sources.entry(kind.to_owned()).or_default().published += 1;
                }
                entries.push(entry);
            }
            None => {
                for source in &decision.listed_by {
                    sources.entry(source.clone()).or_default().held += 1;
                }
                held.push(Held {
                    key: judged.key.clone(),
                    source_url: decision.source_url.clone(),
                    reasons: judged.reasons.clone(),
                });
            }
        }
        let before = stored.get(key.as_str()).map(|s| s.entry);
        takedowns.add_for(key, judged, before, threats);
    }
    for c in keyless {
        sources.entry(c.source.clone()).or_default().held += 1;
        held.push(Held {
            key: None,
            source_url: c.source_url.clone(),
            reasons: BTreeSet::from([Reason::BadUrl]),
        });
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    held.sort_by(|a, b| {
        (&a.key, &a.source_url, &a.reasons).cmp(&(&b.key, &b.source_url, &b.reasons))
    });
    (entries, held)
}

/// The stored apps that are not in the new catalog, and how much of each source's apps that is.
fn find_left(
    previous: &[Entry],
    entries: &[Entry],
    decisions: &[(String, Decision)],
) -> (Vec<Left>, BTreeMap<String, SourceLoss>) {
    let kept_keys: HashSet<&str> = entries.iter().map(|e| e.key.as_str()).collect();
    let held_reasons: HashMap<&str, &BTreeSet<Reason>> = decisions
        .iter()
        .map(|(k, d)| (k.as_str(), &d.judged.reasons))
        .collect();
    let mut by_source: BTreeMap<String, SourceLoss> = BTreeMap::new();
    let mut left: Vec<Left> = Vec::new();
    for entry in previous {
        let leaves = !kept_keys.contains(entry.key.as_str());
        for kind in kinds(entry) {
            let loss = by_source.entry(kind.to_owned()).or_default();
            loss.stored += 1;
            loss.left += usize::from(leaves);
        }
        if leaves {
            left.push(Left {
                key: entry.key.clone(),
                reasons: held_reasons
                    .get(entry.key.as_str())
                    .map(|r| (*r).clone())
                    .unwrap_or_default(),
            });
        }
    }
    left.sort_by(|a, b| a.key.cmp(&b.key));
    left.dedup_by(|a, b| a.key == b.key);
    (left, by_source)
}

/// The apps that left and may wait, each with the day it was first seen: those that no source lists any more, and those
/// that are held today for another reason. One day with a wrong phrase in lures.txt must not cost an undated app a
/// month. A `github.com/` app that is held, or that GitHub didn't show us today, starts from today, because its repo may
/// have been registered again.
fn leavers_that_wait(
    left: &[Left],
    stored: &BTreeMap<&str, Stored>,
    policy: &Policy,
    threats: &Threats,
    gone_pages: &BTreeSet<String>,
    now: Timestamp,
) -> Vec<(String, Waiting)> {
    left.iter()
        .filter_map(|l| stored.get(l.key.as_str()).map(|s| (l, s)))
        .filter(|(_, s)| s.may_wait(policy, gone_pages))
        .map(|(l, s)| {
            let maybe_another_repo = l.key.starts_with("github.com/")
                && (!l.reasons.is_empty() || threats.is_unread(&l.key));
            (
                s.entry.key.clone(),
                Waiting {
                    first_seen: if maybe_another_repo {
                        now
                    } else {
                        s.entry.first_seen_at
                    },
                    last_seen: now,
                },
            )
        })
        .collect()
}

/// Builds the new catalog, or says why the run must stop.
///
/// Each app is judged from today's listings together with what the last catalog said of it. See `Run` for the inputs.
pub fn build(
    run: Run,
    policy: &Policy,
    mut threats: Threats,
    now: Timestamp,
) -> Result<Outcome, Stop> {
    let Run {
        candidates,
        previous,
        delisted,
        waiting,
        answered,
        gone_pages,
        big_change,
    } = run;

    // GitHub refuses to show us these repos, so whatever its source says of them today counts for nothing: each is
    // judged as if it had no record, which never clears anything.
    let candidates: Vec<Candidate> = candidates
        .into_iter()
        .filter(|c| {
            c.source != GITHUB_SOURCE
                || !candidate_key(c, policy).is_some_and(|key| threats.is_unread(&key))
        })
        .collect();
    check_refreshed(&previous, &candidates, policy, &threats)?;
    // A page that a maintainer ignores counts for nothing, from here on: not as a listing, not as a lookup.
    let candidates: Vec<Candidate> = candidates
        .into_iter()
        .filter(|c| !policy.ignores(&c.source_url))
        .collect();
    for line in &delisted {
        threats.add_delisted(&line.key, line.since);
    }
    // The stars of some repos look bought: the search counts for nothing for them, as if it had never listed them.
    let in_catalog: BTreeSet<String> = previous.iter().map(|e| e.key.clone()).collect();
    let bought = bought_stars(&candidates, policy, now, &in_catalog);
    let candidates = demote_bought(candidates, &bought, policy);
    let waiting = forget_bought(waiting, &candidates, &bought, policy);

    let mut sources: BTreeMap<String, SourceCount> = policy
        .sources
        .iter()
        .map(|s| (s.name.clone(), SourceCount::default()))
        .collect();
    for c in candidates.iter().filter(|c| !c.lookup) {
        sources.entry(c.source.clone()).or_default().listings += 1;
    }

    let mut today = group_by_key(candidates, policy);
    add_part_copies(&mut today.keyed, previous.iter().map(|e| e.key.as_str()));
    let (stored, mut doubts) = stored_standings(
        &previous,
        &today.keyed,
        policy,
        (&answered, &gone_pages),
        &bought,
        big_change,
    );
    let cx = Context {
        policy,
        threats: &threats,
        waiting: &waiting,
        now,
    };
    let mut decisions = decide_all(today.keyed, &stored, &cx);
    if !big_change {
        ignore_floods(&mut decisions, &mut doubts, policy);
    }

    let mut takedowns = Remembering {
        policy,
        now,
        lines: delisted.into_iter().map(|d| (d.key.clone(), d)).collect(),
    };
    let (entries, held) = write_down(
        &mut decisions,
        &today.keyless,
        &mut takedowns,
        &mut threats,
        &mut sources,
        &stored,
    );

    // Losing too much of the last catalog is a surprise, whatever the reason.
    let (left, by_source) = find_left(&previous, &entries, &decisions);
    if !big_change && exceeds(left.len(), previous.len(), policy.limits.max_removed_ratio) {
        return Err(Stop::TooManyRemoved {
            removed: left.len(),
            previous: previous.len(),
            by_source,
        });
    }
    let leavers = leavers_that_wait(&left, &stored, policy, &threats, &gone_pages, now);
    let previous_keys: HashSet<&str> = previous.iter().map(|e| e.key.as_str()).collect();
    let waiting = update_waiting(
        &waiting,
        &decisions,
        leavers,
        &previous_keys,
        policy,
        &takedowns.lines,
        now,
    );

    let new = entries
        .iter()
        .filter(|e| !previous_keys.contains(e.key.as_str()))
        .count();
    let mut reasons: BTreeMap<Reason, usize> = BTreeMap::new();
    for reason in held.iter().flat_map(|h| &h.reasons) {
        *reasons.entry(*reason).or_default() += 1;
    }
    Ok(Outcome {
        entries,
        held,
        delisted: takedowns.lines.into_values().collect(),
        waiting,
        doubted: doubts.into_values().collect(),
        left,
        new,
        sources,
        reasons,
        bought_stars: bought.into_iter().collect(),
    })
}
