//! The safety judge: given every listing of one app, decide whether it is published and build its entry.

use std::cmp::Reverse;
use std::collections::BTreeSet;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::link::{Link, parse_link, schema_path_char};
use crate::policy::{Policy, is_slug};
use crate::record::{Candidate, Entry, Pricing, Signals, SourceRef};
use crate::text::{clean_line, hides_text, matchable};
use crate::threat::Threats;

/// The source whose creation date is the repo's own, and whose lookup proves a repo exists.
const GITHUB_SOURCE: &str = "github";
const SECONDS_PER_DAY: i64 = 86_400;
const MAX_SOURCES: usize = 20;
/// The schema's own limits, so a policy file can't ask for an entry the contract refuses.
const SCHEMA_MAX_NAME: usize = 80;
const SCHEMA_MAX_TAGLINE: usize = 200;
const SCHEMA_MAX_TAGS: usize = 20;
const SCHEMA_MAX_CATEGORIES: usize = 3;
const SCHEMA_MAX_KEY: usize = 512;
const SCHEMA_MAX_URL: usize = 2048;
/// The largest whole number every JSON reader keeps exactly.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
/// 0000-01-01T00:00:00Z and 9999-12-31T23:59:59Z: the dates the schema's four-digit year can write.
const MIN_SCHEMA_SECOND: i64 = -62_167_219_200;
const MAX_SCHEMA_SECOND: i64 = 253_402_300_799;

/// Why an app is held back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    BadUrl,
    /// Not decided here: the caller knows which apps were taken down earlier.
    Delisted,
    Denied,
    EmptyName,
    Gone,
    HiddenText,
    LookalikeHost,
    LureText,
    OwnerTooNew,
    ThreatListed,
    TooNew,
    UnverifiedRepo,
}

/// What earlier runs know of a key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Known {
    pub first_seen: Option<Timestamp>,
    pub published: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// `None` when no usable key could be made from the listings.
    pub key: Option<String>,
    /// `Some` exactly when `reasons` is empty.
    pub entry: Option<Entry>,
    pub reasons: BTreeSet<Reason>,
}

/// The first 16 hex characters of the SHA-256 of the key.
pub fn entry_id(key: &str) -> String {
    Sha256::digest(key.as_bytes())
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// What `schema/app.schema.json` allows in an `https` address.
fn fits_https(s: &str) -> bool {
    s.strip_prefix("https://").is_some_and(|rest| {
        !rest.is_empty()
            && s.chars().count() <= SCHEMA_MAX_URL
            && rest.chars().all(schema_path_char)
    })
}

fn fits_license(s: &str) -> bool {
    (1..=64).contains(&s.chars().count())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
}

fn fits_tag(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.chars().count() <= 40
        && chars.all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '+' | '#' | '-')
        })
}

/// The key of the app a listing is about, or `None` when its link can't be used.
///
/// The main link is `repo_url`, or `url` when there is none. A `part` says which of several products on one homepage
/// this is, and it must come after a slash because the schema's key pattern needs one.
pub fn candidate_key(candidate: &Candidate, policy: &Policy) -> Option<String> {
    let raw = candidate.repo_url.as_deref().or(candidate.url.as_deref())?;
    let key = parse_link(raw, policy.blocked_links()).ok()?.key;
    let Some(part) = candidate.part.as_deref() else {
        return Some(key);
    };
    let part = part.to_lowercase();
    let allowed = |c: char| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '@' | '+' | '-')
    };
    if part.is_empty() || !part.chars().all(allowed) {
        return None;
    }
    let slash = if key.contains('/') { "" } else { "/" };
    let key = format!("{key}{slash}#{part}");
    (key.chars().count() <= SCHEMA_MAX_KEY).then_some(key)
}

/// A listing with its links read once.
struct Listing<'a> {
    c: &'a Candidate,
    /// Where the source sits in `sources.json`. A source nobody has heard of is last.
    rank: usize,
    /// `repo_url`, or `url` when there is none. `None` when it can't be used.
    main: Option<Link>,
    /// The `repo_url`, when there is one and it can be used.
    repo: Option<Link>,
    /// The `url` of a listing that also has a `repo_url`. A bad one is only ignored.
    homepage: Option<Link>,
}

impl<'a> Listing<'a> {
    fn new(c: &'a Candidate, policy: &Policy) -> Self {
        let read = |raw: &Option<String>| {
            raw.as_deref()
                .and_then(|raw| parse_link(raw, policy.blocked_links()).ok())
        };
        let repo = read(&c.repo_url);
        let (main, homepage) = if c.repo_url.is_some() {
            (repo.clone(), read(&c.url))
        } else {
            (read(&c.url), None)
        };
        Listing {
            c,
            rank: policy.source_rank(&c.source).unwrap_or(usize::MAX),
            main,
            repo,
            homepage,
        }
    }
}

/// The listings from the most trusted source to the least, and within a source the newest first. The input order
/// never matters.
fn by_trust<'a>(same_app: &'a [Candidate], policy: &Policy) -> Vec<Listing<'a>> {
    let mut listings: Vec<Listing> = same_app.iter().map(|c| Listing::new(c, policy)).collect();
    listings.sort_by(|a, b| {
        (
            a.rank,
            Reverse(a.c.created_at),
            Reverse(a.c.last_activity_at),
            &a.c.source,
            &a.c.source_url,
            &a.c.name,
        )
            .cmp(&(
                b.rank,
                Reverse(b.c.created_at),
                Reverse(b.c.last_activity_at),
                &b.c.source,
                &b.c.source_url,
                &b.c.name,
            ))
    });
    listings
}

/// Every listing must name the same key. A mixed group is a mistake of the caller, and nothing safe can be said.
fn agreed_key(listings: &[Listing], policy: &Policy) -> Option<String> {
    let mut keys = listings.iter().map(|l| candidate_key(l.c, policy));
    let first = keys.next()??;
    keys.all(|k| k.as_deref() == Some(first.as_str()))
        .then_some(first)
}

fn is_younger_than(then: Timestamp, now: Timestamp, days: u32) -> bool {
    now.as_second() - then.as_second() < i64::from(days) * SECONDS_PER_DAY
}

/// A phrase appears in the text as whole words. Both must already be in `matchable` form.
fn has_phrase(text: &str, phrase: &str) -> bool {
    format!(" {text} ").contains(&format!(" {phrase} "))
}

/// Whether the repo or the app is too young for the cooling-off period.
fn is_too_new(
    key: &str,
    listings: &[Listing],
    known: &Known,
    policy: &Policy,
    now: Timestamp,
) -> bool {
    let days = policy.limits.cooling_off_days;
    if key.starts_with("github.com/") {
        // Only the repo's own date counts: a post that is older than the repo may be about a name that was deleted and
        // registered again. Another source's date, a catalog entry or a review can't vouch for it.
        let dates: Vec<Option<Timestamp>> = listings
            .iter()
            .filter(|l| l.c.source == GITHUB_SOURCE)
            .map(|l| l.c.created_at)
            .collect();
        return dates
            .iter()
            .any(|d| d.is_none_or(|d| is_younger_than(d, now, days)));
    }
    if known.published || listings.iter().any(|l| policy.is_reviewed(&l.c.source)) {
        return false;
    }
    listings
        .iter()
        .filter_map(|l| l.c.created_at)
        .chain(known.first_seen)
        .min()
        .is_none_or(|first| is_younger_than(first, now, days))
}

/// Decides whether the listings of one app are published, and builds the entry when they are.
///
/// Every rule is checked, so one answer lists all the problems. Any reason holds the app. A key in `allow.txt`
/// clears the soft reasons and never an active threat listing, a bad link or an entry in `deny.txt`.
pub fn judge(
    same_app: &[Candidate],
    known: &Known,
    policy: &Policy,
    threats: &Threats,
    now: Timestamp,
) -> Judged {
    let listings = by_trust(same_app, policy);
    let mut reasons = BTreeSet::new();
    if listings.is_empty() {
        reasons.insert(Reason::BadUrl);
        return Judged {
            key: None,
            entry: None,
            reasons,
        };
    }
    let key = agreed_key(&listings, policy);
    if key.is_none() {
        reasons.insert(Reason::BadUrl);
    }
    for l in &listings {
        if !is_slug(&l.c.source) || !fits_https(&l.c.source_url) {
            reasons.insert(Reason::BadUrl);
        }
        for link in [&l.main, &l.homepage].into_iter().flatten() {
            if link.lookalike {
                reasons.insert(Reason::LookalikeHost);
            }
            if threats.lists(link) {
                reasons.insert(Reason::ThreatListed);
            }
        }
        if l.c
            .owner_created_at
            .is_some_and(|at| is_younger_than(at, now, policy.limits.min_owner_age_days))
        {
            reasons.insert(Reason::OwnerTooNew);
        }
    }

    if let Some(key) = &key {
        if threats.is_gone(key) {
            reasons.insert(Reason::Gone);
        }
        if policy.denies(key) {
            reasons.insert(Reason::Denied);
        }
        if key.starts_with("github.com/") && !listings.iter().any(|l| l.c.source == GITHUB_SOURCE) {
            reasons.insert(Reason::UnverifiedRepo);
        } else if is_too_new(key, &listings, known, policy, now) {
            reasons.insert(Reason::TooNew);
        }
    }

    // Only the text that gets published can mislead a reader, so only the most trusted listing's name and tagline are
    // looked at. Its topics are looked at too, but together with everyone else's, because tags and categories are
    // merged.
    let top = listings.first().map(|l| l.c);
    let name = top.map(|c| c.name.as_str()).unwrap_or_default();
    let tagline = top.and_then(|c| c.tagline.as_deref());
    if hides_text(name) || tagline.is_some_and(hides_text) {
        reasons.insert(Reason::HiddenText);
    }
    let max_name = policy.limits.max_name_chars.min(SCHEMA_MAX_NAME);
    let clean_name = clean_line(name, max_name);
    if clean_name.is_empty() {
        reasons.insert(Reason::EmptyName);
    }
    let mut texts = [Some(name), tagline]
        .into_iter()
        .flatten()
        .chain(
            listings
                .iter()
                .flat_map(|l| l.c.topics.iter().map(String::as_str)),
        )
        .map(matchable);
    if texts.any(|text| policy.lures.iter().any(|phrase| has_phrase(&text, phrase))) {
        reasons.insert(Reason::LureText);
    }

    if key.as_deref().is_some_and(|k| policy.allows(k)) {
        for soft in [
            Reason::TooNew,
            Reason::OwnerTooNew,
            Reason::LureText,
            Reason::HiddenText,
            Reason::LookalikeHost,
            Reason::Delisted,
        ] {
            reasons.remove(&soft);
        }
    }

    let entry = match (&key, reasons.is_empty()) {
        (Some(key), true) => build_entry(key, &clean_name, &listings, policy, now),
        _ => None,
    };
    if key.is_some() && reasons.is_empty() && entry.is_none() {
        // Unreachable while every listing has a usable link, but a held app is safer than a broken entry.
        reasons.insert(Reason::BadUrl);
    }
    Judged {
        key,
        entry,
        reasons,
    }
}

fn build_entry(
    key: &str,
    name: &str,
    listings: &[Listing],
    policy: &Policy,
    now: Timestamp,
) -> Option<Entry> {
    let top = listings.first()?.c;
    let max_tagline = policy.limits.max_tagline_chars.min(SCHEMA_MAX_TAGLINE);
    let tagline = top
        .tagline
        .as_deref()
        .map(|t| clean_line(t, max_tagline))
        .filter(|t| !t.is_empty());

    // The homepage of a repo if it passes, else the repo, else the only link there is.
    let page = listings
        .iter()
        .find_map(|l| l.homepage.as_ref())
        .or_else(|| listings.iter().find_map(|l| l.repo.as_ref()))
        .or_else(|| listings.iter().find_map(|l| l.main.as_ref()))?;
    let repo_url = listings
        .iter()
        .find_map(|l| l.repo.as_ref())
        .map(|l| l.href.clone());

    let license = listings
        .iter()
        .filter_map(|l| l.c.license.as_deref())
        .find(|l| fits_license(l))
        .map(str::to_owned);

    let topics: Vec<&str> = listings
        .iter()
        .flat_map(|l| l.c.topics.iter().map(String::as_str))
        .collect();
    let max_tags = policy.limits.max_tags.min(SCHEMA_MAX_TAGS);
    let tags: Vec<String> = topics
        .iter()
        .filter(|t| fits_tag(t))
        .map(|t| (*t).to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(max_tags)
        .collect();

    let highest = |pick: fn(&Candidate) -> Option<u64>| {
        listings
            .iter()
            .filter_map(|l| pick(l.c))
            .max()
            .map(|n| n.min(MAX_SAFE_INTEGER))
    };
    let last_activity_at = listings
        .iter()
        .filter_map(|l| l.c.last_activity_at)
        .filter(|at| (MIN_SCHEMA_SECOND..=MAX_SCHEMA_SECOND).contains(&at.as_second()))
        .max();

    let mut sources: Vec<SourceRef> = Vec::new();
    for l in listings {
        let source = SourceRef {
            kind: l.c.source.clone(),
            url: l.c.source_url.clone(),
        };
        if !sources.contains(&source) {
            sources.push(source);
        }
    }
    sources.truncate(MAX_SOURCES);

    Some(Entry {
        id: entry_id(key),
        key: key.to_owned(),
        name: name.to_owned(),
        categories: categories(&topics, name, tagline.as_deref(), policy),
        tagline,
        problem: None,
        url: page.href.clone(),
        repo_url,
        tags,
        open_source: license.is_some().then_some(true),
        license,
        pricing: Pricing::Unknown,
        signals: Signals {
            stars: highest(|c| c.stars),
            hn_points: highest(|c| c.hn_points),
            users: highest(|c| c.users),
            last_activity_at,
            archived: listings.iter().any(|l| l.c.archived),
        },
        sources,
        first_seen_at: now,
        checked_at: now,
    })
}

/// Categories with a matching topic or label, or if there is none, a matching keyword in the name and tagline, or
/// `uncategorized`. At most three, in the order of `categories.json`.
fn categories(topics: &[&str], name: &str, tagline: Option<&str>, policy: &Policy) -> Vec<String> {
    let topics: Vec<String> = topics
        .iter()
        .map(|t| clean_line(t, 100).to_lowercase())
        .collect();
    let by_topic = |c: &crate::policy::Category| {
        c.topics
            .iter()
            .chain(&c.labels)
            .any(|wanted| topics.contains(&wanted.to_lowercase()))
    };
    let texts: Vec<String> = [Some(name), tagline]
        .into_iter()
        .flatten()
        .map(matchable)
        .collect();
    let by_keyword = |index: usize| {
        policy.keywords.get(index).is_some_and(|words| {
            words
                .iter()
                .any(|word| texts.iter().any(|text| has_phrase(text, word)))
        })
    };

    let pick = |matches: &dyn Fn(usize, &crate::policy::Category) -> bool| -> Vec<String> {
        policy
            .categories
            .iter()
            .enumerate()
            .filter(|(i, c)| matches(*i, c))
            .map(|(_, c)| c.slug.clone())
            .take(SCHEMA_MAX_CATEGORIES)
            .collect()
    };
    let mut found = pick(&|_, c| by_topic(c));
    if found.is_empty() {
        found = pick(&|i, _| by_keyword(i));
    }
    if found.is_empty() {
        found.push("uncategorized".to_owned());
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PolicyFiles;

    fn policy() -> Policy {
        Policy::parse(&PolicyFiles {
            limits: include_str!("../../../../../policy/limits.json"),
            sources: include_str!("../../../../../policy/sources.json"),
            categories: include_str!("../../../../../policy/categories.json"),
            lures: "",
            blocked_links: include_str!("../../../../../policy/blocked_links.txt"),
            shared_hosts: "",
            allow: "",
            deny: "",
        })
        .unwrap()
    }

    fn candidate(url: &str, part: Option<&str>) -> Candidate {
        Candidate {
            source: "homebrew".into(),
            source_url: "https://formulae.brew.sh/cask/x".into(),
            name: "X".into(),
            tagline: None,
            url: Some(url.into()),
            repo_url: None,
            license: None,
            part: part.map(str::to_owned),
            topics: vec![],
            created_at: None,
            owner_created_at: None,
            last_activity_at: None,
            stars: None,
            hn_points: None,
            users: None,
            archived: false,
        }
    }

    #[test]
    fn the_id_is_the_start_of_the_sha256_of_the_key() {
        // printf 'good.example' | sha256sum
        assert_eq!(entry_id("good.example").len(), 16);
        assert_eq!(entry_id("github.com/n8n-io/n8n"), "29e936f82dfe3684");
        assert_ne!(entry_id("a.example"), entry_id("b.example"));
    }

    #[test]
    fn a_part_comes_after_a_slash() {
        let p = policy();
        for (url, part, want) in [
            (
                "https://good.example/",
                "easyfind",
                "good.example/#easyfind",
            ),
            ("https://good.example", "EasyFind", "good.example/#easyfind"),
            (
                "https://good.example/freeware",
                "easyfind",
                "good.example/freeware#easyfind",
            ),
            (
                "https://good.example/x",
                "a.b_c@d+e-f",
                "good.example/x#a.b_c@d+e-f",
            ),
            ("https://github.com/o/r", "cli", "github.com/o/r#cli"),
        ] {
            assert_eq!(
                candidate_key(&candidate(url, Some(part)), &p).as_deref(),
                Some(want),
                "{url} {part}"
            );
        }
        assert_eq!(
            candidate_key(&candidate("https://good.example/", None), &p).as_deref(),
            Some("good.example")
        );
    }

    #[test]
    fn a_part_outside_the_allowed_characters_has_no_key() {
        let p = policy();
        for part in [
            "",
            "two words",
            "a/b",
            "a#b",
            "caf\u{e9}",
            "a?b",
            "a%20b",
            "a,b",
            "a:b",
            "a\"b",
        ] {
            assert_eq!(
                candidate_key(&candidate("https://good.example/", Some(part)), &p),
                None,
                "{part:?}"
            );
        }
    }

    #[test]
    fn the_key_with_its_part_still_fits_512_characters() {
        let p = policy();
        let long = format!("https://good.example/{}", "a".repeat(480));
        let at_limit = "b".repeat(512 - "good.example/".len() - 480 - 1);
        assert_eq!(
            candidate_key(&candidate(&long, Some(&at_limit)), &p)
                .unwrap()
                .chars()
                .count(),
            512
        );
        assert_eq!(
            candidate_key(&candidate(&long, Some(&format!("{at_limit}b"))), &p),
            None
        );
    }

    #[test]
    fn the_key_comes_from_the_repo_before_the_homepage() {
        let p = policy();
        let mut c = candidate("https://good.example/", None);
        c.repo_url = Some("https://github.com/Owner/Repo".into());
        assert_eq!(
            candidate_key(&c, &p).as_deref(),
            Some("github.com/owner/repo")
        );
        c.repo_url = Some("http://insecure.example".into());
        assert_eq!(candidate_key(&c, &p), None);
        let mut none = candidate("https://good.example/", None);
        none.url = None;
        assert_eq!(candidate_key(&none, &p), None);
    }

    #[test]
    fn schema_shapes() {
        assert!(fits_https("https://a.example/x?y=1"));
        assert!(!fits_https("http://a.example/"));
        assert!(!fits_https("https://"));
        assert!(!fits_https("https://a.example/ x"));
        assert!(!fits_https("https://a.example/<"));
        assert!(!fits_https(&format!(
            "https://a.example/{}",
            "a".repeat(2048)
        )));
        assert!(fits_license("Apache-2.0+"));
        assert!(!fits_license(""));
        assert!(!fits_license("MIT License"));
        assert!(!fits_license(&"a".repeat(65)));
        assert!(fits_license(&"a".repeat(64)));
        assert!(fits_tag("c++"));
        assert!(fits_tag("f#"));
        assert!(!fits_tag("-x"));
        assert!(!fits_tag("Rust"));
        assert!(!fits_tag(""));
        assert!(!fits_tag(&"a".repeat(41)));
        assert!(fits_tag(&"a".repeat(40)));
    }
}
