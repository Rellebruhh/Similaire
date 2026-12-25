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
    key: Option<String>,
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
            key: candidate_key(c, policy),
            main,
            repo,
            homepage,
        }
    }

    /// A listing with a source name, a source address and a main link the contract can hold.
    fn is_usable(&self) -> bool {
        self.key.is_some()
            && self.main.is_some()
            && is_slug(&self.c.source)
            && fits_https(&self.c.source_url)
    }
}

/// The usable listings from the most trusted source to the least. Within a source the oldest comes first and an
/// undated one last, so a newer page can't take an app's name. The input order never matters.
fn by_trust<'a>(same_app: &'a [Candidate], policy: &Policy) -> Vec<Listing<'a>> {
    let mut listings: Vec<Listing> = same_app
        .iter()
        .map(|c| Listing::new(c, policy))
        .filter(Listing::is_usable)
        .collect();
    listings.sort_by(|a, b| {
        let order = |l: &Listing<'_>| {
            (
                l.rank,
                l.c.created_at.is_none(),
                l.c.created_at,
                l.c.source_url.clone(),
                l.c.name.clone(),
            )
        };
        order(a).cmp(&order(b))
    });
    listings
}

/// Every usable listing must name the same key. A mixed group is a mistake of the caller, and nothing safe can be
/// said.
fn agreed_key(listings: &[Listing]) -> Option<String> {
    let first = listings.first()?.key.as_deref()?;
    listings
        .iter()
        .all(|l| l.key.as_deref() == Some(first))
        .then(|| first.to_owned())
}

fn is_younger_than(then: Timestamp, now: Timestamp, days: u32) -> bool {
    now.as_second() - then.as_second() < i64::from(days) * SECONDS_PER_DAY
}

/// A phrase appears in the text as whole words. Both must already be in `matchable` form.
fn has_phrase(text: &str, phrase: &str) -> bool {
    format!(" {text} ").contains(&format!(" {phrase} "))
}

fn has_lure<'t>(texts: impl IntoIterator<Item = &'t str>, policy: &Policy) -> bool {
    texts
        .into_iter()
        .map(matchable)
        .any(|text| policy.lures.iter().any(|phrase| has_phrase(&text, phrase)))
}

/// What is wrong with the text one listing would publish: its name, tagline and topics.
fn text_reasons(l: &Listing, max_name: usize, policy: &Policy) -> BTreeSet<Reason> {
    let mut reasons = BTreeSet::new();
    let name = l.c.name.as_str();
    let tagline = l.c.tagline.as_deref();
    if hides_text(name) || tagline.is_some_and(hides_text) {
        reasons.insert(Reason::HiddenText);
    }
    if clean_line(name, max_name).is_empty() {
        reasons.insert(Reason::EmptyName);
    }
    let texts = [Some(name), tagline]
        .into_iter()
        .flatten()
        .chain(l.c.topics.iter().map(String::as_str));
    if has_lure(texts, policy) {
        reasons.insert(Reason::LureText);
    }
    reasons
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
/// Only some listings speak for an app: those from a `reviewed` source and, for a `github.com/` key, the repo's own
/// record from the `github` source. Their text and links decide. Without one, every listing is open to anyone, so the
/// most trusted listing with clean text leads, and a hostile page can't take the app down. Listings that can't be
/// used at all are dropped, and the app is only held as `bad_url` when none is left.
///
/// Every rule is checked, so one answer lists all the problems. Any reason holds the app. A key in `allow.txt`
/// clears the soft reasons and never an active threat listing, a bad link or an entry in `deny.txt`.
///
/// A group made only of lookups (`Candidate::lookup`) is judged the same way but gets no entry and no reason for
/// that: the caller uses it to check apps it already stores.
pub fn judge(
    same_app: &[Candidate],
    known: &Known,
    policy: &Policy,
    threats: &Threats,
    now: Timestamp,
) -> Judged {
    let listings = by_trust(same_app, policy);
    let key = agreed_key(&listings);
    let Some(key) = key else {
        return Judged {
            key: None,
            entry: None,
            reasons: BTreeSet::from([Reason::BadUrl]),
        };
    };
    let mut reasons = BTreeSet::new();
    let is_repo = key.starts_with("github.com/");
    let allowed = policy.allows(&key);
    let max_name = policy.limits.max_name_chars.min(SCHEMA_MAX_NAME);

    let speakers: Vec<&Listing> = listings
        .iter()
        .filter(|l| policy.is_reviewed(&l.c.source) || (is_repo && l.c.source == GITHUB_SOURCE))
        .collect();

    for l in &listings {
        if let Some(link) = &l.main {
            if link.lookalike {
                reasons.insert(Reason::LookalikeHost);
            }
            if threats.lists(link) {
                reasons.insert(Reason::ThreatListed);
            }
        }
    }
    for l in &speakers {
        if let Some(link) = &l.homepage {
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

    if threats.is_gone(&key) {
        reasons.insert(Reason::Gone);
    }
    if policy.denies(&key) {
        reasons.insert(Reason::Denied);
    }
    if is_repo && !listings.iter().any(|l| l.c.source == GITHUB_SOURCE) {
        reasons.insert(Reason::UnverifiedRepo);
    } else if is_too_new(&key, &listings, known, policy, now) {
        reasons.insert(Reason::TooNew);
    }

    // Who leads: the most trusted speaker, or when nobody speaks, the most trusted listing whose text is clean.
    let lead = if let Some(first) = speakers.first() {
        for l in &speakers {
            reasons.extend(text_reasons(l, max_name, policy));
        }
        *first
    } else {
        let qualifies = |l: &&Listing| {
            let found = text_reasons(l, max_name, policy);
            !found.contains(&Reason::EmptyName) && (allowed || found.is_empty())
        };
        match listings.iter().find(qualifies).or(listings.first()) {
            Some(lead) => {
                if !qualifies(&lead) {
                    reasons.extend(text_reasons(lead, max_name, policy));
                }
                lead
            }
            // by_trust only gives an empty list when no key could be agreed on, which returned above.
            None => {
                reasons.insert(Reason::BadUrl);
                return Judged {
                    key: Some(key),
                    entry: None,
                    reasons,
                };
            }
        }
    };

    if allowed {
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

    let only_lookups = listings.iter().all(|l| l.c.lookup);
    let entry = if reasons.is_empty() && !only_lookups {
        let built = build_entry(&key, lead, &speakers, &listings, policy, now);
        if built.is_none() {
            // Unreachable while every listing has a usable link, but a held app is safer than a broken entry.
            reasons.insert(Reason::BadUrl);
        }
        built
    } else {
        None
    };
    Judged {
        key: Some(key),
        entry,
        reasons,
    }
}

/// The topics that become tags and categories: the speakers' together, or when nobody speaks, the lead's. If there
/// are none, those of the most trusted other listing that has some and no bait in them.
fn topics_of<'a>(
    lead: &Listing<'a>,
    speakers: &[&Listing<'a>],
    listings: &[Listing<'a>],
    policy: &Policy,
) -> Vec<&'a str> {
    let own: Vec<&str> = if speakers.is_empty() {
        lead.c.topics.iter().map(String::as_str).collect()
    } else {
        speakers
            .iter()
            .flat_map(|l| l.c.topics.iter().map(String::as_str))
            .collect()
    };
    if !own.is_empty() {
        return own;
    }
    listings
        .iter()
        .filter(|l| !std::ptr::eq(l.c, lead.c) && !speakers.iter().any(|s| std::ptr::eq(s.c, l.c)))
        .find(|l| {
            let topics = l.c.topics.iter().map(String::as_str);
            !l.c.topics.is_empty()
                && !l.c.topics.iter().any(|t| hides_text(t))
                && !has_lure(topics, policy)
        })
        .map(|l| l.c.topics.iter().map(String::as_str).collect())
        .unwrap_or_default()
}

fn build_entry(
    key: &str,
    lead: &Listing,
    speakers: &[&Listing],
    listings: &[Listing],
    policy: &Policy,
    now: Timestamp,
) -> Option<Entry> {
    let name = clean_line(
        &lead.c.name,
        policy.limits.max_name_chars.min(SCHEMA_MAX_NAME),
    );
    let max_tagline = policy.limits.max_tagline_chars.min(SCHEMA_MAX_TAGLINE);
    let tagline = lead
        .c
        .tagline
        .as_deref()
        .map(|t| clean_line(t, max_tagline))
        .filter(|t| !t.is_empty());

    // Only the lead and the repo's own record may name the homepage, the licence and the repo. Anyone else could send
    // visitors to a site of their own.
    let record = speakers.iter().find(|l| l.c.source == GITHUB_SOURCE);
    let (homepage, repo): (Option<&Link>, Option<&Link>) = if speakers.is_empty() {
        (None, lead.repo.as_ref())
    } else {
        (
            lead.homepage
                .as_ref()
                .or_else(|| record.and_then(|r| r.homepage.as_ref())),
            lead.repo
                .as_ref()
                .or_else(|| record.and_then(|r| r.repo.as_ref()))
                .or_else(|| speakers.iter().find_map(|l| l.repo.as_ref())),
        )
    };
    let page = homepage.or(repo).or(lead.main.as_ref())?;

    let license_of = |l: &Listing| {
        l.c.license
            .as_deref()
            .filter(|x| fits_license(x))
            .map(str::to_owned)
    };
    let license = license_of(lead).or_else(|| {
        if speakers.is_empty() {
            None
        } else {
            record.and_then(|r| license_of(r))
        }
    });

    let topics = topics_of(lead, speakers, listings, policy);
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
    let archived = if speakers.is_empty() {
        lead.c.archived
    } else {
        speakers.iter().any(|l| l.c.archived)
    };

    // In order of trust, newest first. A looked-up record is not somewhere the app was listed.
    let mut listed: Vec<&Listing> = listings.iter().filter(|l| !l.c.lookup).collect();
    listed.sort_by_key(|l| {
        (
            l.rank,
            Reverse(l.c.created_at),
            Reverse(l.c.last_activity_at),
            l.c.source_url.clone(),
        )
    });
    let mut sources: Vec<SourceRef> = Vec::new();
    for l in listed {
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
        categories: categories(&topics, &name, tagline.as_deref(), policy),
        name,
        tagline,
        problem: None,
        url: page.href.clone(),
        repo_url: repo.map(|l| l.href.clone()),
        tags,
        open_source: license.is_some().then_some(true),
        license,
        pricing: Pricing::Unknown,
        signals: Signals {
            stars: highest(|c| c.stars),
            hn_points: highest(|c| c.hn_points),
            users: highest(|c| c.users),
            last_activity_at,
            archived,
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
            lookup: false,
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
