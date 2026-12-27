//! The safety judge: given every listing of one app, decide whether it is published and build its entry.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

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
    /// An address that an earlier run took down covers the key. Only `allow.txt` lifts it.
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

/// Whether a key in `allow.txt` can clear this reason. For `Delisted` the line also needs a day that is not before the
/// takedown (`Policy::clears_takedown`). It never clears a threat listing, a bad link, an entry in `deny.txt`, a repo
/// that is gone, one nobody looked up or an empty name.
pub fn allow_clears(reason: Reason) -> bool {
    matches!(
        reason,
        Reason::TooNew
            | Reason::OwnerTooNew
            | Reason::LureText
            | Reason::HiddenText
            | Reason::LookalikeHost
            | Reason::Delisted
    )
}

/// What earlier runs know of a key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Known {
    pub first_seen: Option<Timestamp>,
    pub published: bool,
    /// The name and tagline the catalog has for it. While anyone still says them, nobody else's words lead.
    pub name: Option<String>,
    pub tagline: Option<String>,
    /// The page the name and tagline came from: the first of the entry's `sources`.
    pub lead: Option<SourceRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// `None` when no usable key could be made from the listings.
    pub key: Option<String>,
    /// `Some` when `reasons` is empty, except for a group made only of lookups, which never gets an entry.
    pub entry: Option<Entry>,
    pub reasons: BTreeSet<Reason>,
    /// Hosts that no longer resolve and that this app's main links or its speakers' homepages point at. The caller
    /// remembers them, because anyone could register such a name.
    pub gone_hosts: BTreeSet<String>,
}

/// The first 32 hex characters of the SHA-256 of the key: 64 bits could be collided on purpose.
pub fn entry_id(key: &str) -> String {
    Sha256::digest(key.as_bytes())
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// What `schema/app.schema.json` allows in an `https` address.
pub(crate) fn fits_https(s: &str) -> bool {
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
    key_with_part(key, candidate.part.as_deref())
}

/// Adds `#part` to a key. The part is lower-cased and may only hold `a-z 0-9 . _ @ + -`. The key needs a slash first,
/// and the result at most 512 characters.
pub(crate) fn key_with_part(key: String, part: Option<&str>) -> Option<String> {
    let Some(part) = part else {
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

/// A usable listing with its links read once. A listing is usable when its source name and address fit the schema
/// and its main link is accepted.
struct Listing<'a> {
    c: &'a Candidate,
    /// Where the source sits in `sources.json`. A source nobody has heard of is last.
    rank: usize,
    key: String,
    /// `repo_url`, or `url` when there is none.
    main: Link,
    /// The `repo_url`, when there is one.
    repo: Option<Link>,
    /// The `url` of a listing that also has a `repo_url`, unless it is refused or on a host that no longer resolves
    /// (anyone could register that name). A bad one is only ignored.
    homepage: Option<Link>,
    /// The host of a `url` that was ignored because it no longer resolves.
    dead_home: Option<String>,
}

/// An earlier takedown covers the key, and no line of `allow.txt` with a later day clears it.
fn is_held_down(key: &str, policy: &Policy, threats: &Threats) -> bool {
    threats
        .delisted_since(key)
        .is_some_and(|since| !policy.clears_takedown(key, since))
}

impl<'a> Listing<'a> {
    fn new(c: &'a Candidate, policy: &Policy, threats: &Threats) -> Option<Self> {
        let read = |raw: &Option<String>| {
            raw.as_deref()
                .and_then(|raw| parse_link(raw, policy.blocked_links()).ok())
        };
        if !is_slug(&c.source) || !fits_https(&c.source_url) {
            return None;
        }
        let repo = read(&c.repo_url);
        let (main, homepage, dead_home) = if c.repo_url.is_some() {
            let home = read(&c.url);
            let dead_home = home
                .as_ref()
                .filter(|h| threats.is_gone_host(&h.host))
                .map(|h| h.host.clone());
            // A name that once lapsed or was taken down can be registered by anyone, so it stays unused until a
            // maintainer clears that very address.
            let homepage = home.filter(|h| {
                !threats.is_gone_host(&h.host) && !is_held_down(&h.key, policy, threats)
            });
            (repo.clone()?, homepage, dead_home)
        } else {
            (read(&c.url)?, None, None)
        };
        Some(Listing {
            c,
            rank: policy.source_rank(&c.source).unwrap_or(usize::MAX),
            key: candidate_key(c, policy)?,
            main,
            repo,
            homepage,
            dead_home,
        })
    }

    fn is_lookup(&self) -> bool {
        self.c.lookup
    }
}

/// The usable listings from the most trusted source to the least. Within a source the oldest comes first and an
/// undated one last. After source, date, address and name every other field decides, so the order is total and the
/// input order never matters.
fn by_trust<'a>(same_app: &'a [Candidate], policy: &Policy, threats: &Threats) -> Vec<Listing<'a>> {
    let mut listings: Vec<Listing> = same_app
        .iter()
        .filter_map(|c| Listing::new(c, policy, threats))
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
        order(a).cmp(&order(b)).then_with(|| a.c.cmp(b.c))
    });
    listings
}

/// The key every usable listing names. A mixed group is a mistake of the caller, and nothing safe can be said.
fn agreed_key(listings: &[Listing]) -> Option<String> {
    let first = &listings.first()?.key;
    listings
        .iter()
        .all(|l| &l.key == first)
        .then(|| first.clone())
}

fn is_younger_than(then: Timestamp, now: Timestamp, days: u32) -> bool {
    now.as_second() - then.as_second() < i64::from(days) * SECONDS_PER_DAY
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// A phrase appears in the text as a whole word: the characters around it are not `a-z` or `0-9`. Both must already be
/// in `matchable` form. Punctuation, brackets and non-Latin letters end a word, so `[cracked]` and `activator!` are
/// found and `firecracker` is not. A side of the phrase that is itself punctuation needs no boundary.
fn has_phrase(text: &str, phrase: &str) -> bool {
    let bytes = text.as_bytes();
    let starts_word = phrase.bytes().next().is_some_and(is_word_byte);
    let ends_word = phrase.bytes().next_back().is_some_and(is_word_byte);
    text.match_indices(phrase).any(|(at, _)| {
        let before = at.checked_sub(1).and_then(|i| bytes.get(i));
        let after = bytes.get(at + phrase.len());
        !(starts_word && before.copied().is_some_and(is_word_byte))
            && !(ends_word && after.copied().is_some_and(is_word_byte))
    })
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
    let topics = l.c.topics.iter().map(String::as_str);
    if hides_text(name) || tagline.is_some_and(hides_text) || topics.clone().any(hides_text) {
        reasons.insert(Reason::HiddenText);
    }
    if clean_line(name, max_name).is_empty() {
        reasons.insert(Reason::EmptyName);
    }
    let texts = [Some(name), tagline].into_iter().flatten().chain(topics);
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
        return listings
            .iter()
            .filter(|l| l.c.source == GITHUB_SOURCE)
            .any(|l| l.c.created_at.is_none_or(|d| is_younger_than(d, now, days)));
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

/// The dead hosts that the main links and the speakers' homepages point at.
fn dead_hosts(listings: &[Listing], speakers: &[&Listing], threats: &Threats) -> BTreeSet<String> {
    let main = listings
        .iter()
        .filter(|l| threats.is_gone_host(&l.main.host))
        .map(|l| l.main.host.clone());
    let homes = speakers.iter().filter_map(|l| l.dead_home.clone());
    main.chain(homes).collect()
}

/// The listings that speak for the app: those from a `reviewed` source and those of a platform for its own pages, such as
/// the repo's own record for a `github.com/` key (`own_pages` in `sources.json`). Their order is the order of trust.
fn speakers_of<'l, 'a>(
    listings: &'l [Listing<'a>],
    key: &str,
    policy: &Policy,
) -> Vec<&'l Listing<'a>> {
    listings
        .iter()
        .filter(|l| policy.is_reviewed(&l.c.source) || policy.speaks_for(&l.c.source, key))
        .collect()
}

fn add_link_reasons(link: &Link, threats: &Threats, reasons: &mut BTreeSet<Reason>) {
    if link.lookalike {
        reasons.insert(Reason::LookalikeHost);
    }
    if threats.lists(link) {
        reasons.insert(Reason::ThreatListed);
    }
}

/// What the links say: every main link, and the homepages of speakers. Another listing's homepage is never used, so
/// it is never looked at.
fn link_reasons(
    listings: &[Listing],
    speakers: &[&Listing],
    policy: &Policy,
    threats: &Threats,
) -> BTreeSet<Reason> {
    let mut reasons = BTreeSet::new();
    for l in listings {
        add_link_reasons(&l.main, threats, &mut reasons);
    }
    for home in speakers.iter().filter_map(|l| l.homepage.as_ref()) {
        add_link_reasons(home, threats, &mut reasons);
        if policy.denies(&home.key) {
            reasons.insert(Reason::Denied);
        }
    }
    reasons
}

/// What the key says: taken down, gone, unverified or too young, and the age of the repo's owner.
fn key_reasons(
    key: &str,
    listings: &[Listing],
    speakers: &[&Listing],
    known: &Known,
    policy: &Policy,
    threats: &Threats,
    now: Timestamp,
) -> BTreeSet<Reason> {
    let mut reasons = BTreeSet::new();
    if threats.is_gone(key) {
        reasons.insert(Reason::Gone);
    }
    if policy.denies(key) {
        reasons.insert(Reason::Denied);
    }
    if is_held_down(key, policy, threats) {
        reasons.insert(Reason::Delisted);
    }
    if key.starts_with("github.com/") && !listings.iter().any(|l| l.c.source == GITHUB_SOURCE) {
        reasons.insert(Reason::UnverifiedRepo);
    } else if is_too_new(key, listings, known, policy, now) {
        reasons.insert(Reason::TooNew);
    }
    let owner_age = policy.limits.min_owner_age_days;
    if speakers.iter().any(|l| {
        l.c.owner_created_at
            .is_some_and(|at| is_younger_than(at, now, owner_age))
    }) {
        reasons.insert(Reason::OwnerTooNew);
    }
    reasons
}

/// Picks who leads and says what is wrong with the text.
///
/// With speakers the most trusted one leads and every speaker's text is checked. Without one, every listing is open to
/// anyone, so the lead is a clean listing: first from a source that many people edit, then the page that led last
/// time, then one that says the stored name and tagline, then one that says the stored name, then the oldest dated one and the undated ones last. Ties go
/// to the more trusted source. So nobody can rename an app on a day its own source is quiet, or with a page that
/// claims an older date. A cleared key never makes a listing lead while a clean one exists. When nobody is
/// clean the most trusted listing's problems are the reasons.
fn choose_lead<'l, 'a>(
    first: &'l Listing<'a>,
    listings: &'l [Listing<'a>],
    speakers: &[&'l Listing<'a>],
    allowed: bool,
    known: &Known,
    policy: &Policy,
) -> (&'l Listing<'a>, BTreeSet<Reason>) {
    let max_name = policy.limits.max_name_chars.min(SCHEMA_MAX_NAME);
    if let Some(lead) = speakers.first() {
        let reasons = speakers
            .iter()
            .flat_map(|l| text_reasons(l, max_name, policy))
            .collect();
        return (lead, reasons);
    }
    let judged: Vec<(&Listing, BTreeSet<Reason>)> = listings
        .iter()
        .map(|l| (l, text_reasons(l, max_name, policy)))
        .collect();
    let max_tagline = policy.limits.max_tagline_chars.min(SCHEMA_MAX_TAGLINE);
    // Names and taglines are compared the way they are published.
    let stored_name = known.name.as_deref().map(|n| clean_line(n, max_name));
    let stored_tagline = known.tagline.as_deref().map(|t| clean_line(t, max_tagline));
    let says_name = |l: &Listing| {
        stored_name
            .as_ref()
            .is_some_and(|n| !n.is_empty() && &clean_line(&l.c.name, max_name) == n)
    };
    let says_tagline = |l: &Listing| {
        stored_tagline.as_ref().is_some_and(|t| {
            l.c.tagline
                .as_deref()
                .is_some_and(|x| &clean_line(x, max_tagline) == t)
        })
    };
    // The page that led last time, itself or its stand-in, keeps leading while it is listed or silent. A copy of its
    // words can't take the lead, and the maker can still change them on their own page.
    let led_before = |l: &Listing| {
        known
            .lead
            .as_ref()
            .is_some_and(|s| s.kind == l.c.source && s.url == l.c.source_url)
    };
    let clean = judged
        .iter()
        .filter(|(_, r)| r.is_empty())
        .min_by_key(|(l, _)| {
            (
                !policy.is_edited_by_many(&l.c.source),
                !led_before(l),
                !(says_name(l) && says_tagline(l)),
                !says_name(l),
                l.c.created_at.is_none(),
                l.c.created_at,
                l.rank,
            )
        });
    if let Some((lead, _)) = clean {
        return (lead, BTreeSet::new());
    }
    // Nobody is clean. A cleared key lets the most trusted listing with a name through, otherwise the most trusted
    // listing's problems are the reasons.
    let named = judged
        .iter()
        .find(|(_, r)| allowed && !r.contains(&Reason::EmptyName));
    match named {
        Some((lead, reasons)) => (lead, reasons.clone()),
        None => (first, text_reasons(first, max_name, policy)),
    }
}

/// Decides whether the listings of one app are published, and builds the entry when they are.
///
/// Only some listings speak for an app: those from a `reviewed` source and, for a `github.com/` key, the repo's own
/// record from the `github` source. Their text and links decide. Without one, every listing is open to anyone, so a
/// clean listing leads and a hostile page can't take the app down. Listings that can't be used at all are dropped, and
/// the app is only held as `bad_url` when none is left.
///
/// Every rule is checked, so one answer lists all the problems. Any reason holds the app. A key in `allow.txt` clears
/// the reasons `allow_clears` names, and a takedown only when the line has a day that is not before it.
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
    let listings = by_trust(same_app, policy, threats);
    let (Some(first), Some(key)) = (listings.first(), agreed_key(&listings)) else {
        return Judged {
            key: None,
            entry: None,
            reasons: BTreeSet::from([Reason::BadUrl]),
            gone_hosts: BTreeSet::new(),
        };
    };
    let speakers = speakers_of(&listings, &key, policy);
    let (lead, text) = choose_lead(
        first,
        &listings,
        &speakers,
        policy.allows(&key),
        known,
        policy,
    );

    let mut reasons = text;
    reasons.extend(link_reasons(&listings, &speakers, policy, threats));
    reasons.extend(key_reasons(
        &key, &listings, &speakers, known, policy, threats, now,
    ));
    if policy.allows(&key) {
        // A takedown is already weighed against the day of the line when its reason is made.
        reasons.retain(|r| *r == Reason::Delisted || !allow_clears(*r));
    }

    let only_lookups = listings.iter().all(Listing::is_lookup);
    let entry = (reasons.is_empty() && !only_lookups)
        .then(|| build_entry(&key, lead, &speakers, &listings, policy, now));
    Judged {
        key: Some(key),
        entry,
        reasons,
        gone_hosts: dead_hosts(&listings, &speakers, threats),
    }
}

/// The topics that become tags and categories: the speakers' together, or when nobody speaks, the lead's. Never another
/// listing's, so a stranger can't tag an app.
fn topics_of<'a>(lead: &Listing<'a>, speakers: &[&Listing<'a>]) -> Vec<&'a str> {
    let from: Vec<&Listing> = if speakers.is_empty() {
        vec![lead]
    } else {
        speakers.to_vec()
    };
    from.iter()
        .flat_map(|l| l.c.topics.iter().map(String::as_str))
        .collect()
}

fn build_entry(
    key: &str,
    lead: &Listing,
    speakers: &[&Listing],
    listings: &[Listing],
    policy: &Policy,
    now: Timestamp,
) -> Entry {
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

    // Only the lead and the repo's own record may name the homepage and the repo, and only a speaker may name the
    // licence. Anyone else could send visitors to a site of their own.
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
                .or_else(|| record.and_then(|r| r.repo.as_ref())),
        )
    };
    let page = homepage.or(repo).unwrap_or(&lead.main);

    let license_of = |l: &Listing| {
        l.c.license
            .as_deref()
            .filter(|x| fits_license(x))
            .and_then(|x| policy.open_license(x))
            .map(str::to_owned)
    };
    // The lead's own licence, else what the repo itself says, else the first other speaker's (the order of trust) that
    // names an open one: Homebrew leads for most apps and names none, and a reviewed store often does.
    let license = license_of(lead)
        .or_else(|| record.and_then(|r| license_of(r)))
        .or_else(|| speakers.iter().find_map(|l| license_of(l)));

    let topics = topics_of(lead, speakers);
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

    let sources = kept_sources(listings, lead);

    Entry {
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
    }
}

/// Where the app was listed, in order of trust and newest first within a source. A looked-up record is not somewhere
/// the app was listed. At most `MAX_SOURCES` places: the oldest listing of each source comes first, then the second
/// oldest of each, and so on. The next run reads this list as its memory of who lists the app, so twenty new pages
/// must not push the real source out.
fn kept_sources(listings: &[Listing], lead: &Listing) -> Vec<SourceRef> {
    let mut listed: Vec<&Listing> = listings.iter().filter(|l| !l.c.lookup).collect();
    listed.sort_by_key(|l| {
        (
            l.rank,
            Reverse(l.c.created_at),
            Reverse(l.c.last_activity_at),
            l.c.source_url.clone(),
        )
    });
    // The same page twice is one place.
    let mut seen = BTreeSet::new();
    listed.retain(|l| seen.insert((l.c.source.as_str(), l.c.source_url.as_str())));
    // (place counted from the oldest listing of its source, position in the order above)
    let mut counted: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_age: Vec<(usize, usize)> = Vec::new();
    for (position, l) in listed.iter().enumerate().rev() {
        let place = counted.entry(l.c.source.as_str()).or_default();
        by_age.push((*place, position));
        *place += 1;
    }
    by_age.sort_unstable();
    // The page the name comes from always keeps its place, and comes first. A looked-up record is never in the list.
    let lead_at = listed
        .iter()
        .position(|l| l.c.source == lead.c.source && l.c.source_url == lead.c.source_url);
    by_age.truncate(MAX_SOURCES);
    if let Some(at) = lead_at
        && !by_age.iter().any(|(_, position)| *position == at)
    {
        by_age.pop();
        by_age.push((0, at));
    }
    let mut kept: Vec<usize> = by_age.into_iter().map(|(_, position)| position).collect();
    kept.sort_unstable_by_key(|position| (Some(*position) != lead_at, *position));
    kept.into_iter()
        .filter_map(|i| listed.get(i))
        .map(|l| SourceRef {
            kind: l.c.source.clone(),
            url: l.c.source_url.clone(),
        })
        .collect()
}

/// Categories with a matching topic or label, or if there is none, a matching keyword in the name and tagline, or
/// `uncategorized`. At most three, in the order of `categories.json`.
fn categories(topics: &[&str], name: &str, tagline: Option<&str>, policy: &Policy) -> Vec<String> {
    let topics: Vec<String> = topics
        .iter()
        .map(|t| clean_line(t, 100).to_lowercase())
        .collect();
    let texts: Vec<String> = [Some(name), tagline]
        .into_iter()
        .flatten()
        .map(matchable)
        .collect();
    let pick = |matches: &dyn Fn(usize) -> bool| -> Vec<String> {
        policy
            .categories
            .iter()
            .enumerate()
            .filter(|(i, _)| matches(*i))
            .map(|(_, c)| c.slug.clone())
            .take(SCHEMA_MAX_CATEGORIES)
            .collect()
    };
    let mut found = pick(&|i| {
        policy
            .category_topics
            .get(i)
            .is_some_and(|wanted| topics.iter().any(|t| wanted.contains(t)))
    });
    if found.is_empty() {
        found = pick(&|i| {
            policy.keywords.get(i).is_some_and(|words| {
                words
                    .iter()
                    .any(|word| texts.iter().any(|text| has_phrase(text, word)))
            })
        });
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
            open_licenses: include_str!("../../../../../policy/open_licenses.txt"),
            ignored_pages: "",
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
        assert_eq!(entry_id("good.example").len(), 32);
        assert_eq!(
            entry_id("github.com/n8n-io/n8n"),
            "29e936f82dfe368433839e4c18283738"
        );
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
    fn a_phrase_is_a_whole_word_next_to_anything_but_letters_and_digits() {
        for text in [
            "keygen",
            "a keygen b",
            "[keygen]",
            "keygen!",
            "(keygen)",
            "x.keygen.y",
            "keygen/crack",
            "caf\u{e9}keygen",
        ] {
            assert!(has_phrase(text, "keygen"), "{text}");
        }
        for text in ["keygens", "mykeygen", "keygen2", "0keygen", "firecracker"] {
            assert!(
                !has_phrase(
                    text,
                    if text == "firecracker" {
                        "crack"
                    } else {
                        "keygen"
                    }
                ),
                "{text}"
            );
        }
        // A phrase that starts or ends with punctuation needs no word break on that side.
        assert!(has_phrase("run system prompt:now", "system prompt:"));
        assert!(has_phrase("curl | bash", "curl | bash"));
        assert!(!has_phrase("", "keygen"));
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
