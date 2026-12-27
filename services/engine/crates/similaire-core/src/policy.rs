//! Reading the files in `policy/`. Thresholds, phrases and lists live there, never in code.

use std::collections::{HashMap, HashSet};

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;

use serde::Deserialize;

use crate::gate::{fits_https, key_with_part};
use crate::link::parse_link;
use crate::text::matchable;

/// The text of every policy file, as read from disk by the caller.
pub struct PolicyFiles<'a> {
    pub limits: &'a str,
    pub sources: &'a str,
    pub categories: &'a str,
    pub lures: &'a str,
    pub blocked_links: &'a str,
    pub shared_hosts: &'a str,
    pub allow: &'a str,
    pub deny: &'a str,
    /// SPDX identifiers that make an app open source, one per line.
    pub open_licenses: &'a str,
    /// Pages whose listings count for nothing, one `https://` address per line.
    pub ignored_pages: &'a str,
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("policy/{file}.json is not valid: {source}")]
    Json {
        file: &'static str,
        source: serde_json::Error,
    },
    #[error("policy/limits.json: bought_stars.{0} must be above zero")]
    BadBoughtStars(&'static str),
    #[error("policy/sources.json: {0:?} is not a usable source name")]
    BadSourceName(String),
    #[error(
        "policy/ignored_pages.txt, line {line}: is not an https:// address. Write the page the way an entry lists it in `sources`"
    )]
    BadIgnoredPage { line: usize },
    #[error(
        "policy/sources.json: own_pages {0:?} must be lower case, start with a host and end with a slash"
    )]
    BadOwnPages(String),
    #[error("policy/sources.json: {0:?} appears twice")]
    DuplicateSource(String),
    #[error("policy/categories.json: {0:?} is not a usable category slug")]
    BadCategorySlug(String),
    #[error("policy/categories.json: {0:?} appears twice")]
    DuplicateCategory(String),
    #[error(
        "policy/{file}, line {line}: {text:?} is not a key (write it like github.com/owner/repo)"
    )]
    BadKeyLine {
        file: &'static str,
        line: usize,
        text: String,
    },
    #[error(
        "policy/allow.txt, line {line}: {text:?} has a second word that is not a date. Write the day you looked at it, like 2027-01-05"
    )]
    BadAllowDate { line: usize, text: String },
    #[error("policy/{file}, line {line}: {text:?} would never match. Write {key}")]
    NeverMatches {
        file: &'static str,
        line: usize,
        text: String,
        key: String,
    },
}

/// `policy/limits.json`. Every field is required and none may be added without a matching change here, so a
/// misspelled threshold can't quietly fall back to a default.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub cooling_off_days: u32,
    pub min_owner_age_days: u32,
    pub hn_min_points: u64,
    pub hn_window_days: u32,
    pub github_min_stars: u64,
    pub github_pushed_within_days: u32,
    pub github_max_pages_per_topic: u32,
    pub max_new_per_source: u64,
    pub max_removed_ratio: f64,
    pub max_source_loss_ratio: f64,
    pub forget_waiting_after_days: u32,
    pub pages_per_site_per_run: u64,
    pub page_interval_seconds: u32,
    /// How long the collector lets one source read. Only the collector uses it.
    pub minutes_per_source: u32,
    pub page_refresh_days: u32,
    pub max_name_chars: usize,
    pub max_tagline_chars: usize,
    pub max_tags: usize,
    pub skip_topics: Vec<String>,
    pub bought_stars: BoughtStars,
}

/// The rule for repos whose stars look bought (see `bought::bought_stars`). All four numbers must be above zero.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoughtStars {
    /// Repos created within this many hours of each other are neighbours.
    pub hours: u32,
    /// How many different owners make a farm, counting the repo's own.
    pub owners: usize,
    /// Neighbours' stars may differ by this share of the repo's own stars...
    pub star_ratio: f64,
    /// ...or by this many stars, whichever is more.
    pub stars: u64,
    /// A repo that was created longer ago than this is neither caught nor counted.
    pub max_age_days: u32,
}

/// One entry of `policy/sources.json`. The other fields belong to the collector.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Source {
    pub name: String,
    /// A person looks at everything this source lists, so its apps skip the age rule.
    #[serde(default)]
    pub reviewed: bool,
    /// Anyone can change what this source says, so it names an app before an older page does, but it never speaks
    /// for it.
    #[serde(default)]
    pub edited_by_many: bool,
    /// Its answer lists everything it has, so an app it no longer names has been taken down there.
    #[serde(default)]
    pub complete: bool,
    /// The start of the keys that are this platform's own, such as `github.com/`. A listing of the platform for such a
    /// key speaks for the app, because the platform is the one place that can say what is on its own pages.
    #[serde(default)]
    pub own_pages: Option<String>,
}

/// One entry of `policy/categories.json`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Category {
    pub slug: String,
    pub topics: Vec<String>,
    pub labels: Vec<String>,
    pub keywords: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub limits: Limits,
    /// In the order of trust.
    pub sources: Vec<Source>,
    pub categories: Vec<Category>,
    /// Each phrase already in its `matchable` form.
    pub(crate) lures: Vec<String>,
    /// Each keyword already in its `matchable` form, one list per category.
    pub(crate) keywords: Vec<Vec<String>>,
    pub(crate) blocked_links: Vec<String>,
    pub(crate) shared_hosts: HashSet<String>,
    /// The topics and labels of each category in lower case, in the order of `categories`.
    pub(crate) category_topics: Vec<HashSet<String>>,
    /// The day a maintainer looked at the app, when the line has one.
    allow: HashMap<String, Option<Date>>,
    deny: Takedowns,
    /// The spelling of each open licence, by its lower-case form.
    open_licenses: HashMap<String, String>,
    /// Addresses of pages, as an entry lists them in `sources`.
    ignored_pages: HashSet<String>,
    rank: HashMap<String, usize>,
}

/// A list of addresses that cover themselves and what is below them. `deny.txt` and the apps that were taken down
/// earlier are the same kind of list.
///
/// A line covers its own address and everything below it, in any capitals: the key itself, keys that go on with `/`, `?`
/// or `#`, and, for a bare host that is not a shared platform, every subdomain. The list of takedowns is stricter on a
/// shared platform (`exact_on_shared`): one listed page there says nothing about the pages below it, so a line there
/// covers its own address and its `#part`s and nothing else.
#[derive(Debug, Clone, Default)]
pub struct Takedowns {
    /// In lower case, with the day the line was written when there is one.
    lines: HashMap<String, Option<Timestamp>>,
    shared_hosts: HashSet<String>,
    exact_on_shared: bool,
}

fn host_end(key: &str) -> usize {
    key.find(['/', '?', '#']).unwrap_or(key.len())
}

impl Takedowns {
    pub(crate) fn new(shared_hosts: HashSet<String>, exact_on_shared: bool) -> Takedowns {
        Takedowns {
            lines: HashMap::new(),
            shared_hosts,
            exact_on_shared,
        }
    }

    pub(crate) fn insert(&mut self, line: &str, since: Option<Timestamp>) {
        self.lines.insert(line.to_lowercase(), since);
    }

    pub(crate) fn remove(&mut self, line: &str) {
        self.lines.remove(&line.to_lowercase());
    }

    /// Calls `visit` with the day of every line that covers the key until it answers true.
    fn visit_covering(&self, key: &str, mut visit: impl FnMut(Option<Timestamp>) -> bool) -> bool {
        let key = key.to_lowercase();
        let end = host_end(&key);
        let host = key.get(..end).unwrap_or_default();
        let strict = self.exact_on_shared && self.shared_hosts.contains(host);
        if let Some(since) = self.lines.get(&key)
            && visit(*since)
        {
            return true;
        }
        for (i, c) in key.char_indices() {
            if !matches!(c, '/' | '?' | '#') || (strict && c != '#') {
                continue;
            }
            if let Some(since) = key.get(..i).and_then(|p| self.lines.get(p))
                && visit(*since)
            {
                return true;
            }
        }
        let mut rest = host;
        while let Some((_, parent)) = rest.split_once('.') {
            if !self.shared_hosts.contains(parent)
                && let Some(since) = self.lines.get(parent)
                && visit(*since)
            {
                return true;
            }
            rest = parent;
        }
        false
    }

    pub fn covers(&self, key: &str) -> bool {
        self.visit_covering(key, |_| true)
    }

    /// The latest day among the lines that cover the key.
    pub fn latest_since(&self, key: &str) -> Option<Timestamp> {
        let mut latest = None;
        self.visit_covering(key, |since| {
            latest = latest.max(since);
            false
        });
        latest
    }
}

/// The lines of a list file: trimmed, without blanks and `#` comments.
pub(crate) fn list_lines(text: &str) -> impl Iterator<Item = String> + '_ {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
}

/// The key a line of `allow.txt` or `deny.txt` stands for, written the way the catalog writes it: the line is read as
/// a link, so `www.`, a query, a repeated slash or an escape disappear, and a `#part` is added the way a listing's
/// `part` is. `None` when it can't be a key at all.
fn key_of_line(line: &str, blocked: &[String]) -> Option<String> {
    let (base, part) = match line.split_once('#') {
        Some((base, part)) => (base, Some(part)),
        None => (line, None),
    };
    let key = parse_link(&format!("https://{base}"), blocked).ok()?.key;
    key_with_part(key, part)
}

/// The lines of `allow.txt` or `deny.txt`. Each must be the key the catalog would write, so a line that could never
/// match is an error naming the right key instead of a takedown that silently does nothing. Capitals don't matter in
/// `deny.txt`, because it is compared in lower case. A line of `allow.txt` may end in the day a maintainer looked at
/// the app.
fn key_lines(
    file: &'static str,
    text: &str,
    blocked: &[String],
    is_allow: bool,
) -> Result<Vec<(String, Option<Date>)>, PolicyError> {
    let mut keys = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (line, day) = match line.split_once(char::is_whitespace) {
            Some((key, rest)) if is_allow => {
                let day = rest
                    .trim()
                    .parse::<Date>()
                    .map_err(|_| PolicyError::BadAllowDate {
                        line: i + 1,
                        text: raw.trim().to_owned(),
                    })?;
                (key, Some(day))
            }
            _ => (line, None),
        };
        let Some(key) = key_of_line(line, blocked) else {
            return Err(PolicyError::BadKeyLine {
                file,
                line: i + 1,
                text: line.to_owned(),
            });
        };
        let same = if is_allow {
            key == line
        } else {
            key.to_lowercase() == line.to_lowercase()
        };
        if !same {
            return Err(PolicyError::NeverMatches {
                file,
                line: i + 1,
                text: line.to_owned(),
                key,
            });
        }
        keys.push((line.to_owned(), day));
    }
    Ok(keys)
}

/// Letters, digits and single dashes: what the schema accepts for a source kind or a category.
pub(crate) fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= 40
        && s.split('-').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

fn json<T: for<'de> Deserialize<'de>>(file: &'static str, text: &str) -> Result<T, PolicyError> {
    serde_json::from_str(text).map_err(|source| PolicyError::Json { file, source })
}

impl Policy {
    pub fn parse(files: &PolicyFiles) -> Result<Policy, PolicyError> {
        let limits: Limits = json("limits", files.limits)?;
        let bought = &limits.bought_stars;
        for (name, above_zero) in [
            ("hours", bought.hours > 0),
            ("owners", bought.owners > 0),
            ("star_ratio", bought.star_ratio > 0.0),
            ("stars", bought.stars > 0),
            ("max_age_days", bought.max_age_days > 0),
        ] {
            if !above_zero {
                return Err(PolicyError::BadBoughtStars(name));
            }
        }
        let sources: Vec<Source> = json("sources", files.sources)?;
        let categories: Vec<Category> = json("categories", files.categories)?;

        let mut rank = HashMap::new();
        for (i, source) in sources.iter().enumerate() {
            if !is_slug(&source.name) {
                return Err(PolicyError::BadSourceName(source.name.clone()));
            }
            if let Some(own) = &source.own_pages
                && (own.len() < 2
                    || !own.ends_with('/')
                    || own.starts_with('/')
                    || *own != own.to_lowercase())
            {
                return Err(PolicyError::BadOwnPages(own.clone()));
            }
            if rank.insert(source.name.clone(), i).is_some() {
                return Err(PolicyError::DuplicateSource(source.name.clone()));
            }
        }
        let mut slugs = HashSet::new();
        for category in &categories {
            if !is_slug(&category.slug) || category.slug == "uncategorized" {
                return Err(PolicyError::BadCategorySlug(category.slug.clone()));
            }
            if !slugs.insert(category.slug.as_str()) {
                return Err(PolicyError::DuplicateCategory(category.slug.clone()));
            }
        }
        let blocked_links: Vec<String> = list_lines(files.blocked_links)
            .map(|l| l.to_lowercase())
            .collect();
        // Several lines for one key: the latest day counts, wherever the lines stand. A line without a day is the
        // earliest, so an old plain line below a new dated one undoes nothing.
        let mut allow: HashMap<String, Option<Date>> = HashMap::new();
        for (key, day) in key_lines("allow.txt", files.allow, &blocked_links, true)? {
            let latest = allow.entry(key).or_insert(day);
            *latest = (*latest).max(day);
        }
        let mut ignored_pages = HashSet::new();
        for (i, raw) in files.ignored_pages.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Not a message with the line: only the number says where it is.
            if !fits_https(line) {
                return Err(PolicyError::BadIgnoredPage { line: i + 1 });
            }
            ignored_pages.insert(line.to_owned());
        }
        let shared_hosts: HashSet<String> = list_lines(files.shared_hosts)
            .filter_map(|h| crate::threat::host_name(&h))
            .collect();
        let mut deny = Takedowns::new(shared_hosts.clone(), false);
        for (line, _) in key_lines("deny.txt", files.deny, &blocked_links, false)? {
            deny.insert(&line, None);
        }

        // `matchable` turns a dash into a space, so a phrase like `free v-bucks` only matches if both sides went
        // through it.
        let lures = files
            .lures
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(matchable)
            .filter(|p| !p.is_empty())
            .collect();
        let keywords = categories
            .iter()
            .map(|c| {
                c.keywords
                    .iter()
                    .map(|k| matchable(k))
                    .filter(|k| !k.is_empty())
                    .collect()
            })
            .collect();

        let category_topics = categories
            .iter()
            .map(|c| {
                c.topics
                    .iter()
                    .chain(&c.labels)
                    .map(|t| t.to_lowercase())
                    .collect()
            })
            .collect();

        Ok(Policy {
            limits,
            sources,
            categories,
            lures,
            keywords,
            blocked_links,
            shared_hosts,
            category_topics,
            allow,
            deny,
            open_licenses: list_lines(files.open_licenses)
                .map(|id| (id.to_lowercase(), id))
                .collect(),
            ignored_pages,
            rank,
        })
    }

    /// Position of the source in `sources.json`, so lower is more trusted. `None` for a source nobody has heard of.
    pub fn source_rank(&self, source: &str) -> Option<usize> {
        self.rank.get(source).copied()
    }

    /// True when a source's apps skip the age rule because a person looks at them.
    pub fn is_reviewed(&self, source: &str) -> bool {
        self.source_rank(source)
            .and_then(|i| self.sources.get(i))
            .is_some_and(|s| s.reviewed)
    }

    /// A maintainer cleared exactly this key in `allow.txt`.
    pub fn allows(&self, key: &str) -> bool {
        self.allow.contains_key(key)
    }

    /// The line for this key has a day, and the takedown was written on that day or before. A line without a day
    /// never clears a takedown: it was written before anyone knew of it.
    pub fn clears_takedown(&self, key: &str, since: Timestamp) -> bool {
        self.allow
            .get(key)
            .copied()
            .flatten()
            .is_some_and(|day| TimeZone::UTC.to_datetime(since).date() <= day)
    }

    /// A maintainer ignores this page: what it lists counts for nothing, and a stored source at this address is dropped.
    pub fn ignores(&self, page: &str) -> bool {
        self.ignored_pages.contains(page)
    }

    /// A line of `deny.txt` covers its own address and everything below it. See `Takedowns`.
    pub fn denies(&self, key: &str) -> bool {
        self.deny.covers(key)
    }

    /// An empty list of earlier takedowns, which cover less than `deny.txt` does on a shared platform.
    pub fn takedowns(&self) -> Takedowns {
        Takedowns::new(self.shared_hosts.clone(), true)
    }

    /// The host is a shared platform, so one bad page there says nothing about the rest.
    pub fn is_shared_host(&self, host: &str) -> bool {
        self.shared_hosts.contains(host)
    }

    /// The source is marked `complete` in `sources.json`.
    pub fn is_complete(&self, source: &str) -> bool {
        self.source_rank(source)
            .and_then(|i| self.sources.get(i))
            .is_some_and(|s| s.complete)
    }

    /// The licence as `open_licenses.txt` spells it, when the text matches one of them without regard to capitals. Any
    /// other text, such as `Freeware`, makes no app open source.
    pub fn open_license(&self, text: &str) -> Option<&str> {
        self.open_licenses
            .get(&text.to_lowercase())
            .map(String::as_str)
    }

    /// The source is a platform and the key is one of its own pages (`own_pages` in `sources.json`).
    pub fn speaks_for(&self, source: &str, key: &str) -> bool {
        self.source_rank(source)
            .and_then(|i| self.sources.get(i))
            .and_then(|s| s.own_pages.as_deref())
            .is_some_and(|own| key.starts_with(own))
    }

    /// True for a source that anyone can edit, such as Wikidata.
    pub fn is_edited_by_many(&self, source: &str) -> bool {
        self.source_rank(source)
            .and_then(|i| self.sources.get(i))
            .is_some_and(|s| s.edited_by_many)
    }

    /// The `host/path-prefix` entries from `blocked_links.txt`, for `parse_link`.
    pub fn blocked_links(&self) -> &[String] {
        &self.blocked_links
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: &str = include_str!("../../../../../policy/limits.json");
    const SOURCES: &str = include_str!("../../../../../policy/sources.json");
    const CATEGORIES: &str = include_str!("../../../../../policy/categories.json");

    fn files<'a>(limits: &'a str, sources: &'a str, categories: &'a str) -> PolicyFiles<'a> {
        PolicyFiles {
            limits,
            sources,
            categories,
            lures: "",
            blocked_links: "",
            shared_hosts: "",
            allow: "",
            deny: "",
            open_licenses: include_str!("../../../../../policy/open_licenses.txt"),
            ignored_pages: "",
        }
    }

    #[test]
    fn the_real_files_parse() {
        // A bad line in allow.txt or deny.txt would stop the daily run, so CI reads the files that are really there.
        let mut real = files(LIMITS, SOURCES, CATEGORIES);
        real.lures = include_str!("../../../../../policy/lures.txt");
        real.blocked_links = include_str!("../../../../../policy/blocked_links.txt");
        real.shared_hosts = include_str!("../../../../../policy/shared_hosts.txt");
        real.allow = include_str!("../../../../../policy/allow.txt");
        real.deny = include_str!("../../../../../policy/deny.txt");
        real.ignored_pages = include_str!("../../../../../policy/ignored_pages.txt");
        let real_policy = Policy::parse(&real).unwrap();
        // The architect cleared these honest apps on 2026-12-27: they were held for a word in their text.
        for key in [
            "open-vsx.org/extension/AykutSarac/jsoncrack-vscode",
            "open-vsx.org/extension/buvan/sql-crack",
            "github.com/stellarsand/iyps",
            "keygen.sh",
            "github.com/matnoel/easyfea",
            "github.com/ethpandaops/ethereum-package",
        ] {
            assert!(real_policy.allows(key), "{key}");
        }
        let policy = Policy::parse(&files(LIMITS, SOURCES, CATEGORIES)).unwrap();
        assert_eq!(policy.limits.cooling_off_days, 30);
        assert_eq!(
            policy.limits.bought_stars,
            BoughtStars {
                hours: 3,
                owners: 4,
                star_ratio: 0.015,
                stars: 2,
                max_age_days: 365
            }
        );
        assert_eq!(policy.source_rank("homebrew"), Some(0));
        assert_eq!(policy.source_rank("github"), Some(7));
        assert_eq!(policy.source_rank("nobody"), None);
        assert!(policy.is_reviewed("flathub"));
        assert!(!policy.is_reviewed("github"));
        assert!(!policy.is_reviewed("nobody"));
        assert_eq!(policy.open_license("mit"), Some("MIT"));
        assert_eq!(policy.open_license("Freeware"), None);
    }

    #[test]
    fn takedown_lines_cover_the_way_their_list_says() {
        let shared: HashSet<String> = ["github.io".to_owned(), "github.com".to_owned()].into();
        let line = |exact: bool, lines: &[&str]| {
            let mut list = Takedowns::new(shared.clone(), exact);
            for l in lines {
                list.insert(l, None);
            }
            list
        };
        // A bare shared host never covers its subdomains, and a line on a shared host stays on its own address.
        let strict = line(true, &["github.io", "github.com/o/r", "evil.example"]);
        assert!(strict.covers("github.io"));
        assert!(!strict.covers("x.github.io"));
        assert!(!strict.covers("github.io/app"));
        assert!(strict.covers("github.com/o/r"));
        assert!(strict.covers("github.com/o/r#tool"));
        assert!(!strict.covers("github.com/o/r/issues"));
        assert!(!strict.covers("github.com/o/rr"));
        // Anywhere else a line covers what is below it and every subdomain.
        assert!(strict.covers("evil.example/a/b"));
        assert!(strict.covers("x.evil.example"));
        assert!(strict.covers("Evil.Example"));
        assert!(!strict.covers("notevil.example"));
        // deny.txt covers everything below, also on a shared host.
        let loose = line(false, &["github.com/o"]);
        assert!(loose.covers("github.com/o/r"));
        assert!(!loose.covers("github.com/oo/r"));
    }

    #[test]
    fn an_unknown_limit_is_an_error() {
        let limits = LIMITS.replacen("{", "{ \"cooling_of_days\": 3,", 1);
        assert!(Policy::parse(&files(&limits, SOURCES, CATEGORIES)).is_err());
    }

    #[test]
    fn the_bought_stars_rule_needs_four_numbers_above_zero() {
        let (hours, owners, ratio, stars, age) = (
            r#""hours": 3"#,
            r#""owners": 4"#,
            r#""star_ratio": 0.015"#,
            r#""stars": 2"#,
            r#""max_age_days": 365"#,
        );
        for (old, new, field) in [
            (hours, r#""hours": 0"#, "hours"),
            (owners, r#""owners": 0"#, "owners"),
            (ratio, r#""star_ratio": 0"#, "star_ratio"),
            (ratio, r#""star_ratio": -0.5"#, "star_ratio"),
            (stars, r#""stars": 0"#, "stars"),
            (age, r#""max_age_days": 0"#, "max_age_days"),
        ] {
            let limits = LIMITS.replace(old, new);
            assert_ne!(limits, LIMITS, "{old} is not in the file");
            let err = Policy::parse(&files(&limits, SOURCES, CATEGORIES)).unwrap_err();
            assert!(
                matches!(err, PolicyError::BadBoughtStars(f) if f == field),
                "{new}: {err}"
            );
        }
        // A fifth number, a missing one and a misspelt one are errors too.
        for limits in [
            LIMITS.replace(hours, &format!("{hours}, \"minutes\": 5")),
            LIMITS.replace(&format!("{owners}, "), ""),
            LIMITS.replace("star_ratio", "star_ration"),
        ] {
            assert!(
                matches!(
                    Policy::parse(&files(&limits, SOURCES, CATEGORIES)),
                    Err(PolicyError::Json { .. })
                ),
                "{limits}"
            );
        }
    }

    #[test]
    fn a_missing_limit_is_an_error() {
        let limits = LIMITS.replace("\"cooling_off_days\": 30,", "");
        assert!(!limits.contains("cooling_off_days"));
        assert!(Policy::parse(&files(&limits, SOURCES, CATEGORIES)).is_err());
    }

    #[test]
    fn sources_and_categories_must_fit_the_schema() {
        for sources in [
            r#"[{"name":"Bad Name"}]"#,
            r#"[{"name":"a"},{"name":"a"}]"#,
            r#"[{"name":"a--b"}]"#,
        ] {
            assert!(
                Policy::parse(&files(LIMITS, sources, CATEGORIES)).is_err(),
                "{sources}"
            );
        }
        for slug in ["Games", "uncategorized", "a b", ""] {
            let categories =
                format!(r#"[{{"slug":"{slug}","topics":[],"labels":[],"keywords":[]}}]"#);
            assert!(
                Policy::parse(&files(LIMITS, SOURCES, &categories)).is_err(),
                "{slug}"
            );
        }
    }

    #[test]
    fn list_files_skip_comments_and_blanks() {
        let mut f = files(LIMITS, SOURCES, CATEGORIES);
        f.allow = "# note\n\n  github.com/owner/repo \n";
        f.deny = "github.com/x/y\nhuggingface.co/spaces/Evil/Drainer";
        f.lures = "# note\nFree V-Bucks\n\n";
        f.shared_hosts = "# c\nWWW.Example.com.\n";
        let policy = Policy::parse(&f).unwrap();
        assert!(policy.allows("github.com/owner/repo"));
        assert!(!policy.allows("github.com/x/y"));
        assert!(policy.denies("github.com/x/y"));
        assert!(policy.denies("huggingface.co/spaces/evil/drainer"));
        assert_eq!(policy.lures, vec!["free v bucks"]);
        assert!(policy.shared_hosts.contains("example.com"));
    }
}
