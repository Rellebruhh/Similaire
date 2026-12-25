//! Reading the files in `policy/`. Thresholds, phrases and lists live there, never in code.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

use crate::gate::key_with_part;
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
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("policy/{file}.json is not valid: {source}")]
    Json {
        file: &'static str,
        source: serde_json::Error,
    },
    #[error("policy/sources.json: {0:?} is not a usable source name")]
    BadSourceName(String),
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
    pub page_refresh_days: u32,
    pub max_name_chars: usize,
    pub max_tagline_chars: usize,
    pub max_tags: usize,
    pub skip_topics: Vec<String>,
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
    allow: HashSet<String>,
    deny: Takedowns,
    rank: HashMap<String, usize>,
}

/// A list of addresses that cover themselves and everything below them. `deny.txt` and the apps that were taken down
/// earlier are the same kind of list.
///
/// A line covers its own address and everything below it, in any capitals: the key itself, keys that go on with `/`, `?`
/// or `#`, and, for a bare host that is not a shared platform, every subdomain.
#[derive(Debug, Clone, Default)]
pub struct Takedowns {
    /// In lower case.
    lines: HashSet<String>,
    shared_hosts: HashSet<String>,
}

impl Takedowns {
    pub(crate) fn new(shared_hosts: HashSet<String>) -> Takedowns {
        Takedowns {
            lines: HashSet::new(),
            shared_hosts,
        }
    }

    pub(crate) fn insert(&mut self, line: &str) {
        self.lines.insert(line.to_lowercase());
    }

    pub fn covers(&self, key: &str) -> bool {
        let key = key.to_lowercase();
        let host_end = key.find(['/', '?', '#']).unwrap_or(key.len());
        let at_boundary = key
            .char_indices()
            .filter(|(_, c)| matches!(c, '/' | '?' | '#'))
            .filter_map(|(i, _)| key.get(..i));
        if self.lines.contains(&key) || at_boundary.into_iter().any(|p| self.lines.contains(p)) {
            return true;
        }
        let mut host = key.get(..host_end).unwrap_or_default();
        while let Some((_, parent)) = host.split_once('.') {
            if self.lines.contains(parent) && !self.shared_hosts.contains(parent) {
                return true;
            }
            host = parent;
        }
        false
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
/// `deny.txt`, because it is compared in lower case.
fn key_lines(
    file: &'static str,
    text: &str,
    blocked: &[String],
    ignore_case: bool,
) -> Result<Vec<String>, PolicyError> {
    let mut keys = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(key) = key_of_line(line, blocked) else {
            return Err(PolicyError::BadKeyLine {
                file,
                line: i + 1,
                text: line.to_owned(),
            });
        };
        let same = if ignore_case {
            key.to_lowercase() == line.to_lowercase()
        } else {
            key == line
        };
        if !same {
            return Err(PolicyError::NeverMatches {
                file,
                line: i + 1,
                text: line.to_owned(),
                key,
            });
        }
        keys.push(line.to_owned());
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
        let sources: Vec<Source> = json("sources", files.sources)?;
        let categories: Vec<Category> = json("categories", files.categories)?;

        let mut rank = HashMap::new();
        for (i, source) in sources.iter().enumerate() {
            if !is_slug(&source.name) {
                return Err(PolicyError::BadSourceName(source.name.clone()));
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
        let allow: HashSet<String> = key_lines("allow.txt", files.allow, &blocked_links, false)?
            .into_iter()
            .collect();
        let shared_hosts: HashSet<String> = list_lines(files.shared_hosts)
            .filter_map(|h| crate::threat::host_name(&h))
            .collect();
        let mut deny = Takedowns::new(shared_hosts.clone());
        for line in key_lines("deny.txt", files.deny, &blocked_links, true)? {
            deny.insert(&line);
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
        self.allow.contains(key)
    }

    /// A line of `deny.txt` covers its own address and everything below it. See `Takedowns`.
    pub fn denies(&self, key: &str) -> bool {
        self.deny.covers(key)
    }

    /// An empty list of takedowns that treats the shared platforms of this policy the way `deny.txt` does.
    pub fn takedowns(&self) -> Takedowns {
        Takedowns::new(self.shared_hosts.clone())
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
        Policy::parse(&real).unwrap();
        let policy = Policy::parse(&files(LIMITS, SOURCES, CATEGORIES)).unwrap();
        assert_eq!(policy.limits.cooling_off_days, 30);
        assert_eq!(policy.source_rank("homebrew"), Some(0));
        assert_eq!(policy.source_rank("github"), Some(7));
        assert_eq!(policy.source_rank("nobody"), None);
        assert!(policy.is_reviewed("flathub"));
        assert!(!policy.is_reviewed("github"));
        assert!(!policy.is_reviewed("nobody"));
    }

    #[test]
    fn an_unknown_limit_is_an_error() {
        let limits = LIMITS.replacen("{", "{ \"cooling_of_days\": 3,", 1);
        assert!(Policy::parse(&files(&limits, SOURCES, CATEGORIES)).is_err());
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
