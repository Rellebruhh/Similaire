//! Reading the work folder and writing the files to publish.
//!
//! A message here names a file and, for a line, its number. It never repeats what the file says: the logs of a public
//! repository are public, and every line of every listing is a stranger's text.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use similaire_core::{
    Candidate, Delisted, Entry, Policy, PolicyFiles, Threats, Waiting, has_usable_address,
    has_usable_domain,
};

#[derive(Debug, thiserror::Error)]
pub enum Bad {
    #[error("{0}")]
    Usage(String),
    #[error("{file}: {problem}")]
    File { file: String, problem: &'static str },
    #[error("{file}, line {line}: {problem}")]
    Line {
        file: String,
        line: usize,
        problem: &'static str,
    },
    #[error("{0}")]
    Policy(String),
}

fn file_problem(file: &str, problem: &'static str) -> Bad {
    Bad::File {
        file: file.to_owned(),
        problem,
    }
}

fn line_problem(file: &str, line: usize, problem: &'static str) -> Bad {
    Bad::Line {
        file: file.to_owned(),
        line,
        problem,
    }
}

/// One `{"source","reason","since"}` of `skipped.json`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Skipped {
    pub source: String,
    pub reason: String,
    /// The last time the source was read in full, or null when there is none. It has to be there: a line without it
    /// comes from a collector that does not know that a person must be told when a source stays quiet.
    #[serde(deserialize_with = "Option::deserialize")]
    pub since: Option<Timestamp>,
}

/// One line of `state/waiting.ndjson`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitingLine {
    key: String,
    first_seen: Timestamp,
    last_seen: Timestamp,
}

/// Everything the gate reads.
pub struct Inputs {
    pub policy: Policy,
    pub threats: Threats,
    pub candidates: Vec<Candidate>,
    pub previous: Vec<Entry>,
    pub delisted: Vec<Delisted>,
    pub waiting: BTreeMap<String, Waiting>,
    /// `state/waiting.ndjson` did not exist.
    pub waiting_state_missing: bool,
    pub answered: BTreeSet<String>,
    pub gone_pages: BTreeSet<String>,
    pub skipped: Vec<Skipped>,
}

/// Reads `dir/name`, which messages call `label`. With `optional` a missing file is `None`.
fn read_as(dir: &Path, name: &str, label: &str, optional: bool) -> Result<Option<String>, Bad> {
    match fs::read_to_string(dir.join(name)) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == ErrorKind::NotFound && optional => Ok(None),
        Err(e) if e.kind() == ErrorKind::NotFound => Err(file_problem(label, "is missing")),
        Err(e) if e.kind() == ErrorKind::InvalidData => {
            Err(file_problem(label, "is not valid UTF-8 text"))
        }
        Err(_) => Err(file_problem(label, "can't be read")),
    }
}

fn read(dir: &Path, name: &str, optional: bool) -> Result<Option<String>, Bad> {
    read_as(dir, name, name, optional)
}

/// A file of the work folder that has to be there, named relative to it.
fn required(work: &Path, name: &str) -> Result<String, Bad> {
    read(work, name, false).map(Option::unwrap_or_default)
}

/// The lines of an ndjson file with their numbers. Empty lines are skipped.
fn json_lines<T: DeserializeOwned>(text: &str, file: &str) -> Result<Vec<(usize, T)>, Bad> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value = serde_json::from_str(line)
            .map_err(|_| line_problem(file, i + 1, "is not valid for this file"))?;
        out.push((i + 1, value));
    }
    Ok(out)
}

fn text_lines(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

fn read_policy(dir: &Path) -> Result<Policy, Bad> {
    let get = |file: &str| {
        read_as(dir, file, &format!("policy/{file}"), false).map(Option::unwrap_or_default)
    };
    let (limits, sources, categories) = (
        get("limits.json")?,
        get("sources.json")?,
        get("categories.json")?,
    );
    let (lures, blocked_links, shared_hosts, allow, deny) = (
        get("lures.txt")?,
        get("blocked_links.txt")?,
        get("shared_hosts.txt")?,
        get("allow.txt")?,
        get("deny.txt")?,
    );
    let open_licenses = get("open_licenses.txt")?;
    let ignored_pages = get("ignored_pages.txt")?;
    Policy::parse(&PolicyFiles {
        limits: &limits,
        sources: &sources,
        categories: &categories,
        lures: &lures,
        blocked_links: &blocked_links,
        shared_hosts: &shared_hosts,
        allow: &allow,
        deny: &deny,
        open_licenses: &open_licenses,
        ignored_pages: &ignored_pages,
    })
    .map_err(|e| Bad::Policy(e.to_string()))
}

fn read_candidates(work: &Path, policy: &Policy) -> Result<Vec<Candidate>, Bad> {
    let file = "candidates.ndjson";
    let mut out = Vec::new();
    for (line, c) in json_lines::<Candidate>(&required(work, file)?, file)? {
        if policy.source_rank(&c.source).is_none() {
            return Err(line_problem(
                file,
                line,
                "names a source that is not in policy/sources.json",
            ));
        }
        out.push(c);
    }
    Ok(out)
}

fn read_previous(work: &Path, bootstrap: bool) -> Result<(Vec<Entry>, Vec<Delisted>), Bad> {
    let (catalog_file, delisted_file) = ("previous/catalog.ndjson", "previous/delisted.ndjson");
    // The first run has no last catalog. Any other run without one would forget every takedown.
    let catalog = read(work, catalog_file, bootstrap)?.unwrap_or_default();
    let delisted = read(work, delisted_file, bootstrap)?.unwrap_or_default();

    let mut entries: Vec<Entry> = Vec::new();
    let mut seen = BTreeSet::new();
    for (line, entry) in json_lines::<Entry>(&catalog, catalog_file)? {
        if !seen.insert(entry.key.clone()) {
            return Err(line_problem(
                catalog_file,
                line,
                "repeats an app of an earlier line",
            ));
        }
        entries.push(entry);
    }
    if entries.is_empty() && !bootstrap {
        return Err(file_problem(
            catalog_file,
            "has no apps, and starting from nothing would forget every takedown",
        ));
    }
    let mut lines: Vec<Delisted> = Vec::new();
    let mut seen = BTreeSet::new();
    for (line, d) in json_lines::<Delisted>(&delisted, delisted_file)? {
        if !seen.insert(d.key.clone()) {
            return Err(line_problem(
                delisted_file,
                line,
                "repeats an address of an earlier line",
            ));
        }
        lines.push(d);
    }
    Ok((entries, lines))
}

fn read_waiting(work: &Path) -> Result<Option<BTreeMap<String, Waiting>>, Bad> {
    let file = "state/waiting.ndjson";
    let Some(text) = read(work, file, true)? else {
        return Ok(None);
    };
    let mut out = BTreeMap::new();
    for (line, w) in json_lines::<WaitingLine>(&text, file)? {
        let waiting = Waiting {
            first_seen: w.first_seen,
            last_seen: w.last_seen,
        };
        if out.insert(w.key, waiting).is_some() {
            return Err(line_problem(
                file,
                line,
                "repeats an app of an earlier line",
            ));
        }
    }
    Ok(Some(out))
}

fn read_threats(work: &Path, policy: &Policy) -> Result<Threats, Bad> {
    let (domains_file, urls_file) = ("threats/domains.txt", "threats/urls.txt");
    let domains = required(work, domains_file)?;
    let urls = required(work, urls_file)?;
    // An error page or an empty body would read as "nothing is listed".
    if !has_usable_domain(&domains) {
        return Err(file_problem(domains_file, "has no usable line"));
    }
    if !has_usable_address(&urls) {
        return Err(file_problem(urls_file, "has no usable line"));
    }
    let gone_keys = required(work, "gone_keys.txt")?;
    let gone_hosts = required(work, "gone_hosts.txt")?;
    // Repos that `collect` asked for and GitHub refused to show. An empty file is fine, a missing one is not.
    let unread_keys = required(work, "unread_keys.txt")?;
    Ok(Threats::new(&domains, &urls, &gone_keys, &gone_hosts, policy).with_unread(&unread_keys))
}

fn read_sources(work: &Path, policy: &Policy) -> Result<(BTreeSet<String>, Vec<Skipped>), Bad> {
    let file = "answered.json";
    let answered: BTreeSet<String> = serde_json::from_str::<Vec<String>>(&required(work, file)?)
        .map_err(|_| file_problem(file, "is not a list of source names"))?
        .into_iter()
        .collect();
    if answered
        .iter()
        .any(|name| policy.source_rank(name).is_none())
    {
        return Err(file_problem(
            file,
            "names a source that is not in policy/sources.json",
        ));
    }
    let file = "skipped.json";
    let mut skipped: Vec<Skipped> = serde_json::from_str(&required(work, file)?)
        .map_err(|_| file_problem(file, "is not a list of {source, reason, since}"))?;
    skipped.sort();
    Ok((answered, skipped))
}

/// Reads everything, and refuses a folder that our own collector can't have written.
pub fn read_inputs(policy_dir: &Path, work: &Path, bootstrap: bool) -> Result<Inputs, Bad> {
    let policy = read_policy(policy_dir)?;
    let candidates = read_candidates(work, &policy)?;
    let (answered, skipped) = read_sources(work, &policy)?;
    let gone_pages = text_lines(&required(work, "gone_pages.txt")?);
    let threats = read_threats(work, &policy)?;
    let (previous, delisted) = read_previous(work, bootstrap)?;
    let waiting = read_waiting(work)?;
    Ok(Inputs {
        policy,
        threats,
        candidates,
        previous,
        delisted,
        waiting_state_missing: waiting.is_none(),
        waiting: waiting.unwrap_or_default(),
        answered,
        gone_pages,
        skipped,
    })
}

// --- writing ----------------------------------------------------------------------------------------------------------

/// `catalog.ndjson`, `delisted.ndjson`, `report.json` and the waiting list, as bytes.
pub struct Outputs {
    pub catalog: String,
    pub delisted: String,
    pub report: String,
    pub waiting: String,
}

pub fn ndjson<T: Serialize>(
    items: impl IntoIterator<Item = T>,
) -> Result<String, serde_json::Error> {
    let mut text = String::new();
    for item in items {
        text.push_str(&serde_json::to_string(&item)?);
        text.push('\n');
    }
    Ok(text)
}

pub fn waiting_text(waiting: &BTreeMap<String, Waiting>) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Line<'a> {
        key: &'a str,
        #[serde(flatten)]
        waiting: &'a Waiting,
    }
    ndjson(waiting.iter().map(|(key, waiting)| Line { key, waiting }))
}

/// Writes every file under a temporary name next to its place and only then moves them, so a failure leaves the old
/// files alone.
pub fn write_outputs(out: &Path, work: &Path, files: &Outputs) -> std::io::Result<()> {
    let state = work.join("state");
    fs::create_dir_all(out)?;
    fs::create_dir_all(&state)?;
    let targets: [(PathBuf, &str); 4] = [
        (out.join("catalog.ndjson"), &files.catalog),
        (out.join("delisted.ndjson"), &files.delisted),
        (out.join("report.json"), &files.report),
        (state.join("waiting.ndjson"), &files.waiting),
    ];
    let mut temporary = Vec::new();
    for (path, text) in &targets {
        let mut temp = path.as_os_str().to_owned();
        temp.push(".tmp");
        let temp = PathBuf::from(temp);
        if let Err(e) = fs::write(&temp, text) {
            for earlier in &temporary {
                let _ = fs::remove_file(earlier);
            }
            let _ = fs::remove_file(&temp);
            return Err(e);
        }
        temporary.push(temp);
    }
    for (i, ((path, _), temp)) in targets.iter().zip(&temporary).enumerate() {
        if let Err(e) = fs::rename(temp, path) {
            // The ones moved already stay, the rest must not be left behind.
            for left in temporary.iter().skip(i) {
                let _ = fs::remove_file(left);
            }
            return Err(e);
        }
    }
    Ok(())
}
