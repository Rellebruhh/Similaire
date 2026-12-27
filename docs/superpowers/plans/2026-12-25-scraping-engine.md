# Scraping Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A free daily job that collects apps from 19 public indexes, APIs and launch sites, holds back anything risky, and publishes a signed catalog for the website and the MCP server.

**Architecture:** Go (`services/harvester`) does everything that touches the network and writes plain files to a work folder. Rust (`services/engine`) reads that folder, cleans the text, judges every app, merges duplicates and writes the catalog. GitHub Actions runs both daily and attaches the result to a GitHub Release.

**Tech Stack:** Go 1.26.12, Rust 1.100.1 (edition 2024), SQLite with FTS5 through `modernc.org/sqlite` v1.64.0, GitHub Actions and Releases.

**Spec:** [docs/ARCHITECTURE.md](../../ARCHITECTURE.md) for sources, threats and decisions, `policy/` for every list and threshold, `schema/*.json` for the output, `fixtures/gate-cases.json` for what the gate must decide.

> **Built.** Reviews and real runs changed some details on the way. Where this plan and the code differ, the code is right, and [ARCHITECTURE.md](../../ARCHITECTURE.md) describes how it works now. The changes that matter most are listed under [What changed while building](#what-changed-while-building).

## Global Constraints

- Everything is free and needs no payment card. In Actions use `ubuntu-latest` only, because larger runners are billed even on public repos.
- The engine never opens, downloads, clones or runs a listed app or its website. It only calls hosts named in `policy/sources.json` and `policy/feeds.json`, over HTTPS, and follows a redirect only to the same host.
- Read a site's pages only while its robots.txt allows it and its terms don't forbid it, at one request a second.
- Rust makes every trust decision and has no network code or clock (`clippy.toml` and `deny.toml` enforce this). Go never drops an app for safety reasons.
- Thresholds, phrases and lists come from `policy/`, never from constants in code. Published files must match `schema/`.
- If a safety check can't finish (a required threat list, the DNS filter, a GitHub lookup), the run stops and the last catalog stays up. A source that fails is only skipped for the day: its apps stay listed and are checked again from their stored entries.
- Nothing calls an app "safe" or "verified". Say "no known threats on" and the date.
- Nothing says an idea is new or that nobody has built it. The catalog can only say what it found.
- No secret in a log, error or printed URL. Actions logs on a public repo are public.
- `URLHAUS_AUTH_KEY` exists only as a GitHub repository secret. Never ask for it or write a step that needs it on a laptop.
- Allowed new packages. Rust: `jiff` 1.1, `serde`, `serde_json`, `sha2` 0.11, `thiserror` 2, `unicode-normalization`, `unicode-properties`, `url` 2.5, and for tests `proptest` 1.12 and `regex` 1. Go: `modernc.org/sqlite`, `golang.org/x/net/html`. Not `chrono`: RUSTSEC-2026-0543 marks it unmaintained and CI rejects it.
- Don't touch `services/mcp/` or `apps/web/`. Before every push run `git fetch origin`, rebase on `origin/main`, and look through `gh pr list` for files you also changed.
- One branch and one pull request per task. Open it and stop: the architect merges.

## Review Focus

1. A source is down or changes its format. With 19 of them this will happen most weeks. The rest of the catalog must still update, and that source's apps must not vanish. (Tasks 3 and 9)
2. A threat list answers "200 OK" with an empty or broken body. The run must stop, not treat every app as clean. (Task 9)
3. GitHub fails halfway through a lookup. Missing answers must not be read as deleted apps. (Task 5)
4. A repo is renamed and a stranger registers the old name. The old listing must not lead people to the stranger. (Task 5)
5. Yesterday's catalog can't be downloaded. Starting from nothing would forget every takedown, so the run must stop. (Task 3)

## Order

Tasks 1 to 3 (Rust) and 4 to 8 (Go) can run side by side. Tasks 6, 7 and 8 only need Tasks 4 and 5, and the engine works without them, so a delay in one never blocks the first catalog. Tasks 9, 10 and 11 come last, in that order.

## Files that connect Go and Rust

| File | Written by | Content |
|---|---|---|
| `work/candidates.ndjson` | `collect` | One `Candidate` per line |
| `work/answered.json` | `collect` | Names of the sources that were read in full today |
| `work/skipped.json` | `collect` | `[{"source","reason"}]` for sources that failed today |
| `work/gone_pages.txt` | `collect` | Launch-site pages taken down since the last reading |
| `work/threats/domains.txt` | `collect` | Hosts from the domain lists, plus hosts the DNS filter blocks |
| `work/threats/urls.txt` | `collect` | Full addresses from URLhaus |
| `work/gone_keys.txt`, `work/gone_hosts.txt` | `collect` | Repos that no longer exist under that name, hosts that no longer resolve |
| `work/unread_keys.txt` | `collect` | Repos that GitHub refused to show us today |
| `work/feeds.json` | `collect` | `[{"name","entries","fetched_at"}]` for the manifest |
| `work/previous/` | workflow | `catalog.ndjson` and `delisted.ndjson` from the last release |
| `work/state/waiting.ndjson` | gate | `{"key","first_seen","last_seen"}` for every app still waiting out the 30 days |
| `work/state/pages/SOURCE.ndjson` | `collect` | What each launch-site page said when it was last read |
| `dist/` | gate, then `snapshot` | The files to publish, plus `report.json`, which isn't published |

`work/state/` survives between runs in the Actions cache. If it is lost, waiting apps start over, pages are read again at the usual pace, and the next run needs `big_change`. Nothing published is lost.

**`Candidate`** has the same JSON names in both languages. Text is raw and untrusted. Dates are RFC 3339.

| Field | Type |
|---|---|
| `source` | A `name` from `policy/sources.json`. The order of that file is the order of trust |
| `source_url`, `name` | string |
| `tagline`, `url`, `repo_url`, `license` | string or null. `license` is one SPDX identifier, and null for anything else |
| `part` | string, optional. Set when several products share one homepage, and added to the key as `#part` |
| `topics` | list of strings: GitHub topics, store categories and keywords, in lower case |
| `created_at`, `owner_created_at`, `last_activity_at` | date or null |
| `stars`, `hn_points`, `users` | whole number or null. `users` is installs, daily users or downloads |
| `archived` | true or false |
| `lookup` | true for a repo record that was only fetched because another source named the repo |

---

### Task 1: Clean text and check links (Rust)

**Files:**
- Create: `services/engine/crates/similaire-core/src/text.rs`, `src/link.rs`
- Modify: `src/lib.rs`, `Cargo.toml` in the same crate
- Test: unit tests in both files, `tests/properties.rs`

**Interfaces:**
- Produces:

```rust
pub fn clean_line(raw: &str, max_chars: usize) -> String;
pub fn hides_text(raw: &str) -> bool;
pub fn matchable(raw: &str) -> String;

pub struct Link { pub href: String, pub host: String, pub key: String, pub lookalike: bool }
pub struct BadLink;
pub fn parse_link(raw: &str, blocked: &[String]) -> Result<Link, BadLink>;
```

**Rules:**
- `clean_line`, in this order: whitespace, control characters and U+2800 become a space. Drop `<`, `>`, Unicode categories Cf, Co and Cn, and the invisible characters outside those categories: U+034F, U+115F–1160, U+17B4–17B5, U+180B–180D, U+180F, U+3164, U+FE00–FE0E, U+FFA0 and U+E0100–E01EF. Keep U+FE0F, emoji need it. Apply NFC. Collapse spaces and trim. If longer than `max_chars`, keep `max_chars - 1` characters, trim the end and add `…`.
- `hides_text`: the raw text contains U+E0000–E007F, U+202A–202E or U+2066–2069.
- `matchable`: `clean_line` with no limit, then NFKC, lower case, and each run of spaces, `-` and `_` becomes one space.
- `parse_link` refuses: anything but `https`; a user name or password; a port other than 443; an IP address in any notation; a host without a dot; a path ending in 7z, apk, appimage, bat, cmd, crx, deb, dmg, exe, iso, jar, msi, pkg, ps1, rar, rpm, scr, xpi or zip in any case; and `host/path` starting with an entry of `blocked`.
- `host` has no `www.`. `lookalike` means a label starts with `xn--`.
- `href` and `key` drop the fragment and the query, except `id` on play.google.com, `itemName` on marketplace.visualstudio.com and `v` on youtube.com. `key` is host plus path without a trailing slash. On github.com it is `github.com/owner/repo`, lower case, without `.git`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn keeps_other_scripts_and_emoji() {
    assert_eq!(clean_line("微信输入法 ✍️", 80), "微信输入法 ✍️");
    assert_eq!(clean_line("محرر نصوص", 80), "محرر نصوص");
}

#[test]
fn defuses_markup_and_line_breaks() {
    assert_eq!(clean_line("<script>alert(1)</script>\r\n Notes", 80), "scriptalert(1)/script Notes");
}

#[test]
fn cuts_by_character_not_byte() {
    assert_eq!(clean_line(&"é".repeat(300), 200), format!("{}…", "é".repeat(199)));
}

#[test]
fn hidden_characters_cannot_split_a_phrase() {
    assert_eq!(matchable("ＫＥＹ\u{200b}GEN_pro-2026"), "keygen pro 2026");
    assert_eq!(matchable("key\u{3164}gen"), "keygen"); // a letter, not a format character, but just as invisible
    assert_eq!(clean_line("\u{3164}\u{2800}", 80), "");
}

#[test]
fn notices_invisible_instructions() {
    assert!(hides_text("Notes\u{e0072}\u{e0075}\u{e006e}"));
    assert!(hides_text("Good\u{202e}gpj.exe"));
    assert!(!hides_text("写作助手 ✍️"));
}

#[test]
fn one_app_has_one_key() {
    for (raw, key) in [
        ("https://www.Good.example/", "good.example"),
        ("https://good.example/app/?via=hn#top", "good.example/app"),
        ("https://github.com/Good-Owner/Good-App/tree/main/docs", "github.com/good-owner/good-app"),
        ("https://github.com/good-owner/good-app.git", "github.com/good-owner/good-app"),
        ("https://play.google.com/store/apps/details?hl=en&id=org.one", "play.google.com/store/apps/details?id=org.one"),
    ] {
        assert_eq!(parse_link(raw, &[]).unwrap().key, key, "{raw}");
    }
}
```

`bad_links_in_the_fixture_are_refused`: for every case in `fixtures/gate-cases.json` whose `expect` is `["bad_url"]`, `parse_link` on the first candidate's `url` with `policy/blocked_links.txt` returns `Err`.

`tests/properties.rs`, for any string. `refused()` is `$defs.line.not.pattern` from `schema/app.schema.json` as a `Regex`, so the cleaner and the contract can't drift apart:

```rust
proptest! {
    #[test]
    fn cleaned_text_always_fits_the_contract(raw in any::<String>(), max in 1usize..200) {
        let out = clean_line(&raw, max);
        prop_assert!(out.chars().count() <= max);
        prop_assert!(!refused().is_match(&out));
        prop_assert_eq!(clean_line(&out, max), out);
    }

    #[test]
    fn accepted_links_are_https(raw in any::<String>()) {
        if let Ok(link) = parse_link(&raw, &[]) {
            prop_assert!(link.href.starts_with("https://"));
        }
    }
}
```

- [ ] **Step 2: Run them.** `cd services/engine && cargo test` Expected: does not compile, `clean_line` not found.
- [ ] **Step 3: Implement both files to the rules above.** Use `url::Url` for parsing: it already turns decimal and hex IP addresses into `Host::Ipv4` and non-Latin hosts into `xn--`.
- [ ] **Step 4: Run** `cargo test && cargo clippy --all-targets -- -D warnings && cargo deny check` Expected: all pass.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/engine && git commit -m "feat(engine): clean untrusted text and check links"
```

---

### Task 2: Judge one app (Rust)

**Files:**
- Create: `src/record.rs`, `src/policy.rs`, `src/threat.rs`, `src/gate.rs` in `services/engine/crates/similaire-core/`
- Modify: `src/lib.rs`, `services/engine/clippy.toml` (add `jiff::Timestamp::now` and `jiff::Zoned::now` to `disallowed-methods`)
- Test: `tests/gate_cases.rs`

**Interfaces:**
- Consumes: `clean_line`, `hides_text`, `matchable`, `parse_link`, `Link` from Task 1.
- Produces:

```rust
pub struct Candidate { /* the table above, #[serde(deny_unknown_fields)] */ }
pub struct Entry { /* exactly schema/app.schema.json */ }

pub struct PolicyFiles<'a> { pub limits: &'a str, pub sources: &'a str, pub categories: &'a str, pub lures: &'a str,
    pub blocked_links: &'a str, pub shared_hosts: &'a str, pub allow: &'a str, pub deny: &'a str }
impl Policy { pub fn parse(files: &PolicyFiles) -> Result<Policy, PolicyError>; }

pub struct Threats { /* private */ }
impl Threats {
    pub fn new(domains: &str, urls: &str, gone_keys: &str, gone_hosts: &str, policy: &Policy) -> Threats;
    pub fn lists(&self, link: &Link) -> bool;
}

pub enum Reason { BadUrl, Delisted, Denied, EmptyName, Gone, HiddenText, LookalikeHost, LureText,
    OwnerTooNew, ThreatListed, TooNew, UnverifiedRepo } // snake_case in JSON
pub struct Known { pub first_seen: Option<jiff::Timestamp>, pub published: bool } // what earlier runs know of this key
pub struct Judged { pub key: Option<String>, pub entry: Option<Entry>, pub reasons: BTreeSet<Reason> }
pub fn entry_id(key: &str) -> String; // first 32 hex characters of SHA-256(key)
pub fn judge(same_app: &[Candidate], known: &Known, policy: &Policy, threats: &Threats, now: jiff::Timestamp) -> Judged;
```

**When a reason applies.** Any reason means the app is held and `entry` is `None`. The main link is `repo_url`, or `url` when there is none.

| Reason | Condition |
|---|---|
| `bad_url` | The main link fails `parse_link`. A bad homepage on a repo is only ignored |
| `lookalike_host`, `threat_listed` | True for the main link or the homepage |
| `gone` | The key is in `gone_keys` or the host in `gone_hosts` |
| `hidden_text` | `hides_text` on the name or tagline |
| `lure_text` | A phrase from `lures.txt` appears as whole words in the `matchable` name, tagline or a topic |
| `empty_name` | Nothing is left of the name after cleaning |
| `unverified_repo` | A `github.com/` key without a candidate from the `github` source |
| `too_new` | Younger than `cooling_off_days`, or no date at all. See below |
| `owner_too_new` | The GitHub account is younger than `min_owner_age_days` |
| `denied` | The key is in `deny.txt` |

**Age.** For a `github.com/` key only the repo's own creation date counts, always. For any other key it is the earliest of the candidates' dates and `known.first_seen`, and the rule is skipped if `known.published` is true or one candidate comes from a source marked `reviewed`.

A key in `allow.txt` clears `too_new`, `owner_too_new`, `lure_text`, `hidden_text`, `lookalike_host` and `delisted`, and nothing else.

**When a link is listed:**
- Its host or any parent domain is in `domains`, unless that listed name is in `shared_hosts.txt`.
- An address in `urls` has the same host and sits at or below the link's own path. A link without a path never matches this way.
- An address in `urls` also lists its whole host, unless the host is in `shared_hosts.txt`.
- `raw.githubusercontent.com/o/r/…` counts as `github.com/o/r/…`. Ignore `github.com/o/r/files/`, `/assets/` and `github.com/user-attachments/`: anyone can upload those to someone else's repo.

**How an entry is filled:** name and tagline come from the most trusted source. `id` is `entry_id(key)`. `url` is the homepage if it passes, else the repo. `open_source` is true with a licence, else null. `categories` are those with a matching topic or label, or if none, a matching keyword in the name and tagline, or `uncategorized`; at most 3, in file order. `tags` are topics that fit the schema, sorted, without repeats. Each number in `signals` is the highest any source reports. `sources` are in order of trust, newest first, at most 20. Dates are written in whole seconds. `problem` is null and `pricing` is `unknown`: the contract allows more, but only a later plan fills them in.

- [ ] **Step 1: Write the failing tests** in `tests/gate_cases.rs`

```rust
#[test]
fn every_gate_case_is_decided_as_written() {
    // fixtures/gate-cases.json with the real files from policy/ and its own allow and deny lists.
    // `known` comes from a case's first_seen and published fields.
    let f = fixture();
    for case in &f.cases {
        let got = judge(&case.candidates, &case.known, &f.policy, &f.threats, f.now);
        assert_eq!(got.reasons, case.expect, "{}", case.name);
        for (field, want) in &case.entry {
            assert_eq!(&serde_json::to_value(&got.entry).unwrap()[field], want, "{}: {field}", case.name);
        }
    }
}

#[test]
fn ids_match_the_sample_catalog() {
    assert_eq!(entry_id("github.com/n8n-io/n8n"), "29e936f82dfe368433839e4c18283738");
}
```

`fields_without_data_stay_empty`: every published entry in the fixture has `problem` null and `pricing` `unknown`.

`misspelled_policy_fields_are_errors`: `Policy::parse` fails when `limits.json` has an unknown field or lacks `cooling_off_days`.

- [ ] **Step 2: Run** `cargo test --test gate_cases` Expected: does not compile, `judge` not found.
- [ ] **Step 3: Implement the four files.** If a case fails, fix the code, not the fixture. All 74 cases were checked against these rules on 2026-12-25.
- [ ] **Step 4: Run** `cargo test && cargo clippy --all-targets -- -D warnings && cargo deny check` Expected: all pass, 74 cases covered.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/engine && git commit -m "feat(engine): judge apps against the safety policy"
```

---

### Task 3: Build the catalog and stop on surprises (Rust)

**Files:**
- Create: `services/engine/crates/similaire-core/src/merge.rs`, `services/engine/crates/similaire-gate/Cargo.toml`, `src/main.rs`, `tests/cli.rs`
- Modify: `services/engine/Cargo.toml` (add the crate to `members`)

**Interfaces:**
- Consumes: everything Task 2 produces.
- Produces:

```rust
pub struct Delisted { pub key: String, pub reason: Reason, pub since: jiff::Timestamp }
pub struct Held { pub key: Option<String>, pub source_url: String, pub reasons: BTreeSet<Reason> }
pub struct Waiting { pub first_seen: jiff::Timestamp, pub last_seen: jiff::Timestamp }
pub struct Run { pub candidates: Vec<Candidate>, pub previous: Vec<Entry>, pub delisted: Vec<Delisted>,
    pub waiting: BTreeMap<String, Waiting>, pub answered: BTreeSet<String>, pub gone_pages: BTreeSet<String>,
    pub big_change: bool }
pub struct Outcome { pub entries: Vec<Entry>, pub held: Vec<Held>, pub delisted: Vec<Delisted>,
    pub waiting: BTreeMap<String, Waiting>, pub doubted: Vec<Doubt> }
pub struct Doubt { pub source: String, pub missing: usize, pub new: usize } // an answer we didn't believe
pub enum Stop { TooManyRemoved { removed: usize, previous: usize }, NotRefreshed { key: String } }
pub fn build(run: Run, policy: &Policy, threats: &Threats, now: jiff::Timestamp) -> Result<Outcome, Stop>;
```

- Command: `similaire-gate --policy DIR --work DIR --out DIR --now RFC3339 [--bootstrap | --big-change]`. It writes `catalog.ndjson` (sorted by id), `delisted.ndjson` (sorted by key) and `report.json` (counts per source and reason, every `Held`, `skipped.json` and `doubted`) to `--out`, and updates `state/waiting.ndjson` in `--work`. Exit code 0 is success, 2 is bad input, 3 is a `Stop`. On 2 and 3 it writes nothing and prints the reason and the counts per source.
- `--big-change` skips the three size limits below, for the day a source is added or removed. `--bootstrap` does the same and allows a missing last catalog.

**Rules:**
- Group candidates by key, then `judge` each group.
- **When a source drops an app, so do we.** A stored entry loses a source when that source is marked `complete`, is in `answered` and didn't name the app, when the source's page is in `gone_pages`, or when the source is no longer in `policy/sources.json`. An entry without any source left leaves the catalog. It isn't `delisted`, so it can come back by the normal rules.
- **Unless the answer looks broken.** If a source would lose more than `max_source_loss_ratio` of its stored apps, keep them all and name the source in `doubted`.
- An app that keeps a source but that nobody named today is judged again from its stored entry, with only the link, list and `denied` checks.
- An app that leaves for `threat_listed`, `gone` or `denied` goes into `delisted` and is held as `delisted` from then on, until `allow.txt` clears it.
- `waiting` holds every key held as `too_new`, with the first and last day it was seen. A key stays while its source is quiet, because Wikidata is read once a week and any source can fail, and is forgotten after `forget_waiting_after_days` without being seen.
- **A flood stays in its source.** An app counts as new on the day it first appears, whether it is published or starts waiting, and towards the most trusted source that lists it. Apps whose wait ends don't count, because thousands can finish waiting on the same day. If one source has more than `max_new_per_source` new apps, ignore those and name the source in `doubted`. The rest of the run goes on: otherwise flooding one source would block every takedown.
- Losing more than `max_removed_ratio` of the last catalog is a `Stop`.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `two_sources_become_one_entry` | GitHub and Hacker News candidates for one repo give 1 entry with 2 `sources` |
| `a_claimed_homepage_never_merges` | A repo with homepage `https://notion.com` and the Notion cask give 2 entries, and Notion's `repo_url` is `None` |
| `first_seen_survives_an_update` | `first_seen_at` keeps the stored date and `checked_at` becomes `now` |
| `a_waiting_app_is_remembered` | An app without a date is held and lands in `waiting`. Run again 30 days later with that map, it is published and gone from the map |
| `a_waiting_app_survives_quiet_days` | Not named for 21 days it keeps its `first_seen`. After 22 it is forgotten |
| `an_old_entry_is_checked_again` | A stored entry whose domain is now listed is gone from `entries` and in `delisted` as `threat_listed` |
| `a_silent_source_keeps_its_apps` | A stored entry whose source isn't in `answered` stays, with a new `checked_at` |
| `a_store_takedown_is_followed` | A stored entry from `open-vsx` that the store no longer names is gone once `open-vsx` answered |
| `a_page_taken_down_is_followed` | A stored entry whose only source page is in `gone_pages` is gone |
| `one_source_left_is_enough` | An app on Flathub and PeerPush that Flathub drops stays, with one source |
| `a_half_empty_answer_removes_nothing` | A source missing 11 of its 100 stored apps keeps all 100 and is in `doubted`. Missing 10, it loses 10 |
| `a_removed_source_takes_its_apps` | A stored entry whose only source isn't in the policy is gone, and not in `delisted` |
| `a_takedown_sticks` | A clean candidate with a `delisted` key is held as `delisted`, and published once `allow.txt` has the key |
| `an_unchecked_repo_stops_the_run` | A stored `github.com/` key that is neither a candidate nor in `gone_keys` gives `Stop::NotRefreshed` |
| `a_flood_stays_in_its_source` | Of 3,001 new apps from one source none is published or waiting, the source is in `doubted`, and new apps from other sources are published. 3,000 pass, and so do 3,001 with `big_change`. 5,000 apps that were already in `waiting` pass when their wait ends |
| `too_many_removed_apps_stop_the_run` | 21 of 100 removed gives `TooManyRemoved`, and 20 of 100 passes |

In `tests/cli.rs`: `no_previous_catalog_is_an_error` (exit 2 without `--bootstrap`), `an_empty_threat_list_is_an_error` (exit 2), `a_stop_writes_nothing` (exit 3, no `catalog.ndjson`, `waiting.ndjson` unchanged), `the_same_input_gives_the_same_bytes`.

- [ ] **Step 2: Run** `cargo test` Expected: does not compile, `build` not found.
- [ ] **Step 3: Implement `merge.rs`, then the command.** Only `main.rs` touches files. Read arguments with `std::env::args`. Plan for 200,000 candidates and 500,000 listed domains: look things up in sets, never by scanning.
- [ ] **Step 4: Run** `cargo test && cargo clippy --all-targets -- -D warnings`, then check the output against the contract from `services/harvester`: `go run ./cmd/similaire-harvest check -schema ../../schema/app.schema.json CATALOG` on the file a CLI test wrote. Expected: all pass.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/engine && git commit -m "feat(engine): merge listings and stop on unusual changes"
```

---

### Task 4: A web client that can only reach listed hosts (Go)

**Files:**
- Create: `services/harvester/internal/safehttp/safehttp.go`
- Test: `services/harvester/internal/safehttp/safehttp_test.go`

**Interfaces:**
- Produces:

```go
func New(hosts []string) *Client
func (c *Client) Get(ctx context.Context, url string, header map[string]string, maxBytes int64) (*Reply, error)
func (c *Client) Post(ctx context.Context, url string, header map[string]string, body []byte, maxBytes int64) (*Reply, error)
type Reply struct{ Body []byte; Header http.Header }

var ErrHost = errors.New("host is not on the allowed list")
var ErrTooLarge = errors.New("response is larger than allowed")
type StatusError struct{ Host string; Code int }
```

**Rules:** HTTPS only. Follow a redirect only to the same host, at most three times. Refuse private, loopback and link-local addresses when connecting. 60-second timeout. Three tries for 429, 5xx and network errors, waiting for `Retry-After` when it is given, at most 60 seconds. Sends `User-Agent: similaire-harvester`. **Errors name the host only.** URLhaus puts its key in the path, and Go's own `url.Error` prints the full address.

- [ ] **Step 1: Write the failing tests** with `httptest.NewTLSServer`: `TestRefusesUnlistedHost`, `TestRefusesRedirectToAnotherHost`, `TestRefusesPlainHTTP`, `TestRefusesPrivateAddress`, `TestStopsAtTheSizeLimit` (`ErrTooLarge`, not a cut-off body), `TestRetriesThreeTimesThenFails`, `TestDoesNotRetryNotFound`, and:

```go
func TestErrorsNeverShowTheAddress(t *testing.T) {
	for name, err := range failures(t, "/exports/SECRETKEY/recent.csv") { // refused, 500, too large, bad redirect
		if strings.Contains(err.Error(), "SECRETKEY") {
			t.Errorf("%s leaks the key: %v", name, err)
		}
	}
}
```

- [ ] **Step 2: Run** `cd services/harvester && go test ./internal/safehttp` Expected: does not build, `New` undefined.
- [ ] **Step 3: Implement it** with `net/http`. Check addresses in `net.Dialer.Control`, so a name that resolves to a private address is refused too.
- [ ] **Step 4: Run** `go test -race ./... && go vet ./...` Expected: PASS.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/harvester && git commit -m "feat(harvester): web client limited to known hosts"
```

---

### Task 5: Collect from GitHub, Hacker News and Homebrew (Go)

**Files:**
- Create: `source.go`, `github.go`, `hackernews.go`, `homebrew.go` in `services/harvester/internal/source/`
- Test: `*_test.go` beside them, with short recorded answers in `testdata/`

**Interfaces:**
- Consumes: `safehttp.Client` from Task 4.
- Produces:

```go
type Candidate struct { /* the table above; pointers for "or null" */ }
type Source struct { /* one item of policy/sources.json */ }
type Limits struct { /* the fields of policy/limits.json that Go needs */ }
func Load(policyDir string) ([]Source, Limits, error) // unknown fields are errors

// Every source is one Reader. It returns an error if it finds nothing, so a changed format shows up as a failed source.
type Reader func(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error)
func HackerNews(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error)
func Homebrew(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error)
func GitHubSearch(token string, topics []string) Reader
func GitHubLookup(ctx context.Context, c *safehttp.Client, token string, keys []string) (found []Candidate, gone []string, err error)
```

**Rules:**
- **Hacker News:** `GET …/api/v1/search_by_date?tags=show_hn&hitsPerPage=1000&numericFilters=points>=P,created_at_i>START,created_at_i<=END`, with `hn_min_points` as `P` and `START` `hn_window_days` ago. Move `END` back to the oldest hit until a page has fewer than 1,000, and drop repeated `objectID`s. Never use `nbHits`: it is an estimate. One request a second. A year is about 3,900 posts. Skip posts without a `url`.
- **Titles:** remove `Show HN: `. Split at the first ` – `, ` — `, ` - ` or `: ` if the left part has at most 40 characters and 5 words. Otherwise the whole title is the name and the tagline is null.
- **Homebrew:** about 20 MB, limit 64 MB. Skip tokens starting with `font-` and casks with `disabled`. `deprecated` becomes `archived`. Tokens that differ only after `@` are one product: keep the one without `@`, or the first by name if there is none. When different products share a homepage, the shortest token gets no `part` and the others get `part` set to their token.
- **GitHub search:** one GraphQL query per topic in `policy/categories.json`: `topic:T stars:>=S fork:false archived:false pushed:>=DATE sort:stars`, with `github_min_stars` as `S` and `DATE` `github_pushed_within_days` ago, 100 per page, at most `github_max_pages_per_topic` pages. Skip repos with a topic in `skip_topics`.
- **GitHub lookup:** 100 `repository(owner:, name:)` aliases per query. A key is `gone` only if its alias has an error of type `NOT_FOUND`, if `isDisabled` is true, or if `nameWithOwner` differs from the key. In that last case the new name is also returned in `found`. Any other error, or a missing alias, fails the whole call.
- **GitHub's limit** is 1,000 points an hour. The search costs about 230 and each lookup of 100 repos costs 1. When fewer than 50 points are left, wait for `rateLimit.resetAt` and go on.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `TestShowHNTitles` | `Show HN: Wikimile: Pokémon Go for Wikipedia` → `Wikimile` and `Pokémon Go for Wikipedia`. `Show HN: I rebuilt 5.3 km of the Berlin Wall in 3D, with its 1984 graffiti` → the whole title and nil |
| `TestHackerNewsPagesUntilShort` | Pages of 1,000 and 3 with one shared `objectID` give 1,002 candidates and 2 requests |
| `TestHomebrewSharedHomepage` | `easyfind` and `wordservice` on one homepage stay 2 candidates, one with `part`. `firefox` and `firefox@beta` become 1 |
| `TestLookupDeleted` | A `NOT_FOUND` alias is in `gone` |
| `TestLookupRenamed` | Asking for `github.com/facebook/jest` and getting `jestjs/jest` puts the old key in `gone` and the new repo in `found` |
| `TestLookupPartialAnswerIsAnError` | One alias with a `SERVICE_UNAVAILABLE` error returns an error and nil `gone` |
| `TestWaitsForTheRateLimit` | 49 points left waits until `resetAt` on a fake clock, then finishes |
| `TestCandidateMatchesRust` | The JSON of one candidate per source has exactly the field names used in `fixtures/gate-cases.json` |

- [ ] **Step 2: Run** `go test ./internal/source` Expected: does not build.
- [ ] **Step 3: Implement the four files.** Send GraphQL searches as variables, never by joining strings.
- [ ] **Step 4: Run** `go test -race ./... && go vet ./...` Expected: PASS.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/harvester && git commit -m "feat(harvester): collect from GitHub, Hacker News and Homebrew"
```

---

### Task 6: Read app store index files (Go)

**Files:**
- Create: `flathub.go`, `fdroid.go`, `scoop.go`, `appimage.go`, `obsidian.go` in `services/harvester/internal/source/`
- Test: `*_test.go` beside them, with 3 to 5 items cut from each real file in `testdata/`

**Interfaces:**
- Consumes: `Source`, `Candidate`, `Reader` from Task 5.
- Produces: `Flathub`, `FDroid` (used by `f-droid` and `izzyondroid`), `Scoop`, `AppImageHub` and `ObsidianPlugins`, each a `Reader`.

| Reader | File | What to take |
|---|---|---|
| `Flathub` | 12 MB gzip, 50 MB XML | Components of type `desktop-application` and `console-application`. `name` and `summary` without `xml:lang`. Link: `url type="homepage"`, else `vcs-browser`, else `https://flathub.org/apps/ID`. Licence: `project_license`. Topics: `categories` |
| `FDroid` | 80 MB and 5 MB JSON | `packages.*.metadata`. `name` and `summary` in `en-US`, else `en`, else the first language. `webSite`, else the store's own page for the app. `repo_url`: `sourceCode` when it is on github.com. `added` and `lastUpdated` are milliseconds. Topics: `categories` |
| `Scoop` | Two archives under 1 MB | `bucket/*.json`: the file name is the name, then `description`, `homepage`, and `license` as a string or `license.identifier` |
| `AppImageHub` | 0.6 MB JSON | `items`: `name`, `description`, and the `links` entry of type `GitHub` as `repo_url`. Skip items without one. Topics: `categories` |
| `ObsidianPlugins` | Two JSON files | `name`, `description`, `repo` as `repo_url`, and `downloads` from the second file by `id`. Skip plugins below `min_users`. Topic: `obsidian-plugin` |

**Rules:** Read XML and archives as a stream. Stop with an error after 256 MB unpacked, so a file built to explode can't fill the runner.

- [ ] **Step 1: Write the failing tests:** `TestFlathubUsesTheUntranslatedName`, `TestFlathubFallsBackToItsOwnPage`, `TestFDroidFallsBackToAnotherLanguage`, `TestScoopLicenceForms`, `TestAppImageWithoutRepoIsSkipped`, `TestObsidianMinimumDownloads`, `TestUnpackingStopsAtTheLimit`, and `TestEmptyIndexIsAnError` for all five.
- [ ] **Step 2: Run** `go test ./internal/source` Expected: does not build.
- [ ] **Step 3: Implement the five files.**
- [ ] **Step 4: Run** `go test -race ./... && go vet ./...`, then each reader once against the real address. Expected: PASS, and counts near those in `docs/ARCHITECTURE.md`. Put the counts in the pull request.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/harvester && git commit -m "feat(harvester): read Flathub, F-Droid, Scoop, AppImageHub and Obsidian"
```

---

### Task 7: Read stores and registries page by page (Go)

**Files:**
- Create: `wordpress.go`, `firefox.go`, `openvsx.go`, `mcpregistry.go`, `huggingface.go`, `wikidata.go` in `services/harvester/internal/source/`
- Test: `*_test.go` beside them, with recorded answers in `testdata/`

**Interfaces:**
- Consumes: `Source`, `Candidate`, `Reader` from Task 5.
- Produces: `WordPressPlugins`, `FirefoxAddons`, `OpenVSX`, `MCPRegistry`, `HuggingFaceSpaces` and `Wikidata`, each a `Reader`.

| Reader | Request | Stop when | What to take |
|---|---|---|---|
| `WordPressPlugins` | `?action=query_plugins&request[browse]=popular&request[per_page]=100&request[page]=N`, without `description` and `sections` | `active_installs` is below `min_users` | `name` and `short_description`, both unescaped from HTML once. Link `https://wordpress.org/plugins/SLUG/`. `added`. Topics: `tags` |
| `FirefoxAddons` | `?type=extension&sort=users&page_size=50&page=N` | `average_daily_users` is below `min_users` | `name` and `summary` in `en-US`, else `default_locale`. Link `https://addons.mozilla.org/firefox/addon/SLUG/`. `created`. Topics: `categories` |
| `OpenVSX` | `?size=100&offset=N&sortBy=downloadCount&sortOrder=desc` | `downloadCount` is below `min_users` | `displayName`, else `name`. `description`. Link `https://open-vsx.org/extension/NAMESPACE/NAME`. No creation date: `timestamp` is only the last update |
| `MCPRegistry` | `?version=latest&limit=100&cursor=C` | There is no `metadata.nextCursor` | `server.title`, else `server.name` after the `/`. `description`. `server.repository.url` as `repo_url` when it is on github.com, else `server.websiteUrl`. `publishedAt`. Skip servers whose `status` isn't `active`. Topic: `mcp-server` |
| `HuggingFaceSpaces` | `?sort=likes&direction=-1&limit=1000&full=true`, then the address in `Link: rel="next"` | `likes` is below `min_likes` | `cardData.title`, else `id` after the `/`. `cardData.short_description`. Link `https://huggingface.co/spaces/ID`. `createdAt` |
| `Wikidata` | One SPARQL query per class with `accept: application/sparql-results+json` | After the last class | English label and description, and the official website (P856), for Q166142, Q620615, Q193424, Q1254596, Q218616 and Q341. Skip labels that are only a Q number |

**Rules:**
- One request a second. Wikidata gets one a minute: its service was asking for that on 2026-12-25 because of an outage.
- Stores that host the app themselves link to their own page, never to the address the developer typed in.
- Stop after 1,000 pages, or when a page repeats a cursor, and return an error.
- Wikidata's 35,865 video games are left out on purpose. They would drown everything else.

- [ ] **Step 1: Write the failing tests:** `TestStopsBelowTheMinimum` for the four stores that have one, `TestWordPressNamesAreUnescaped` (`Security Optimizer &#8211; The All-In-One`), `TestFirefoxFallsBackToTheDefaultLanguage`, `TestOpenVSXHasNoDate`, `TestMCPSkipsDeletedServers`, `TestHuggingFaceRefusesANextLinkOnAnotherHost`, `TestWikidataSkipsUnnamedItems`, `TestWikidataWaitsAMinute` (fake clock), `TestRepeatedCursorIsAnError`.
- [ ] **Step 2: Run** `go test ./internal/source` Expected: does not build.
- [ ] **Step 3: Implement the six files.**
- [ ] **Step 4: Run** `go test -race ./... && go vet ./...`, then each reader once against the real address. Expected: PASS, and counts near those in `docs/ARCHITECTURE.md`. Wikidata may still refuse: say so in the pull request if it does.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/harvester && git commit -m "feat(harvester): read WordPress, Firefox, Open VSX, MCP, Hugging Face and Wikidata"
```

---

### Task 8: Read launch sites (Go)

**Files:**
- Create: `pages.go`, `robots.go`, `sitemap.go`, `appdata.go` in `services/harvester/internal/source/`
- Test: `*_test.go` beside them, with each site's real robots.txt and one saved product page per site in `testdata/`

**Interfaces:**
- Consumes: `Source`, `Limits`, `Candidate` from Task 5.
- Produces, for the four sources that have a `page` pattern:

```go
type Page struct { URL string `json:"url"`; ReadAt time.Time `json:"read_at"`; Candidate *Candidate `json:"candidate"` }

// Pages reads what is due today. It returns everything known about the site, and the addresses of known pages that were
// taken down. The error says why reading stopped early, and the results are valid either way.
func Pages(ctx context.Context, c *safehttp.Client, s Source, l Limits, known []Page, now time.Time) (pages []Page, gone []string, err error)

func allowed(robots []byte, path string) bool
func appData(html []byte, pageURL string) *Candidate // nil when the page has none
```

**Rules:**
- **Permission first.** Read robots.txt on every run, by the rules of RFC 9309 for `User-agent: *`: the longest matching rule wins, `Allow` wins a tie, and `*` and `$` work. `Content-Signal` with `search=no` or `ai-input=no` counts as a no. Without permission, or when robots.txt can't be read, request no page.
- **What to read:** addresses in the sitemap, and in up to 50 child sitemaps on the same host, that match `page` and are allowed. Unread pages come first, newest `lastmod` first, then pages read more than `page_refresh_days` ago. At most `pages_per_site_per_run`, one every `page_interval_seconds`. Known pages that left the sitemap, or answer 404 or 410, go into `gone`. A sitemap without a single matching page is an error, not an empty site.
- **What to take:** the first `application/ld+json` object, also inside a list or `@graph`, whose `@type` is `SoftwareApplication`, `WebApplication` or `MobileApplication`. `name`, `description`, and as topics `keywords` (split at commas) and `applicationCategory`.
- **The app's link** is `url` if it is on another host, else the first `sameAs` on another host that isn't bsky.app, discord.com, discord.gg, facebook.com, github.com, instagram.com, linkedin.com, medium.com, producthunt.com, reddit.com, t.me, threads.net, tiktok.com, twitter.com, x.com or youtube.com. If only a github.com link is left, it is the `repo_url`.
- **Its date** is `datePublished`, else the sitemap's `lastmod`. If the app's link differs from the last reading, the date is null, so the app waits again. Otherwise an old, trusted page could be pointed at something new.
- **When it goes wrong:** 403, 429, or five failures in a row end the day for this site.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `TestRobotsRules` | With TinyLaunch's real file `/launch/1-app` is allowed and `/go/app` isn't. A longer `Allow` beats a shorter `Disallow`. `Content-Signal: ai-input=no` refuses everything |
| `TestNoPermissionReadsNothing` | A site that starts to disallow its product pages gets no page request, the known pages are returned, and the error names the site |
| `TestReadsRealPages` | The saved pages give `https://oravo.ai/` (Uneed), `https://songhug.me` (TinyLaunch), `https://modeinspect.com` (PeerPush) and `https://wufoo.com` (DevHunt), each with a name and a description |
| `TestUnreadPagesComeFirst` | One unread page is read before one last read 91 days ago. One read 89 days ago isn't read |
| `TestDailyLimitAndPace` | 3,001 unread pages give 3,000 requests, one a second on a fake clock |
| `TestChangedLinkLosesItsDate` | A page whose app link changed since the last reading gives a candidate without a date |
| `TestFiveFailuresEndTheDay` | Five errors in a row stop the site and keep the known pages |
| `TestTakenDownPagesAreReported` | A known page that answers 410, and one that left the sitemap, are in `gone`. With an empty sitemap `gone` is empty and there is an error |

- [ ] **Step 2: Run** `go test ./internal/source` Expected: does not build.
- [ ] **Step 3: Implement the four files.** Use `golang.org/x/net/html` to find the `script` elements, never a pattern.
- [ ] **Step 4: Run** `go test -race ./... && go vet ./...`, then read 20 pages from each real site. Expected: PASS, and at least 18 of 20 give a name and a link. On 2026-12-25 it was 60 of 60 on all four.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/harvester && git commit -m "feat(harvester): read launch sites that allow it"
```

---

### Task 9: Threat lists and the `collect` command (Go)

**Files:**
- Create: `services/harvester/internal/threats/lists.go`, `dns.go`, `services/harvester/cmd/similaire-harvest/collect.go`
- Modify: `cmd/similaire-harvest/main.go`
- Test: `internal/threats/lists_test.go`, `dns_test.go`, `cmd/similaire-harvest/collect_test.go`

**Interfaces:**
- Consumes: `safehttp.Client`, everything in `source`.
- Produces:

```go
type List struct { /* one item of policy/feeds.json */ }
type Status struct { Name string `json:"name"`; Entries int `json:"entries"`; FetchedAt time.Time `json:"fetched_at"` }
func Fetch(ctx context.Context, c *safehttp.Client, lists []List, getenv func(string) string) (domains, urls []string, status []Status, err error)
func Resolve(ctx context.Context, c *safehttp.Client, resolver string, hosts []string) (blocked, gone []string, err error)
```

- Command: `similaire-harvest collect -policy DIR -work DIR [-dry-run]`, using `GITHUB_TOKEN` and `URLHAUS_AUTH_KEY`. `-dry-run` is for laptops: it leaves out lists whose key isn't set and says so. The workflow never passes it.

**Order of a run:** read every source at the same time, look up repos, fetch the threat lists, resolve hosts, write the work folder.

**Rules for sources:**
- The client's allowed hosts are exactly those in `policy/sources.json` and `policy/feeds.json`.
- A source read without an error goes into `answered.json`. One that returns an error goes into `skipped.json` with the reason, and the run goes on. `every_days` means: only on days whose day of the year divides by it.
- Look up every `github.com/` key that any source or the last catalog names and the GitHub search didn't return. If that fails, the run stops.

**Rules for threat lists:** the item with `kind` `dns` in `policy/feeds.json` is the `resolver`. `Fetch` ignores it.
- Count only lines that are valid host names (or `https?://` addresses for `urls`). Fewer than `min_entries` is an error naming the list and both numbers. A required list that fails stops the run.
- `manifest_url` names the parts of a split list, in the same folder. It repeats its first line, so fetch each name once.
- A required list whose `key_env` is empty is an error: `URLHAUS_AUTH_KEY is not set`. Put the key into the address and nowhere else.
- URLhaus is CSV with `#` comment lines. Find the `url` column by its header name.
- DNS: `?name=HOST&type=A` with `accept: application/dns-json`, 6 at a time. An `A` answer of `0.0.0.0` means blocked. `Status` 3 means gone. Anything else is neither.
- Resolve hosts that aren't in the last catalog every day, and the others once a week: when the FNV-1a hash of the host and the day number leave the same remainder divided by 7.
- Before using DNS answers, `malware.testcategory.com` must be blocked and `example.com` must not be. Otherwise stop: the filter isn't filtering.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `TestFailedSourceIsSkipped` | One source answering 500 lands in `skipped.json` and not in `answered.json`. The candidates of the others are written |
| `TestFailedLookupStopsTheRun` | An error from `GitHubLookup` ends `collect` with an error and no work folder |
| `TestEveryRepoIsLookedUp` | Repos named by Flathub, Hacker News and the last catalog are all in the lookup |
| `TestHostsComeFromThePolicy` | A policy without Homebrew can't reach `formulae.brew.sh` |
| `TestEmptyListStopsTheRun`, `TestErrorPageStopsTheRun` | An empty body and an HTML page, both served as 200, are errors |
| `TestSplitListFetchesEachPartOnce`, `TestURLhausColumnByName` | The parts and the column are found as described |
| `TestMissingKeyIsNamed`, `TestDryRunSkipsKeyedLists` | The error names the variable. With `-dry-run` the run goes on and prints the list it left out |
| `TestPolicyRequiresURLhaus` | `policy/feeds.json` marks `urlhaus` as `required` |
| `TestResolveBlockedGoneAndBroken` | `0.0.0.0`, `Status` 3 and `Status` 2 are blocked, gone and neither |
| `TestResolveNeedsAWorkingFilter` | A filter that lets the test domain through is an error |
| `TestKnownHostsOnceAWeek` | Over 7 days every known host is resolved exactly once |

- [ ] **Step 2: Run** `go test ./internal/threats ./cmd/...` Expected: does not build.
- [ ] **Step 3: Implement the lists, the DNS check and the command.**
- [ ] **Step 4: Run** `go test -race ./... && go vet ./...`, then `GITHUB_TOKEN=$(gh auth token) go run ./cmd/similaire-harvest collect -policy ../../policy -work ../../work -dry-run`. Expected: PASS, and a full work folder without URLhaus. The URLhaus format is checked in Task 11, on GitHub, where the key is.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/harvester && git commit -m "feat(harvester): threat lists, DNS filter and collect command"
```

---

### Task 10: Build and verify the snapshot (Go)

**Files:**
- Create: `services/harvester/internal/snapshot/build.go`, `verify.go`, `cmd/similaire-harvest/snapshot.go`
- Modify: `cmd/similaire-harvest/main.go`, `go.mod`
- Test: `internal/snapshot/snapshot_test.go`

**Interfaces:**
- Consumes: `contract.New` and `Catalog`, `threats.Status`.
- Produces:

```go
type Meta struct { Commit string; GeneratedAt time.Time; Feeds []threats.Status }
func Build(dir string, m Meta) error             // reads catalog.ndjson, writes catalog.sqlite and manifest.json
func Verify(dir, schemaDir string) (int, error)  // schema, ids, checksums, SQLite row count; returns the entry count
```

- Commands: `similaire-harvest snapshot -work DIR -dir DIR -commit SHA` and `similaire-harvest verify -schemas DIR DIR`.

**Tables**, which `docs/CONTRACT.md` promises to the MCP server:

```sql
CREATE TABLE apps (
  id TEXT PRIMARY KEY, key TEXT NOT NULL UNIQUE, name TEXT NOT NULL, tagline TEXT, url TEXT NOT NULL, repo_url TEXT,
  open_source INTEGER, license TEXT, pricing TEXT NOT NULL, stars INTEGER, hn_points INTEGER, users INTEGER,
  last_activity_at TEXT, archived INTEGER NOT NULL, first_seen_at TEXT NOT NULL, checked_at TEXT NOT NULL, entry TEXT NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE app_categories (category TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (category, id)) STRICT, WITHOUT ROWID;
CREATE VIRTUAL TABLE apps_fts USING fts5(id UNINDEXED, name, tagline, tags, categories, tokenize = 'porter unicode61');
```

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `TestSampleBuildsAndVerifies` | `fixtures/catalog.sample.ndjson` builds, and `Verify` returns 38 |
| `TestSearchFindsWordForms` | FTS query `"habits"` finds the entry with key `github.com/habitrpg/habitica` |
| `TestVerifyCatchesOneChangedByte` | One changed byte in `catalog.sqlite` or `catalog.ndjson` is an error naming the file |
| `TestVerifyCatchesMissingRows` | A SQLite file with one row fewer and a matching checksum is an error |
| `TestManifestMatchesItsSchema` | `manifest.json` passes `schema/manifest.schema.json` and doesn't list `report.json` |
| `TestLargeCatalog` | 200,000 made-up entries build in under 2 minutes and under 1 GB of memory. Skipped with `-short` |

- [ ] **Step 2: Run** `go test ./internal/snapshot` Expected: does not build.
- [ ] **Step 3: Implement both files and commands.** Insert in one transaction, read the catalog line by line, write to a temporary file in the same folder, then rename it.
- [ ] **Step 4: Run** `CGO_ENABLED=0 go build ./... && go test -race -short ./... && go test -run TestLargeCatalog ./internal/snapshot` Expected: PASS. Put the time and file size of the large catalog in the pull request, for the website developer.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/harvester && git commit -m "feat(harvester): build and verify catalog snapshots"
```

---

### Task 11: Run it every day, and practise a takedown

**Needs the architect first,** in the repo's settings:
1. Get a free key at [auth.abuse.ch](https://auth.abuse.ch/) and save it under **Settings → Secrets and variables → Actions** as `URLHAUS_AUTH_KEY`.
2. Create the environment `catalog` and limit it to the `main` branch.
3. Protect `main`: require a pull request, the three `engine` checks and a code owner's review.
4. Turn on private vulnerability reporting and immutable releases.

**Files:**
- Create: `.github/workflows/harvest.yml`, `docs/RUNBOOK.md`
- Modify: `Makefile` (target `harvest`: build, then collect with `-dry-run`, gate with `--bootstrap`, snapshot and verify into `work/` and `dist/`)

**Interfaces:**
- Consumes: the commands from Tasks 3, 9 and 10.
- Produces: a release tagged `catalog-YYYY-MM-DD-RUNNUMBER`, marked latest, with `manifest.json`, `catalog.ndjson`, `catalog.sqlite` and `delisted.ndjson`.

- [ ] **Step 1: Write the workflow** with exactly this shape:

```yaml
on:
  schedule: [{ cron: "17 3 * * *" }] # not on the hour, when Actions is busiest
  workflow_dispatch:
    inputs:
      bootstrap: { type: boolean, default: false, description: "First run only: there is no earlier catalog" }
      big_change: { type: boolean, default: false, description: "A source was added or removed: skip the size limits once" }
      publish: { type: boolean, default: false, description: "Publish the result as a release" }
permissions: {}
concurrency: { group: catalog, cancel-in-progress: false }
jobs:
  harvest: # reads text from strangers, can't change anything
    permissions: { contents: read }
    timeout-minutes: 180
  publish: # can publish, only handles files that passed verify
    needs: harvest
    if: github.ref == 'refs/heads/main' && (github.event_name == 'schedule' || inputs.publish)
    environment: catalog
    permissions: { contents: write, id-token: write, attestations: write }
```

`harvest`: build; restore `work/state` with `actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0`, on `main` only, and save it again after a successful gate; unless `bootstrap`, `gh release download` the last catalog into `work/previous`, then check it with `gh attestation verify --repo "$GITHUB_REPOSITORY"` and `similaire-harvest verify`; collect, gate, snapshot, verify; upload `dist/` with `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2`. The job summary shows counts, reason names, and skipped and doubted sources only, because names and links from strangers would render as Markdown there.

`publish`: download with `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2`; run `verify` again; sign with `actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2`; then `gh release create --latest` without `report.json`. Pass inputs and file values through `env:`, never inside a `run:` script. Only the `collect` step gets `URLHAUS_AUTH_KEY`.

- [ ] **Step 2: Run the whole thing on your machine.** `GITHUB_TOKEN=$(gh auth token) make harvest`. Expected: `verify` passes, more than 40,000 entries, and `report.json` lists every held app with its reasons. Read 50 held and 50 published apps by hand. Put the counts per source and any wrong decision in the pull request.
- [ ] **Step 3: Write `docs/RUNBOOK.md`** with the exact commands for five jobs: take one app down (a line in `policy/deny.txt`, merge, run `harvest` with `publish`); drop a source whose owner objects (delete it from `policy/sources.json`, merge, run with `big_change` and `publish`); let a doubted source through (read the report, then run with `big_change`); go back to an older catalog (`gh release edit OLD_TAG --latest`); and stop everything (`gh workflow disable harvest.yml`).
- [ ] **Step 4: Commit and open the pull request.** `make check` must pass, which also checks the action pins.

```bash
git add .github/workflows/harvest.yml docs/RUNBOOK.md Makefile && git commit -m "feat: daily catalog run"
```

- [ ] **Step 5: After the architect merges, test on GitHub without publishing.** Run the workflow with `bootstrap`. This is the first run with the URLhaus key, and its column name is the one thing nobody has tested. Expected: the manifest lists `urlhaus` with more than 1,000 entries. If it fails on the header, fix `testdata/urlhaus.csv` and the code first.
- [ ] **Step 6: Publish the first catalog.** Run it again with `bootstrap` and `publish`. Expected: `gh attestation verify manifest.json --repo Rellebruhh/Similaire` passes on a fresh download from `releases/latest/download/manifest.json`.
- [ ] **Step 7: Practise.** With the architect, take one harmless app down and time it. Expected: it is gone from the new catalog and listed in `delisted.ndjson`. Then point "latest" at the older release and back. If GitHub refuses that on an immutable release, write down what works instead.

The launch sites fill up over the first days: 3,000 pages a day each means about 11 days for the largest. Apps without a date, from Wikidata and Open VSX, appear 30 days after the first run. If Wikidata is still down on that run, it shows up in `doubted` when it returns with 14,000 new apps, and needs one run with `big_change`.

---

## What changed while building

- **Who speaks for an app** (Tasks 2 and 3): only reviewed stores and a platform for its own pages. For every other app the page that named it first keeps naming it, so a stranger's page can't rename or redirect it.
- **What stays down** (Task 3): threats, denied apps, deleted repos and dead websites are remembered, also for apps that were never published. A line in `policy/allow.txt` clears a takedown only with a date.
- **New policy files:** `open_licenses.txt` says which licences make an app open source, `ignored_pages.txt` which pages count for nothing.
- **Links** (Task 9): `collect` writes only links that both programs read the same way, and `fixtures/links.json` holds examples that both are tested with.
- **Hosts** (Task 9): the DNS filter is tested before and during a run, and a website is only gone when a second question says so too.
- **Renamed repos** (Tasks 5 and 9): listings that name the old address get the new one.
- **Repos that GitHub hides** (Task 9): their apps are left out for the day, and the run goes on.
- **GitHub search** (Task 5): it asks for names first and for the details afterwards, 50 repos at a time.
- **MCP registry** (Task 7): paused. Popular MCP servers come through three GitHub topics instead.
- **Launch sites** (Task 8): no page counts as older than the day we first saw it, whatever date it shows.
- **Bought stars** (after the first full run): groups of repos with almost the same stars, created within hours of each other by different owners, count for nothing.
- **Order of a run** (Task 9): the threat lists come first, so a missing key stops it before anybody's site is read.

## Not in this plan

- **Website launch and hardening:** its own plan once the website code is in the repo. Until then `docs/CONTRACT.md` has the rules and security headers.
- **The MCP server:** built by its developer against `docs/CONTRACT.md`.
- **Later sources:** Product Hunt, winget, curated GitHub lists and SaaSHub. `docs/ARCHITECTURE.md` says what each one still needs.
- **Search by meaning:** after the first month of daily runs.
