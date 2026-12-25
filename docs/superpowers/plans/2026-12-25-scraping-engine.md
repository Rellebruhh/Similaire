# Scraping Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A free daily job that collects apps from three public APIs, holds back anything risky, and publishes a signed catalog for the website and the MCP server.

**Architecture:** Go (`services/harvester`) does everything that touches the network and writes plain files to a work folder. Rust (`services/engine`) reads that folder, cleans the text, judges every app, merges duplicates and writes the catalog. GitHub Actions runs both daily and attaches the result to a GitHub Release.

**Tech Stack:** Go 1.26.12, Rust 1.100.1 (edition 2024), SQLite with FTS5 through `modernc.org/sqlite` v1.64.0, GitHub Actions and Releases.

**Spec:** [docs/ARCHITECTURE.md](../../ARCHITECTURE.md) for sources, threats and decisions, `schema/*.json` for the output, `fixtures/gate-cases.json` for what the gate must decide.

## Global Constraints

- Everything is free and needs no payment card. In Actions use `ubuntu-latest` only, because larger runners are billed even on public repos.
- The engine never opens, downloads, clones or runs a listed app or its website. It only calls the seven hosts in Task 4, over HTTPS.
- Rust makes every trust decision and has no network code or clock (`clippy.toml` and `deny.toml` enforce this). Go never drops an app for safety reasons.
- Thresholds, phrases and lists come from `policy/`, never from constants in code. Published files must match `schema/`.
- If any check can't finish, the run stops and the last catalog stays up. Never publish a partial result.
- Nothing calls an app "safe" or "verified". Say "no known threats on" and the date.
- No secret in a log, error or printed URL. Actions logs on a public repo are public.
- Allowed new packages. Rust: `jiff` 1.1, `serde`, `serde_json`, `sha2` 0.11, `thiserror` 2, `unicode-normalization`, `unicode-properties`, `url` 2.5, and for tests `proptest` 1.12 and `regex` 1. Go: `modernc.org/sqlite`. Not `chrono`: RUSTSEC-2026-0543 marks it unmaintained and CI rejects it.
- Don't touch `services/mcp/` or `apps/web/`. Before every push run `git fetch origin`, rebase on `origin/main`, and look through `gh pr list` for files you also changed.
- One branch and one pull request per task. Open it and stop: the architect merges.

## Review Focus

1. A threat list answers "200 OK" with an empty or broken body. The run must stop, not treat every app as clean. (Task 6)
2. GitHub fails halfway through a lookup. Missing answers must not be read as deleted apps. (Task 5)
3. A repo is renamed and a stranger registers the old name. The old listing must not lead people to the stranger. (Task 5)
4. Yesterday's catalog can't be downloaded. Starting from nothing would forget every takedown, so the run must stop. (Task 3)
5. An app's name is in Chinese or Arabic, or has emoji. It must come through readable. (Task 1)

## Files that connect Go and Rust

| File | Written by | Content |
|---|---|---|
| `work/candidates.ndjson` | `collect` | One `Candidate` per line |
| `work/threats/domains.txt` | `collect` | Hosts from the domain lists, plus hosts the DNS filter blocks |
| `work/threats/urls.txt` | `collect` | Full addresses from URLhaus |
| `work/gone_keys.txt`, `work/gone_hosts.txt` | `collect` | Repos that no longer exist under that name, hosts that no longer resolve |
| `work/feeds.json` | `collect` | `[{"name","entries","fetched_at"}]` for the manifest |
| `work/previous/` | workflow | `catalog.ndjson` and `delisted.ndjson` from the last release |
| `dist/` | gate, then `snapshot` | The files to publish, plus `report.json`, which stays private to maintainers |

**`Candidate`** has the same JSON names in both languages. Text is raw and untrusted. Dates are RFC 3339.

| Field | Type |
|---|---|
| `source` | `"homebrew"`, `"github"` or `"hackernews"`, in order of trust |
| `source_url`, `name` | string |
| `tagline`, `url`, `repo_url`, `license` | string or null. `license` is null for GitHub's `NOASSERTION` |
| `part` | string, optional. Set when several products share one homepage, and added to the key as `#part` |
| `topics` | list of strings |
| `created_at`, `owner_created_at`, `last_activity_at` | date or null |
| `stars`, `hn_points` | whole number or null |
| `archived` | true or false |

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

`tests/properties.rs`, for any string. `contract()` is the `$defs.line.pattern` from `schema/app.schema.json` as a `Regex`, so the cleaner and the contract can't drift apart:

```rust
proptest! {
    #[test]
    fn cleaned_text_always_fits_the_contract(raw in any::<String>(), max in 1usize..200) {
        let out = clean_line(&raw, max);
        prop_assert!(out.chars().count() <= max);
        prop_assert!(contract().is_match(&out));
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
pub enum SourceKind { Homebrew, Github, Hackernews }
pub struct Candidate { /* the table above, #[serde(deny_unknown_fields)] */ }
pub struct Entry { /* exactly schema/app.schema.json */ }

pub struct PolicyFiles<'a> { pub limits: &'a str, pub categories: &'a str, pub lures: &'a str,
    pub blocked_links: &'a str, pub shared_hosts: &'a str, pub allow: &'a str, pub deny: &'a str }
impl Policy { pub fn parse(files: &PolicyFiles) -> Result<Policy, PolicyError>; }

pub struct Threats { /* private */ }
impl Threats {
    pub fn new(domains: &str, urls: &str, gone_keys: &str, gone_hosts: &str, policy: &Policy) -> Threats;
    pub fn lists(&self, link: &Link) -> bool;
}

pub enum Reason { BadUrl, Delisted, Denied, EmptyName, Gone, HiddenText, LookalikeHost, LureText,
    OwnerTooNew, ThreatListed, TooNew, UnverifiedRepo } // snake_case in JSON
pub struct Judged { pub key: Option<String>, pub entry: Option<Entry>, pub reasons: BTreeSet<Reason> }
pub fn entry_id(key: &str) -> String; // first 16 hex characters of SHA-256(key)
pub fn judge(same_app: &[Candidate], policy: &Policy, threats: &Threats, now: jiff::Timestamp) -> Judged;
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
| `unverified_repo` | A `github.com/` key without a candidate from GitHub itself |
| `too_new` | Younger than `cooling_off_days`, or no date. For `github.com/` keys only the repo's own date counts. Otherwise the oldest date counts, and Homebrew is exempt |
| `owner_too_new` | The GitHub account is younger than `min_owner_age_days` |
| `denied` | The key is in `deny.txt` |

A key in `allow.txt` clears `too_new`, `owner_too_new`, `lure_text`, `hidden_text`, `lookalike_host` and `delisted`, and nothing else.

**When a link is listed:**
- Its host or any parent domain is in `domains`, unless that listed name is in `shared_hosts.txt`.
- An address in `urls` has the same host and sits at or below the link's own path. A link without a path never matches this way.
- An address in `urls` also lists its whole host, unless the host is in `shared_hosts.txt`.
- `raw.githubusercontent.com/o/r/…` counts as `github.com/o/r/…`. Ignore `github.com/o/r/files/`, `/assets/` and `github.com/user-attachments/`: anyone can upload those to someone else's repo.

**How an entry is filled:** name and tagline come from the most trusted source. `id` is `entry_id(key)`. `url` is the homepage if it passes, else the repo. `open_source` is true with a licence, else null. `categories` are those with a matching topic, or if none, a matching keyword in the name and tagline, or `uncategorized`; at most 3, in file order. `tags` are topics that fit the schema, sorted, without repeats. `sources` are in order of trust, newest first, at most 20. Dates are written in whole seconds. `problem` is null and `pricing` is `unknown`: the contract allows more, but only a later plan fills them in.

- [ ] **Step 1: Write the failing tests** in `tests/gate_cases.rs`

```rust
#[test]
fn every_gate_case_is_decided_as_written() {
    let f = fixture(); // fixtures/gate-cases.json with the real files from policy/, its own allow and deny lists
    for case in &f.cases {
        let got = judge(&case.candidates, &f.policy, &f.threats, f.now);
        assert_eq!(got.reasons, case.expect, "{}", case.name);
        for (field, want) in &case.entry {
            assert_eq!(&serde_json::to_value(&got.entry).unwrap()[field], want, "{}: {field}", case.name);
        }
    }
}

#[test]
fn ids_match_the_sample_catalog() {
    assert_eq!(entry_id("github.com/n8n-io/n8n"), "29e936f82dfe3684");
}
```

`fields_without_data_stay_empty`: every published entry in the fixture has `problem` null and `pricing` `unknown`.

`misspelled_policy_fields_are_errors`: `Policy::parse` fails when `limits.json` has an unknown field or lacks `cooling_off_days`.

- [ ] **Step 2: Run** `cargo test --test gate_cases` Expected: does not compile, `judge` not found.
- [ ] **Step 3: Implement the four files.** If a case fails, fix the code, not the fixture. All 61 cases were checked against these rules on 2026-12-25.
- [ ] **Step 4: Run** `cargo test && cargo clippy --all-targets -- -D warnings && cargo deny check` Expected: all pass, 61 cases covered.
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
pub struct Run { pub candidates: Vec<Candidate>, pub previous: Vec<Entry>, pub delisted: Vec<Delisted>, pub bootstrap: bool }
pub struct Outcome { pub entries: Vec<Entry>, pub held: Vec<Held>, pub delisted: Vec<Delisted> }
pub enum Stop { TooManyNew { new: usize, limit: usize }, TooManyRemoved { removed: usize, previous: usize },
    NotRefreshed { key: String } }
pub fn build(run: Run, policy: &Policy, threats: &Threats, now: jiff::Timestamp) -> Result<Outcome, Stop>;
```

- Command: `similaire-gate --policy DIR --work DIR --out DIR --now RFC3339 [--bootstrap]`. It writes `catalog.ndjson` (sorted by id), `delisted.ndjson` (sorted by key) and `report.json` (counts per reason, and every `Held`) to `--out`. Exit code 0 is success, 2 is bad input, 3 is a `Stop`. On 2 and 3 it writes no catalog.

**Rules:** Group candidates by key, then `judge` each group. An app in the last catalog that nobody returned today is judged again from its stored entry, keeping only the link, list and `denied` checks. An app that leaves the catalog for `threat_listed`, `gone` or `denied` goes into `delisted` and is held as `delisted` from then on, until `allow.txt` clears it.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `two_sources_become_one_entry` | GitHub and Hacker News candidates for one repo give 1 entry with 2 `sources` |
| `a_claimed_homepage_never_merges` | A repo with homepage `https://notion.com` and the Notion cask give 2 entries, and Notion's `repo_url` is `None` |
| `first_seen_survives_an_update` | `first_seen_at` keeps the stored date and `checked_at` becomes `now` |
| `an_old_entry_is_checked_again` | A stored entry whose domain is now listed is gone from `entries` and in `delisted` as `threat_listed` |
| `a_takedown_sticks` | A clean candidate with a `delisted` key is held as `delisted`, and published once `allow.txt` has the key |
| `an_unchecked_repo_stops_the_run` | A stored `github.com/` key that is neither a candidate nor in `gone_keys` gives `Stop::NotRefreshed` |
| `too_many_new_apps_stop_the_run` | 501 new apps give `TooManyNew { new: 501, limit: 500 }`, and pass with `bootstrap` |
| `too_many_removed_apps_stop_the_run` | 21 of 100 removed gives `TooManyRemoved`, and 20 of 100 passes |

In `tests/cli.rs`: `no_previous_catalog_is_an_error` (exit 2 without `--bootstrap`), `an_empty_threat_list_is_an_error` (exit 2), `a_stop_writes_no_catalog` (exit 3, no `catalog.ndjson`), `the_same_input_gives_the_same_bytes`.

- [ ] **Step 2: Run** `cargo test` Expected: does not compile, `build` not found.
- [ ] **Step 3: Implement `merge.rs`, then the command.** Only `main.rs` touches files. Read arguments with `std::env::args`.
- [ ] **Step 4: Run** `cargo test && cargo clippy --all-targets -- -D warnings`, then check the output against the contract from `services/harvester`: `go run ./cmd/similaire-harvest check -schema ../../schema/app.schema.json CATALOG` on the file a CLI test wrote. Expected: all pass.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/engine && git commit -m "feat(engine): merge listings and stop on unusual changes"
```

---

### Task 4: A web client that can only reach seven hosts (Go)

**Files:**
- Create: `services/harvester/internal/safehttp/safehttp.go`
- Test: `services/harvester/internal/safehttp/safehttp_test.go`

**Interfaces:**
- Produces:

```go
var Hosts = []string{"api.github.com", "formulae.brew.sh", "hn.algolia.com", "hole.cert.pl",
	"raw.githubusercontent.com", "security.cloudflare-dns.com", "urlhaus-api.abuse.ch"}

func New(hosts []string) *Client
func (c *Client) Get(ctx context.Context, url string, header map[string]string, maxBytes int64) ([]byte, error)
func (c *Client) Post(ctx context.Context, url string, header map[string]string, body []byte, maxBytes int64) ([]byte, error)

var ErrHost = errors.New("host is not on the allowed list")
var ErrTooLarge = errors.New("response is larger than allowed")
type StatusError struct{ Host string; Code int }
```

**Rules:** HTTPS only, and the same host check on every redirect. Refuse private, loopback and link-local addresses when connecting. 60-second timeout. Three tries for 429, 5xx and network errors, waiting for `Retry-After` when it is given, at most 60 seconds. Sends `User-Agent: similaire-harvester`. **Errors name the host only.** URLhaus puts its key in the path, and Go's own `url.Error` prints the full address.

- [ ] **Step 1: Write the failing tests** with `httptest.NewTLSServer`: `TestRefusesUnlistedHost`, `TestRefusesRedirectToUnlistedHost`, `TestRefusesPlainHTTP`, `TestRefusesPrivateAddress`, `TestStopsAtTheSizeLimit` (`ErrTooLarge`, not a cut-off body), `TestRetriesThreeTimesThenFails`, `TestDoesNotRetryNotFound`, and:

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
- Create: `candidate.go`, `github.go`, `hackernews.go`, `homebrew.go` in `services/harvester/internal/source/`
- Test: `*_test.go` beside them, with short recorded answers in `testdata/`

**Interfaces:**
- Consumes: `safehttp.Client` from Task 4.
- Produces:

```go
type Candidate struct { /* the table above; pointers for "or null" */ }
type Limits struct { /* the fields of policy/limits.json that Go needs */ }

func HackerNews(ctx context.Context, c *safehttp.Client, l Limits, now time.Time) ([]Candidate, error)
func Homebrew(ctx context.Context, c *safehttp.Client) ([]Candidate, error)

type GitHub struct { /* private */ }
func NewGitHub(c *safehttp.Client, token string, l Limits) *GitHub
func (g *GitHub) Search(ctx context.Context, topics []string, now time.Time) ([]Candidate, error)
func (g *GitHub) Lookup(ctx context.Context, keys []string) (found []Candidate, gone []string, err error)
```

**Rules:**
- **Hacker News:** `GET https://hn.algolia.com/api/v1/search_by_date?tags=show_hn&hitsPerPage=1000&numericFilters=points>=10,created_at_i>START,created_at_i<=END`. Move `END` back to the oldest hit until a page has fewer than 1,000, and drop repeated `objectID`s. Never use `nbHits`: it is an estimate. One request a second. A year is about 3,900 posts. Skip posts without a `url`.
- **Titles:** remove `Show HN: `. Split at the first ` – `, ` — `, ` - ` or `: ` if the left part has at most 40 characters and 5 words. Otherwise the whole title is the name and the tagline is null.
- **Homebrew:** `GET https://formulae.brew.sh/api/cask.json`, about 20 MB, limit 64 MB. Skip tokens starting with `font-` and casks with `disabled`. `deprecated` becomes `archived`. Tokens that differ only after `@` are one product: keep the one without `@`, or the first by name if there is none. When different products share a homepage, the shortest token gets no `part` and the others get `part` set to their token.
- **GitHub search:** one GraphQL query per topic: `topic:T stars:>=50 fork:false archived:false pushed:>=DATE sort:stars`, 100 per page, at most `github_max_pages_per_topic` pages. Skip repos with a topic in `skip_topics`. Stop with an error if `rateLimit.remaining` drops below 100.
- **GitHub lookup:** 100 `repository(owner:, name:)` aliases per query. A key is `gone` only if its alias has an error of type `NOT_FOUND`, if `isDisabled` is true, or if `nameWithOwner` differs from the key. In that last case the new name is also returned in `found`. Any other error, or a missing alias, fails the whole call.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `TestShowHNTitles` | `Show HN: Wikimile: Pokémon Go for Wikipedia` → `Wikimile` and `Pokémon Go for Wikipedia`. `Show HN: I rebuilt 5.3 km of the Berlin Wall in 3D, with its 1984 graffiti` → the whole title and nil |
| `TestHackerNewsPagesUntilShort` | Pages of 1,000 and 3 with one shared `objectID` give 1,002 candidates and 2 requests |
| `TestHomebrewSharedHomepage` | `easyfind` and `wordservice` on one homepage stay 2 candidates, one with `part`. `firefox` and `firefox@beta` become 1 |
| `TestLookupDeleted` | A `NOT_FOUND` alias is in `gone` |
| `TestLookupRenamed` | Asking for `github.com/facebook/jest` and getting `jestjs/jest` puts the old key in `gone` and the new repo in `found` |
| `TestLookupPartialAnswerIsAnError` | One alias with a `SERVICE_UNAVAILABLE` error returns an error and nil `gone` |
| `TestCandidateMatchesRust` | The JSON of one candidate per source has exactly the field names used in `fixtures/gate-cases.json` |

- [ ] **Step 2: Run** `go test ./internal/source` Expected: does not build.
- [ ] **Step 3: Implement the four files.** Send GraphQL searches as variables, never by joining strings.
- [ ] **Step 4: Run** `go test -race ./... && go vet ./...` Expected: PASS.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/harvester && git commit -m "feat(harvester): collect from GitHub, Hacker News and Homebrew"
```

---

### Task 6: Threat lists and the `collect` command (Go)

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
func Resolve(ctx context.Context, c *safehttp.Client, hosts []string) (blocked, gone []string, err error)
```

- Command: `similaire-harvest collect -policy DIR -work DIR`, using `GITHUB_TOKEN` and `URLHAUS_AUTH_KEY`. It searches all sources, looks up every GitHub key that came from Hacker News or the last catalog and wasn't found by search, fetches the lists, resolves every host, and writes the work folder.

**Rules:**
- Count only lines that are valid host names (or `https?://` addresses for `urls`). Fewer than `min_entries` is an error naming the list and both numbers.
- `manifest_url` names the parts of a split list, in the same folder. It repeats its first line, so fetch each name once.
- A required list whose `key_env` is empty is an error: `URLHAUS_AUTH_KEY is not set`. Put the key into the address and nowhere else.
- URLhaus is CSV with `#` comment lines. Find the `url` column by its header name.
- DNS: `GET https://security.cloudflare-dns.com/dns-query?name=HOST&type=A` with `accept: application/dns-json`, 6 at a time. An `A` answer of `0.0.0.0` means blocked. `Status` 3 means gone. Anything else is neither.
- Before using DNS answers, `malware.testcategory.com` must be blocked and `example.com` must not be. Otherwise stop: the filter isn't filtering.

- [ ] **Step 1: Write the failing tests:** `TestEmptyListStopsTheRun`, `TestErrorPageStopsTheRun` (an HTML page served as 200), `TestSplitListFetchesEachPartOnce`, `TestMissingKeyIsNamed`, `TestURLhausColumnByName`, `TestResolveBlockedGoneAndBroken` (`0.0.0.0`, `Status` 3 and `Status` 2), `TestResolveNeedsAWorkingFilter`, `TestPolicyRequiresURLhaus` (`policy/feeds.json` marks it `required`), and `TestCollectWritesTheWorkFolder` against a fake server for all seven hosts.
- [ ] **Step 2: Run** `go test ./internal/threats ./cmd/...` Expected: does not build.
- [ ] **Step 3: Implement the lists, the DNS check and the command.**
- [ ] **Step 4: Run** `go test -race ./... && go vet ./...` Expected: PASS.
- [ ] **Step 5: Check URLhaus with the architect's key.** Its export needs a key, so the column name is the one thing here nobody has tested. Run `collect` with the key set. Expected: `work/feeds.json` shows `urlhaus` with more than 1,000 entries. If the header differs, update `testdata/urlhaus.csv` and the code.
- [ ] **Step 6: Commit and open the pull request**

```bash
git add services/harvester && git commit -m "feat(harvester): threat lists, DNS filter and collect command"
```

---

### Task 7: Build and verify the snapshot (Go)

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
  open_source INTEGER, license TEXT, pricing TEXT NOT NULL, stars INTEGER, hn_points INTEGER, last_activity_at TEXT,
  archived INTEGER NOT NULL, first_seen_at TEXT NOT NULL, checked_at TEXT NOT NULL, entry TEXT NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE app_categories (category TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (category, id)) STRICT, WITHOUT ROWID;
CREATE VIRTUAL TABLE apps_fts USING fts5(id UNINDEXED, name, tagline, tags, categories, tokenize = 'porter unicode61');
```

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `TestSampleBuildsAndVerifies` | `fixtures/catalog.sample.ndjson` builds, and `Verify` returns 26 |
| `TestSearchFindsWordForms` | FTS query `"habits"` finds the entry with key `github.com/habitrpg/habitica` |
| `TestVerifyCatchesOneChangedByte` | One changed byte in `catalog.sqlite` or `catalog.ndjson` is an error naming the file |
| `TestVerifyCatchesMissingRows` | A SQLite file with one row fewer and a matching checksum is an error |
| `TestManifestMatchesItsSchema` | `manifest.json` passes `schema/manifest.schema.json` and doesn't list `report.json` |

- [ ] **Step 2: Run** `go test ./internal/snapshot` Expected: does not build.
- [ ] **Step 3: Implement both files and commands.** Write to a temporary file in the same folder, then rename it.
- [ ] **Step 4: Run** `CGO_ENABLED=0 go build ./... && go test -race ./...` Expected: PASS.
- [ ] **Step 5: Commit and open the pull request**

```bash
git add services/harvester && git commit -m "feat(harvester): build and verify catalog snapshots"
```

---

### Task 8: Run it every day, and practise a takedown

**Needs the architect first,** in the repo's settings:
1. Get a free key at [auth.abuse.ch](https://auth.abuse.ch/) and save it as the repository secret `URLHAUS_AUTH_KEY`.
2. Create the environment `catalog` and limit it to the `main` branch.
3. Protect `main`: require a pull request, the three `engine` checks and a code owner's review.
4. Turn on private vulnerability reporting and immutable releases.

**Files:**
- Create: `.github/workflows/harvest.yml`, `docs/RUNBOOK.md`
- Modify: `Makefile` (target `harvest`: build, then collect, gate, snapshot and verify into `work/` and `dist/`)

**Interfaces:**
- Consumes: the commands from Tasks 3, 6 and 7.
- Produces: a release tagged `catalog-YYYY-MM-DD-RUNNUMBER`, marked latest, with `manifest.json`, `catalog.ndjson`, `catalog.sqlite` and `delisted.ndjson`.

- [ ] **Step 1: Write the workflow** with exactly this shape:

```yaml
on:
  schedule: [{ cron: "17 3 * * *" }] # not on the hour, when Actions is busiest
  workflow_dispatch:
    inputs:
      bootstrap: { type: boolean, default: false, description: "First run only: there is no earlier catalog" }
      publish: { type: boolean, default: false, description: "Publish the result as a release" }
permissions: {}
concurrency: { group: catalog, cancel-in-progress: false }
jobs:
  harvest: # reads text from strangers, can't change anything
    permissions: { contents: read }
    timeout-minutes: 45
  publish: # can publish, only handles files that passed verify
    needs: harvest
    if: github.ref == 'refs/heads/main' && (github.event_name == 'schedule' || inputs.publish)
    environment: catalog
    permissions: { contents: write, id-token: write, attestations: write }
```

`harvest`: build; unless `bootstrap`, `gh release download` the last catalog into `work/previous`, then check it with `gh attestation verify --repo "$GITHUB_REPOSITORY"` and `similaire-harvest verify`; collect, gate, snapshot, verify; upload `dist/` with `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2`. The job summary shows counts and reason names only, because names and links from strangers would render as Markdown there.

`publish`: download with `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2`; run `verify` again; sign with `actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2`; then `gh release create --latest` without `report.json`. Pass inputs and file values through `env:`, never inside a `run:` script.

- [ ] **Step 2: Run the whole thing on your machine.** `GITHUB_TOKEN=$(gh auth token) make harvest` with `--bootstrap`. Expected: `verify` passes, more than 5,000 entries, and `report.json` lists every held app with its reasons. Read 50 held and 50 published apps by hand. Put the counts and any wrong decision in the pull request.
- [ ] **Step 3: Write `docs/RUNBOOK.md`** with the exact commands for three jobs: take one app down (a line in `policy/deny.txt`, merge, run `harvest` with `publish`), go back to an older catalog (`gh release edit OLD_TAG --latest`), and stop everything (`gh workflow disable harvest.yml`).
- [ ] **Step 4: Commit and open the pull request.** `make check` must pass, which also checks the action pins.

```bash
git add .github/workflows/harvest.yml docs/RUNBOOK.md Makefile && git commit -m "feat: daily catalog run"
```

- [ ] **Step 5: After the architect merges, publish the first catalog.** Run the workflow with `bootstrap` and `publish`. Expected: `gh attestation verify manifest.json --repo Rellebruhh/Similaire` passes on a fresh download from `releases/latest/download/manifest.json`.
- [ ] **Step 6: Practise.** With the architect, take one harmless app down and time it. Expected: it is gone from the new catalog and listed in `delisted.ndjson`. Then point "latest" at the older release and back. If GitHub refuses that on an immutable release, write down what works instead.

---

## Not in this plan

- **Website launch and hardening:** its own plan once the website code is in the repo. Until then `docs/CONTRACT.md` has the rules and security headers.
- **The MCP server:** built by its developer against `docs/CONTRACT.md`.
- **Search by meaning, more sources, community submissions:** after the first month of daily runs.
