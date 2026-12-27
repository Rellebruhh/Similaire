// Clippy's allow-*-in-tests only covers #[test] functions, not the helpers beside them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};

use jiff::{SignedDuration, Timestamp};
use similaire_core::{
    Candidate, Delisted, Entry, Outcome, Policy, PolicyFiles, Pricing, Reason, Run, Signals,
    SourceRef, Stop, Threats, Waiting, build, entry_id,
};

const LIMITS: &str = include_str!("../../../../../policy/limits.json");
const SOURCES: &str = include_str!("../../../../../policy/sources.json");
const CATEGORIES: &str = include_str!("../../../../../policy/categories.json");
const LURES: &str = include_str!("../../../../../policy/lures.txt");
const BLOCKED: &str = include_str!("../../../../../policy/blocked_links.txt");
const SHARED: &str = include_str!("../../../../../policy/shared_hosts.txt");

const DAY: i64 = 86_400;

fn now() -> Timestamp {
    "2026-12-25T10:00:00Z".parse().unwrap()
}

fn days_ago(days: i64) -> Timestamp {
    now() - SignedDuration::from_secs(days * DAY)
}

fn policy_from(sources: &str, allow: &str, deny: &str) -> Policy {
    Policy::parse(&PolicyFiles {
        limits: LIMITS,
        sources,
        categories: CATEGORIES,
        lures: LURES,
        blocked_links: BLOCKED,
        shared_hosts: SHARED,
        allow,
        deny,
        open_licenses: include_str!("../../../../../policy/open_licenses.txt"),
        ignored_pages: "",
    })
    .unwrap()
}

fn policy() -> Policy {
    policy_from(SOURCES, "", "")
}

#[derive(Default)]
struct Lists<'a> {
    domains: &'a str,
    urls: &'a str,
    gone_keys: &'a str,
    gone_hosts: &'a str,
    unread_keys: &'a str,
}

fn threats(policy: &Policy, lists: &Lists) -> Threats {
    Threats::new(
        lists.domains,
        lists.urls,
        lists.gone_keys,
        lists.gone_hosts,
        policy,
    )
    .with_unread(lists.unread_keys)
}

/// A listing from `source` of the app at `url`, old enough to publish.
fn listing(source: &str, url: &str) -> Candidate {
    Candidate {
        source: source.into(),
        source_url: format!("https://{source}.example/{}", url.replace("https://", "")),
        name: "Example".into(),
        tagline: Some("A small app".into()),
        url: Some(url.into()),
        repo_url: None,
        license: None,
        part: None,
        topics: vec![],
        created_at: Some(days_ago(400)),
        owner_created_at: None,
        last_activity_at: None,
        stars: None,
        hn_points: None,
        users: None,
        archived: false,
        lookup: false,
    }
}

fn undated(source: &str, url: &str) -> Candidate {
    Candidate {
        created_at: None,
        ..listing(source, url)
    }
}

/// The repo's own record from the `github` source.
fn record(owner_repo: &str) -> Candidate {
    Candidate {
        source: "github".into(),
        source_url: format!("https://github.com/{owner_repo}"),
        name: "repo".into(),
        url: None,
        repo_url: Some(format!("https://github.com/{owner_repo}")),
        license: Some("MIT".into()),
        owner_created_at: Some(days_ago(2000)),
        stars: Some(120),
        ..listing("github", "https://github.com/x/y")
    }
}

fn lookup(owner_repo: &str) -> Candidate {
    Candidate {
        lookup: true,
        ..record(owner_repo)
    }
}

/// An entry of the last catalog.
fn stored(key: &str, sources: &[(&str, &str)]) -> Entry {
    let url = format!("https://{key}");
    Entry {
        id: entry_id(key),
        key: key.into(),
        name: "Stored".into(),
        tagline: Some("A stored tagline".into()),
        problem: None,
        url: url.clone(),
        repo_url: key.starts_with("github.com/").then_some(url),
        categories: vec!["developer-tools".into()],
        tags: vec![],
        open_source: None,
        license: None,
        pricing: Pricing::Unknown,
        signals: Signals {
            stars: None,
            hn_points: None,
            users: None,
            last_activity_at: None,
            archived: false,
        },
        sources: sources
            .iter()
            .map(|(kind, page)| SourceRef {
                kind: (*kind).into(),
                url: (*page).into(),
            })
            .collect(),
        first_seen_at: days_ago(200),
        checked_at: days_ago(1),
    }
}

/// The page `listing` gives as the source of `url`.
fn page(source: &str, url: &str) -> String {
    format!("https://{source}.example/{}", url.replace("https://", ""))
}

fn stored_from(key: &str, source: &str) -> Entry {
    stored(key, &[(source, &page(source, &format!("https://{key}")))])
}

/// `n` stored apps of `source`, and today's listings of the first `named` of them.
fn fillers(source: &str, n: usize, named: usize) -> (Vec<Entry>, Vec<Candidate>) {
    let keys: Vec<String> = (0..n)
        .map(|i| format!("filler{i}-{source}.example"))
        .collect();
    let entries = keys.iter().map(|k| stored_from(k, source)).collect();
    let today = keys
        .iter()
        .take(named)
        .map(|k| listing(source, &format!("https://{k}")))
        .collect();
    (entries, today)
}

fn run(candidates: Vec<Candidate>, previous: Vec<Entry>) -> Run {
    Run {
        candidates,
        previous,
        ..Run::default()
    }
}

fn go(run: Run) -> Outcome {
    let p = policy();
    build(run, &p, threats(&p, &Lists::default()), now()).unwrap()
}

fn go_with(run: Run, policy: &Policy, lists: &Lists) -> Result<Outcome, Stop> {
    build(run, policy, threats(policy, lists), now())
}

fn keys(outcome: &Outcome) -> BTreeSet<&str> {
    outcome.entries.iter().map(|e| e.key.as_str()).collect()
}

fn entry<'a>(outcome: &'a Outcome, key: &str) -> &'a Entry {
    outcome
        .entries
        .iter()
        .find(|e| e.key == key)
        .unwrap_or_else(|| panic!("{key} is not published"))
}

fn names(set: &BTreeSet<Reason>) -> Vec<Reason> {
    set.iter().copied().collect()
}

fn held<'a>(outcome: &'a Outcome, key: &str) -> &'a BTreeSet<Reason> {
    &outcome
        .held
        .iter()
        .find(|h| h.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("{key} is not held"))
        .reasons
}

fn waiting_since(first: Timestamp, last: Timestamp) -> Waiting {
    Waiting {
        first_seen: first,
        last_seen: last,
    }
}

fn delisted_line(key: &str, reason: Reason, since: Timestamp) -> Delisted {
    Delisted {
        key: key.into(),
        reason,
        since,
    }
}

// --- merging --------------------------------------------------------------------------------------------------------

#[test]
fn two_sources_become_one_entry() {
    let mut hn = listing("hackernews", "https://github.com/o/r");
    hn.url = None;
    hn.repo_url = Some("https://github.com/o/r".into());
    let out = go(run(vec![record("o/r"), hn], vec![]));
    assert_eq!(out.entries.len(), 1);
    let kinds: Vec<&str> = out.entries[0]
        .sources
        .iter()
        .map(|s| s.kind.as_str())
        .collect();
    assert_eq!(kinds, ["github", "hackernews"]);
}

#[test]
fn a_claimed_homepage_never_merges() {
    let mut repo = record("clone/notion-clone");
    repo.url = Some("https://notion.com".into());
    let mut cask = listing("homebrew", "https://notion.com");
    cask.name = "Notion".into();
    let out = go(run(vec![repo, cask], vec![]));
    assert_eq!(
        keys(&out),
        BTreeSet::from(["github.com/clone/notion-clone", "notion.com"])
    );
    assert_eq!(entry(&out, "notion.com").repo_url, None);
    assert_eq!(entry(&out, "notion.com").sources.len(), 1);
}

#[test]
fn first_seen_survives_an_update() {
    let before = stored_from("good.example", "homebrew");
    let out = go(run(
        vec![listing("homebrew", "https://good.example")],
        vec![before.clone()],
    ));
    let e = entry(&out, "good.example");
    assert_eq!(e.first_seen_at, before.first_seen_at);
    assert_eq!(e.checked_at, now());
    assert_eq!(out.new, 0);
}

#[test]
fn a_new_app_is_first_seen_now() {
    let out = go(run(
        vec![listing("homebrew", "https://good.example")],
        vec![],
    ));
    assert_eq!(entry(&out, "good.example").first_seen_at, now());
    assert_eq!(out.new, 1);
}

// --- waiting --------------------------------------------------------------------------------------------------------

#[test]
fn a_waiting_app_is_remembered() {
    let p = policy();
    let candidate = || undated("hackernews", "https://good.example");
    let day0 = go(run(vec![candidate()], vec![]));
    assert!(day0.entries.is_empty());
    assert_eq!(names(held(&day0, "good.example")), [Reason::TooNew]);
    assert_eq!(
        day0.waiting.get("good.example"),
        Some(&waiting_since(now(), now()))
    );

    // Thirty days to the second is old enough, one second less is not.
    for (later, published) in [(30 * DAY, true), (30 * DAY - 1, false)] {
        let again = Run {
            candidates: vec![candidate()],
            waiting: day0.waiting.clone(),
            ..Run::default()
        };
        let at = now() + SignedDuration::from_secs(later);
        let out = build(again, &p, threats(&p, &Lists::default()), at).unwrap();
        assert_eq!(out.entries.len(), usize::from(published), "{later}");
        // It stays on the list after its wait, until a catalog that holds it is the last one.
        assert!(out.waiting.contains_key("good.example"), "{later}");
        if published {
            assert_eq!(out.entries[0].first_seen_at, now());
            assert_eq!(out.waiting["good.example"].first_seen, now());
        }
    }
}

#[test]
fn a_published_app_leaves_the_waiting_list_only_when_the_last_catalog_has_it() {
    let p = policy();
    let candidate = || undated("hackernews", "https://good.example");
    let day0 = go(run(vec![candidate()], vec![]));
    let old = Run {
        candidates: vec![candidate()],
        waiting: day0.waiting.clone(),
        ..Run::default()
    };
    let at = now() + SignedDuration::from_secs(30 * DAY);
    let d30 = build(old, &p, threats(&p, &Lists::default()), at).unwrap();
    assert_eq!(d30.entries.len(), 1);
    assert!(d30.waiting.contains_key("good.example"));
    // The release never appears: the next day reads the same last catalog and the same list, and the app still comes out
    // with its first day.
    let retry = Run {
        candidates: vec![candidate()],
        waiting: d30.waiting.clone(),
        ..Run::default()
    };
    let at = now() + SignedDuration::from_secs(31 * DAY);
    let d31 = build(retry, &p, threats(&p, &Lists::default()), at).unwrap();
    assert_eq!(d31.entries.len(), 1);
    assert_eq!(d31.entries[0].first_seen_at, now());
    // A release with it appears: the app leaves the list the day after.
    let released = Run {
        candidates: vec![candidate()],
        previous: d31.entries.clone(),
        waiting: d31.waiting.clone(),
        ..Run::default()
    };
    let at = now() + SignedDuration::from_secs(32 * DAY);
    let d32 = build(released, &p, threats(&p, &Lists::default()), at).unwrap();
    assert_eq!(d32.entries.len(), 1);
    assert!(!d32.waiting.contains_key("good.example"));
}

#[test]
fn a_waiting_app_survives_quiet_days() {
    let p = policy();
    let seen = days_ago(25);
    let waiting = BTreeMap::from([("good.example".to_owned(), waiting_since(days_ago(30), seen))]);
    // Not named for 21 days to the second it stays, a second later it is forgotten.
    for (quiet, stays) in [(21 * DAY, true), (21 * DAY + 1, false)] {
        let at = seen + SignedDuration::from_secs(quiet);
        let r = Run {
            waiting: waiting.clone(),
            ..Run::default()
        };
        let out = build(r, &p, threats(&p, &Lists::default()), at).unwrap();
        assert_eq!(
            out.waiting.get("good.example").copied(),
            stays.then(|| waiting["good.example"])
        );
    }
}

#[test]
fn a_waiting_app_that_is_seen_again_keeps_its_first_day() {
    let waiting = BTreeMap::from([(
        "good.example".to_owned(),
        waiting_since(days_ago(10), days_ago(3)),
    )]);
    let r = Run {
        candidates: vec![undated("hackernews", "https://good.example")],
        waiting,
        ..Run::default()
    };
    let out = go(r);
    assert_eq!(
        out.waiting["good.example"],
        waiting_since(days_ago(10), now())
    );
}

#[test]
fn bait_does_not_restart_the_wait() {
    let p = policy();
    let mut bait = undated("hackernews", "https://good.example");
    bait.name = "Free keygen".into();
    let mut waiting = BTreeMap::new();
    let first = now();
    for day in [0, 10, 31, 62] {
        let at = first + SignedDuration::from_secs(day * DAY);
        let r = Run {
            candidates: vec![bait.clone()],
            waiting: waiting.clone(),
            ..Run::default()
        };
        let out = build(r, &p, threats(&p, &Lists::default()), at).unwrap();
        let reasons = held(&out, "good.example");
        assert!(reasons.contains(&Reason::LureText), "{day}");
        assert_eq!(reasons.contains(&Reason::TooNew), day < 30, "{day}");
        waiting = out.waiting;
        assert_eq!(waiting["good.example"].first_seen, first, "{day}");
        assert_eq!(waiting["good.example"].last_seen, at, "{day}");
    }
}

#[test]
fn only_too_new_apps_start_waiting() {
    let mut bait = listing("hackernews", "https://good.example");
    bait.name = "Free keygen".into();
    let out = go(run(vec![bait], vec![]));
    assert!(out.waiting.is_empty());
    assert_eq!(names(held(&out, "good.example")), [Reason::LureText]);
}

#[test]
fn malware_found_while_waiting_stays_out() {
    let p = policy();
    let candidate = || undated("hackernews", "https://good.example");
    let listed = Lists {
        domains: "good.example",
        ..Lists::default()
    };
    let day10 = now() + SignedDuration::from_secs(10 * DAY);
    let out = build(
        run(vec![candidate()], vec![]),
        &p,
        threats(&p, &listed),
        day10,
    )
    .unwrap();
    assert!(out.waiting.is_empty(), "taken down, so no longer waiting");
    assert_eq!(
        out.delisted,
        vec![delisted_line("good.example", Reason::ThreatListed, day10)]
    );

    // URLhaus forgets after 30 days. The app must not come back with the wait.
    let day40 = now() + SignedDuration::from_secs(40 * DAY);
    let again = Run {
        candidates: vec![candidate()],
        delisted: out.delisted.clone(),
        waiting: BTreeMap::from([("good.example".to_owned(), waiting_since(now(), day10))]),
        ..Run::default()
    };
    let out = build(again, &p, threats(&p, &Lists::default()), day40).unwrap();
    assert!(out.entries.is_empty());
    assert!(held(&out, "good.example").contains(&Reason::Delisted));
    assert!(out.waiting.is_empty());
    assert_eq!(out.delisted.len(), 1);
    assert_eq!(out.delisted[0].since, day10, "since never changes");
}

// --- what earlier runs know -----------------------------------------------------------------------------------------

#[test]
fn an_old_entry_is_checked_again() {
    let p = policy();
    let listed = Lists {
        domains: "good.example",
        ..Lists::default()
    };
    let (mut previous, _) = fillers("homebrew", 20, 0);
    previous.push(stored_from("good.example", "homebrew"));
    let out = go_with(run(vec![], previous), &p, &listed).unwrap();
    assert!(!keys(&out).contains("good.example"));
    assert_eq!(out.entries.len(), 20);
    assert_eq!(
        out.delisted,
        vec![delisted_line("good.example", Reason::ThreatListed, now())]
    );
    assert_eq!(
        out.left,
        vec![similaire_core::Left {
            key: "good.example".into(),
            reasons: BTreeSet::from([Reason::ThreatListed])
        }]
    );
}

#[test]
fn a_silent_source_keeps_its_apps() {
    let before = stored_from("good.example", "flathub");
    let out = go(run(vec![], vec![before.clone()]));
    let e = entry(&out, "good.example");
    assert_eq!(e.checked_at, now());
    assert_eq!(e.first_seen_at, before.first_seen_at);
    assert_eq!(e.name, "Stored");
    assert_eq!(e.sources, before.sources);
}

#[test]
fn a_store_takedown_is_followed() {
    let (mut previous, today) = fillers("open-vsx", 20, 19);
    previous.push(stored_from("gone.example", "open-vsx"));
    let r = Run {
        candidates: today.clone(),
        previous: previous.clone(),
        answered: BTreeSet::from(["open-vsx".to_owned()]),
        ..Run::default()
    };
    let out = go(r);
    assert!(!keys(&out).contains("gone.example"));
    assert!(!keys(&out).contains("filler19-open-vsx.example"));
    assert_eq!(out.entries.len(), 19);
    assert!(
        out.delisted.is_empty(),
        "a takedown by the store is not ours"
    );
    assert!(out.doubted.is_empty());
    // The same without an answer: the store is only silent.
    let silent = go(run(today, previous));
    assert!(keys(&silent).contains("gone.example"));
}

#[test]
fn only_a_complete_source_can_take_an_app_down() {
    // Hacker News answered, but it never lists everything.
    let (mut previous, today) = fillers("hackernews", 20, 20);
    previous.push(stored_from("old.example", "hackernews"));
    let r = Run {
        candidates: today,
        previous,
        answered: BTreeSet::from(["hackernews".to_owned()]),
        ..Run::default()
    };
    assert_eq!(go(r).entries.len(), 21);
}

#[test]
fn a_page_taken_down_is_followed() {
    let (mut previous, today) = fillers("peerpush", 20, 20);
    let gone = stored_from("gone.example", "peerpush");
    let gone_page = gone.sources[0].url.clone();
    previous.push(gone);
    let r = Run {
        candidates: today,
        previous,
        gone_pages: BTreeSet::from([gone_page]),
        ..Run::default()
    };
    let out = go(r);
    assert!(!keys(&out).contains("gone.example"));
    assert_eq!(out.entries.len(), 20);
    assert!(out.delisted.is_empty());
}

#[test]
fn one_source_left_is_enough() {
    let (mut previous, mut today) = fillers("flathub", 20, 20);
    previous.push(stored(
        "both.example",
        &[
            ("flathub", "https://flathub.example/both"),
            ("peerpush", "https://peerpush.example/both.example"),
        ],
    ));
    today.push(listing("peerpush", "https://both.example"));
    let r = Run {
        candidates: today,
        previous,
        answered: BTreeSet::from(["flathub".to_owned()]),
        ..Run::default()
    };
    let out = go(r);
    let sources: Vec<&str> = entry(&out, "both.example")
        .sources
        .iter()
        .map(|s| s.kind.as_str())
        .collect();
    assert_eq!(sources, ["peerpush"]);
}

#[test]
fn a_half_empty_answer_removes_nothing() {
    for (named, doubted) in [(89, true), (90, false)] {
        let (previous, today) = fillers("flathub", 100, named);
        let r = Run {
            candidates: today,
            previous,
            answered: BTreeSet::from(["flathub".to_owned()]),
            ..Run::default()
        };
        let out = go(r);
        if doubted {
            assert_eq!(out.entries.len(), 100);
            assert_eq!(
                out.doubted,
                vec![similaire_core::Doubt {
                    source: "flathub".into(),
                    missing: 11,
                    new: 0
                }]
            );
        } else {
            assert_eq!(out.entries.len(), 90);
            assert!(out.doubted.is_empty());
            assert_eq!(out.left.len(), 10);
        }
    }
}

#[test]
fn pages_taken_down_count_towards_the_doubt() {
    let (previous, today) = fillers("peerpush", 100, 100);
    let gone: BTreeSet<String> = previous
        .iter()
        .take(11)
        .map(|e| e.sources[0].url.clone())
        .collect();
    let r = Run {
        candidates: today[11..].to_vec(),
        previous,
        gone_pages: gone,
        ..Run::default()
    };
    let out = go(r);
    assert_eq!(out.entries.len(), 100);
    assert_eq!(out.doubted.len(), 1);
    assert_eq!(out.doubted[0].source, "peerpush");
    assert_eq!(out.doubted[0].missing, 11);
}

#[test]
fn a_removed_source_takes_its_apps() {
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("old.example", "retired-index"));
    let out = go(run(today, previous));
    assert!(!keys(&out).contains("old.example"));
    assert!(out.delisted.is_empty());
    assert_eq!(out.left.len(), 1);
    assert!(
        out.left[0].reasons.is_empty(),
        "no source lists it any more"
    );
}

#[test]
fn an_app_dropped_from_the_policy_is_not_a_doubt() {
    // 15 of 100 stored apps come from a source that was removed: more than the 10% a source may lose.
    let (mut previous, today) = fillers("homebrew", 85, 85);
    for i in 0..15 {
        previous.push(stored_from(&format!("old{i}.example"), "retired-index"));
    }
    let out = go(run(today, previous));
    assert_eq!(out.entries.len(), 85);
    assert!(out.doubted.is_empty());
}

#[test]
fn a_big_change_believes_every_answer() {
    let (previous, today) = fillers("flathub", 100, 50);
    let r = Run {
        candidates: today,
        previous,
        answered: BTreeSet::from(["flathub".to_owned()]),
        big_change: true,
        ..Run::default()
    };
    let out = go(r);
    assert_eq!(out.entries.len(), 50);
    assert!(out.doubted.is_empty());
}

// --- silent sources -------------------------------------------------------------------------------------------------

#[test]
fn a_silent_store_still_speaks() {
    let mut before = stored_from("good.example", "flathub");
    before.categories = vec!["games".into()];
    before.tags = vec!["rust".into()];
    let mut stranger = undated("peerpush", "https://good.example");
    stranger.name = "Free keygen tool".into();
    stranger.tagline = Some("Download the crack".into());
    let out = go(run(vec![stranger], vec![before]));
    let e = entry(&out, "good.example");
    assert_eq!(e.name, "Stored");
    assert_eq!(e.tagline.as_deref(), Some("A stored tagline"));
    assert_eq!(e.url, "https://good.example/");
    assert_eq!(e.categories, ["games"]);
    assert_eq!(e.tags, ["rust"]);
    let kinds: Vec<&str> = e.sources.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(kinds, ["flathub", "peerpush"]);
}

#[test]
fn a_weekly_source_keeps_its_name() {
    let before = stored_from("good.example", "wikidata");
    let mut page = listing("peerpush", "https://good.example");
    page.name = "Renamed by a stranger".into();
    page.created_at = Some(before.first_seen_at + SignedDuration::from_secs(5 * DAY));
    let out = go(run(vec![page], vec![before]));
    assert_eq!(entry(&out, "good.example").name, "Stored");
    // Once Wikidata answers without the app, the page speaks for itself.
    let (mut previous, today) = fillers("wikidata", 20, 20);
    let mut dropped = stored_from("good.example", "wikidata");
    dropped.sources.push(SourceRef {
        kind: "peerpush".into(),
        url: "https://peerpush.example/good.example".into(),
    });
    previous.push(dropped);
    let mut page = listing("peerpush", "https://good.example");
    page.name = "Renamed by a stranger".into();
    let mut candidates = today;
    candidates.push(page);
    let r = Run {
        candidates,
        previous,
        answered: BTreeSet::from(["wikidata".to_owned()]),
        ..Run::default()
    };
    assert_eq!(entry(&go(r), "good.example").name, "Renamed by a stranger");
}

#[test]
fn a_stored_name_keeps_its_age_among_strangers() {
    // Nobody reviews either source. The stored entry is as old as the app was in the catalog, so a newer page can't
    // take the name from it.
    let before = stored_from("good.example", "hackernews");
    let mut page = listing("peerpush", "https://good.example");
    page.name = "Renamed by a stranger".into();
    page.created_at = Some(before.first_seen_at + SignedDuration::from_secs(5 * DAY));
    let out = go(run(vec![page], vec![before]));
    assert_eq!(entry(&out, "good.example").name, "Stored");
}

#[test]
fn a_silent_source_keeps_its_numbers() {
    let mut before = stored(
        "good.example",
        &[
            ("flathub", "https://flathub.example/good"),
            ("peerpush", "https://peerpush.example/good.example"),
        ],
    );
    before.signals.users = Some(1000);
    before.signals.stars = Some(80);
    before.signals.last_activity_at = Some(days_ago(10));
    before.categories = vec!["games".into(), "no-longer-a-category".into()];
    let mut page = listing("peerpush", "https://good.example");
    page.stars = Some(10);
    page.last_activity_at = Some(days_ago(50));

    let out = go(run(vec![page.clone()], vec![before.clone()]));
    let e = entry(&out, "good.example");
    assert_eq!(e.signals.users, Some(1000), "nobody reports users today");
    assert_eq!(e.signals.stars, Some(10), "today's number wins");
    assert_eq!(
        e.signals.last_activity_at,
        Some(days_ago(10)),
        "the later date"
    );
    assert_eq!(
        e.categories,
        ["games"],
        "stored, without a slug that is gone"
    );

    // The store answered without the app: everything comes from today.
    let (mut previous, mut today) = fillers("flathub", 20, 20);
    previous.push(before);
    today.push(page);
    let r = Run {
        candidates: today,
        previous,
        answered: BTreeSet::from(["flathub".to_owned()]),
        ..Run::default()
    };
    let out = go(r);
    let e = entry(&out, "good.example");
    assert_eq!(e.signals.users, None);
    assert_eq!(e.signals.last_activity_at, Some(days_ago(50)));
    assert_ne!(e.categories, ["games"]);
}

#[test]
fn losing_the_last_store_needs_an_age() {
    for (first_seen, reasons) in [(days_ago(5), vec![Reason::TooNew]), (days_ago(40), vec![])] {
        let (mut previous, mut today) = fillers("flathub", 20, 20);
        let mut app = stored(
            "both.example",
            &[
                ("flathub", "https://flathub.example/both"),
                ("peerpush", "https://peerpush.example/both"),
            ],
        );
        app.first_seen_at = first_seen;
        previous.push(app);
        today.push(undated("peerpush", "https://both.example"));
        let r = Run {
            candidates: today,
            previous,
            answered: BTreeSet::from(["flathub".to_owned()]),
            ..Run::default()
        };
        let out = go(r);
        if reasons.is_empty() {
            assert_eq!(entry(&out, "both.example").first_seen_at, first_seen);
        } else {
            assert_eq!(names(held(&out, "both.example")), reasons);
            assert!(out.waiting.contains_key("both.example"));
        }
    }
}

#[test]
fn a_silent_reviewed_source_still_vouches_for_the_age() {
    // Flathub is silent, so it still speaks and the app needs no age of its own.
    let mut app = stored_from("both.example", "flathub");
    app.first_seen_at = days_ago(5);
    let out = go(run(
        vec![undated("peerpush", "https://both.example")],
        vec![app],
    ));
    assert!(keys(&out).contains("both.example"));
}

// --- repos ----------------------------------------------------------------------------------------------------------

#[test]
fn a_repo_registered_again_leaves() {
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("github.com/o/r", "hackernews"));
    let mut fresh = lookup("o/r");
    fresh.created_at = Some(days_ago(3));
    let mut candidates = today;
    candidates.push(fresh);
    let out = go(run(candidates, previous));
    assert_eq!(out.entries.len(), 20);
    assert!(!keys(&out).contains("github.com/o/r"));
    assert!(out.waiting.contains_key("github.com/o/r"));
    assert!(held(&out, "github.com/o/r").contains(&Reason::TooNew));
}

#[test]
fn a_search_result_stays_while_the_repo_exists() {
    let before = stored_from("github.com/o/r", "github");
    let mut today = lookup("o/r");
    today.stars = Some(999);
    let out = go(run(vec![today], vec![before]));
    let e = entry(&out, "github.com/o/r");
    assert_eq!(e.signals.stars, Some(999));
    let kinds: Vec<&str> = e.sources.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(kinds, ["github"]);
}

#[test]
fn a_lookup_alone_is_nothing() {
    let out = go(run(vec![lookup("o/r")], vec![]));
    assert!(out.entries.is_empty());
    assert!(out.held.is_empty());
    assert!(out.waiting.is_empty());
    assert!(out.delisted.is_empty());
    // Not even when something stored names the repo and nothing else does.
    let wait = BTreeMap::from([(
        "github.com/o/r".to_owned(),
        waiting_since(days_ago(3), days_ago(1)),
    )]);
    let r = Run {
        candidates: vec![lookup("o/r")],
        waiting: wait.clone(),
        ..Run::default()
    };
    let out = go(r);
    assert!(out.entries.is_empty() && out.held.is_empty());
    assert_eq!(out.waiting, wait, "a lookup is not a sighting");
}

#[test]
fn products_in_one_repo_use_its_record() {
    let cask = |part: &str| Candidate {
        url: None,
        repo_url: Some("https://github.com/o/r".into()),
        part: Some(part.into()),
        ..listing("homebrew", "https://github.com/o/r")
    };
    let p = policy();
    let out = go(run(vec![lookup("o/r"), cask("tool"), cask("app")], vec![]));
    assert_eq!(
        keys(&out),
        BTreeSet::from(["github.com/o/r#app", "github.com/o/r#tool"])
    );
    // The lookup is not a place the app was listed.
    assert_eq!(out.entries[0].sources.len(), 1);

    // The repo is gone: both leave, and the whole repo is remembered by its products' keys.
    let (mut previous, _) = fillers("homebrew", 20, 0);
    previous.extend(out.entries.clone());
    let lists = Lists {
        gone_keys: "github.com/o/r",
        ..Lists::default()
    };
    let gone = go_with(run(vec![], previous), &p, &lists).unwrap();
    assert_eq!(gone.entries.len(), 20);
    let lines: Vec<(&str, Reason)> = gone
        .delisted
        .iter()
        .map(|d| (d.key.as_str(), d.reason))
        .collect();
    assert_eq!(
        lines,
        [
            ("github.com/o/r#app", Reason::Gone),
            ("github.com/o/r#tool", Reason::Gone)
        ]
    );
}

#[test]
fn an_unchecked_repo_stops_the_run() {
    let p = policy();
    let previous = vec![stored_from("github.com/o/r", "github")];
    for big_change in [false, true] {
        let r = Run {
            previous: previous.clone(),
            big_change,
            ..Run::default()
        };
        let stop = go_with(r, &p, &Lists::default()).unwrap_err();
        assert_eq!(
            stop,
            Stop::NotRefreshed {
                key: "github.com/o/r".into()
            }
        );
    }
    // Looked up, even only as a lookup, or known to be gone, or looked up under its repo for a product.
    let looked = go_with(
        run(vec![lookup("o/r")], previous.clone()),
        &p,
        &Lists::default(),
    );
    assert!(looked.is_ok());
    let gone = Lists {
        gone_keys: "github.com/o/r",
        ..Lists::default()
    };
    let (mut with_others, _) = fillers("homebrew", 20, 0);
    with_others.extend(previous);
    let out = go_with(run(vec![], with_others), &p, &gone).unwrap();
    assert_eq!(
        out.delisted,
        vec![delisted_line("github.com/o/r", Reason::Gone, now())]
    );
    let product = vec![stored_from("github.com/o/r#tool", "homebrew")];
    // A record that names a product is still the record of its repo.
    let mut named = record("o/r");
    named.part = Some("tool".into());
    assert!(go_with(run(vec![named], product.clone()), &p, &Lists::default()).is_ok());
    assert!(
        go_with(
            run(vec![lookup("o/r")], product.clone()),
            &p,
            &Lists::default()
        )
        .is_ok()
    );
    assert!(go_with(run(vec![], product), &p, &Lists::default()).is_err());
}

#[test]
fn another_hosts_repo_needs_no_lookup() {
    let previous = vec![stored_from("gitlab.com/o/r", "homebrew")];
    assert!(go_with(run(vec![], previous), &policy(), &Lists::default()).is_ok());
}

// --- repos that GitHub refuses to show us -----------------------------------------------------------------------------

fn unread(keys: &str) -> Lists<'_> {
    Lists {
        unread_keys: keys,
        ..Lists::default()
    }
}

/// `n` stored repos that only the repo's own record lists, besides 20 stored apps that are named today.
fn repos_and_fillers(n: usize) -> (Vec<Entry>, Vec<Candidate>, Vec<String>) {
    let (mut previous, today) = fillers("homebrew", 70, 70);
    let keys: Vec<String> = (0..n).map(|i| format!("github.com/o/r{i}")).collect();
    previous.extend(keys.iter().map(|k| stored_from(k, "github")));
    (previous, today, keys)
}

#[test]
fn an_unread_stored_repo_does_not_stop_the_run() {
    let p = policy();
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("github.com/o/r", "github"));
    let r = || run(today.clone(), previous.clone());

    // Without the line in unread_keys the run stops, as before.
    let stop = go_with(r(), &p, &Lists::default()).unwrap_err();
    assert_eq!(
        stop,
        Stop::NotRefreshed {
            key: "github.com/o/r".into()
        }
    );
    // Another repo's line does not help.
    assert!(go_with(r(), &p, &unread("github.com/o/other")).is_err());

    // With it, the app is not listed today, and nothing is said or remembered about it.
    let out = go_with(r(), &p, &unread("github.com/o/r")).unwrap();
    assert_eq!(out.entries.len(), 20);
    assert!(!keys(&out).contains("github.com/o/r"));
    assert!(out.held.is_empty());
    assert!(out.delisted.is_empty());
    assert_eq!(
        out.left,
        vec![similaire_core::Left {
            key: "github.com/o/r".into(),
            reasons: BTreeSet::new()
        }]
    );
    // The line is read like the other lists: any case, and a product is covered through its repo.
    assert!(go_with(r(), &p, &unread("# c\n  GitHub.com/O/R \n")).is_ok());
    let mut products = previous.clone();
    products.pop();
    products.push(stored_from("github.com/o/r#tool", "github"));
    assert!(go_with(run(today.clone(), products.clone()), &p, &Lists::default()).is_err());
    assert!(go_with(run(today, products), &p, &unread("github.com/o/r")).is_ok());
}

#[test]
fn an_unread_repo_counts_as_an_app_that_leaves() {
    let p = policy();
    // 20 of 100 is the limit, 21 is over it.
    for (n, stops) in [(20, false), (21, true)] {
        let (previous, today) = fillers("homebrew", 100 - n, 100 - n);
        let mut previous = previous;
        let names: Vec<String> = (0..n).map(|i| format!("github.com/o/r{i}")).collect();
        previous.extend(names.iter().map(|k| stored_from(k, "github")));
        let joined = names.join("\n");
        let result = go_with(run(today, previous), &p, &unread(&joined));
        match result {
            Err(Stop::TooManyRemoved {
                removed, previous, ..
            }) => {
                assert!(stops, "{n}");
                assert_eq!((removed, previous), (n, 100));
            }
            Ok(out) => {
                assert!(!stops, "{n}");
                assert_eq!(out.left.len(), n);
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    // Over the limit, more than half of the catalog.
    let (previous, today, names) = repos_and_fillers(30);
    let joined = names.join("\n");
    assert!(matches!(
        go_with(run(today, previous), &p, &unread(&joined)),
        Err(Stop::TooManyRemoved { removed: 30, .. })
    ));
}

#[test]
fn an_unread_repo_that_a_source_names_is_held_as_unverified() {
    let p = policy();
    let (mut previous, mut today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("github.com/o/r", "homebrew"));
    today.push(listing("homebrew", "https://github.com/o/r"));
    let r = || run(today.clone(), previous.clone());
    // Control: a day on which GitHub answers.
    let mut with_record = today.clone();
    with_record.push(lookup("o/r"));
    let out = go_with(
        run(with_record.clone(), previous.clone()),
        &p,
        &Lists::default(),
    )
    .unwrap();
    assert!(keys(&out).contains("github.com/o/r"));

    let lists = unread("github.com/o/r");
    let out = go_with(r(), &p, &lists).unwrap();
    assert!(!keys(&out).contains("github.com/o/r"));
    assert_eq!(
        names(held(&out, "github.com/o/r")),
        [Reason::UnverifiedRepo]
    );
    assert!(out.delisted.is_empty());
    // Today's record, if there is one, is not believed either: a lookup or a search result of the repo.
    let mut with_found = today.clone();
    with_found.push(record("o/r"));
    for candidates in [with_record, with_found] {
        let out = go_with(run(candidates, previous.clone()), &p, &lists).unwrap();
        assert!(!keys(&out).contains("github.com/o/r"));
        assert_eq!(
            names(held(&out, "github.com/o/r")),
            [Reason::UnverifiedRepo]
        );
        assert!(out.delisted.is_empty());
        assert_eq!(out.left.len(), 1);
    }
}

#[test]
fn an_unread_repo_comes_back_when_github_answers_again() {
    let p = policy();
    let (mut previous, mut today) = fillers("homebrew", 20, 20);
    let before = stored_from("github.com/o/r", "homebrew");
    previous.push(before.clone());
    today.push(listing("homebrew", "https://github.com/o/r"));
    let day1 = go_with(
        run(today.clone(), previous.clone()),
        &p,
        &unread("github.com/o/r"),
    )
    .unwrap();
    assert!(!keys(&day1).contains("github.com/o/r"));

    // The next day GitHub answers, and a source names it.
    let mut again = today.clone();
    again.push(lookup("o/r"));
    let r = Run {
        candidates: again,
        previous: day1.entries.clone(),
        waiting: day1.waiting.clone(),
        ..Run::default()
    };
    let later = now() + SignedDuration::from_secs(DAY);
    let day2 = build(r, &p, threats(&p, &Lists::default()), later).unwrap();
    let back = entry(&day2, "github.com/o/r");
    // A repo that was held for a day starts from the day it was held: not from its old first_seen_at.
    assert_eq!(back.first_seen_at, now());
    assert_ne!(back.first_seen_at, before.first_seen_at);
    assert!(day2.delisted.is_empty());
}

#[test]
fn a_stranger_cannot_take_an_old_name_through_a_repo_that_refuses_us() {
    let p = policy();
    let (mut previous, mut today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("github.com/x/y", "homebrew"));
    today.push(listing("homebrew", "https://github.com/x/y"));
    // The app was renamed, and a stranger registered the old name in an organization that refuses us.
    let day1 = go_with(
        run(today.clone(), previous.clone()),
        &p,
        &unread("github.com/x/y"),
    )
    .unwrap();
    assert!(!keys(&day1).contains("github.com/x/y"));
    assert!(day1.delisted.is_empty(), "nothing is remembered");

    // GitHub answers again, with a repo created yesterday: it waits like any new one.
    let later = now() + SignedDuration::from_secs(DAY);
    let mut young = lookup("x/y");
    young.created_at = Some(later - SignedDuration::from_secs(DAY));
    let mut again = today.clone();
    again.push(young);
    let r = Run {
        candidates: again,
        previous: day1.entries.clone(),
        waiting: day1.waiting.clone(),
        ..Run::default()
    };
    let day2 = build(r, &p, threats(&p, &Lists::default()), later).unwrap();
    assert!(!keys(&day2).contains("github.com/x/y"));
    assert_eq!(names(held(&day2, "github.com/x/y")), [Reason::TooNew]);
    assert!(day2.delisted.is_empty());
}

#[test]
fn an_unread_repo_that_only_github_listed_does_not_keep_its_old_day() {
    let p = policy();
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("github.com/x/y", "github"));
    // The old name belongs to a stranger now, in an organization that refuses us. No store names the app.
    let first = run(today.clone(), previous);
    let mut day = go_with(first, &p, &unread("github.com/x/y")).unwrap();
    assert!(!keys(&day).contains("github.com/x/y"));

    // From tomorrow GitHub shows us the stranger's repo, which was created today. Once it is old enough it is listed as
    // what it is: an app that we met today, and not one that has been in the catalog for 200 days.
    for after in [1, 16, 32] {
        let mut candidates = today.clone();
        candidates.push(Candidate {
            created_at: Some(now()),
            ..record("x/y")
        });
        let next = Run {
            candidates,
            previous: day.entries.clone(),
            waiting: day.waiting.clone(),
            ..Run::default()
        };
        let later = now() + SignedDuration::from_secs(after * DAY);
        day = build(next, &p, threats(&p, &Lists::default()), later).unwrap();
        assert_eq!(
            keys(&day).contains("github.com/x/y"),
            after > 30,
            "after {after} days"
        );
    }
    assert_eq!(entry(&day, "github.com/x/y").first_seen_at, now());
}

#[test]
fn a_record_of_an_unread_repo_counts_for_nothing() {
    let p = policy();
    // The repo's own record lists it, and no other source does: it leaves, though today's record is there.
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("github.com/o/r", "github"));
    let mut candidates = today;
    candidates.push(lookup("o/r"));
    let kept = go_with(
        run(candidates.clone(), previous.clone()),
        &p,
        &Lists::default(),
    )
    .unwrap();
    assert!(keys(&kept).contains("github.com/o/r"));
    let out = go_with(run(candidates, previous), &p, &unread("github.com/o/r")).unwrap();
    assert!(!keys(&out).contains("github.com/o/r"));
    assert!(out.held.is_empty());
    assert!(out.delisted.is_empty());
}

#[test]
fn the_unread_file_never_makes_anything_better() {
    let (previous, today) = fillers("homebrew", 20, 20);
    let mut previous = previous;
    previous.push(stored_from("github.com/o/r", "github"));
    let mut today = today;
    today.push(lookup("o/r"));
    let denying = policy_from(SOURCES, "", "github.com/o/r");
    let cases = [
        (
            "gone",
            policy(),
            Lists {
                gone_keys: "github.com/o/r",
                ..Lists::default()
            },
            Reason::Gone,
        ),
        ("denied", denying, Lists::default(), Reason::Denied),
        (
            "listed",
            policy(),
            Lists {
                urls: "https://github.com/o/r/releases/download/v1/setup.exe",
                ..Lists::default()
            },
            Reason::ThreatListed,
        ),
    ];
    for (what, p, lists, reason) in cases {
        for with_record in [true, false] {
            let candidates: Vec<Candidate> = today
                .iter()
                .filter(|c| with_record || !c.lookup || c.source != "github")
                .cloned()
                .collect();
            // A listed repo without a record still stops the run, unless it is unread.
            let plain = go_with(run(candidates.clone(), previous.clone()), &p, &lists);
            let lists = Lists {
                unread_keys: "github.com/o/r",
                ..lists
            };
            let out = go_with(run(candidates, previous.clone()), &p, &lists).unwrap();
            assert_eq!(
                out.delisted,
                vec![delisted_line("github.com/o/r", reason, now())],
                "{what} {with_record}"
            );
            if let Ok(plain) = plain {
                assert_eq!(plain.delisted, out.delisted, "{what} {with_record}");
                // The page it is listed under is the stored one, as the record is not believed.
                let held = |o: &Outcome| -> Vec<_> {
                    o.held
                        .iter()
                        .map(|h| (h.key.clone(), h.reasons.clone()))
                        .collect()
                };
                assert_eq!(held(&plain), held(&out), "{what} {with_record}");
            } else {
                assert_eq!((what, with_record), ("listed", false));
            }
        }
    }
}

// --- takedowns ------------------------------------------------------------------------------------------------------

#[test]
fn a_takedown_sticks() {
    let line = delisted_line("good.example", Reason::ThreatListed, days_ago(60));
    let candidate = || listing("homebrew", "https://good.example");
    let r = || Run {
        candidates: vec![candidate()],
        delisted: vec![line.clone()],
        ..Run::default()
    };
    let out = go(r());
    assert!(out.entries.is_empty());
    assert_eq!(names(held(&out, "good.example")), [Reason::Delisted]);
    assert_eq!(out.delisted, vec![line.clone()]);

    let allowed = policy_from(SOURCES, "good.example 2026-12-25", "");
    let out = go_with(r(), &allowed, &Lists::default()).unwrap();
    assert_eq!(keys(&out), BTreeSet::from(["good.example"]));
    assert!(out.delisted.is_empty(), "the line leaves with its app");
}

#[test]
fn a_line_only_leaves_for_exactly_its_key() {
    let line = delisted_line("evil.example", Reason::Denied, days_ago(60));
    let allowed = policy_from(SOURCES, "evil.example/app 2026-12-25", "");
    let r = Run {
        candidates: vec![listing("homebrew", "https://evil.example/app")],
        delisted: vec![line.clone()],
        ..Run::default()
    };
    let out = go_with(r, &allowed, &Lists::default()).unwrap();
    assert_eq!(keys(&out), BTreeSet::from(["evil.example/app"]));
    assert_eq!(out.delisted, vec![line]);
}

#[test]
fn a_takedown_covers_what_is_below() {
    let r = Run {
        candidates: vec![
            listing("homebrew", "https://evil.example/app"),
            listing("homebrew", "https://x.evil.example"),
            listing("homebrew", "https://notevil.example"),
        ],
        delisted: vec![delisted_line("evil.example", Reason::Denied, days_ago(3))],
        ..Run::default()
    };
    let out = go(r);
    assert_eq!(keys(&out), BTreeSet::from(["notevil.example"]));
    assert_eq!(
        held(&out, "evil.example/app"),
        &BTreeSet::from([Reason::Delisted])
    );
    assert_eq!(
        held(&out, "x.evil.example"),
        &BTreeSet::from([Reason::Delisted])
    );
    assert_eq!(out.delisted.len(), 1, "nothing is added that a line covers");
}

#[test]
fn every_app_taken_down_today_is_remembered_whether_it_was_published_or_not() {
    let p = policy_from(SOURCES, "", "denied.example");
    let lists = Lists {
        domains: "threat.example",
        gone_keys: "github.com/o/gone",
        ..Lists::default()
    };
    let (mut previous, _) = fillers("homebrew", 20, 0);
    previous.push(stored_from("threat.example/app", "homebrew"));
    let r = Run {
        candidates: vec![
            listing("homebrew", "https://denied.example/app"),
            undated("peerpush", "https://threat.example/young"),
            record("o/gone"),
        ],
        previous,
        ..Run::default()
    };
    let out = go_with(r, &p, &lists).unwrap();
    let lines: Vec<(&str, Reason)> = out
        .delisted
        .iter()
        .map(|d| (d.key.as_str(), d.reason))
        .collect();
    assert_eq!(
        lines,
        [
            ("denied.example/app", Reason::Denied),
            ("github.com/o/gone", Reason::Gone),
            ("threat.example/app", Reason::ThreatListed),
            ("threat.example/young", Reason::ThreatListed),
        ]
    );
    assert!(out.delisted.iter().all(|d| d.since == now()));
}

#[test]
fn the_first_reason_that_applies_is_the_one_remembered() {
    let p = policy_from(SOURCES, "", "both.example");
    let lists = Lists {
        domains: "both.example",
        gone_hosts: "both.example",
        ..Lists::default()
    };
    let r = run(vec![listing("homebrew", "https://both.example")], vec![]);
    let out = go_with(r, &p, &lists).unwrap();
    assert_eq!(out.delisted.len(), 1);
    assert_eq!(out.delisted[0].reason, Reason::Denied);
}

#[test]
fn a_dead_host_is_remembered_as_a_host() {
    let lists = Lists {
        gone_hosts: "dead.example",
        ..Lists::default()
    };
    let r = run(
        vec![listing("homebrew", "https://dead.example/app")],
        vec![],
    );
    let out = go_with(r, &policy(), &lists).unwrap();
    assert_eq!(
        out.delisted,
        vec![delisted_line("dead.example", Reason::Gone, now())]
    );
}

#[test]
fn a_shared_platform_is_never_remembered_as_a_host() {
    let lists = Lists {
        gone_hosts: "github.io\nsites.google.com",
        ..Lists::default()
    };
    let r = run(
        vec![
            listing("homebrew", "https://github.io/app"),
            listing("homebrew", "https://sites.google.com"),
        ],
        vec![],
    );
    let out = go_with(r, &policy(), &lists).unwrap();
    assert!(out.entries.is_empty());
    assert!(out.delisted.is_empty());
}

#[test]
fn a_taken_down_address_is_not_added_twice() {
    let lists = Lists {
        domains: "evil.example",
        ..Lists::default()
    };
    let line = delisted_line("evil.example", Reason::Denied, days_ago(9));
    let r = Run {
        candidates: vec![listing("homebrew", "https://evil.example/app")],
        delisted: vec![line.clone()],
        ..Run::default()
    };
    let out = go_with(r, &policy(), &lists).unwrap();
    assert_eq!(out.delisted, vec![line]);
}

#[test]
fn an_expired_homepage_is_not_used_again() {
    let p = policy();
    let mut repo = record("o/r");
    repo.url = Some("https://dead.example/".into());
    let dead = Lists {
        gone_hosts: "dead.example",
        ..Lists::default()
    };
    let out = go_with(run(vec![repo.clone()], vec![]), &p, &dead).unwrap();
    assert_eq!(entry(&out, "github.com/o/r").url, "https://github.com/o/r");
    assert_eq!(
        out.delisted,
        vec![delisted_line("dead.example", Reason::Gone, now())],
        "the app stays, the host is remembered"
    );

    // A month later the name resolves again.
    let again = |policy: &Policy| {
        let r = Run {
            candidates: vec![repo.clone()],
            delisted: out.delisted.clone(),
            ..Run::default()
        };
        go_with(r, policy, &Lists::default()).unwrap()
    };
    let later = again(&p);
    assert_eq!(
        entry(&later, "github.com/o/r").url,
        "https://github.com/o/r"
    );
    let allowed = policy_from(SOURCES, "dead.example 2026-12-25", "");
    assert_eq!(
        entry(&again(&allowed), "github.com/o/r").url,
        "https://dead.example/"
    );
}

// --- floods and surprises -------------------------------------------------------------------------------------------

fn many(source: &str, n: usize, undated_listings: bool) -> Vec<Candidate> {
    (0..n)
        .map(|i| {
            let url = format!("https://app{i}-{source}.example");
            if undated_listings {
                undated(source, &url)
            } else {
                listing(source, &url)
            }
        })
        .collect()
}

#[test]
fn a_flood_stays_in_its_source() {
    let mut candidates = many("peerpush", 3001, false);
    candidates.push(listing("hackernews", "https://honest.example"));
    let out = go(run(candidates, vec![]));
    assert_eq!(keys(&out), BTreeSet::from(["honest.example"]));
    assert_eq!(
        out.doubted,
        vec![similaire_core::Doubt {
            source: "peerpush".into(),
            missing: 0,
            new: 3001
        }]
    );
    assert!(out.held.is_empty() && out.waiting.is_empty() && out.delisted.is_empty());

    assert_eq!(
        go(run(many("peerpush", 3000, false), vec![])).entries.len(),
        3000
    );
    let big = Run {
        candidates: many("peerpush", 3001, false),
        big_change: true,
        ..Run::default()
    };
    let out = go(big);
    assert_eq!(out.entries.len(), 3001);
    assert!(out.doubted.is_empty());
}

#[test]
fn apps_that_start_waiting_count_as_new_too() {
    let out = go(run(many("peerpush", 3001, true), vec![]));
    assert!(out.waiting.is_empty() && out.held.is_empty());
    assert_eq!(out.doubted.len(), 1);
    let out = go(run(many("peerpush", 3000, true), vec![]));
    assert_eq!(out.waiting.len(), 3000);
}

#[test]
fn a_flood_counts_towards_the_most_trusted_source() {
    let mut candidates = Vec::new();
    for i in 0..3001 {
        let url = format!("https://app{i}.example");
        candidates.push(listing("peerpush", &url));
        candidates.push(listing("homebrew", &url));
    }
    let out = go(run(candidates, vec![]));
    assert!(out.entries.is_empty());
    let sources: Vec<&str> = out.doubted.iter().map(|d| d.source.as_str()).collect();
    assert_eq!(sources, ["homebrew"]);
}

#[test]
fn a_lookup_is_no_part_of_a_flood() {
    // Each app is listed by peerpush. The repo records are lookups of the github source, which does not count.
    let mut candidates = Vec::new();
    for i in 0..3001 {
        let mut c = listing("peerpush", "https://github.com/o/r");
        c.url = None;
        c.repo_url = Some(format!("https://github.com/o/r{i}"));
        candidates.push(c);
        candidates.push(lookup(&format!("o/r{i}")));
    }
    let out = go(run(candidates, vec![]));
    let sources: Vec<&str> = out.doubted.iter().map(|d| d.source.as_str()).collect();
    assert_eq!(sources, ["peerpush"]);
}

#[test]
fn apps_whose_wait_ends_are_not_a_flood() {
    let waiting: BTreeMap<String, Waiting> = (0..5000)
        .map(|i| {
            (
                format!("app{i}-peerpush.example"),
                waiting_since(days_ago(40), days_ago(1)),
            )
        })
        .collect();
    let r = Run {
        candidates: many("peerpush", 5000, true),
        waiting,
        ..Run::default()
    };
    let out = go(r);
    assert_eq!(out.entries.len(), 5000);
    // No catalog has them yet, so they stay on the list until one does.
    assert_eq!(out.waiting.len(), 5000);
    assert!(out.doubted.is_empty());
}

#[test]
fn apps_under_a_takedown_are_not_a_flood() {
    // They would go into `delisted` if they were not covered by a line already.
    let lists = Lists {
        domains: "evil.example",
        ..Lists::default()
    };
    let candidates = (0..3001)
        .map(|i| listing("peerpush", &format!("https://app{i}.evil.example")))
        .collect();
    let r = Run {
        candidates,
        delisted: vec![delisted_line(
            "evil.example",
            Reason::ThreatListed,
            days_ago(3),
        )],
        ..Run::default()
    };
    let out = go_with(r, &policy(), &lists).unwrap();
    assert!(out.doubted.is_empty());
    assert_eq!(out.held.len(), 3001);
    assert_eq!(out.delisted.len(), 1);
}

#[test]
fn a_flood_does_not_stop_a_takedown() {
    let line = delisted_line("evil.example", Reason::Denied, days_ago(3));
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("evil.example/old", "hackernews"));
    let mut candidates = many("peerpush", 3001, false);
    candidates.extend(today);
    let r = Run {
        candidates,
        delisted: vec![line.clone()],
        previous,
        ..Run::default()
    };
    let out = go(r);
    assert_eq!(out.entries.len(), 20);
    assert_eq!(out.doubted.len(), 1);
    assert_eq!(out.left.len(), 1);
    assert_eq!(
        held(&out, "evil.example/old")
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [Reason::Delisted]
    );
    assert_eq!(out.delisted, vec![line]);
}

#[test]
fn a_flood_of_dead_links_is_not_remembered() {
    let hosts: Vec<String> = (0..3001)
        .map(|i| format!("app{i}-peerpush.example"))
        .collect();
    let lists = Lists {
        gone_hosts: &hosts.join("\n"),
        ..Lists::default()
    };
    let p = policy();
    let out = go_with(run(many("peerpush", 3001, false), vec![]), &p, &lists).unwrap();
    assert!(out.delisted.is_empty());
    assert_eq!(out.doubted.len(), 1);
    let out = go_with(run(many("peerpush", 3000, false), vec![]), &p, &lists).unwrap();
    assert_eq!(out.delisted.len(), 3000);
}

#[test]
fn too_many_removed_apps_stop_the_run() {
    let p = policy();
    for (listed, stops) in [(21, true), (20, false)] {
        let (previous, _) = fillers("homebrew", 100, 0);
        let domains: Vec<String> = (0..listed)
            .map(|i| format!("filler{i}-homebrew.example"))
            .collect();
        let lists = Lists {
            domains: &domains.join("\n"),
            ..Lists::default()
        };
        let result = go_with(run(vec![], previous), &p, &lists);
        if stops {
            let Err(Stop::TooManyRemoved {
                removed,
                previous,
                by_source,
            }) = result
            else {
                panic!("expected a stop")
            };
            assert_eq!((removed, previous), (21, 100));
            assert_eq!(
                by_source["homebrew"],
                similaire_core::SourceLoss {
                    stored: 100,
                    left: 21
                }
            );
        } else {
            assert_eq!(result.unwrap().entries.len(), 80);
        }
    }
    // The limit is skipped for a big change.
    let (previous, _) = fillers("homebrew", 100, 0);
    let all: Vec<String> = (0..100)
        .map(|i| format!("filler{i}-homebrew.example"))
        .collect();
    let lists = Lists {
        domains: &all.join("\n"),
        ..Lists::default()
    };
    let r = Run {
        previous,
        big_change: true,
        ..Run::default()
    };
    assert!(go_with(r, &p, &lists).unwrap().entries.is_empty());
}

// --- bad input and output order -------------------------------------------------------------------------------------

#[test]
fn one_hostile_listing_makes_no_app_vanish() {
    let (previous, today) = fillers("homebrew", 20, 20);
    let mut hostile = listing("peerpush", "https://filler0-homebrew.example");
    hostile.name = "Free keygen".into();
    hostile.url = Some("http://insecure.example/".into());
    let mut junk = listing("peerpush", "ftp://nothing");
    junk.name = "junk".into();
    let mut candidates = today;
    let mut baited = listing("homebrew", "https://baited.example");
    baited.name = "Free keygen".into();
    candidates.extend([hostile.clone(), junk.clone(), baited]);
    let out = go(run(candidates, previous));
    assert_eq!(out.entries.len(), 20);
    assert_eq!(out.held.len(), 3);
    assert_eq!(out.held[2].key.as_deref(), Some("baited.example"));
    assert!(
        out.held[0].key.is_none() && out.held[1].key.is_none(),
        "listings without a key sort first"
    );
    let bad: Vec<_> = out.held.iter().filter(|h| h.key.is_none()).collect();
    assert_eq!(bad.len(), 2);
    assert!(bad.iter().all(|h| names(&h.reasons) == [Reason::BadUrl]));
    assert_eq!(out.sources["peerpush"].held, 2);
}

#[test]
fn the_same_input_gives_the_same_outcome_in_any_order() {
    let mut previous = fillers("homebrew", 30, 0).0;
    previous.extend(fillers("flathub", 30, 0).0);
    let mut candidates = many("peerpush", 40, false);
    candidates.extend(many("hackernews", 40, true));
    candidates.push(record("o/r"));
    let mut also = listing("hackernews", "https://github.com/o/r");
    also.url = None;
    also.repo_url = Some("https://github.com/o/r".into());
    candidates.push(also);
    let forward = go(run(candidates.clone(), previous.clone()));
    candidates.reverse();
    previous.reverse();
    let backward = go(run(candidates, previous));
    assert_eq!(forward, backward);
    let ids: Vec<&str> = forward.entries.iter().map(|e| e.id.as_str()).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
}

#[test]
fn counts_are_kept_per_source() {
    let mut bait = listing("hackernews", "https://bait.example");
    bait.name = "Free keygen".into();
    let candidates = vec![
        listing("homebrew", "https://ok.example"),
        listing("peerpush", "https://ok.example"),
        bait,
        lookup("o/r"),
    ];
    let out = go(run(candidates, vec![]));
    assert_eq!(out.sources.len(), policy().sources.len());
    assert_eq!(
        out.sources["homebrew"],
        similaire_core::SourceCount {
            listings: 1,
            published: 1,
            held: 0
        }
    );
    assert_eq!(
        out.sources["peerpush"],
        similaire_core::SourceCount {
            listings: 1,
            published: 1,
            held: 0
        }
    );
    assert_eq!(
        out.sources["hackernews"],
        similaire_core::SourceCount {
            listings: 1,
            published: 0,
            held: 1
        }
    );
    assert_eq!(out.sources["github"].listings, 0, "a lookup is no listing");
    assert_eq!(out.reasons, BTreeMap::from([(Reason::LureText, 1)]));
}

// --- fix round 1, takedowns: rulings A, F, H, J and L -----------------------------------------------------------------------

fn day(n: i64) -> Timestamp {
    now() + SignedDuration::from_secs(n * DAY)
}

fn at(r: Run, p: &Policy, lists: &Lists, d: i64) -> Outcome {
    build(r, p, threats(p, lists), day(d)).unwrap()
}

/// The run of the next day: yesterday's catalog, takedowns and waiting list.
fn next(o: Outcome, candidates: Vec<Candidate>) -> Run {
    Run {
        candidates,
        previous: o.entries,
        delisted: o.delisted,
        waiting: o.waiting,
        ..Run::default()
    }
}

fn lines_of(o: &Outcome) -> Vec<(&str, Reason)> {
    o.delisted
        .iter()
        .map(|d| (d.key.as_str(), d.reason))
        .collect()
}

#[test]
fn one_listing_of_a_section_page_takes_nobody_else_down() {
    let p = policy();
    for (section, listed, apps) in [
        (
            "https://sourceforge.net/projects",
            "https://sourceforge.net/projects/evilkit/files/setup/download",
            vec!["sourceforge.net/projects/keepass"],
        ),
        (
            "https://play.google.com/store/apps",
            "https://play.google.com/store/apps/details?id=com.evil",
            vec!["play.google.com/store/apps/details?id=org.good"],
        ),
        (
            "https://sites.google.com/view",
            "https://sites.google.com/view/evil",
            vec!["sites.google.com/view/good"],
        ),
        (
            "https://wordpress.org/plugins",
            "https://wordpress.org/plugins/evil/x",
            vec!["wordpress.org/plugins/akismet"],
        ),
        (
            "https://huggingface.co/spaces",
            "https://huggingface.co/spaces/evil/x/resolve/main/a",
            vec!["huggingface.co/spaces/good/app"],
        ),
        (
            "https://gitlab.com/bigorg",
            "https://gitlab.com/bigorg/one/-/raw/main/x.sh",
            vec!["gitlab.com/bigorg/two"],
        ),
        (
            "https://github.com/bigorg",
            "https://github.com/bigorg/one/raw/main/x.sh",
            vec!["github.com/bigorg/two"],
        ),
    ] {
        let (mut previous, today) = fillers("homebrew", 100, 100);
        previous.extend(apps.iter().map(|a| stored_from(a, "homebrew")));
        let mut clean = today;
        for a in &apps {
            clean.push(listing("homebrew", &format!("https://{a}")));
            if let Some(repo) = a.strip_prefix("github.com/") {
                clean.push(lookup(repo));
            }
        }
        let mut with = clean.clone();
        with.push(listing("peerpush", section));
        let lists = Lists {
            urls: listed,
            ..Lists::default()
        };
        let day1 = go_with(run(with, previous), &p, &lists).unwrap();
        assert_eq!(day1.entries.len(), 100 + apps.len(), "{section}");
        // The page itself is remembered, and only it.
        assert_eq!(lines_of(&day1).len(), 1, "{section}: {:?}", lines_of(&day1));
        // The next day nobody lists the page and no list names anything there.
        let day2 = at(next(day1, clean), &p, &Lists::default(), 1);
        assert_eq!(day2.entries.len(), 100 + apps.len(), "{section}");
        assert!(day2.left.is_empty(), "{section}: {:?}", day2.left);
    }
}

#[test]
fn a_line_on_a_shared_host_covers_its_own_address_and_its_parts_only() {
    let p = policy();
    let line = delisted_line("github.com/o/r", Reason::Denied, days_ago(2));
    let cands = vec![
        record("o/r"),
        record("o/r2"),
        listing("homebrew", "https://huggingface.co/spaces/o/r"),
        listing("homebrew", "https://sourceforge.net/projects/kit"),
    ];
    let mut with_part = Candidate {
        url: None,
        repo_url: Some("https://github.com/o/r".into()),
        part: Some("tool".into()),
        ..listing("homebrew", "https://github.com/o/r")
    };
    with_part.created_at = Some(days_ago(400));
    let mut all = cands;
    all.push(with_part);
    let r = Run {
        candidates: all,
        delisted: vec![line],
        ..Run::default()
    };
    let out = go_with(r, &p, &Lists::default()).unwrap();
    assert_eq!(
        keys(&out),
        BTreeSet::from([
            "github.com/o/r2",
            "huggingface.co/spaces/o/r",
            "sourceforge.net/projects/kit"
        ])
    );
    // Nothing below a shared address is covered: a line for the platform's section page or a project folder.
    let r = Run {
        candidates: vec![
            listing("homebrew", "https://huggingface.co/spaces/o/r"),
            listing("homebrew", "https://sourceforge.net/projects/kit/files"),
        ],
        delisted: vec![
            delisted_line("huggingface.co/spaces", Reason::ThreatListed, days_ago(2)),
            delisted_line(
                "sourceforge.net/projects",
                Reason::ThreatListed,
                days_ago(2),
            ),
        ],
        ..Run::default()
    };
    assert_eq!(go_with(r, &p, &Lists::default()).unwrap().entries.len(), 2);
    assert_eq!(
        held(&out, "github.com/o/r#tool"),
        &BTreeSet::from([Reason::Delisted])
    );
    // On any other host a line still covers everything below it and its subdomains.
    let r = Run {
        candidates: vec![
            listing("homebrew", "https://evil.example/a/b"),
            listing("homebrew", "https://x.evil.example"),
        ],
        delisted: vec![delisted_line(
            "evil.example",
            Reason::ThreatListed,
            days_ago(2),
        )],
        ..Run::default()
    };
    assert!(go(r).entries.is_empty());
}

#[test]
fn deny_txt_still_covers_everything_below_on_a_shared_host() {
    let p = policy_from(SOURCES, "", "github.com/evil-owner");
    let out = go_with(
        run(vec![record("evil-owner/one"), record("good/one")], vec![]),
        &p,
        &Lists::default(),
    )
    .unwrap();
    assert_eq!(keys(&out), BTreeSet::from(["github.com/good/one"]));
}

#[test]
fn an_old_allow_line_does_not_clear_a_later_takedown() {
    let p = policy_from(SOURCES, "good.example", "");
    let mut app = listing("hackernews", "https://good.example");
    app.name = "Office activator reminder".into();
    let (fill, _) = fillers("homebrew", 20, 0);
    let d0 = at(run(vec![app.clone()], fill), &p, &Lists::default(), 0);
    assert!(keys(&d0).contains("good.example"), "cleared for its name");
    let listed = Lists {
        urls: "https://good.example/files/setup",
        ..Lists::default()
    };
    let d1 = at(next(d0, vec![app.clone()]), &p, &listed, 1);
    assert!(!keys(&d1).contains("good.example"));
    assert_eq!(lines_of(&d1), [("good.example", Reason::ThreatListed)]);
    // The list forgets after 30 days. The old line says nothing about the takedown.
    let d2 = at(next(d1, vec![app]), &p, &Lists::default(), 32);
    assert!(!keys(&d2).contains("good.example"));
    assert!(held(&d2, "good.example").contains(&Reason::Delisted));
    assert_eq!(lines_of(&d2), [("good.example", Reason::ThreatListed)]);
}

#[test]
fn a_dated_allow_line_clears_takedowns_up_to_its_day() {
    let takedown = delisted_line("good.example", Reason::ThreatListed, day(0));
    let run_with = |allow: &str| {
        let p = policy_from(SOURCES, allow, "");
        let r = Run {
            candidates: vec![listing("homebrew", "https://good.example")],
            delisted: vec![takedown.clone()],
            ..Run::default()
        };
        go_with(r, &p, &Lists::default()).unwrap()
    };
    // The day the maintainer looked, and later, clears it. Earlier or no date does not.
    assert_eq!(run_with("good.example 2026-12-25").entries.len(), 1);
    assert_eq!(run_with("good.example 2027-01-05").entries.len(), 1);
    assert!(run_with("good.example 2026-12-24").entries.is_empty());
    assert!(run_with("good.example").entries.is_empty());
    assert!(run_with("good.example 2027-01-05").delisted.is_empty());
}

#[test]
fn a_dated_allow_line_also_clears_what_a_plain_one_does() {
    let p = policy_from(SOURCES, "good.example 2026-12-01", "");
    let mut young = undated("hackernews", "https://good.example");
    young.name = "Free keygen".into();
    let out = go_with(run(vec![young], vec![]), &p, &Lists::default()).unwrap();
    assert_eq!(keys(&out), BTreeSet::from(["good.example"]));
}

#[test]
fn an_allow_line_with_a_second_word_that_is_no_date_is_a_policy_error() {
    for line in [
        "good.example tomorrow",
        "good.example 2026-13-45",
        "good.example 2026-12-01 x",
    ] {
        let err = Policy::parse(&PolicyFiles {
            limits: LIMITS,
            sources: SOURCES,
            categories: CATEGORIES,
            lures: LURES,
            blocked_links: BLOCKED,
            shared_hosts: SHARED,
            allow: &format!("# c\n{line}\n"),
            deny: "",
            open_licenses: include_str!("../../../../../policy/open_licenses.txt"),
            ignored_pages: "",
        })
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("allow.txt") && err.contains("line 2"),
            "{line}: {err}"
        );
    }
    // deny.txt has no dates.
    assert!(policy_from_result("", "good.example 2026-12-01").is_err());
}

fn policy_from_result(allow: &str, deny: &str) -> Result<Policy, similaire_core::PolicyError> {
    Policy::parse(&PolicyFiles {
        limits: LIMITS,
        sources: SOURCES,
        categories: CATEGORIES,
        lures: LURES,
        blocked_links: BLOCKED,
        shared_hosts: SHARED,
        allow,
        deny,
        open_licenses: include_str!("../../../../../policy/open_licenses.txt"),
        ignored_pages: "",
    })
}

#[test]
fn a_taken_down_homepage_is_used_only_with_a_dated_allow_line() {
    let mut repo = record("o/r");
    repo.url = Some("https://home.example/".into());
    let line = delisted_line("home.example", Reason::Gone, day(0));
    let used = |allow: &str| {
        let p = policy_from(SOURCES, allow, "");
        let r = Run {
            candidates: vec![repo.clone()],
            delisted: vec![line.clone()],
            ..Run::default()
        };
        let out = go_with(r, &p, &Lists::default()).unwrap();
        entry(&out, "github.com/o/r").url.clone()
    };
    assert_eq!(used(""), "https://github.com/o/r");
    assert_eq!(used("home.example"), "https://github.com/o/r");
    assert_eq!(used("home.example 2026-12-24"), "https://github.com/o/r");
    assert_eq!(used("home.example 2026-12-25"), "https://home.example/");
}

#[test]
fn allowing_an_app_does_not_clear_its_homepage() {
    let mut repo = record("o/r");
    repo.url = Some("https://home.example/".into());
    let p = policy_from(SOURCES, "github.com/o/r 2027-01-01", "");
    let r = Run {
        candidates: vec![repo],
        delisted: vec![delisted_line("home.example", Reason::Gone, day(0))],
        ..Run::default()
    };
    let out = go_with(r, &p, &Lists::default()).unwrap();
    assert_eq!(entry(&out, "github.com/o/r").url, "https://github.com/o/r");
}

#[test]
fn a_line_that_leaves_today_does_not_stop_another_being_written() {
    // many.example is cleared today. sub.many.example/bad is listed today and must be remembered today.
    let p = policy_from(SOURCES, "many.example 2026-12-30", "");
    let lists = Lists {
        urls: "https://sub.many.example/setup",
        ..Lists::default()
    };
    let r = Run {
        candidates: vec![
            listing("homebrew", "https://many.example"),
            listing("homebrew", "https://sub.many.example/bad"),
        ],
        delisted: vec![delisted_line("many.example", Reason::Gone, days_ago(9))],
        ..Run::default()
    };
    let out = go_with(r, &p, &lists).unwrap();
    assert_eq!(keys(&out), BTreeSet::from(["many.example"]));
    assert_eq!(
        lines_of(&out),
        [("sub.many.example/bad", Reason::ThreatListed)]
    );
}

#[test]
fn an_app_that_a_store_drops_on_the_day_the_lists_learn_of_it_is_remembered() {
    let p = policy();
    let (mut previous, today) = fillers("open-vsx", 30, 30);
    previous.push(stored_from("evil.example", "open-vsx"));
    let listed = Lists {
        urls: "https://evil.example/files/setup",
        ..Lists::default()
    };
    let r = Run {
        candidates: today,
        previous,
        answered: BTreeSet::from(["open-vsx".to_owned()]),
        ..Run::default()
    };
    let d0 = at(r, &p, &listed, 0);
    assert!(!keys(&d0).contains("evil.example"));
    assert_eq!(lines_of(&d0), [("evil.example", Reason::ThreatListed)]);
    assert_eq!(
        d0.left[0].reasons,
        BTreeSet::from([Reason::ThreatListed]),
        "held with its reasons, not just gone"
    );
    // The list forgets. An old post names it again.
    let d1 = at(
        next(d0, vec![listing("hackernews", "https://evil.example")]),
        &p,
        &Lists::default(),
        95,
    );
    assert!(!keys(&d1).contains("evil.example"));
    assert!(held(&d1, "evil.example").contains(&Reason::Delisted));
}

#[test]
fn an_app_nobody_lists_any_more_leaves_quietly_when_nothing_is_wrong() {
    let (mut previous, today) = fillers("open-vsx", 30, 30);
    previous.push(stored_from("fine.example", "open-vsx"));
    let r = Run {
        candidates: today,
        previous,
        answered: BTreeSet::from(["open-vsx".to_owned()]),
        ..Run::default()
    };
    let out = go(r);
    assert_eq!(out.left.len(), 1);
    assert!(out.left[0].reasons.is_empty());
    assert!(out.delisted.is_empty());
    assert!(
        out.held.is_empty(),
        "it is not held, it is gone: {:?}",
        out.held
    );
    assert!(out.waiting.contains_key("fine.example"));
}

#[test]
fn a_stored_repo_that_a_block_line_refuses_needs_no_record() {
    let blocked = format!("{BLOCKED}\ngithub.com/spam-owner/\n");
    let p = Policy::parse(&PolicyFiles {
        limits: LIMITS,
        sources: SOURCES,
        categories: CATEGORIES,
        lures: LURES,
        blocked_links: &blocked,
        shared_hosts: SHARED,
        allow: "",
        deny: "",
        open_licenses: include_str!("../../../../../policy/open_licenses.txt"),
        ignored_pages: "",
    })
    .unwrap();
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("github.com/spam-owner/app", "github"));
    for big_change in [false, true] {
        let r = Run {
            candidates: today.clone(),
            previous: previous.clone(),
            big_change,
            ..Run::default()
        };
        let out = go_with(r, &p, &Lists::default()).unwrap();
        assert_eq!(out.entries.len(), 20);
        assert_eq!(out.left.len(), 1);
    }
}

#[test]
fn a_stored_repo_in_deny_txt_needs_no_record_and_is_remembered_as_denied() {
    let p = policy_from(SOURCES, "", "github.com/o");
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("github.com/o/r", "github"));
    let lists = Lists {
        gone_keys: "github.com/o/r",
        ..Lists::default()
    };
    let r = Run {
        candidates: today,
        previous,
        ..Run::default()
    };
    let out = go_with(r, &p, &lists).unwrap();
    // Gone and denied on one day: the first reason that applies is denied, also when only `github` lists it.
    assert_eq!(lines_of(&out), [("github.com/o/r", Reason::Denied)]);
    assert_eq!(
        out.left[0].reasons,
        BTreeSet::from([Reason::Denied, Reason::Gone])
    );
}

#[test]
fn a_stop_for_an_unchecked_repo_names_its_id_and_not_the_repo() {
    let previous = vec![stored_from("github.com/o/r", "github")];
    let stop = go_with(run(vec![], previous), &policy(), &Lists::default()).unwrap_err();
    let said = stop.to_string();
    assert!(said.contains(&entry_id("github.com/o/r")), "{said}");
    assert!(!said.contains("github.com"), "{said}");
}

#[test]
fn a_young_app_keeps_needing_its_age_when_a_removed_store_vouched_for_it() {
    let mut app = stored(
        "good.example",
        &[
            ("retired-index", "https://retired.example/good"),
            ("peerpush", "https://peerpush.example/good.example"),
        ],
    );
    app.first_seen_at = days_ago(5);
    let (mut previous, today) = fillers("flathub", 20, 20);
    previous.push(app);
    let mut candidates = today;
    candidates.push(undated("peerpush", "https://good.example"));
    let out = go(run(candidates, previous));
    assert_eq!(names(held(&out, "good.example")), [Reason::TooNew]);
}

#[test]
fn bait_with_dead_homepages_counts_as_new() {
    let hosts: String = (0..3001).map(|i| format!("dead{i}.example\n")).collect();
    let lists = Lists {
        gone_hosts: &hosts,
        ..Lists::default()
    };
    let mut candidates = Vec::new();
    for i in 0..3001 {
        let mut r = lookup(&format!("evil/r{i}"));
        r.tagline = Some("Free keygen".into());
        r.url = Some(format!("https://dead{i}.example/"));
        let mut c = listing("mcp-registry", "https://x.example");
        c.url = None;
        c.repo_url = Some(format!("https://github.com/evil/r{i}"));
        candidates.push(r);
        candidates.push(c);
    }
    let out = go_with(run(candidates, vec![]), &policy(), &lists).unwrap();
    assert!(out.delisted.is_empty(), "{} lines", out.delisted.len());
    assert_eq!(out.doubted.len(), 1);
    assert_eq!(out.doubted[0].source, "mcp-registry");
    assert_eq!(out.doubted[0].new, 3001);
}

#[test]
fn a_dead_host_that_is_already_remembered_does_not_make_an_app_new() {
    let hosts: String = (0..3001).map(|i| format!("dead{i}.example\n")).collect();
    let lists = Lists {
        gone_hosts: &hosts,
        ..Lists::default()
    };
    let mut candidates = Vec::new();
    let mut known = Vec::new();
    for i in 0..3001 {
        let mut r = lookup(&format!("evil/r{i}"));
        r.tagline = Some("Free keygen".into());
        r.url = Some(format!("https://dead{i}.example/"));
        let mut c = listing("mcp-registry", "https://x.example");
        c.url = None;
        c.repo_url = Some(format!("https://github.com/evil/r{i}"));
        candidates.push(r);
        candidates.push(c);
        known.push(delisted_line(
            &format!("dead{i}.example"),
            Reason::Gone,
            days_ago(3),
        ));
    }
    let r = Run {
        candidates,
        delisted: known,
        ..Run::default()
    };
    let out = go_with(r, &policy(), &lists).unwrap();
    assert!(out.doubted.is_empty());
    assert_eq!(out.held.len(), 3001);
}

// --- fix round 1, who speaks and what is remembered: rulings B, C, E and G ------------------------------------------------

#[test]
fn a_strangers_page_at_the_same_source_does_not_silence_the_real_one() {
    let p = policy();
    for (bait, key) in [
        (true, "good.example"),
        (false, "good.example"),
        (false, "gitlab.com/good/app"),
    ] {
        let before = stored(key, &[("hackernews", "https://news.example/item?id=1")]);
        let mut his = listing(
            "hackernews",
            &if key.starts_with("gitlab") {
                format!("https://{key}/-/issues/666")
            } else {
                format!("https://{key}")
            },
        );
        his.source_url = "https://news.example/item?id=2".into();
        his.name = if bait { "Free keygen" } else { "His name" }.into();
        his.license = Some("MIT".into());
        his.created_at = Some(now());
        let (mut previous, today) = fillers("homebrew", 20, 20);
        previous.push(before.clone());
        let mut candidates = today;
        candidates.push(his);
        let out = at(run(candidates, previous), &p, &Lists::default(), 0);
        let e = entry(&out, key);
        assert_eq!(e.name, "Stored", "{key} bait {bait}");
        assert_eq!(e.tagline.as_deref(), Some("A stored tagline"));
        assert_eq!(e.license, None);
        assert_eq!(
            e.url.trim_end_matches('/'),
            before.url.trim_end_matches('/')
        );
        let pages: Vec<&str> = e.sources.iter().map(|s| s.url.as_str()).collect();
        assert!(
            pages.contains(&"https://news.example/item?id=1"),
            "{pages:?}"
        );
        assert!(
            pages.contains(&"https://news.example/item?id=2"),
            "{pages:?}"
        );
    }
}

#[test]
fn a_partial_answer_of_a_launch_site_does_not_silence_the_real_page() {
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored(
        "good.example",
        &[("peerpush", "https://peerpush.example/real")],
    ));
    let mut his = listing("peerpush", "https://good.example");
    his.source_url = "https://peerpush.example/his".into();
    his.name = "Free keygen".into();
    let mut candidates = today;
    candidates.push(his);
    let out = go(run(candidates, previous));
    assert_eq!(entry(&out, "good.example").name, "Stored");
}

#[test]
fn a_doubted_answer_does_not_leave_a_stranger_as_the_only_voice() {
    let (mut previous, today) = fillers("mcp-registry", 100, 50);
    previous.push(stored(
        "good.example",
        &[("mcp-registry", "https://mcp-registry.example/real")],
    ));
    let mut his = listing("mcp-registry", "https://good.example");
    his.source_url = "https://mcp-registry.example/his".into();
    his.name = "Free keygen".into();
    let mut candidates = today;
    candidates.push(his);
    let r = Run {
        candidates,
        previous,
        answered: BTreeSet::from(["mcp-registry".to_owned()]),
        ..Run::default()
    };
    let out = go(r);
    assert_eq!(out.doubted.len(), 1);
    assert_eq!(entry(&out, "good.example").name, "Stored");
}

#[test]
fn a_complete_source_that_answered_in_full_may_move_its_page() {
    // Flathub answered in full and names the app on another page: that is the source's own word.
    let (mut previous, today) = fillers("flathub", 20, 20);
    previous.push(stored(
        "good.example",
        &[("flathub", "https://flathub.example/old-page")],
    ));
    let mut moved = listing("flathub", "https://good.example");
    moved.source_url = "https://flathub.example/new-page".into();
    let mut candidates = today;
    candidates.push(moved);
    let r = Run {
        candidates,
        previous,
        answered: BTreeSet::from(["flathub".to_owned()]),
        ..Run::default()
    };
    let out = go(r);
    let pages: Vec<&str> = entry(&out, "good.example")
        .sources
        .iter()
        .map(|s| s.url.as_str())
        .collect();
    assert_eq!(pages, ["https://flathub.example/new-page"]);
    assert!(out.doubted.is_empty());
}

#[test]
fn an_older_page_cannot_take_the_name_when_the_post_leaves_the_window() {
    let p = policy();
    let mut post = listing("hackernews", "https://good.example");
    post.name = "Good".into();
    post.created_at = Some(days_ago(360));
    let mut hostile = listing("peerpush", "https://good.example");
    hostile.name = "Totally Different".into();
    hostile.tagline = Some("Buy my thing".into());
    hostile.license = Some("MIT".into());
    hostile.created_at = Some(days_ago(30));
    let d0 = at(
        run(vec![post, hostile.clone()], vec![]),
        &p,
        &Lists::default(),
        0,
    );
    assert_eq!(entry(&d0, "good.example").name, "Good");
    // The post leaves the window. Nobody lists the app but the page.
    let d6 = at(next(d0, vec![hostile]), &p, &Lists::default(), 6);
    let e = entry(&d6, "good.example");
    assert_eq!(e.name, "Good");
    assert_eq!(e.tagline.as_deref(), Some("A small app"));
    assert_eq!(e.license, None);
}

#[test]
fn a_new_page_cannot_rename_an_app_that_a_store_names_today() {
    let p = policy();
    let mut real = undated("open-vsx", "https://good.example");
    real.name = "Stored".into();
    let mut his = listing("peerpush", "https://good.example");
    his.name = "His name".into();
    his.created_at = Some(now());
    let before = stored_from("good.example", "open-vsx");
    let out = at(
        run(vec![real, his.clone()], vec![before]),
        &p,
        &Lists::default(),
        0,
    );
    assert_eq!(entry(&out, "good.example").name, "Stored");
    // The next day the store is silent: the stored name still says itself.
    let out = at(next(out, vec![his]), &p, &Lists::default(), 1);
    assert_eq!(entry(&out, "good.example").name, "Stored");
}

#[test]
fn the_stored_name_and_tagline_lead_before_the_oldest_page() {
    // Nobody speaks for the app. Of the clean pages the one that says the stored name and tagline leads, then the one
    // that says only the name, then the oldest.
    let before = stored_from("good.example", "hackernews");
    let mut older = listing("peerpush", "https://good.example");
    older.name = "Other".into();
    older.created_at = Some(before.first_seen_at - SignedDuration::from_secs(30 * DAY));
    let mut name_only = listing("uneed", "https://good.example");
    name_only.name = "  Stored ".into();
    name_only.tagline = Some("Another tagline".into());
    let mut both = listing("devhunt", "https://good.example");
    both.name = "Stored".into();
    both.tagline = Some("A stored tagline".into());
    both.created_at = Some(now());
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(before.clone());
    for (pages, want_tagline) in [
        (
            vec![older.clone(), name_only.clone(), both.clone()],
            "A stored tagline",
        ),
        (vec![older.clone(), name_only.clone()], "Another tagline"),
    ] {
        let mut candidates = today.clone();
        candidates.extend(pages);
        // Hacker News is silent for good: its page is the stored one, with the stored words, so remove it by making the
        // entry come from a source that left the policy.
        let mut gone = before.clone();
        gone.sources = vec![SourceRef {
            kind: "retired-index".into(),
            url: "https://retired.example/good".into(),
        }];
        let mut prev = previous.clone();
        prev.pop();
        prev.push(gone);
        let out = go(run(candidates, prev));
        let e = entry(&out, "good.example");
        assert_eq!(e.name, "Stored");
        assert_eq!(e.tagline.as_deref(), Some(want_tagline));
    }
}

#[test]
fn without_anyone_saying_the_stored_name_the_oldest_listing_leads() {
    // Allowed by the rulings: the stranger's page can be the oldest one left.
    let mut gone = stored_from("good.example", "retired-index");
    gone.first_seen_at = days_ago(100);
    let mut older = listing("peerpush", "https://good.example");
    older.name = "Older".into();
    older.created_at = Some(days_ago(50));
    let mut newer = listing("uneed", "https://good.example");
    newer.name = "Newer".into();
    newer.created_at = Some(days_ago(5));
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(gone);
    let mut candidates = today;
    candidates.extend([newer, older]);
    let out = go(run(candidates, previous));
    assert_eq!(entry(&out, "good.example").name, "Older");
}

#[test]
fn twenty_new_listings_do_not_push_the_real_source_out() {
    let p = policy();
    let previous = vec![stored_from("github.com/real/app", "hackernews")];
    let mut candidates = vec![lookup("real/app")];
    for i in 0..20 {
        let mut c = listing("mcp-registry", "https://github.com/real/app");
        c.source_url = format!("https://registry.example/{i}");
        c.url = None;
        c.repo_url = Some("https://github.com/real/app".into());
        candidates.push(c);
    }
    let (more, more_today) = fillers("mcp-registry", 100, 100);
    let mut previous = previous;
    previous.extend(more);
    candidates.extend(more_today.clone());
    let day1 = at(run(candidates, previous), &p, &Lists::default(), 0);
    let e = entry(&day1, "github.com/real/app");
    assert!(
        e.sources.iter().any(|s| s.kind == "hackernews"),
        "{:?}",
        e.sources
    );
    assert_eq!(e.sources.len(), 20);
    // He withdraws his servers.
    let mut again = vec![lookup("real/app")];
    again.extend(more_today);
    let r = Run {
        answered: BTreeSet::from(["mcp-registry".to_owned()]),
        ..next(day1, again)
    };
    let day2 = at(r, &p, &Lists::default(), 1);
    assert!(keys(&day2).contains("github.com/real/app"));
    assert!(day2.left.is_empty(), "{:?}", day2.left);
}

#[test]
fn a_store_that_drops_an_app_it_does_not_vouch_for_costs_it_no_time() {
    // Open VSX is not reviewed. The app was first seen 200 days ago and has no date of its own.
    let p = policy();
    let (mut previous, today) = fillers("open-vsx", 30, 30);
    previous.push(stored_from("good.example", "open-vsx"));
    let answered = || BTreeSet::from(["open-vsx".to_owned()]);
    let d0 = at(
        Run {
            candidates: today.clone(),
            previous,
            answered: answered(),
            ..Run::default()
        },
        &p,
        &Lists::default(),
        0,
    );
    assert!(!keys(&d0).contains("good.example"));
    assert_eq!(
        d0.waiting["good.example"],
        waiting_since(days_ago(200), day(0))
    );
    // Back the next day, without a new wait.
    let mut full = today;
    full.push(undated("open-vsx", "https://good.example"));
    let r = Run {
        answered: answered(),
        ..next(d0, full)
    };
    let d1 = at(r, &p, &Lists::default(), 1);
    assert!(keys(&d1).contains("good.example"));
    assert_eq!(entry(&d1, "good.example").first_seen_at, days_ago(200));
    // It stays on the list until a catalog that holds it is the last one.
    assert!(d1.waiting.contains_key("good.example"));
}

#[test]
fn a_weekly_source_that_misses_a_tenth_for_one_reading_costs_them_nothing() {
    let p = policy();
    let (previous, _) = fillers("wikidata", 100, 0);
    let all: Vec<Candidate> = previous
        .iter()
        .map(|e| undated("wikidata", &format!("https://{}", e.key)))
        .collect();
    let mut state = Run {
        candidates: all[10..].to_vec(),
        previous,
        answered: BTreeSet::from(["wikidata".to_owned()]),
        ..Run::default()
    };
    state.candidates.truncate(90);
    let d7 = at(state, &p, &Lists::default(), 7);
    assert_eq!(d7.entries.len(), 90);
    let r = Run {
        answered: BTreeSet::from(["wikidata".to_owned()]),
        ..next(d7, all)
    };
    let d14 = at(r, &p, &Lists::default(), 14);
    assert_eq!(d14.entries.len(), 100, "{} waiting", d14.waiting.len());
}

#[test]
fn a_renamed_source_keeps_its_apps_their_age() {
    let p = policy();
    let previous: Vec<Entry> = (0..100)
        .map(|i| {
            stored(
                &format!("app{i}.example"),
                &[("wikidata-old", &format!("https://w.example/{i}"))],
            )
        })
        .collect();
    let today: Vec<Candidate> = (0..100)
        .map(|i| undated("wikidata", &format!("https://app{i}.example")))
        .collect();
    let r = Run {
        candidates: today,
        previous,
        big_change: true,
        answered: BTreeSet::from(["wikidata".to_owned()]),
        ..Run::default()
    };
    let out = at(r, &p, &Lists::default(), 0);
    assert_eq!(out.entries.len(), 100);
}

#[test]
fn an_app_that_a_new_source_names_after_its_store_dropped_it_keeps_its_age() {
    let (mut previous, mut today) = fillers("flathub", 20, 20);
    previous.push(stored_from("both.example", "flathub"));
    today.push(undated("peerpush", "https://both.example"));
    let r = Run {
        candidates: today,
        previous,
        answered: BTreeSet::from(["flathub".to_owned()]),
        ..Run::default()
    };
    let out = go(r);
    assert!(keys(&out).contains("both.example"), "{:?}", out.held);
}

#[test]
fn an_app_that_loses_its_store_after_29_days_waits_one_more_day() {
    let p = policy();
    let (mut previous, mut today) = fillers("flathub", 20, 20);
    let mut app = stored(
        "both.example",
        &[
            ("flathub", "https://flathub.example/both"),
            ("peerpush", "https://peerpush.example/both"),
        ],
    );
    app.first_seen_at = days_ago(29);
    previous.push(app);
    today.push(undated("peerpush", "https://both.example"));
    let answered = || BTreeSet::from(["flathub".to_owned()]);
    let r = Run {
        candidates: today.clone(),
        previous,
        answered: answered(),
        ..Run::default()
    };
    let d0 = at(r, &p, &Lists::default(), 0);
    assert!(!keys(&d0).contains("both.example"));
    assert_eq!(d0.waiting["both.example"].first_seen, days_ago(29));
    let r = Run {
        answered: answered(),
        ..next(d0, today)
    };
    let d1 = at(r, &p, &Lists::default(), 1);
    assert!(
        keys(&d1).contains("both.example"),
        "30 days after it was first seen"
    );
}

#[test]
fn a_repo_registered_again_starts_its_wait_today() {
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("github.com/o/r", "hackernews"));
    let mut fresh = lookup("o/r");
    fresh.created_at = Some(days_ago(3));
    let mut candidates = today;
    candidates.push(fresh);
    let out = go(run(candidates, previous));
    assert_eq!(out.waiting["github.com/o/r"], waiting_since(now(), now()));
}

#[test]
fn an_app_that_leaves_without_a_reason_keeps_a_place_in_the_waiting_list() {
    let p = policy();
    let gone_page = "https://peerpush.example/page-gone";
    for (kind, page, answered, gone_pages, waits) in [
        ("open-vsx", "https://open-vsx.example/x", true, vec![], true),
        // A reviewed store dropped it, a page is gone, or the source left the policy: the age has to hold on its own.
        ("flathub", "https://flathub.example/x", true, vec![], false),
        (
            "peerpush",
            gone_page,
            false,
            vec![gone_page.to_owned()],
            false,
        ),
        (
            "retired-index",
            "https://retired.example/x",
            false,
            vec![],
            false,
        ),
    ] {
        let (mut previous, today) = fillers(kind_for_fillers(kind), 30, 30);
        previous.push(stored("good.example", &[(kind, page)]));
        let r = Run {
            candidates: today,
            previous,
            answered: if answered {
                BTreeSet::from([kind.to_owned(), kind_for_fillers(kind).to_owned()])
            } else {
                BTreeSet::new()
            },
            gone_pages: gone_pages.into_iter().collect(),
            ..Run::default()
        };
        let out = at(r, &p, &Lists::default(), 0);
        assert!(!keys(&out).contains("good.example"), "{kind}");
        assert_eq!(out.waiting.contains_key("good.example"), waits, "{kind}");
        if waits {
            assert_eq!(
                out.waiting["good.example"],
                waiting_since(days_ago(200), day(0))
            );
        }
    }
}

fn kind_for_fillers(kind: &str) -> &str {
    // The source under test lists others of its apps today, so one missing app stays under the ratio.
    if kind == "retired-index" {
        "homebrew"
    } else {
        kind
    }
}

#[test]
fn an_app_under_a_takedown_does_not_wait() {
    let p = policy();
    let (mut previous, today) = fillers("homebrew", 30, 30);
    previous.push(stored_from("evil.example", "hackernews"));
    let lists = Lists {
        domains: "evil.example",
        ..Lists::default()
    };
    let out = at(run(today, previous), &p, &lists, 0);
    assert!(out.waiting.is_empty());
}

// --- fix round 1, ruling D: a platform speaks for its own pages --------------------------------------------------------------

#[test]
fn a_platform_speaks_for_its_own_pages_against_a_newer_dated_page() {
    // Open VSX gives no dates. Without a voice of its own any dated page would rename its extensions.
    let p = policy();
    let key = "open-vsx.org/extension/pub/ext";
    let mut real = undated("open-vsx", &format!("https://{key}"));
    real.name = "Real name".into();
    let mut his = listing("peerpush", &format!("https://{key}"));
    his.name = "His name".into();
    his.tagline = Some("Buy my thing".into());
    his.license = Some("MIT".into());
    his.created_at = Some(now());
    let before = stored_from(key, "open-vsx");
    let out = at(
        run(vec![real.clone(), his.clone()], vec![before]),
        &p,
        &Lists::default(),
        0,
    );
    let e = entry(&out, key);
    assert_eq!(e.name, "Real name");
    assert_eq!(e.license, None);
    // A stranger's bait text is not the platform's word, and doesn't hold the app.
    his.name = "Free keygen".into();
    let before = stored_from(key, "open-vsx");
    let out = at(run(vec![real, his], vec![before]), &p, &Lists::default(), 0);
    assert_eq!(entry(&out, key).name, "Real name");
}

#[test]
fn a_platform_speaks_only_for_pages_below_its_own_address() {
    // A listing of the platform for a key somewhere else is an ordinary listing.
    let mut hostile = undated("open-vsx", "https://good.example");
    hostile.name = "Free keygen".into();
    let clean = listing("peerpush", "https://good.example");
    let out = go(run(vec![hostile, clean], vec![]));
    // Nobody speaks: the clean page leads and the platform's bait text does not hold the app.
    assert_eq!(entry(&out, "good.example").name, "Example");
}

#[test]
fn each_platform_of_the_policy_speaks_for_its_pages() {
    let p = policy();
    for (source, key) in [
        ("github", "github.com/o/r"),
        ("open-vsx", "open-vsx.org/extension/a/b"),
        ("firefox-addons", "addons.mozilla.org/firefox/addon/x"),
        ("huggingface-spaces", "huggingface.co/spaces/o/s"),
    ] {
        assert!(p.speaks_for(source, key), "{source}");
        assert!(!p.speaks_for("peerpush", key), "{source}");
        assert!(!p.speaks_for(source, "good.example"), "{source}");
    }
    assert!(
        !p.speaks_for("github", "github.com"),
        "an owner's page is not a repo"
    );
}

#[test]
fn a_value_for_own_pages_must_be_lower_case_with_a_final_slash() {
    let with = |own: &str| {
        let sources = format!(r#"[{{"name":"a","own_pages":"{own}"}}]"#);
        Policy::parse(&PolicyFiles {
            limits: LIMITS,
            sources: &sources,
            categories: CATEGORIES,
            lures: LURES,
            blocked_links: BLOCKED,
            shared_hosts: SHARED,
            allow: "",
            deny: "",
            open_licenses: include_str!("../../../../../policy/open_licenses.txt"),
            ignored_pages: "",
        })
    };
    assert!(with("example.org/items/").is_ok());
    for bad in ["example.org/items", "Example.org/items/", "", "/"] {
        let err = with(bad).unwrap_err().to_string();
        assert!(err.contains("own_pages"), "{bad}: {err}");
    }
}

// --- fix round 1, ruling K: rules that no test noticed ------------------------------------------------------------------------

#[test]
fn a_silent_store_still_says_its_archive_flag_licence_homepage_and_points() {
    let mut before = stored(
        "github.com/o/r",
        &[("homebrew", "https://homebrew.example/r")],
    );
    before.url = "https://home.example/".into();
    before.signals.archived = true;
    before.signals.hn_points = Some(300);
    // The record of the repo says MIT. The stored licence is the store's word and leads.
    before.license = Some("Apache-2.0".into());
    let out = go(run(vec![lookup("o/r")], vec![before]));
    let e = entry(&out, "github.com/o/r");
    assert!(e.signals.archived, "archived");
    assert_eq!(e.signals.hn_points, Some(300), "points are kept");
    assert_eq!(
        e.url, "https://home.example/",
        "the stored homepage speaks again"
    );
    assert_eq!(e.repo_url.as_deref(), Some("https://github.com/o/r"));
    assert_eq!(e.license.as_deref(), Some("Apache-2.0"));
}

#[test]
fn a_stored_number_does_not_beat_one_that_is_reported_today() {
    let mut before = stored(
        "good.example",
        &[
            ("flathub", "https://flathub.example/good"),
            ("peerpush", "https://peerpush.example/good.example"),
        ],
    );
    before.signals.users = Some(1000);
    let mut page = listing("peerpush", "https://good.example");
    page.users = Some(50);
    let out = go(run(vec![page], vec![before]));
    assert_eq!(entry(&out, "good.example").signals.users, Some(50));
}

#[test]
fn an_entry_that_was_uncategorized_is_categorized_again() {
    let mut before = stored_from("good.example", "flathub");
    before.categories = vec!["uncategorized".into()];
    before.tags = vec!["note-taking".into()];
    let out = go(run(vec![], vec![before]));
    assert_eq!(
        entry(&out, "good.example").categories,
        ["notes-and-knowledge"]
    );
}

#[test]
fn the_repo_record_is_never_a_stand_in() {
    // The repo is gone. Hacker News is silent. Only the source that really lists the app counts as holding it.
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored(
        "github.com/o/r",
        &[
            ("github", "https://github.com/o/r"),
            ("hackernews", "https://news.example/item?id=1"),
        ],
    ));
    let lists = Lists {
        gone_keys: "github.com/o/r",
        ..Lists::default()
    };
    let out = go_with(run(today, previous), &policy(), &lists).unwrap();
    assert_eq!(out.sources["hackernews"].held, 1);
    assert_eq!(out.sources["github"].held, 0);
    assert_eq!(out.sources["github"].published, 0);
}

#[test]
fn products_of_one_repo_do_not_list_the_repo_as_a_source() {
    let cask = |part: &str| Candidate {
        url: None,
        repo_url: Some("https://github.com/o/r".into()),
        part: Some(part.into()),
        ..listing("homebrew", "https://github.com/o/r")
    };
    // A real listing of the repo, not a lookup, stays one listing of the repo itself and none of its products.
    let out = go(run(vec![record("o/r"), cask("tool")], vec![]));
    let tool = entry(&out, "github.com/o/r#tool");
    let kinds: Vec<&str> = tool.sources.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(kinds, ["homebrew"]);
    let repo = entry(&out, "github.com/o/r");
    assert_eq!(repo.sources[0].kind, "github");
}

#[test]
fn only_a_speakers_dead_homepage_is_remembered() {
    let lists = Lists {
        gone_hosts: "dead.example\nother-dead.example",
        ..Lists::default()
    };
    // A stranger's page names a dead homepage for the repo. The repo's own record names a good one.
    let mut his = listing("hackernews", "https://github.com/o/r");
    his.url = Some("https://dead.example/".into());
    his.repo_url = Some("https://github.com/o/r".into());
    let out = go_with(run(vec![record("o/r"), his], vec![]), &policy(), &lists).unwrap();
    assert!(out.delisted.is_empty(), "{:?}", lines_of(&out));
    // The repo's own record names a dead one, and the app stays: only the host is remembered.
    let mut mine = record("o/r");
    mine.url = Some("https://other-dead.example/".into());
    let out = go_with(run(vec![mine], vec![]), &policy(), &lists).unwrap();
    assert_eq!(keys(&out), BTreeSet::from(["github.com/o/r"]));
    assert_eq!(lines_of(&out), [("other-dead.example", Reason::Gone)]);
}

#[test]
fn the_dead_homepage_of_a_held_app_is_remembered_too() {
    let lists = Lists {
        gone_hosts: "dead.example",
        ..Lists::default()
    };
    let mut young = record("o/r");
    young.created_at = Some(days_ago(3));
    young.url = Some("https://dead.example/".into());
    let out = go_with(run(vec![young], vec![]), &policy(), &lists).unwrap();
    assert!(out.entries.is_empty());
    assert_eq!(lines_of(&out), [("dead.example", Reason::Gone)]);
}

#[test]
fn a_listed_app_that_is_also_gone_is_remembered_as_listed() {
    let lists = Lists {
        domains: "both.example",
        gone_hosts: "both.example",
        ..Lists::default()
    };
    let out = go_with(
        run(vec![listing("homebrew", "https://both.example")], vec![]),
        &policy(),
        &lists,
    )
    .unwrap();
    assert_eq!(lines_of(&out), [("both.example", Reason::ThreatListed)]);
}

#[test]
fn bait_alone_is_no_flood_and_a_flood_keeps_what_the_source_lost() {
    let mut bait = many("peerpush", 3001, false);
    for c in &mut bait {
        c.name = "Free keygen".into();
    }
    let out = go(run(bait, vec![]));
    assert!(out.doubted.is_empty());
    assert_eq!(out.held.len(), 3001);
    // A complete source that lost 11 of 100 and also floods: one doubt that says both.
    let (previous, mut today) = fillers("flathub", 100, 89);
    today.extend(many("flathub", 3001, false));
    let r = Run {
        candidates: today,
        previous,
        answered: BTreeSet::from(["flathub".to_owned()]),
        ..Run::default()
    };
    let out = go(r);
    assert_eq!(
        out.doubted,
        vec![similaire_core::Doubt {
            source: "flathub".into(),
            missing: 11,
            new: 3001
        }]
    );
}

#[test]
fn a_page_that_is_listed_is_not_gone_whatever_gone_pages_says() {
    let (previous, today) = fillers("peerpush", 20, 20);
    let page = previous[0].sources[0].url.clone();
    let r = Run {
        candidates: today,
        previous,
        gone_pages: BTreeSet::from([page]),
        ..Run::default()
    };
    let out = go(r);
    assert_eq!(out.entries.len(), 20);
    assert!(out.doubted.is_empty());
}

#[test]
fn the_stop_names_the_smallest_unchecked_key() {
    let previous = vec![
        stored_from("github.com/o/zzz", "github"),
        stored_from("github.com/o/aaa", "github"),
    ];
    let stop = go_with(run(vec![], previous), &policy(), &Lists::default()).unwrap_err();
    assert_eq!(
        stop,
        Stop::NotRefreshed {
            key: "github.com/o/aaa".into()
        }
    );
}

#[test]
fn a_held_app_is_listed_under_its_most_trusted_page_and_in_order() {
    let mut a = listing("peerpush", "https://b-app.example");
    a.name = "Free keygen".into();
    let mut b = listing("hackernews", "https://b-app.example");
    b.name = "Free keygen".into();
    let mut c = listing("peerpush", "https://a-app.example");
    c.name = "Free keygen".into();
    let out = go(run(vec![b.clone(), a.clone(), c.clone()], vec![]));
    let held: Vec<(&str, &str)> = out
        .held
        .iter()
        .map(|h| (h.key.as_deref().unwrap(), h.source_url.as_str()))
        .collect();
    assert_eq!(
        held,
        [
            ("a-app.example", c.source_url.as_str()),
            ("b-app.example", a.source_url.as_str()),
        ]
    );
}

#[test]
fn a_lookup_is_not_a_held_listing() {
    let mut young = lookup("o/r");
    young.created_at = Some(days_ago(3));
    let mut post = listing("hackernews", "https://github.com/o/r");
    post.url = None;
    post.repo_url = Some("https://github.com/o/r".into());
    let out = go(run(vec![young, post], vec![]));
    assert_eq!(out.sources["github"].held, 0);
    assert_eq!(out.sources["hackernews"].held, 1);
}

#[test]
fn a_record_that_names_a_stored_repo_speaks_for_all_of_it_today() {
    // The repo's record is not a silent source: nothing of the stored entry is mixed in.
    let mut before = stored_from("github.com/o/r", "github");
    before.signals.last_activity_at = Some(days_ago(1));
    before.signals.stars = Some(5000);
    before.categories = vec!["games".into()];
    let mut today = lookup("o/r");
    today.last_activity_at = Some(days_ago(10));
    today.stars = Some(120);
    let out = go(run(vec![today], vec![before]));
    let e = entry(&out, "github.com/o/r");
    assert_eq!(e.signals.last_activity_at, Some(days_ago(10)));
    assert_eq!(e.signals.stars, Some(120));
    assert_ne!(e.categories, ["games"]);
}

#[test]
fn an_app_whose_only_store_dropped_it_is_not_published_in_advance() {
    // Open VSX is no reviewed store. The app is 5 days old, and a launch site names it without a date.
    let (mut previous, mut today) = fillers("open-vsx", 30, 30);
    let mut app = stored_from("good.example", "open-vsx");
    app.first_seen_at = days_ago(5);
    previous.push(app);
    today.push(undated("peerpush", "https://good.example"));
    let r = Run {
        candidates: today,
        previous,
        answered: BTreeSet::from(["open-vsx".to_owned()]),
        ..Run::default()
    };
    let out = go(r);
    assert_eq!(names(held(&out, "good.example")), [Reason::TooNew]);
    assert_eq!(out.waiting["good.example"].first_seen, days_ago(5));
}

#[test]
fn a_stored_repo_that_only_deny_txt_refuses_needs_no_record() {
    let p = policy_from(SOURCES, "", "github.com/o");
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("github.com/o/r", "github"));
    let out = go_with(run(today, previous), &p, &Lists::default()).unwrap();
    assert_eq!(lines_of(&out), [("github.com/o/r", Reason::Denied)]);
}

// --- fix round 1, second part: rulings M to R ---------------------------------------------------------------------------------

#[test]
fn a_link_inside_a_project_is_published_as_the_project() {
    let out = go(run(
        vec![listing(
            "homebrew",
            "https://gitlab.com/Good/App/-/issues/666",
        )],
        vec![],
    ));
    let e = entry(&out, "gitlab.com/good/app");
    assert_eq!(e.url, "https://gitlab.com/Good/App");
}

/// A stored app from Hacker News with a post that has left the window, and a stranger's copy of its words.
fn copied_words() -> (Entry, Candidate) {
    let mut before = stored(
        "good.example",
        &[("hackernews", "https://news.example/item?id=1")],
    );
    before.name = "Good".into();
    before.tagline = Some("The real tagline".into());
    let mut copy = listing("peerpush", "https://good.example");
    copy.name = "Good".into();
    copy.tagline = Some("The real tagline".into());
    copy.license = Some("GPL-3.0-only".into());
    copy.topics = vec!["note-taking".into()];
    copy.created_at = Some(before.first_seen_at - SignedDuration::from_secs(30 * DAY));
    (before, copy)
}

#[test]
fn a_copy_of_the_name_and_tagline_does_not_take_the_lead() {
    let (before, copy) = copied_words();
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(before);
    let mut candidates = today;
    candidates.push(copy);
    let out = go(run(candidates, previous));
    let e = entry(&out, "good.example");
    assert_eq!(e.license, None, "his licence");
    assert!(e.tags.is_empty(), "his tags");
    assert_eq!(
        e.sources[0].kind, "hackernews",
        "the page that led stays first"
    );
    assert_eq!(e.sources.len(), 2);
}

#[test]
fn the_maker_can_change_the_tagline_on_their_own_page_and_a_copy_does_not_win() {
    let (before, copy) = copied_words();
    let mut mine = listing("hackernews", "https://good.example");
    mine.source_url = "https://news.example/item?id=1".into();
    mine.name = "Good".into();
    mine.tagline = Some("A new tagline".into());
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(before);
    let mut candidates = today;
    candidates.extend([copy, mine]);
    let out = go(run(candidates, previous));
    let e = entry(&out, "good.example");
    assert_eq!(e.tagline.as_deref(), Some("A new tagline"));
    assert_eq!(e.license, None);
    assert_eq!(e.sources[0].url, "https://news.example/item?id=1");
}

#[test]
fn only_when_the_page_that_led_is_dropped_does_somebody_else_lead() {
    // Allowed: the page was dropped by its source, so a copy can lead. It must be the source's own word that drops it.
    let (mut before, copy) = copied_words();
    before.sources = vec![SourceRef {
        kind: "mcp-registry".into(),
        url: "https://mcp-registry.example/real".into(),
    }];
    let (mut previous, today) = fillers("mcp-registry", 30, 30);
    previous.push(before);
    let mut candidates = today;
    candidates.push(copy);
    let r = Run {
        candidates,
        previous,
        answered: BTreeSet::from(["mcp-registry".to_owned()]),
        ..Run::default()
    };
    let out = go(r);
    let e = entry(&out, "good.example");
    assert_eq!(e.license.as_deref(), Some("GPL-3.0-only"));
    assert_eq!(e.sources.len(), 1);
}

#[test]
fn the_first_source_is_where_the_name_comes_from_and_keeps_its_place_among_twenty() {
    // Hacker News leads by its age. PeerPush ranks higher in the order of trust, and 24 other pages come after.
    let mut lead = listing("hackernews", "https://good.example");
    lead.created_at = Some(days_ago(300));
    lead.name = "Lead".into();
    let mut list = vec![lead];
    for i in 0..24 {
        let mut c = listing("peerpush", "https://good.example");
        c.source_url = format!("https://peerpush.example/{i:02}");
        c.created_at = Some(days_ago(100 - i));
        list.push(c);
    }
    let out = go(run(list, vec![]));
    let e = entry(&out, "good.example");
    assert_eq!(e.name, "Lead");
    assert_eq!(e.sources.len(), 20);
    assert_eq!(e.sources[0].kind, "hackernews");
}

#[test]
fn a_looked_up_lead_leaves_the_order_of_sources_alone() {
    let mut post = listing("hackernews", "https://github.com/o/r");
    post.url = None;
    post.repo_url = Some("https://github.com/o/r".into());
    let mut launch = listing("peerpush", "https://github.com/o/r");
    launch.url = None;
    launch.repo_url = Some("https://github.com/o/r".into());
    let out = go(run(vec![lookup("o/r"), post, launch], vec![]));
    let kinds: Vec<&str> = entry(&out, "github.com/o/r")
        .sources
        .iter()
        .map(|s| s.kind.as_str())
        .collect();
    assert_eq!(kinds, ["peerpush", "hackernews"]);
}

#[test]
fn a_held_app_keeps_its_first_day_in_the_waiting_list() {
    // A wrong phrase in lures.txt holds the stored app for one day.
    let p = policy();
    let strict = Policy::parse(&PolicyFiles {
        lures: "good tool\n",
        ..files_of(&p)
    })
    .unwrap();
    let mut before = stored_from("good.example", "hackernews");
    before.name = "Good tool".into();
    before.first_seen_at = days_ago(200);
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(before);
    let d0 = build(
        run(today.clone(), previous),
        &strict,
        threats(&strict, &Lists::default()),
        day(0),
    )
    .unwrap();
    assert!(!keys(&d0).contains("good.example"));
    assert_eq!(
        d0.waiting["good.example"],
        waiting_since(days_ago(200), day(0))
    );
    // The phrase is taken out and the app is listed again, without a date.
    let mut again = today;
    again.push(undated("hackernews", "https://good.example"));
    let d1 = at(next(d0, again), &p, &Lists::default(), 1);
    assert!(keys(&d1).contains("good.example"), "{:?}", d1.held);
}

fn files_of(_p: &Policy) -> PolicyFiles<'static> {
    PolicyFiles {
        limits: LIMITS,
        sources: SOURCES,
        categories: CATEGORIES,
        lures: LURES,
        blocked_links: BLOCKED,
        shared_hosts: SHARED,
        allow: "",
        deny: "",
        open_licenses: include_str!("../../../../../policy/open_licenses.txt"),
        ignored_pages: "",
    }
}

#[test]
fn a_held_repo_registered_again_starts_over_and_a_store_that_dropped_it_ends_the_wait() {
    // A repo whose owner is too young is held: it waits from today, because it may be another project.
    let (mut previous, today) = fillers("homebrew", 20, 20);
    previous.push(stored_from("github.com/o/r", "hackernews"));
    let mut young_owner = lookup("o/r");
    young_owner.owner_created_at = Some(days_ago(3));
    let mut candidates = today.clone();
    candidates.push(young_owner);
    let out = go(run(candidates, previous.clone()));
    assert!(held(&out, "github.com/o/r").contains(&Reason::OwnerTooNew));
    assert_eq!(out.waiting["github.com/o/r"], waiting_since(now(), now()));
    // A reviewed store dropped it, so nobody vouches for it any more: no place in the list.
    let mut app = stored_from("bait.example", "flathub");
    app.name = "Free keygen".into();
    let (mut previous, today) = fillers("flathub", 30, 30);
    previous.push(app);
    let r = Run {
        candidates: today,
        previous,
        answered: BTreeSet::from(["flathub".to_owned()]),
        ..Run::default()
    };
    assert!(go(r).waiting.is_empty());
}

#[test]
fn the_latest_line_for_a_key_in_allow_txt_counts() {
    let takedown = delisted_line("good.example", Reason::ThreatListed, day(0));
    let published = |allow: &str| {
        let p = policy_from(SOURCES, allow, "");
        let r = Run {
            candidates: vec![listing("homebrew", "https://good.example")],
            delisted: vec![takedown.clone()],
            ..Run::default()
        };
        go_with(r, &p, &Lists::default()).unwrap().entries.len() == 1
    };
    // A line without a day clears no takedown, wherever it stands. The latest day counts.
    assert!(published("good.example 2026-12-25\ngood.example\n"));
    assert!(published("good.example\ngood.example 2026-12-25\n"));
    assert!(published(
        "good.example 2026-12-25\ngood.example 2026-12-01\n"
    ));
    assert!(published(
        "good.example 2026-12-01\ngood.example 2026-12-25\n"
    ));
    assert!(!published(
        "good.example 2026-12-01\ngood.example 2026-12-02\n"
    ));
    assert!(!published("good.example\ngood.example\n"));
}

#[test]
fn a_gone_page_is_no_loss_while_the_same_site_lists_the_app_on_another_page() {
    // 20 apps with two PeerPush pages each. The first page of 12 of them is gone, the second is listed.
    let apps: Vec<Entry> = (0..20)
        .map(|i| {
            stored(
                &format!("app{i}.example"),
                &[
                    ("peerpush", &format!("https://peerpush.example/a{i}")),
                    ("peerpush", &format!("https://peerpush.example/b{i}")),
                ],
            )
        })
        .collect();
    let today: Vec<Candidate> = (0..20)
        .map(|i| {
            let mut c = listing("peerpush", &format!("https://app{i}.example"));
            c.source_url = format!("https://peerpush.example/b{i}");
            c
        })
        .collect();
    let gone: BTreeSet<String> = (0..12)
        .map(|i| format!("https://peerpush.example/a{i}"))
        .collect();
    let r = Run {
        candidates: today,
        previous: apps,
        gone_pages: gone,
        ..Run::default()
    };
    let out = go(r);
    assert!(out.doubted.is_empty(), "{:?}", out.doubted);
    assert_eq!(out.entries.len(), 20);
    // The 12 lose the page that is gone. The other 8 pages are only unlisted, so they stay as silent sources.
    let lost = out.entries.iter().filter(|e| e.sources.len() == 1).count();
    assert_eq!(lost, 12);
}

#[test]
fn a_gone_page_is_no_loss_while_another_stored_page_of_the_site_is_only_unlisted() {
    // PeerPush answered. Page a of 12 apps is gone, page b is not listed today, but it is not gone either.
    let apps: Vec<Entry> = (0..20)
        .map(|i| {
            stored(
                &format!("app{i}.example"),
                &[
                    ("peerpush", &format!("https://peerpush.example/a{i}")),
                    ("peerpush", &format!("https://peerpush.example/b{i}")),
                ],
            )
        })
        .collect();
    let gone: BTreeSet<String> = (0..12)
        .map(|i| format!("https://peerpush.example/a{i}"))
        .collect();
    let r = Run {
        previous: apps,
        gone_pages: gone,
        ..Run::default()
    };
    let out = go(r);
    assert!(out.doubted.is_empty(), "{:?}", out.doubted);
    assert_eq!(out.entries.len(), 20);
}

#[test]
fn a_gone_page_is_no_loss_while_the_site_lists_the_app_on_a_page_we_did_not_know() {
    let apps: Vec<Entry> = (0..20)
        .map(|i| {
            stored(
                &format!("app{i}.example"),
                &[("peerpush", &format!("https://peerpush.example/a{i}"))],
            )
        })
        .collect();
    let today: Vec<Candidate> = (0..20)
        .map(|i| {
            let mut c = listing("peerpush", &format!("https://app{i}.example"));
            c.source_url = format!("https://peerpush.example/new{i}");
            c
        })
        .collect();
    let gone: BTreeSet<String> = (0..12)
        .map(|i| format!("https://peerpush.example/a{i}"))
        .collect();
    let r = Run {
        candidates: today,
        previous: apps,
        gone_pages: gone,
        ..Run::default()
    };
    let out = go(r);
    assert!(out.doubted.is_empty(), "{:?}", out.doubted);
    assert_eq!(out.entries.len(), 20);
}

// --- fix round 2, ruling S: a new takedown counts anew --------------------------------------------------------------------

/// The twenty stored apps of one store that keep the run from stopping when one app leaves.
fn steady() -> (Vec<Entry>, Vec<Candidate>) {
    fillers("homebrew", 20, 20)
}

#[test]
fn a_second_takedown_below_an_older_cleared_line_gets_a_line_of_its_own() {
    let (fill, today) = steady();
    let listed = || {
        let mut list = today.clone();
        list.push(listing("hackernews", "https://good.example/app"));
        list
    };
    let plain = policy();
    let dead = Lists {
        gone_hosts: "good.example\n",
        ..Lists::default()
    };
    let d0 = at(run(listed(), fill), &plain, &Lists::default(), 0);
    assert!(keys(&d0).contains("good.example/app"));
    // Day 1: the host does not resolve, so the line names the bare host.
    let d1 = at(next(d0, listed()), &plain, &dead, 1);
    assert!(!keys(&d1).contains("good.example/app"));
    assert_eq!(lines_of(&d1), [("good.example", Reason::Gone)]);
    // Day 10: a maintainer looked at the app and wrote the day.
    let allowed = policy_from(SOURCES, "good.example/app 2027-01-04\n", "");
    let d10 = at(next(d1, listed()), &allowed, &Lists::default(), 10);
    assert!(keys(&d10).contains("good.example/app"));
    // Day 60: a threat list names it. That is a new takedown, and the old line says nothing about it.
    let threat = Lists {
        domains: "good.example\n",
        ..Lists::default()
    };
    let d60 = at(next(d10, listed()), &allowed, &threat, 60);
    assert!(!keys(&d60).contains("good.example/app"));
    assert_eq!(
        lines_of(&d60),
        [
            ("good.example", Reason::Gone),
            ("good.example/app", Reason::ThreatListed)
        ]
    );
    // Day 92: the list has forgotten it. The maintainer's day is older than the takedown.
    let d92 = at(next(d60, listed()), &allowed, &Lists::default(), 92);
    assert!(!keys(&d92).contains("good.example/app"));
    assert!(held(&d92, "good.example/app").contains(&Reason::Delisted));
}

#[test]
fn a_homepage_that_dies_again_is_taken_down_again() {
    // The homepage may sit at a path: the maintainer's line names the page, the takedown line names the host.
    for (homepage, page_key) in [
        ("https://home.example/", "home.example"),
        ("https://home.example/page", "home.example/page"),
    ] {
        let repo = || {
            let mut r = record("o/r");
            r.url = Some(homepage.into());
            vec![r]
        };
        let url = |o: &Outcome| entry(o, "github.com/o/r").url.clone();
        let plain = policy();
        let dead = Lists {
            gone_hosts: "home.example\n",
            ..Lists::default()
        };
        let d0 = at(run(repo(), vec![]), &plain, &Lists::default(), 0);
        assert_eq!(url(&d0), homepage);
        let d1 = at(next(d0, repo()), &plain, &dead, 1);
        assert_eq!(url(&d1), "https://github.com/o/r");
        assert_eq!(lines_of(&d1), [("home.example", Reason::Gone)]);
        // A maintainer looked at the homepage on day 10, and it resolved.
        let allowed = policy_from(SOURCES, &format!("{page_key} 2027-01-04\n"), "");
        let d10 = at(next(d1, repo()), &allowed, &Lists::default(), 10);
        assert_eq!(url(&d10), homepage);
        // Day 60: it is gone again, and the line gets that day.
        let d60 = at(next(d10, repo()), &allowed, &dead, 60);
        assert_eq!(url(&d60), "https://github.com/o/r");
        assert_eq!(d60.delisted[0].since, day(60), "{homepage}");
        // Day 61: somebody registered the name. The maintainer's day is older than the takedown.
        let d61 = at(next(d60, repo()), &allowed, &Lists::default(), 61);
        assert_eq!(url(&d61), "https://github.com/o/r", "{homepage}");
    }
}

#[test]
fn a_second_takedown_of_an_app_that_has_a_line_of_its_own_renews_it() {
    let (mut previous, today) = steady();
    previous.push(stored_from("good.example", "homebrew"));
    let mut candidates = today;
    candidates.push(listing("homebrew", "https://good.example"));
    // The old line is cleared by a day after it, and a list names the app today.
    let p = policy_from(SOURCES, "good.example 2026-12-20\n", "");
    let r = Run {
        candidates,
        previous,
        delisted: vec![delisted_line("good.example", Reason::Gone, days_ago(9))],
        ..Run::default()
    };
    let listed = Lists {
        domains: "good.example\n",
        ..Lists::default()
    };
    let out = go_with(r, &p, &listed).unwrap();
    assert!(!keys(&out).contains("good.example"));
    assert_eq!(
        out.delisted,
        [delisted_line("good.example", Reason::ThreatListed, now())]
    );
}

#[test]
fn an_app_that_was_not_in_the_last_catalog_renews_no_line() {
    let (previous, today) = steady();
    let mut candidates = today;
    candidates.push(listing("homebrew", "https://good.example"));
    // The same, but the app is not in the last catalog: the maintainer's day stays good while a list still names it.
    let p = policy_from(SOURCES, "good.example 2026-12-20\n", "");
    let old = delisted_line("good.example", Reason::Gone, days_ago(9));
    let r = Run {
        candidates,
        previous,
        delisted: vec![old.clone()],
        ..Run::default()
    };
    let listed = Lists {
        domains: "good.example\n",
        ..Lists::default()
    };
    let out = go_with(r, &p, &listed).unwrap();
    assert_eq!(out.delisted, [old]);
}

#[test]
fn a_line_that_nobody_cleared_keeps_its_reason_and_day() {
    // The app of the last catalog sits below a line that is still in force. A second reason adds nothing.
    let (mut previous, today) = steady();
    previous.push(stored_from("evil.example/app", "homebrew"));
    let mut candidates = today;
    candidates.push(listing("homebrew", "https://evil.example/app"));
    let old = delisted_line("evil.example", Reason::Gone, days_ago(9));
    let r = Run {
        candidates,
        previous,
        delisted: vec![old.clone()],
        ..Run::default()
    };
    let listed = Lists {
        domains: "evil.example\n",
        ..Lists::default()
    };
    let out = go_with(r, &policy(), &listed).unwrap();
    assert_eq!(out.delisted, [old]);
}

#[test]
fn of_two_lines_that_cover_a_key_the_later_one_counts() {
    // The maintainer's day is 2026-12-10, 15 days ago. A takedown older than that is cleared, a later one is not.
    // Whichever of the two addresses is the later one, and in whatever order the lines come, the later takedown stands.
    let p = policy_from(SOURCES, "evil.example/app/x 2026-12-10\n", "");
    let published = |host_days: i64, path_days: i64, flip: bool| {
        let mut lines = vec![
            delisted_line("evil.example", Reason::Gone, days_ago(host_days)),
            delisted_line("evil.example/app", Reason::Gone, days_ago(path_days)),
        ];
        if flip {
            lines.reverse();
        }
        let (previous, today) = steady();
        let mut candidates = today;
        candidates.push(listing("homebrew", "https://evil.example/app/x"));
        let r = Run {
            candidates,
            previous,
            delisted: lines,
            ..Run::default()
        };
        let out = go_with(r, &p, &Lists::default()).unwrap();
        keys(&out).contains("evil.example/app/x")
    };
    for flip in [false, true] {
        assert!(published(20, 20, flip), "both are cleared");
        assert!(!published(20, 2, flip), "the line below the host is later");
        assert!(!published(2, 20, flip), "the line of the host is later");
    }
}

// --- fix round 2, ruling T: maintainers have the last word on who names an app -----------------------------------------------

const HIS_PAGE: &str = "https://peerpush.example/stranger";
const REAL_PAGE: &str = "https://news.example/item?id=1";

fn policy_ignoring(pages: &str) -> Result<Policy, similaire_core::PolicyError> {
    Policy::parse(&PolicyFiles {
        ignored_pages: pages,
        ..files_of(&policy())
    })
}

/// An app that a stranger's page renamed: his page led, and the real page is the other source.
fn renamed_app() -> (Entry, Candidate, Candidate) {
    let mut before = stored(
        "good.example",
        &[("peerpush", HIS_PAGE), ("hackernews", REAL_PAGE)],
    );
    before.name = "Fake".into();
    before.tagline = Some("Fake words".into());
    let mut his = listing("peerpush", "https://good.example");
    his.source_url = HIS_PAGE.into();
    his.name = "Fake".into();
    his.tagline = Some("Fake words".into());
    let mut mine = listing("hackernews", "https://good.example");
    mine.source_url = REAL_PAGE.into();
    mine.name = "Real".into();
    mine.tagline = Some("Real words".into());
    mine.created_at = Some(days_ago(500));
    (before, his, mine)
}

fn sources_of(entry: &Entry) -> Vec<&str> {
    entry.sources.iter().map(|s| s.url.as_str()).collect()
}

#[test]
fn a_page_that_renamed_an_app_is_ignored_and_the_app_gets_its_real_name_back() {
    let (before, his, mine) = renamed_app();
    let (mut previous, today) = steady();
    previous.push(before);
    let mut candidates = today;
    candidates.extend([his, mine]);
    // Without the line the page that led keeps leading.
    let out = go(run(candidates.clone(), previous.clone()));
    assert_eq!(entry(&out, "good.example").name, "Fake");
    // With it the real page leads, today and on every later day while his page is still listed.
    let p = policy_ignoring(&format!("# c\n{HIS_PAGE}\n")).unwrap();
    let d0 = at(run(candidates.clone(), previous), &p, &Lists::default(), 0);
    let e = entry(&d0, "good.example");
    assert_eq!(e.name, "Real");
    assert_eq!(e.tagline.as_deref(), Some("Real words"));
    assert_eq!(sources_of(e), [REAL_PAGE]);
    assert_eq!(d0.sources["peerpush"].listings, 0, "counts for nothing");
    let d1 = at(next(d0, candidates), &p, &Lists::default(), 1);
    let e = entry(&d1, "good.example");
    assert_eq!(e.name, "Real");
    assert_eq!(sources_of(e), [REAL_PAGE]);
}

#[test]
fn an_ignored_page_that_is_silent_today_gets_no_stand_in() {
    let (before, _, mine) = renamed_app();
    let (mut previous, today) = steady();
    previous.push(before);
    let mut candidates = today;
    candidates.push(mine);
    // His source did not answer, so without the line his stored page speaks through a stand-in and keeps the lead.
    let out = go(run(candidates.clone(), previous.clone()));
    assert_eq!(entry(&out, "good.example").name, "Fake");
    let p = policy_ignoring(&format!("{HIS_PAGE}\n")).unwrap();
    let out = go_with(run(candidates, previous), &p, &Lists::default()).unwrap();
    let e = entry(&out, "good.example");
    assert_eq!(e.name, "Real");
    assert_eq!(sources_of(e), [REAL_PAGE]);
}

#[test]
fn an_app_that_only_an_ignored_page_lists_leaves() {
    let (before, his, _) = renamed_app();
    let mut before = before;
    before.sources.truncate(1);
    let (mut previous, today) = steady();
    previous.push(before);
    let mut candidates = today;
    candidates.push(his);
    assert!(keys(&go(run(candidates.clone(), previous.clone()))).contains("good.example"));
    let p = policy_ignoring(&format!("{HIS_PAGE}\n")).unwrap();
    let out = go_with(run(candidates, previous), &p, &Lists::default()).unwrap();
    assert!(!keys(&out).contains("good.example"));
    let left = out.left.iter().find(|l| l.key == "good.example").unwrap();
    assert!(left.reasons.is_empty(), "it is not held, it is not listed");
    assert!(
        out.held
            .iter()
            .all(|h| h.key.as_deref() != Some("good.example"))
    );
}

#[test]
fn a_listing_of_an_ignored_page_is_dropped_before_anything_else() {
    // Undated, so it would start waiting. Ignored, it is not held, not waiting, not new and not counted.
    let mut young = undated("peerpush", "https://good.example");
    young.source_url = HIS_PAGE.into();
    let out = go(run(vec![young.clone()], vec![]));
    assert!(out.waiting.contains_key("good.example"));
    let p = policy_ignoring(&format!("{HIS_PAGE}\n")).unwrap();
    let out = go_with(run(vec![young], vec![]), &p, &Lists::default()).unwrap();
    assert!(out.entries.is_empty() && out.held.is_empty() && out.waiting.is_empty());
    assert_eq!(out.new, 0);
    assert_eq!(
        out.sources["peerpush"],
        similaire_core::SourceCount::default()
    );
}

#[test]
fn a_line_of_ignored_pages_that_is_no_https_address_is_an_error_with_file_and_line() {
    for line in [
        "http://peerpush.example/stranger",
        "peerpush.example/stranger",
        "https://",
        "https://peerpush.example/a b",
        "HTTP://peerpush.example/x",
    ] {
        let err = policy_ignoring(&format!("# c\n\n{HIS_PAGE}\n{line}\n"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("policy/ignored_pages.txt") && err.contains("line 4"),
            "{line}: {err}"
        );
    }
    assert!(policy_ignoring("# only a comment\n\n").is_ok());
}

// --- fix round 3: only a takedown that was cleared is renewed ----------------------------------------------------------------

#[test]
fn a_dead_shared_platform_for_one_day_takes_nobody_down_for_good() {
    let apps = [
        "sites.google.com/view/a",
        "sites.google.com/view/b",
        "github.io/app",
    ];
    let (fill, today) = fillers("homebrew", 100, 100);
    let listed = || {
        let mut list = today.clone();
        list.extend(
            apps.iter()
                .map(|a| listing("homebrew", &format!("https://{a}"))),
        );
        list
    };
    let (p, dead) = (
        policy(),
        Lists {
            gone_hosts: "sites.google.com\ngithub.io\n",
            ..Lists::default()
        },
    );
    let mut previous = fill;
    previous.extend(apps.iter().map(|a| stored_from(a, "homebrew")));
    let d0 = at(run(listed(), previous), &p, &Lists::default(), 0);
    assert!(apps.iter().all(|a| keys(&d0).contains(a)));
    // One failed lookup of the platforms: the apps are held for the day, and nothing is remembered.
    let d1 = at(next(d0, listed()), &p, &dead, 1);
    assert!(apps.iter().all(|a| !keys(&d1).contains(a)));
    assert!(d1.delisted.is_empty(), "{:?}", d1.delisted);
    // The hosts resolve again.
    let d2 = at(next(d1, listed()), &p, &Lists::default(), 2);
    assert!(apps.iter().all(|a| keys(&d2).contains(a)));
}

#[test]
fn a_homepage_on_a_dead_shared_platform_is_not_remembered_and_comes_back() {
    let repo = || {
        let mut r = record("o/r");
        r.url = Some("https://sites.google.com/view/home".into());
        vec![r]
    };
    let url = |o: &Outcome| entry(o, "github.com/o/r").url.clone();
    let p = policy();
    let dead = Lists {
        gone_hosts: "sites.google.com\n",
        ..Lists::default()
    };
    let d0 = at(run(repo(), vec![]), &p, &Lists::default(), 0);
    assert_eq!(url(&d0), "https://sites.google.com/view/home");
    let d1 = at(next(d0, repo()), &p, &dead, 1);
    assert_eq!(url(&d1), "https://github.com/o/r");
    assert!(d1.delisted.is_empty());
    let d2 = at(next(d1, repo()), &p, &Lists::default(), 2);
    assert_eq!(url(&d2), "https://sites.google.com/view/home");
}

#[test]
fn a_takedown_for_another_reason_on_a_shared_platform_is_written_on_the_first_day() {
    let (fill, today) = steady();
    let mut previous = fill;
    previous.push(stored_from("sites.google.com/view/a", "homebrew"));
    let mut candidates = today;
    candidates.push(listing("homebrew", "https://sites.google.com/view/a"));
    let listed = Lists {
        urls: "https://sites.google.com/view/a/setup\n",
        ..Lists::default()
    };
    let out = go_with(
        run(candidates.clone(), previous.clone()),
        &policy(),
        &listed,
    )
    .unwrap();
    assert_eq!(
        lines_of(&out),
        [("sites.google.com/view/a", Reason::ThreatListed)]
    );
    let p = policy_from(SOURCES, "", "sites.google.com/view/a\n");
    let out = go_with(run(candidates, previous), &p, &Lists::default()).unwrap();
    assert_eq!(
        lines_of(&out),
        [("sites.google.com/view/a", Reason::Denied)]
    );
}

// --- stars that look bought --------------------------------------------------------------------------------------------

/// The repo's record of a farm: `owner{i}/app`, made `age` days ago, a minute apart, with 100, 101, 102, 100... stars.
fn farm_record(i: usize, age: i64) -> Candidate {
    Candidate {
        created_at: Some(days_ago(age) + SignedDuration::from_secs(i as i64 * 60)),
        stars: Some(100 + i as u64 % 3),
        ..record(&format!("owner{i}/app"))
    }
}

fn farm_of(n: usize, age: i64) -> Vec<Candidate> {
    (0..n).map(|i| farm_record(i, age)).collect()
}

fn farm_key(i: usize) -> String {
    format!("github.com/owner{i}/app")
}

/// A Hacker News post about the repo of `farm_record(i, _)`.
fn hn_post_about(i: usize) -> Candidate {
    let mut post = listing("hackernews", &format!("https://{}", farm_key(i)));
    post.url = None;
    post.repo_url = Some(format!("https://{}", farm_key(i)));
    post
}

fn farm_keys(n: usize) -> Vec<String> {
    (0..n).map(farm_key).collect()
}

#[test]
fn three_owners_are_no_farm_and_four_are() {
    let three = go(run(farm_of(3, 40), vec![]));
    assert_eq!(three.entries.len(), 3);
    assert!(three.bought_stars.is_empty());
    assert_eq!(three.sources["github"].listings, 3);

    let four = go(run(farm_of(4, 40), vec![]));
    assert_eq!(four.bought_stars, farm_keys(4));
    // The search counts for nothing: nothing is listed, held, remembered or taken down.
    assert!(four.entries.is_empty());
    assert!(four.held.is_empty());
    assert!(four.delisted.is_empty());
    assert!(four.waiting.is_empty());
    assert!(four.doubted.is_empty());
    assert_eq!(four.sources["github"].listings, 0);
    assert_eq!(four.sources["github"].held, 0);
    assert_eq!(four.reasons.len(), 0);
}

#[test]
fn the_order_of_the_input_does_not_change_the_outcome() {
    let mut today = farm_of(6, 40);
    today.push(hn_post_about(2));
    let first = go(run(today.clone(), vec![]));
    today.reverse();
    let second = go(run(today, vec![]));
    assert_eq!(first, second);
    assert_eq!(first.bought_stars, farm_keys(6));
}

#[test]
fn a_young_farm_repo_that_only_the_search_found_does_not_even_wait() {
    // Ten days old: without the rule all four would wait for their thirty days.
    let out = go(run(farm_of(4, 10), vec![]));
    assert!(out.waiting.is_empty());
    assert!(out.held.is_empty());
    let honest = go(run(farm_of(3, 10), vec![]));
    assert_eq!(honest.waiting.len(), 3);
}

#[test]
fn an_app_that_hacker_news_names_goes_on_by_its_rules_without_github() {
    let mut today = farm_of(4, 40);
    today.push(hn_post_about(1));
    let out = go(run(today, vec![]));
    assert_eq!(keys(&out), BTreeSet::from(["github.com/owner1/app"]));
    let sources: Vec<&str> = entry(&out, "github.com/owner1/app")
        .sources
        .iter()
        .map(|s| s.kind.as_str())
        .collect();
    assert_eq!(sources, ["hackernews"]);
    assert_eq!(out.bought_stars, farm_keys(4));
    assert_eq!(out.sources["github"].published, 0);
    assert_eq!(out.sources["hackernews"].published, 1);
    // The repo's record is still what a lookup is: it vouches for the repo and the age rule is the repo's own.
    let mut young = farm_of(4, 10);
    young.push(hn_post_about(1));
    let out = go(run(young, vec![]));
    assert!(out.entries.is_empty());
    assert_eq!(names(held(&out, "github.com/owner1/app")), [Reason::TooNew]);
    assert_eq!(
        out.waiting.keys().map(String::as_str).collect::<Vec<_>>(),
        ["github.com/owner1/app"]
    );
}

#[test]
fn a_stored_app_that_only_the_search_listed_leaves_without_a_word() {
    let (mut previous, mut today) = fillers("homebrew", 20, 20);
    previous.push(stored(
        &farm_key(2),
        &[("github", "https://github.com/owner2/app")],
    ));
    today.extend(farm_of(4, 40));
    let out = go(run(today, previous));
    assert!(!keys(&out).contains("github.com/owner2/app"));
    assert_eq!(out.entries.len(), 20);
    assert!(out.held.is_empty());
    assert!(out.delisted.is_empty(), "{:?}", out.delisted);
    assert!(out.waiting.is_empty(), "{:?}", out.waiting);
    assert_eq!(out.left.len(), 1);
    assert_eq!(out.left[0].key, "github.com/owner2/app");
    assert!(out.left[0].reasons.is_empty());
}

#[test]
fn a_stored_app_with_a_second_source_stays_with_that_one() {
    let hn_page = page("hackernews", &format!("https://{}", farm_key(2)));
    let stored_app = || {
        stored(
            &farm_key(2),
            &[
                ("github", "https://github.com/owner2/app"),
                ("hackernews", &hn_page),
            ],
        )
    };
    let sources = |out: &Outcome| -> Vec<String> {
        entry(out, "github.com/owner2/app")
            .sources
            .iter()
            .map(|s| format!("{} {}", s.kind, s.url))
            .collect()
    };
    // Hacker News names it today.
    let mut today = farm_of(4, 40);
    today.push(hn_post_about(2));
    let out = go(run(today, vec![stored_app()]));
    assert_eq!(sources(&out), [format!("hackernews {hn_page}")]);
    // Hacker News is quiet today and speaks through the stored entry.
    let out = go(run(farm_of(4, 40), vec![stored_app()]));
    assert_eq!(sources(&out), [format!("hackernews {hn_page}")]);
    assert!(out.left.is_empty());
    assert!(out.delisted.is_empty());
    assert!(out.waiting.is_empty());
}

#[test]
fn a_key_in_allow_txt_is_exempt_with_or_without_a_day() {
    for allow in ["github.com/owner1/app", "github.com/owner1/app 2026-12-01"] {
        let p = policy_from(SOURCES, allow, "");
        let out = go_with(run(farm_of(4, 40), vec![]), &p, &Lists::default()).unwrap();
        assert_eq!(
            keys(&out),
            BTreeSet::from(["github.com/owner1/app"]),
            "{allow}"
        );
        assert_eq!(
            entry(&out, "github.com/owner1/app").sources[0].kind,
            "github",
            "{allow}"
        );
        assert_eq!(
            out.bought_stars,
            ["owner0", "owner2", "owner3"]
                .iter()
                .map(|o| format!("github.com/{o}/app"))
                .collect::<Vec<_>>(),
            "{allow}"
        );
    }
}

#[test]
fn a_product_of_a_farm_repo_has_no_github_source_either() {
    // A store lists `cli` of the repo. The repo's record speaks for the product only as a lookup.
    let mut product = listing("homebrew", &format!("https://{}", farm_key(0)));
    product.repo_url = Some(format!("https://{}", farm_key(0)));
    product.part = Some("cli".into());
    let key = format!("{}#cli", farm_key(0));
    let mut today = farm_of(4, 40);
    today.push(product);
    let previous = || {
        stored(
            &key,
            &[
                ("github", "https://github.com/owner0/app"),
                (
                    "homebrew",
                    &page("homebrew", &format!("https://{}", farm_key(0))),
                ),
            ],
        )
    };
    let out = go(run(today.clone(), vec![previous()]));
    let kinds: Vec<&str> = entry(&out, &key)
        .sources
        .iter()
        .map(|s| s.kind.as_str())
        .collect();
    assert_eq!(kinds, ["homebrew"]);
    // Nobody but the search listed the repo itself.
    assert!(!keys(&out).contains(farm_key(0).as_str()));
    // Stored only from the search, the product leaves too.
    let (mut filler, mut filler_today) = fillers("flathub", 20, 20);
    filler.push(stored(&key, &[("github", "https://github.com/owner0/app")]));
    filler_today.extend(farm_of(4, 40));
    let out = go(run(filler_today, filler));
    assert!(!keys(&out).contains(key.as_str()));
    assert!(out.delisted.is_empty());
    assert!(out.waiting.is_empty());
}

#[test]
fn a_farm_repo_that_waited_before_is_forgotten_at_once() {
    let mut waiting = BTreeMap::new();
    for i in 0..4 {
        waiting.insert(farm_key(i), waiting_since(days_ago(5), days_ago(1)));
    }
    let mut today = farm_of(4, 10);
    today.push(hn_post_about(3));
    let out = go(Run {
        waiting,
        ..run(today, vec![])
    });
    // The one that Hacker News names goes on waiting from its first day, the others are not remembered.
    assert_eq!(
        out.waiting.keys().map(String::as_str).collect::<Vec<_>>(),
        ["github.com/owner3/app"]
    );
    assert_eq!(out.waiting["github.com/owner3/app"].first_seen, days_ago(5));
}

// --- what a stranger can do with the rule ------------------------------------------------------------------------------

/// The repo of `farm_record(i, age)`, made `age` days ago, as the search or as a lookup returns it.
fn neighbour(i: usize, age: i64, lookup: bool) -> Candidate {
    Candidate {
        lookup,
        ..farm_record(i, age)
    }
}

/// Today's records of a stored app (number 0) that only the search lists, and three repos of other owners that match it,
/// as the search returns them or as lookups. Returns the stored apps and today's candidates, with fillers.
fn victim_and_three(age: i64, neighbours_are_lookups: bool) -> (Vec<Entry>, Vec<Candidate>) {
    let (mut previous, mut today) = fillers("homebrew", 20, 20);
    previous.push(stored(
        &farm_key(0),
        &[("github", "https://github.com/owner0/app")],
    ));
    today.push(neighbour(0, age, false));
    today.extend((1..4).map(|i| neighbour(i, age, neighbours_are_lookups)));
    (previous, today)
}

#[test]
fn an_old_app_stays_when_three_lookups_match_it() {
    // Anybody can get other people's repos looked up, so lookups must not take an app out of the catalog.
    let (previous, today) = victim_and_three(1500, true);
    let out = go(run(today, previous));
    assert!(
        keys(&out).contains(farm_key(0).as_str()),
        "the old app left"
    );
    assert!(out.bought_stars.is_empty());
    assert!(out.left.is_empty());
}

#[test]
fn an_old_app_in_the_catalog_stays_when_three_search_results_match_it() {
    // An app that is in the last catalog and more than a year old can't be taken out this way at all. The other
    // three are caught, and the app still counts for them.
    let (previous, today) = victim_and_three(1500, false);
    let out = go(run(today, previous));
    assert!(
        keys(&out).contains(farm_key(0).as_str()),
        "the old app left"
    );
    assert_eq!(out.bought_stars, farm_keys(4)[1..].to_vec());
    // Exactly a year is not older than a year: it is caught like a young one.
    let (previous, today) = victim_and_three(365, false);
    let out = go(run(today, previous));
    assert_eq!(out.bought_stars, farm_keys(4));
    assert!(!keys(&out).contains(farm_key(0).as_str()));
    let (previous, today) = victim_and_three(366, false);
    let out = go(run(today, previous));
    assert_eq!(out.bought_stars, farm_keys(4)[1..].to_vec());
    assert!(keys(&out).contains(farm_key(0).as_str()));
}

#[test]
fn an_old_app_that_is_not_in_the_catalog_is_caught_with_three_matching_neighbours() {
    let (_, mut today) = victim_and_three(1500, false);
    today.retain(|c| c.stars.is_some());
    let out = go(run(today, vec![]));
    assert_eq!(out.bought_stars, farm_keys(4));
    assert!(out.entries.is_empty());
}

#[test]
fn a_farm_that_turns_a_year_old_stays_out() {
    for age in [400, 1000] {
        let out = go(run(farm_of(4, age), vec![]));
        assert_eq!(out.bought_stars, farm_keys(4), "{age}");
        assert!(out.entries.is_empty(), "{age}");
        assert!(out.held.is_empty(), "{age}");
    }
}

#[test]
fn a_stored_old_app_stays_also_as_a_part() {
    let mut product = listing("homebrew", &format!("https://{}", farm_key(0)));
    product.repo_url = Some(format!("https://{}", farm_key(0)));
    product.part = Some("cli".into());
    let key = format!("{}#cli", farm_key(0));
    let mut today = farm_of(4, 1500);
    today.push(product);
    let (mut previous, filler_today) = fillers("flathub", 20, 20);
    today.extend(filler_today);
    previous.push(stored(
        &key,
        &[
            ("github", "https://github.com/owner0/app"),
            (
                "homebrew",
                &page("homebrew", &format!("https://{}", farm_key(0))),
            ),
        ],
    ));
    let out = go(run(today, previous));
    // The other three are caught, the stored app is not, and its source from the search stays.
    assert_eq!(out.bought_stars, farm_keys(4)[1..].to_vec());
    let kinds: Vec<&str> = entry(&out, &key)
        .sources
        .iter()
        .map(|s| s.kind.as_str())
        .collect();
    assert!(kinds.contains(&"github"), "{kinds:?}");
}

#[test]
fn a_young_app_stays_when_three_lookups_match_it() {
    let (previous, today) = victim_and_three(40, true);
    let out = go(run(today, previous));
    assert!(
        keys(&out).contains(farm_key(0).as_str()),
        "the young app left"
    );
    assert!(out.bought_stars.is_empty());
}

#[test]
fn a_stored_farm_repo_that_is_denied_or_listed_still_gets_its_takedown() {
    let (mut previous, mut today) = fillers("homebrew", 20, 20);
    previous.push(stored(
        &farm_key(2),
        &[("github", "https://github.com/owner2/app")],
    ));
    today.extend(farm_of(4, 40));
    let denying = policy_from(SOURCES, "", "github.com/owner2/app");
    let out = go_with(
        run(today.clone(), previous.clone()),
        &denying,
        &Lists::default(),
    )
    .unwrap();
    assert_eq!(out.bought_stars.len(), 4);
    assert_eq!(
        out.delisted,
        vec![delisted_line(
            "github.com/owner2/app",
            Reason::Denied,
            now()
        )]
    );
    let lists = Lists {
        urls: "https://github.com/owner2/app/releases/download/v1/setup.exe",
        ..Lists::default()
    };
    let out = go_with(run(today, previous), &policy(), &lists).unwrap();
    assert_eq!(
        out.delisted,
        vec![delisted_line(
            "github.com/owner2/app",
            Reason::ThreatListed,
            now()
        )]
    );
}

#[test]
fn a_part_of_a_bought_repo_follows_the_repo() {
    // A record of the search with a part has the key `github.com/owner0/app#cli`; the repo is the one that looks bought.
    let mut today = farm_of(4, 40);
    today[0].part = Some("cli".into());
    let mut waiting = BTreeMap::new();
    waiting.insert(
        format!("{}#cli", farm_key(0)),
        waiting_since(days_ago(5), days_ago(1)),
    );
    let out = go(Run {
        waiting,
        ..run(today, vec![])
    });
    assert_eq!(out.bought_stars, farm_keys(4));
    assert!(out.entries.is_empty(), "{:?}", keys(&out));
    assert!(out.held.is_empty());
    assert!(out.waiting.is_empty(), "{:?}", out.waiting);
}
