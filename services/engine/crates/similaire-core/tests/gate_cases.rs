// Clippy's allow-*-in-tests only covers #[test] functions, not the helpers beside them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;
use similaire_core::{Candidate, Known, Policy, PolicyFiles, Reason, Threats, entry_id, judge};

const LIMITS: &str = include_str!("../../../../../policy/limits.json");
const SOURCES: &str = include_str!("../../../../../policy/sources.json");
const CATEGORIES: &str = include_str!("../../../../../policy/categories.json");
const LURES: &str = include_str!("../../../../../policy/lures.txt");
const BLOCKED: &str = include_str!("../../../../../policy/blocked_links.txt");
const SHARED: &str = include_str!("../../../../../policy/shared_hosts.txt");

#[derive(Deserialize)]
struct Case {
    #[serde(rename = "case")]
    name: String,
    candidates: Vec<Candidate>,
    expect: BTreeSet<Reason>,
    #[serde(default)]
    entry: BTreeMap<String, Value>,
    first_seen: Option<Timestamp>,
    #[serde(default)]
    published: bool,
}

#[derive(Deserialize)]
struct RawFixture {
    now: Timestamp,
    threat_domains: Vec<String>,
    threat_urls: Vec<String>,
    allow: Vec<String>,
    deny: Vec<String>,
    cases: Vec<Case>,
}

struct Fixture {
    cases: Vec<Case>,
    policy: Policy,
    threats: Threats,
    now: Timestamp,
}

fn fixture() -> Fixture {
    let raw: RawFixture =
        serde_json::from_str(include_str!("../../../../../fixtures/gate-cases.json")).unwrap();
    let policy = Policy::parse(&PolicyFiles {
        limits: LIMITS,
        sources: SOURCES,
        categories: CATEGORIES,
        lures: LURES,
        blocked_links: BLOCKED,
        shared_hosts: SHARED,
        allow: &raw.allow.join("\n"),
        deny: &raw.deny.join("\n"),
    })
    .unwrap();
    let threats = Threats::new(
        &raw.threat_domains.join("\n"),
        &raw.threat_urls.join("\n"),
        "",
        "",
        &policy,
    );
    Fixture {
        cases: raw.cases,
        policy,
        threats,
        now: raw.now,
    }
}

fn known(case: &Case) -> Known {
    Known {
        first_seen: case.first_seen,
        published: case.published,
    }
}

#[test]
fn every_gate_case_is_decided_as_written() {
    let f = fixture();
    assert_eq!(f.cases.len(), 74);
    for case in &f.cases {
        let got = judge(&case.candidates, &known(case), &f.policy, &f.threats, f.now);
        assert_eq!(got.reasons, case.expect, "{}", case.name);
        assert_eq!(
            got.entry.is_some(),
            case.expect.is_empty(),
            "{}: a held app has no entry",
            case.name
        );
        for (field, want) in &case.entry {
            assert_eq!(
                &serde_json::to_value(&got.entry).unwrap()[field],
                want,
                "{}: {field}",
                case.name
            );
        }
    }
}

#[test]
fn ids_match_the_sample_catalog() {
    assert_eq!(entry_id("github.com/n8n-io/n8n"), "29e936f82dfe3684");
}

// ---------------------------------------------------------------------------------------------------------------------
// Rules the fixture doesn't pin one by one. Expected values are written out, never computed with the code under test.
// ---------------------------------------------------------------------------------------------------------------------

fn now() -> Timestamp {
    "2026-12-25T00:00:00Z".parse().unwrap()
}

struct Env {
    policy: Policy,
    threats: Threats,
}

fn env_with(
    allow: &str,
    deny: &str,
    domains: &str,
    urls: &str,
    gone_keys: &str,
    gone_hosts: &str,
) -> Env {
    let policy = Policy::parse(&PolicyFiles {
        limits: LIMITS,
        sources: SOURCES,
        categories: CATEGORIES,
        lures: LURES,
        blocked_links: BLOCKED,
        shared_hosts: SHARED,
        allow,
        deny,
    })
    .unwrap();
    let threats = Threats::new(domains, urls, gone_keys, gone_hosts, &policy);
    Env { policy, threats }
}

fn env() -> Env {
    env_with("", "", "", "", "", "")
}

fn judge_in(env: &Env, candidates: &[Candidate], known: &Known) -> similaire_core::Judged {
    judge(candidates, known, &env.policy, &env.threats, now())
}

fn reasons(env: &Env, candidates: &[Candidate], known: &Known) -> BTreeSet<Reason> {
    judge_in(env, candidates, known).reasons
}

fn set(of: &[Reason]) -> BTreeSet<Reason> {
    of.iter().copied().collect()
}

/// A listing of `good.example` from a store nobody reviews, old enough to publish.
fn listing(source: &str, url: &str) -> Candidate {
    Candidate {
        source: source.into(),
        source_url: format!("https://{source}.example/item"),
        name: "Example".into(),
        tagline: Some("A small app".into()),
        url: Some(url.into()),
        repo_url: None,
        license: None,
        part: None,
        topics: vec![],
        created_at: Some("2025-01-01T00:00:00Z".parse().unwrap()),
        owner_created_at: None,
        last_activity_at: None,
        stars: None,
        hn_points: None,
        users: None,
        archived: false,
    }
}

fn homepage() -> Candidate {
    listing("hackernews", "https://good.example/")
}

/// A repository as the github source reports it.
fn repo(owner_repo: &str) -> Candidate {
    Candidate {
        source: "github".into(),
        source_url: format!("https://github.com/{owner_repo}"),
        name: "repo".into(),
        tagline: Some("A small app".into()),
        url: None,
        repo_url: Some(format!("https://github.com/{owner_repo}")),
        license: Some("MIT".into()),
        part: None,
        topics: vec![],
        created_at: Some("2025-01-01T00:00:00Z".parse().unwrap()),
        owner_created_at: Some("2020-01-01T00:00:00Z".parse().unwrap()),
        last_activity_at: Some("2026-12-20T00:00:00Z".parse().unwrap()),
        stars: Some(120),
        hn_points: None,
        users: None,
        archived: false,
    }
}

fn at(date: &str) -> Option<Timestamp> {
    Some(format!("{date}T00:00:00Z").parse().unwrap())
}

fn entry_json(env: &Env, candidates: &[Candidate]) -> Value {
    let judged = judge_in(env, candidates, &Known::default());
    assert_eq!(judged.reasons, BTreeSet::new(), "the app should publish");
    serde_json::to_value(judged.entry.unwrap()).unwrap()
}

#[test]
fn misspelled_policy_fields_are_errors() {
    let files = |limits: &str| {
        Policy::parse(&PolicyFiles {
            limits,
            sources: SOURCES,
            categories: CATEGORIES,
            lures: LURES,
            blocked_links: BLOCKED,
            shared_hosts: SHARED,
            allow: "",
            deny: "",
        })
    };
    assert!(files(LIMITS).is_ok());
    assert!(files(&LIMITS.replacen('{', "{\"cooling_of_days\": 1,", 1)).is_err());
    assert!(files(&LIMITS.replace("\"cooling_off_days\": 30,", "")).is_err());
}

#[test]
fn fields_without_data_stay_empty() {
    let f = fixture();
    let mut published = 0;
    for case in &f.cases {
        if let Some(entry) =
            judge(&case.candidates, &known(case), &f.policy, &f.threats, f.now).entry
        {
            let json = serde_json::to_value(entry).unwrap();
            assert_eq!(json["problem"], Value::Null, "{}", case.name);
            assert_eq!(json["pricing"], "unknown", "{}", case.name);
            published += 1;
        }
    }
    assert!(published > 20);
}

// --- one test for each reason --------------------------------------------------------------------------------------

#[test]
fn a_gone_key_or_host_is_held() {
    let e = env_with("", "", "", "", "github.com/old/repo", "dead.example");
    let mut old = repo("old/repo");
    assert_eq!(
        reasons(&e, &[old.clone()], &Known::default()),
        set(&[Reason::Gone])
    );
    old.repo_url = Some("https://github.com/old/other".into());
    assert_eq!(reasons(&e, &[old], &Known::default()), set(&[]));
    let dead = listing("homebrew", "https://www.dead.example/app");
    assert_eq!(
        reasons(&e, &[dead], &Known::default()),
        set(&[Reason::Gone])
    );
    let alive = listing("homebrew", "https://alive.example/");
    assert_eq!(reasons(&e, &[alive], &Known::default()), set(&[]));
}

#[test]
fn a_bad_main_link_holds_the_app_but_a_bad_homepage_does_not() {
    let e = env();
    let mut c = repo("good/app");
    c.url = Some("http://not-https.example".into());
    assert_eq!(reasons(&e, &[c.clone()], &Known::default()), set(&[]));
    c.repo_url = Some("http://github.com/good/app".into());
    let judged = judge_in(&e, &[c], &Known::default());
    assert_eq!(judged.reasons, set(&[Reason::BadUrl]));
    assert_eq!(judged.key, None);
    assert_eq!(judged.entry, None);
}

#[test]
fn a_lookalike_homepage_on_a_repo_is_held() {
    let e = env();
    let mut c = repo("good/app");
    c.url = Some("https://xn--pple-43d.example/".into());
    assert_eq!(
        reasons(&e, &[c], &Known::default()),
        set(&[Reason::LookalikeHost])
    );
}

#[test]
fn a_listed_main_link_is_held_even_when_the_repo_is_clean() {
    let e = env_with(
        "",
        "",
        "",
        "https://github.com/good/app/releases/download/v1/x.zip",
        "",
        "",
    );
    assert_eq!(
        reasons(&e, &[repo("good/app")], &Known::default()),
        set(&[Reason::ThreatListed])
    );
}

#[test]
fn hidden_text_in_the_name_or_the_tagline_is_held() {
    let e = env();
    for hide in [true, false] {
        let mut c = homepage();
        let text = "Good\u{202e}gpj";
        if hide {
            c.name = text.into();
        } else {
            c.tagline = Some(text.into());
        }
        assert_eq!(
            reasons(&e, &[c], &Known::default()),
            set(&[Reason::HiddenText])
        );
    }
}

#[test]
fn a_lure_phrase_is_found_in_the_name_the_tagline_or_a_topic_as_whole_words() {
    let e = env();
    for place in 0..3 {
        let mut c = homepage();
        match place {
            0 => c.name = "Free V-Bucks".into(),
            1 => c.tagline = Some("get FREE v bucks now".into()),
            _ => c.topics = vec!["free-v-bucks".into()],
        }
        assert_eq!(
            reasons(&e, &[c], &Known::default()),
            set(&[Reason::LureText]),
            "place {place}"
        );
    }
    let mut ok = homepage();
    ok.tagline = Some("free v-buckets".into());
    assert_eq!(reasons(&e, &[ok], &Known::default()), set(&[]));
}

#[test]
fn a_lure_in_a_topic_of_any_listing_is_held() {
    let e = env();
    let mut other = repo("good/app");
    other.topics = vec!["keygen".into()];
    let mut top = repo("good/app");
    top.source = "homebrew".into();
    assert_eq!(
        reasons(&e, &[top, other], &Known::default()),
        set(&[Reason::LureText])
    );
}

#[test]
fn only_the_published_name_and_tagline_are_looked_at() {
    let e = env();
    let mut low = homepage();
    low.name = "Keygen \u{202e}".into();
    low.tagline = Some("crack".into());
    let mut top = listing("flathub", "https://good.example/");
    top.name = "Example".into();
    let judged = judge_in(&e, &[low, top], &Known::default());
    assert_eq!(judged.reasons, set(&[]));
    assert_eq!(judged.entry.unwrap().name, "Example");
}

// --- the age rule ---------------------------------------------------------------------------------------------------

#[test]
fn the_age_rule_has_a_sharp_edge_at_the_cooling_off_days() {
    let e = env();
    for (created, held) in [
        ("2026-11-24", false),
        ("2026-11-25", false),
        ("2026-11-26", true),
        ("2026-12-25", true),
        ("2026-12-26", true),
    ] {
        let mut c = homepage();
        c.created_at = at(created);
        let want = if held {
            set(&[Reason::TooNew])
        } else {
            set(&[])
        };
        assert_eq!(reasons(&e, &[c], &Known::default()), want, "{created}");
    }
}

#[test]
fn the_earliest_of_every_date_counts_for_a_site() {
    let e = env();
    let young_and_old = |created: &str, first_seen: &str| {
        let mut c = homepage();
        c.created_at = at(created);
        let known = Known {
            first_seen: at(first_seen),
            published: false,
        };
        reasons(&e, &[c], &known)
    };
    assert_eq!(young_and_old("2026-12-20", "2026-01-01"), set(&[]));
    assert_eq!(young_and_old("2026-01-01", "2026-12-20"), set(&[]));
    assert_eq!(
        young_and_old("2026-12-20", "2026-12-21"),
        set(&[Reason::TooNew])
    );
    // A second listing with an older date counts too.
    let mut young = homepage();
    young.created_at = at("2026-12-20");
    let mut old = listing("peerpush", "https://good.example/");
    old.created_at = at("2025-02-01");
    assert_eq!(reasons(&e, &[young, old], &Known::default()), set(&[]));
}

#[test]
fn a_site_without_any_date_waits_unless_it_was_seen_long_ago() {
    let e = env();
    let mut c = homepage();
    c.created_at = None;
    assert_eq!(
        reasons(&e, &[c.clone()], &Known::default()),
        set(&[Reason::TooNew])
    );
    let seen = |first_seen| Known {
        first_seen,
        published: false,
    };
    assert_eq!(reasons(&e, &[c.clone()], &seen(at("2026-11-25"))), set(&[]));
    assert_eq!(
        reasons(&e, &[c], &seen(at("2026-11-26"))),
        set(&[Reason::TooNew])
    );
}

#[test]
fn a_published_or_reviewed_site_skips_the_age_rule() {
    let e = env();
    let mut young = homepage();
    young.created_at = at("2026-12-24");
    let published = Known {
        first_seen: None,
        published: true,
    };
    assert_eq!(reasons(&e, &[young.clone()], &published), set(&[]));
    assert_eq!(
        reasons(&e, &[young.clone()], &Known::default()),
        set(&[Reason::TooNew])
    );
    // One reviewed listing among strangers is enough, whatever the order.
    let reviewed = listing("flathub", "https://good.example/");
    for list in [[young.clone(), reviewed.clone()], [reviewed, young]] {
        assert_eq!(reasons(&e, &list, &Known::default()), set(&[]));
    }
}

#[test]
fn a_repo_is_judged_only_by_its_own_creation_date_whatever_else_is_known() {
    let e = env();
    let mut young = repo("good/app");
    young.created_at = at("2026-12-20");
    let known = Known {
        first_seen: at("2025-01-01"),
        published: true,
    };
    assert_eq!(
        reasons(&e, &[young.clone()], &known),
        set(&[Reason::TooNew])
    );
    let mut store = listing("flathub", "https://github.com/good/app");
    store.created_at = at("2020-01-01");
    store.repo_url = store.url.take();
    assert_eq!(
        reasons(&e, &[young.clone(), store], &known),
        set(&[Reason::TooNew])
    );
    let mut nodate = repo("good/app");
    nodate.created_at = None;
    assert_eq!(reasons(&e, &[nodate], &known), set(&[Reason::TooNew]));
    let mut edge = repo("good/app");
    edge.created_at = at("2026-11-25");
    assert_eq!(reasons(&e, &[edge.clone()], &Known::default()), set(&[]));
    edge.created_at = at("2026-11-26");
    assert_eq!(
        reasons(&e, &[edge], &Known::default()),
        set(&[Reason::TooNew])
    );
}

#[test]
fn the_owner_account_needs_min_owner_age_days() {
    let e = env();
    for (owner, held) in [
        ("2026-09-25", false),
        ("2026-09-26", false),
        ("2026-09-27", true),
        ("2026-12-25", true),
        ("2027-01-01", true),
    ] {
        let mut c = repo("good/app");
        c.owner_created_at = at(owner);
        let want = if held {
            set(&[Reason::OwnerTooNew])
        } else {
            set(&[])
        };
        assert_eq!(reasons(&e, &[c], &Known::default()), want, "{owner}");
    }
    let mut unknown = repo("good/app");
    unknown.owner_created_at = None;
    assert_eq!(reasons(&e, &[unknown], &Known::default()), set(&[]));
}

#[test]
fn a_repo_posted_about_without_a_lookup_is_unverified_whatever_its_dates() {
    let e = env();
    let mut post = listing("hackernews", "https://github.com/good/app");
    post.created_at = at("2026-12-24");
    assert_eq!(
        reasons(&e, &[post.clone()], &Known::default()),
        set(&[Reason::UnverifiedRepo])
    );
    assert_eq!(
        reasons(&e, &[post, repo("good/app")], &Known::default()),
        set(&[])
    );
}

// --- allow.txt ------------------------------------------------------------------------------------------------------

#[test]
fn allow_clears_exactly_the_soft_reasons() {
    let key = "github.com/cleared/app";
    let e = env_with(key, "", "", "", "", "");
    let clears = |change: &dyn Fn(&mut Candidate)| {
        let mut c = repo("cleared/app");
        change(&mut c);
        (
            reasons(&env(), &[c.clone()], &Known::default()),
            reasons(&e, &[c], &Known::default()),
        )
    };
    type Change = Box<dyn Fn(&mut Candidate)>;
    let cases: Vec<(Reason, Change)> = vec![
        (
            Reason::TooNew,
            Box::new(|c| c.created_at = at("2026-12-24")),
        ),
        (
            Reason::OwnerTooNew,
            Box::new(|c| c.owner_created_at = at("2026-12-24")),
        ),
        (Reason::LureText, Box::new(|c| c.name = "keygen".into())),
        (
            Reason::HiddenText,
            Box::new(|c| c.name = "a\u{202e}b".into()),
        ),
        (
            Reason::LookalikeHost,
            Box::new(|c| c.url = Some("https://xn--pple-43d.example/".into())),
        ),
    ];
    for (reason, change) in &cases {
        let (before, after) = clears(&**change);
        assert_eq!(before, set(&[*reason]), "{reason:?} without allow");
        assert_eq!(after, set(&[]), "{reason:?} with allow");
    }
}

#[test]
fn allow_never_clears_the_other_reasons() {
    let allow = "github.com/cleared/app\ncleared.example\ngithub.com/denied/app";
    let e = env_with(
        allow,
        "github.com/denied/app",
        "listed.example",
        "https://github.com/cleared/listed/releases/x",
        "github.com/cleared/gone",
        "",
    );
    let held = |candidates: &[Candidate], want: Reason| {
        let got = reasons(&e, candidates, &Known::default());
        assert!(got.contains(&want), "{want:?} missing from {got:?}");
    };
    held(&[repo("denied/app")], Reason::Denied);
    held(&[repo("cleared/gone")], Reason::Gone);
    let mut listed = repo("cleared/listed");
    held(&[listed.clone()], Reason::ThreatListed);
    listed.repo_url = None;
    let mut domain = homepage();
    domain.url = Some("https://listed.example/".into());
    held(&[domain], Reason::ThreatListed);
    let mut empty = repo("cleared/app");
    empty.name = "\u{200b}".into();
    held(&[empty], Reason::EmptyName);
    let post = listing("hackernews", "https://github.com/cleared/app");
    held(&[post], Reason::UnverifiedRepo);
    let mut bad = repo("cleared/app");
    bad.repo_url = Some("http://github.com/cleared/app".into());
    held(&[bad], Reason::BadUrl);
}

#[test]
fn delisted_is_never_decided_here() {
    // The caller knows the takedowns. allow.txt can clear it, so the judge has to keep its place in the list.
    let json = serde_json::to_string(&Reason::Delisted).unwrap();
    assert_eq!(json, "\"delisted\"");
    assert!(reasons(&env(), &[homepage()], &Known::default()).is_empty());
}

#[test]
fn reasons_are_written_in_snake_case() {
    let all = [
        (Reason::BadUrl, "bad_url"),
        (Reason::Delisted, "delisted"),
        (Reason::Denied, "denied"),
        (Reason::EmptyName, "empty_name"),
        (Reason::Gone, "gone"),
        (Reason::HiddenText, "hidden_text"),
        (Reason::LookalikeHost, "lookalike_host"),
        (Reason::LureText, "lure_text"),
        (Reason::OwnerTooNew, "owner_too_new"),
        (Reason::ThreatListed, "threat_listed"),
        (Reason::TooNew, "too_new"),
        (Reason::UnverifiedRepo, "unverified_repo"),
    ];
    for (reason, text) in all {
        assert_eq!(serde_json::to_value(reason).unwrap(), text);
    }
}

// --- the key --------------------------------------------------------------------------------------------------------

#[test]
fn a_part_makes_the_key_and_a_bad_part_holds_the_app() {
    let e = env();
    let mut c = listing("homebrew", "https://good.example");
    c.part = Some("EasyFind".into());
    let judged = judge_in(&e, &[c.clone()], &Known::default());
    assert_eq!(judged.key.as_deref(), Some("good.example/#easyfind"));
    assert_eq!(judged.entry.unwrap().key, "good.example/#easyfind");
    c.part = Some("easy find".into());
    let judged = judge_in(&e, &[c], &Known::default());
    assert_eq!(judged.reasons, set(&[Reason::BadUrl]));
    assert_eq!(judged.key, None);
}

#[test]
fn listings_that_disagree_on_the_key_are_held_and_nothing_is_empty() {
    let e = env();
    let a = listing("homebrew", "https://a.example/");
    let b = listing("homebrew", "https://b.example/");
    assert_eq!(
        reasons(&e, &[a, b], &Known::default()),
        set(&[Reason::BadUrl])
    );
    assert_eq!(reasons(&e, &[], &Known::default()), set(&[Reason::BadUrl]));
}

#[test]
fn candidate_key_is_the_key_judge_uses() {
    let e = env();
    let mut c = listing("homebrew", "https://www.Good.example/app/?utm_source=x");
    c.part = Some("p".into());
    let key = similaire_core::candidate_key(&c, &e.policy);
    assert_eq!(key.as_deref(), Some("good.example/app#p"));
    assert_eq!(judge_in(&e, &[c], &Known::default()).key, key);
}

#[test]
fn a_source_that_is_not_in_the_schema_shape_or_a_bad_source_address_holds_the_app() {
    let e = env();
    for change in 0..4 {
        let mut c = homepage();
        match change {
            0 => c.source = "Hacker News".into(),
            1 => c.source_url = "http://news.example/item".into(),
            2 => c.source_url = "https://news.example/it em".into(),
            _ => c.source_url = String::new(),
        }
        assert_eq!(
            reasons(&e, &[c], &Known::default()),
            set(&[Reason::BadUrl]),
            "{change}"
        );
    }
    let mut query = homepage();
    query.source_url = "https://news.ycombinator.com/item?id=123".into();
    let entry = entry_json(&e, &[query]);
    assert_eq!(
        entry["sources"][0]["url"],
        "https://news.ycombinator.com/item?id=123"
    );
}

// --- how an entry is filled ----------------------------------------------------------------------------------------

#[test]
fn name_and_tagline_come_from_the_most_trusted_source_in_any_input_order() {
    let e = env();
    let mut flat = listing("flathub", "https://good.example/");
    flat.name = "Flat  Name".into();
    flat.tagline = Some("Flat tagline".into());
    let mut gh = listing("wikidata", "https://good.example/");
    gh.name = "Wiki Name".into();
    gh.tagline = None;
    let mut hn = homepage();
    hn.name = "HN Name".into();
    hn.tagline = Some("HN tagline".into());
    let mut unknown = listing("zzz-unknown", "https://good.example/");
    unknown.name = "Unknown Name".into();
    let orders: [[usize; 4]; 3] = [[0, 1, 2, 3], [3, 2, 1, 0], [2, 3, 0, 1]];
    for order in orders {
        let all = [flat.clone(), gh.clone(), hn.clone(), unknown.clone()];
        let list: Vec<Candidate> = order.iter().map(|&i| all[i].clone()).collect();
        let entry = entry_json(&e, &list);
        assert_eq!(entry["name"], "Flat Name");
        assert_eq!(entry["tagline"], "Flat tagline");
    }
    let entry = entry_json(&e, &[unknown.clone(), hn.clone()]);
    assert_eq!(entry["name"], "HN Name", "an unknown source ranks last");
    let entry = entry_json(&e, &[gh.clone(), hn]);
    assert_eq!(entry["name"], "Wiki Name");
    assert_eq!(
        entry["tagline"],
        Value::Null,
        "the tagline is not taken from a lower source"
    );
}

#[test]
fn within_one_source_the_newest_listing_wins() {
    let e = env();
    let mut old = homepage();
    old.name = "Old post".into();
    old.created_at = at("2025-02-01");
    old.source_url = "https://news.example/old".into();
    let mut new = homepage();
    new.name = "New post".into();
    new.created_at = at("2025-06-01");
    new.source_url = "https://news.example/new".into();
    let entry = entry_json(&e, &[old, new]);
    assert_eq!(entry["name"], "New post");
    assert_eq!(entry["sources"][0]["url"], "https://news.example/new");
    assert_eq!(entry["sources"][1]["url"], "https://news.example/old");
}

#[test]
fn the_name_and_tagline_are_cleaned_and_cut_to_the_limits() {
    let e = env();
    let mut c = homepage();
    c.name = format!("<b>{}</b>", "n".repeat(100));
    c.tagline = Some(" ".repeat(3));
    let entry = entry_json(&e, &[c.clone()]);
    assert_eq!(entry["name"], format!("b{}\u{2026}", "n".repeat(78)));
    assert_eq!(
        entry["tagline"],
        Value::Null,
        "an empty tagline is null, not an empty string"
    );
    c.tagline = Some("t".repeat(250));
    let entry = entry_json(&e, &[c]);
    assert_eq!(entry["tagline"], format!("{}\u{2026}", "t".repeat(199)));
}

#[test]
fn the_id_is_the_hash_of_the_key() {
    let entry = entry_json(&env(), &[repo("n8n-io/n8n")]);
    assert_eq!(entry["id"], "29e936f82dfe3684");
    assert_eq!(entry["key"], "github.com/n8n-io/n8n");
}

#[test]
fn the_homepage_is_used_if_it_passes_else_the_repo_else_the_only_link() {
    let e = env();
    let mut c = repo("good/app");
    c.url = Some("https://good.example/?ref=x".into());
    let entry = entry_json(&e, &[c.clone()]);
    assert_eq!(entry["url"], "https://good.example/");
    assert_eq!(entry["repo_url"], "https://github.com/good/app");
    c.url = Some("ftp://good.example".into());
    let entry = entry_json(&e, &[c]);
    assert_eq!(entry["url"], "https://github.com/good/app");
    let entry = entry_json(&e, &[listing("homebrew", "https://www.good.example/x")]);
    assert_eq!(entry["url"], "https://www.good.example/x");
    assert_eq!(entry["repo_url"], Value::Null);
    // A post that links straight to the repo doesn't make that link a homepage.
    let mut with_post = repo("good/app");
    with_post.url = None;
    let post = listing("hackernews", "https://github.com/good/app/tree/main/docs");
    let entry = entry_json(&e, &[post, with_post]);
    assert_eq!(entry["url"], "https://github.com/good/app");
}

#[test]
fn open_source_needs_a_licence_that_fits() {
    let e = env();
    let with = |license: Option<&str>| {
        let mut c = homepage();
        c.license = license.map(str::to_owned);
        entry_json(&e, &[c])
    };
    let mit = with(Some("MIT"));
    assert_eq!(
        (&mit["open_source"], &mit["license"]),
        (&Value::Bool(true), &Value::from("MIT"))
    );
    for none in [
        None,
        Some("MIT License"),
        Some(""),
        Some("<b>"),
        Some("a/b"),
    ] {
        let entry = with(none);
        assert_eq!(entry["open_source"], Value::Null, "{none:?}");
        assert_eq!(entry["license"], Value::Null, "{none:?}");
    }
    let too_long = "a".repeat(65);
    assert_eq!(with(Some(&too_long))["license"], Value::Null);
    // The most trusted licence that fits is used.
    let mut bad = listing("flathub", "https://good.example/");
    bad.license = Some("not valid!".into());
    let mut good = homepage();
    good.license = Some("GPL-3.0-only".into());
    assert_eq!(entry_json(&e, &[bad, good])["license"], "GPL-3.0-only");
}

#[test]
fn categories_follow_topics_and_labels_then_keywords_then_uncategorized() {
    let e = env();
    let with = |name: &str, tagline: &str, topics: &[&str]| {
        let mut c = homepage();
        c.name = name.into();
        c.tagline = Some(tagline.into());
        c.topics = topics.iter().map(|t| (*t).to_owned()).collect();
        entry_json(&e, &[c])["categories"].clone()
    };
    assert_eq!(
        with("X", "Y", &["note-taking"]),
        serde_json::json!(["notes-and-knowledge"])
    );
    assert_eq!(
        with("X", "Y", &["audio"]),
        serde_json::json!(["media-and-music"])
    );
    assert_eq!(
        with("X", "Y", &["phone & sms"]),
        serde_json::json!(["communication"])
    );
    assert_eq!(
        with("Nothing", "Here", &[]),
        serde_json::json!(["uncategorized"])
    );
    // Keywords only count when no topic or label matched, and dashes are separators on both sides.
    assert_eq!(
        with("To-Do list", "plain", &[]),
        serde_json::json!(["productivity"])
    );
    assert_eq!(
        with("Plain", "An E-mail client", &[]),
        serde_json::json!(["communication"])
    );
    assert_eq!(
        with("To-Do list", "plain", &["note-taking"]),
        serde_json::json!(["notes-and-knowledge"])
    );
    // Whole words only.
    assert_eq!(
        with("Plain", "Gamer-ish", &[]),
        serde_json::json!(["uncategorized"])
    );
}

#[test]
fn at_most_three_categories_in_file_order() {
    let e = env();
    let mut c = homepage();
    c.topics = vec![
        "vpn".into(),
        "ai-agent".into(),
        "wiki".into(),
        "calendar".into(),
        "fitness".into(),
    ];
    assert_eq!(
        entry_json(&e, &[c])["categories"],
        serde_json::json!(["ai-agents", "health-and-fitness", "networking"])
    );
    let mut k = homepage();
    k.name = "A game with music and a calendar and a vpn".into();
    k.tagline = None;
    assert_eq!(
        entry_json(&e, &[k])["categories"],
        serde_json::json!(["games", "media-and-music", "networking"])
    );
}

#[test]
fn tags_are_the_topics_that_fit_sorted_without_repeats() {
    let e = env();
    let mut a = homepage();
    a.topics = [
        "rust",
        "c++",
        "Rust",
        "zig",
        "rust",
        "has space",
        "-lead",
        "f#",
        "",
        "x".repeat(41).as_str(),
        "<b>",
    ]
    .iter()
    .map(|t| (*t).to_owned())
    .collect();
    let mut b = listing("flathub", "https://good.example/");
    b.topics = vec!["alpha".into(), "zig".into(), "0day".into()];
    assert_eq!(
        entry_json(&e, &[a, b])["tags"],
        serde_json::json!(["0day", "alpha", "c++", "f#", "rust", "zig"])
    );
    let mut many = homepage();
    many.topics = (0..40).map(|i| format!("t{i:02}")).collect();
    let tags = entry_json(&e, &[many])["tags"].clone();
    assert_eq!(tags.as_array().unwrap().len(), 20);
    assert_eq!(tags[0], "t00");
    assert_eq!(tags[19], "t19");
}

#[test]
fn each_signal_is_the_highest_any_source_reports() {
    let e = env();
    let mut a = repo("good/app");
    a.stars = Some(120);
    a.users = Some(5);
    a.last_activity_at = at("2026-12-20");
    let mut b = listing("hackernews", "https://github.com/good/app");
    b.stars = Some(7);
    b.hn_points = Some(40);
    b.users = Some(900);
    b.last_activity_at = at("2026-12-22");
    b.archived = true;
    let entry = entry_json(&e, &[a.clone(), b]);
    assert_eq!(
        entry["signals"],
        serde_json::json!({
            "stars": 120, "hn_points": 40, "users": 900,
            "last_activity_at": "2026-12-22T00:00:00Z", "archived": true
        })
    );
    let alone = entry_json(&e, &[a]);
    assert_eq!(alone["signals"]["hn_points"], Value::Null);
    assert_eq!(alone["signals"]["archived"], false);
    let mut huge = homepage();
    huge.users = Some(u64::MAX);
    assert_eq!(
        entry_json(&e, &[huge])["signals"]["users"],
        9_007_199_254_740_991_u64
    );
}

#[test]
fn dates_are_written_in_whole_seconds_and_the_two_stamps_are_now() {
    let e = env();
    let mut c = homepage();
    c.last_activity_at = Some("2026-12-20T10:20:30.987Z".parse().unwrap());
    let judged = judge(
        &[c],
        &Known {
            first_seen: at("2020-01-01"),
            published: true,
        },
        &e.policy,
        &e.threats,
        "2026-12-25T01:02:03.5Z".parse().unwrap(),
    );
    let entry = serde_json::to_value(judged.entry.unwrap()).unwrap();
    assert_eq!(entry["signals"]["last_activity_at"], "2026-12-20T10:20:30Z");
    assert_eq!(entry["first_seen_at"], "2026-12-25T01:02:03Z");
    assert_eq!(entry["checked_at"], "2026-12-25T01:02:03Z");
}

#[test]
fn sources_are_in_trust_order_newest_first_and_at_most_twenty() {
    let e = env();
    let mut list = Vec::new();
    for i in 0..25 {
        let mut c = homepage();
        c.source_url = format!("https://news.example/{i:02}");
        c.created_at = at(&format!("2025-01-{:02}", i + 1));
        list.push(c);
    }
    let mut flat = listing("flathub", "https://good.example/");
    flat.source_url = "https://flathub.example/x".into();
    list.push(flat);
    list.reverse();
    let entry = entry_json(&e, &list);
    let sources = entry["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 20);
    assert_eq!(
        sources[0],
        serde_json::json!({"kind": "flathub", "url": "https://flathub.example/x"})
    );
    assert_eq!(
        sources[1],
        serde_json::json!({"kind": "hackernews", "url": "https://news.example/24"})
    );
    assert_eq!(
        sources[19],
        serde_json::json!({"kind": "hackernews", "url": "https://news.example/06"})
    );
    // The same listing twice is one source.
    let twice = entry_json(&e, &[homepage(), homepage()]);
    assert_eq!(twice["sources"].as_array().unwrap().len(), 1);
}

// --- what the schema accepts, whatever the input says --------------------------------------------------------------

mod schema_fit {
    use super::*;
    use proptest::prelude::*;
    use regex::Regex;

    fn re(pattern: &Value) -> Regex {
        Regex::new(pattern.as_str().unwrap()).unwrap()
    }

    /// Every rule of `schema/app.schema.json` that can be broken by text, read from the schema itself.
    pub fn assert_fits(entry: &Value) {
        let schema: Value =
            serde_json::from_str(include_str!("../../../../../schema/app.schema.json")).unwrap();
        let props = &schema["properties"];
        let defs = &schema["$defs"];
        let refused = re(&defs["line"]["not"]["pattern"]);
        let https = re(&defs["https"]["pattern"]);
        let utc = re(&defs["utc"]["pattern"]);
        let obj = entry.as_object().unwrap();
        let required: BTreeSet<&str> = schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            obj.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            required
        );
        assert!(re(&props["id"]["pattern"]).is_match(obj["id"].as_str().unwrap()));
        let key = obj["key"].as_str().unwrap();
        assert!(re(&props["key"]["pattern"]).is_match(key), "{key}");
        assert!(key.chars().count() <= 512);
        let line = |v: &Value, min: usize, max: usize| {
            let s = v.as_str().unwrap();
            assert!((min..=max).contains(&s.chars().count()), "{s:?}");
            assert!(!refused.is_match(s), "{s:?}");
        };
        line(&obj["name"], 1, 80);
        assert!(!obj["name"].as_str().unwrap().starts_with(' '));
        if !obj["tagline"].is_null() {
            line(&obj["tagline"], 1, 200);
        }
        assert!(obj["problem"].is_null());
        for field in ["url", "repo_url"] {
            if let Some(url) = obj[field].as_str() {
                assert!(https.is_match(url) && url.chars().count() <= 2048, "{url}");
            } else {
                assert!(field == "repo_url" && obj[field].is_null());
            }
        }
        let categories = obj["categories"].as_array().unwrap();
        assert!((1..=3).contains(&categories.len()));
        let slug = re(&props["categories"]["items"]["pattern"]);
        let unique: BTreeSet<&str> = categories.iter().map(|c| c.as_str().unwrap()).collect();
        assert_eq!(unique.len(), categories.len());
        assert!(unique.iter().all(|c| slug.is_match(c) && c.len() <= 40));
        let tags = obj["tags"].as_array().unwrap();
        let tag = re(&props["tags"]["items"]["pattern"]);
        let unique: BTreeSet<&str> = tags.iter().map(|c| c.as_str().unwrap()).collect();
        assert!(tags.len() <= 20 && unique.len() == tags.len());
        assert!(unique.iter().all(|t| tag.is_match(t)));
        assert!(obj["open_source"].is_null() || obj["open_source"].is_boolean());
        if let Some(license) = obj["license"].as_str() {
            assert!(
                re(&props["license"]["pattern"]).is_match(license),
                "{license}"
            );
        }
        assert_eq!(
            obj["open_source"].as_bool().unwrap_or(false),
            obj["license"].is_string()
        );
        assert_eq!(obj["pricing"], "unknown");
        let signals = obj["signals"].as_object().unwrap();
        assert_eq!(signals.len(), 5);
        for field in ["stars", "hn_points", "users"] {
            assert!(signals[field].is_null() || signals[field].is_u64());
        }
        assert!(
            signals["last_activity_at"].is_null()
                || utc.is_match(signals["last_activity_at"].as_str().unwrap())
        );
        assert!(signals["archived"].is_boolean());
        let sources = obj["sources"].as_array().unwrap();
        assert!((1..=20).contains(&sources.len()));
        let kind = re(&props["sources"]["items"]["properties"]["kind"]["pattern"]);
        for s in sources {
            assert!(
                kind.is_match(s["kind"].as_str().unwrap())
                    && s["kind"].as_str().unwrap().len() <= 40
            );
            assert!(https.is_match(s["url"].as_str().unwrap()));
        }
        assert!(utc.is_match(obj["first_seen_at"].as_str().unwrap()));
        assert!(utc.is_match(obj["checked_at"].as_str().unwrap()));
    }

    #[test]
    fn every_published_fixture_entry_fits() {
        let f = fixture();
        let mut seen = 0;
        for case in &f.cases {
            if let Some(entry) =
                judge(&case.candidates, &known(case), &f.policy, &f.threats, f.now).entry
            {
                assert_fits(&serde_json::to_value(entry).unwrap());
                seen += 1;
            }
        }
        assert!(seen > 20);
    }

    fn word() -> impl Strategy<Value = String> {
        prop_oneof![
            4 => "[ -~]{0,30}",
            3 => any::<String>(),
            2 => "\\PC{0,300}",
            1 => Just(String::new()),
            1 => Just("\u{202e}\u{200b}\u{3164}".to_owned()),
        ]
    }

    fn some_word() -> impl Strategy<Value = Option<String>> {
        prop::option::of(word())
    }

    fn date() -> impl Strategy<Value = Option<Timestamp>> {
        prop::option::of(
            prop_oneof![
                8 => -300i64..=300,
                1 => Just(i64::MAX),
                1 => Just(i64::MIN),
            ]
            .prop_map(|days| {
                let seconds = 1_798_156_800_i64.saturating_add(days.saturating_mul(86_400));
                Timestamp::from_second(seconds.clamp(-377_705_023_201, 253_402_207_200)).unwrap()
            }),
        )
    }

    fn number() -> impl Strategy<Value = Option<u64>> {
        prop::option::of(prop_oneof![4 => 0u64..1000, 1 => any::<u64>()])
    }

    fn source() -> impl Strategy<Value = String> {
        prop_oneof![
            6 => prop::sample::select(vec!["github", "homebrew", "flathub", "hackernews", "wikidata", "f-droid"]).prop_map(str::to_owned),
            1 => word(),
        ]
    }

    fn source_url() -> impl Strategy<Value = String> {
        prop_oneof![
            6 => "https://[a-z]{1,10}\\.example/[a-z0-9?=&._%-]{0,40}",
            1 => word(),
        ]
    }

    fn one(link: &'static str, is_repo: bool) -> impl Strategy<Value = Candidate> {
        (
            source(),
            source_url(),
            word(),
            some_word(),
            some_word(),
            prop::collection::vec(word(), 0..30),
            (date(), date(), date()),
            (number(), number(), number()),
            (any::<bool>(), some_word()),
        )
            .prop_map(
                move |(
                    source,
                    source_url,
                    name,
                    tagline,
                    license,
                    topics,
                    dates,
                    numbers,
                    (archived, part),
                )| Candidate {
                    source,
                    source_url,
                    name,
                    tagline,
                    url: (!is_repo).then(|| link.to_owned()),
                    repo_url: is_repo.then(|| link.to_owned()),
                    license,
                    part: part.filter(|p| p.chars().count() < 3),
                    topics,
                    created_at: dates.0,
                    owner_created_at: dates.1,
                    last_activity_at: dates.2,
                    stars: numbers.0,
                    hn_points: numbers.1,
                    users: numbers.2,
                    archived,
                },
            )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(400))]

        #[test]
        fn whatever_the_listings_say_a_published_entry_fits_the_schema(
            list in prop_oneof![
                prop::collection::vec(one("https://good.example/app", false), 1..4),
                prop::collection::vec(one("https://github.com/good/app", true), 1..4),
            ],
            first_seen in date(),
            published in any::<bool>(),
        ) {
            let e = env_with("good.example/app\ngithub.com/good/app", "", "", "", "", "");
            let known = Known { first_seen, published };
            let judged = judge_in(&e, &list, &known);
            prop_assert_eq!(judged.entry.is_some(), judged.reasons.is_empty());
            if let Some(entry) = judged.entry {
                assert_fits(&serde_json::to_value(entry).unwrap());
            }
        }
    }
}
