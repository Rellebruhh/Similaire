//! A few dozen apps over many days, each day's memory feeding the next, with sources that are silent, broken or only
//! partly answering. Every world runs twice: once clean, and once with a stranger who posts hostile pages about real
//! apps. The stranger never renames, redirects, tags or takes down an app, and an app never leaves without a reason.
//!
//! The rules allow the stranger to win in two cases. The test says so in words and does not hide them.
//!
//! 1. His extra listings can change how large a share of its apps a source would lose, so a doubt that holds in the
//!    clean world does not hold in the other (or the other way round). Which apps stay is then another question.
//! 2. When nobody says the stored name any more, the oldest listing that is left leads, and that can be his.
//!
//! On such a day the two worlds are compared no further and the stranger's world goes on from the clean memory.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};

use jiff::{SignedDuration, Timestamp};
use similaire_core::{
    Candidate, Delisted, Entry, Outcome, Policy, PolicyFiles, Run, Threats, Waiting, build,
};

const LIMITS: &str = include_str!("../../../../../policy/limits.json");
const SOURCES: &str = include_str!("../../../../../policy/sources.json");
const CATEGORIES: &str = include_str!("../../../../../policy/categories.json");
const LURES: &str = include_str!("../../../../../policy/lures.txt");
const BLOCKED: &str = include_str!("../../../../../policy/blocked_links.txt");
const SHARED: &str = include_str!("../../../../../policy/shared_hosts.txt");
const OPEN: &str = include_str!("../../../../../policy/open_licenses.txt");

const DAY: i64 = 86_400;
/// Days before day 0 on which only the clean world runs, so every app has its age and the catalog is full.
const WARM_UP: i64 = 70;
const DAYS: i64 = 60;
/// Listed by a threat list from day 20 to day 40, in both worlds.
const LISTED_APP: &str = "h3.example";

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// One number from a few, so every source, app and day has its own luck.
fn mix(seed: u64, day: i64, name: &str) -> u64 {
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    seed.wrapping_mul(1_000_003) ^ hash ^ (day as u64).wrapping_mul(0x1234_5678_9ABC)
}

fn day_start() -> Timestamp {
    "2026-06-01T00:00:00Z".parse().unwrap()
}

fn at(day: i64) -> Timestamp {
    day_start() + SignedDuration::from_secs(day * DAY)
}

/// How a source answers on a day.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Answer {
    /// Read in full.
    Full,
    /// Read, but 1 in 12 apps is missing from the answer.
    Partial,
    /// Failed or not read today. Nothing arrives and the source is not in `answered`.
    Silent,
}

struct App {
    key: String,
    /// The one source that lists it, and what that source lists it as.
    source: &'static str,
    url: String,
    /// The days it is listed, when the source lists it at all.
    listed: (i64, i64),
    /// Some sources give no dates.
    dated: bool,
}

fn apps() -> Vec<App> {
    let mut apps = Vec::new();
    let mut add =
        |key: String, source: &'static str, url: String, listed: (i64, i64), dated: bool| {
            apps.push(App {
                key,
                source,
                url,
                listed,
                dated,
            });
        };
    for i in 0..8 {
        let key = format!("h{i}.example");
        add(
            key.clone(),
            "homebrew",
            format!("https://{key}"),
            (-1000, 1000),
            true,
        );
    }
    for i in 0..6 {
        let key = format!("f{i}.example");
        add(
            key.clone(),
            "flathub",
            format!("https://{key}"),
            (-1000, 1000),
            true,
        );
    }
    for i in 0..6 {
        let key = format!("open-vsx.org/extension/p/e{i}");
        add(
            key.clone(),
            "open-vsx",
            format!("https://{key}"),
            (-1000, 1000),
            false,
        );
    }
    for i in 0..5 {
        // A post leaves the search window after a year: Hacker News is silent about these for good after some day.
        let key = format!("hn{i}.example");
        add(
            key.clone(),
            "hackernews",
            format!("https://{key}"),
            (-1000, 10 + 8 * i),
            true,
        );
    }
    for i in 0..5 {
        let key = format!("p{i}.example");
        add(
            key.clone(),
            "peerpush",
            format!("https://{key}"),
            (-1000, 1000),
            true,
        );
    }
    for i in 0..4 {
        let key = format!("huggingface.co/spaces/o/s{i}");
        add(
            key.clone(),
            "huggingface-spaces",
            format!("https://{key}"),
            (-1000, 1000),
            true,
        );
    }
    for i in 0..2 {
        let key = format!("w{i}.example");
        add(
            key.clone(),
            "wikidata",
            format!("https://{key}"),
            (-1000, 1000),
            false,
        );
    }
    apps
}

fn policy() -> Policy {
    Policy::parse(&PolicyFiles {
        limits: LIMITS,
        sources: SOURCES,
        categories: CATEGORIES,
        lures: LURES,
        blocked_links: BLOCKED,
        shared_hosts: SHARED,
        allow: "",
        deny: "",
        open_licenses: OPEN,
        ignored_pages: "",
    })
    .unwrap()
}

/// What `source` does on `day`. Wikidata is only read on Sundays.
fn answer(seed: u64, source: &str, day: i64) -> Answer {
    let mut rng = Rng(mix(seed, day, source));
    if source == "wikidata" && day.rem_euclid(7) != 0 {
        return Answer::Silent;
    }
    match rng.below(100) {
        0..=8 => Answer::Silent,
        9..=17 => Answer::Partial,
        _ => Answer::Full,
    }
}

fn is_listed(app: &App, day: i64) -> bool {
    (app.listed.0..=app.listed.1).contains(&day)
}

/// Whether the answer of `source` today includes `app`. A partial answer leaves out 1 app in 12.
fn in_answer(seed: u64, app: &App, day: i64) -> bool {
    match answer(seed, app.source, day) {
        Answer::Silent => false,
        Answer::Full => is_listed(app, day),
        Answer::Partial => {
            let mut rng = Rng(mix(seed, day, &app.key));
            is_listed(app, day) && !rng.chance(8)
        }
    }
}

/// The day on which the maker of the real page changes its tagline, once.
fn tagline_day(seed: u64, app: &App) -> i64 {
    Rng(mix(seed, 0, &app.key)).below(90) as i64 - 15
}

fn tagline_on(seed: u64, app: &App, day: i64) -> &'static str {
    if day >= tagline_day(seed, app) {
        "A new tagline"
    } else {
        "The real tagline"
    }
}

fn real_candidate(app: &App, tagline: &str) -> Candidate {
    Candidate {
        source: app.source.into(),
        source_url: format!(
            "https://{}.example/page/{}",
            app.source,
            app.key.replace('/', "_")
        ),
        name: format!("Real {}", app.key),
        tagline: Some(tagline.into()),
        url: Some(app.url.clone()),
        repo_url: None,
        license: Some("MIT".into()),
        part: None,
        topics: vec!["notes".into()],
        created_at: app.dated.then(|| at(-400)),
        owner_created_at: None,
        last_activity_at: None,
        stars: None,
        hn_points: None,
        users: None,
        archived: false,
        lookup: false,
    }
}

/// What a stranger can post about an app: another page at an open source, with other words, a licence, bait text, a
/// date that is newer than the real listing and older than our first sight, or an exact copy of the name and tagline
/// with another licence, other tags and an older date. A page stays for some days, so it becomes a stored source.
fn hostile_pages(seed: u64, day: i64, app: &App) -> Vec<Candidate> {
    // Nobody can post at a store that people review, or at a platform for the platform's own pages.
    let sources = ["hackernews", "peerpush", "mcp-registry", "hackernews"];
    let mut out = Vec::new();
    for start in day - 5..=day {
        let mut rng = Rng(mix(seed, start, &format!("{}#stranger", app.key)));
        if !rng.chance(8) {
            continue;
        }
        let stays = 1 + rng.below(6) as i64;
        if day >= start + stays {
            continue;
        }
        let how_many = if rng.chance(10) { 25 } else { 1 };
        let kind = rng.below(3);
        for n in 0..how_many {
            // He writes what the real page says on the day he writes it, or what it said before.
            let words = if rng.chance(50) {
                tagline_on(seed, app, start)
            } else {
                "The real tagline"
            };
            let mut c = real_candidate(app, words);
            c.source = (*sources.get(rng.below(4) as usize).unwrap()).into();
            c.source_url = format!(
                "https://stranger.example/{}/{start}/{n}",
                app.key.replace('/', "_")
            );
            c.license = Some("GPL-3.0-only".into());
            c.topics = vec!["hostile-tag".into()];
            c.created_at = Some(at(-401));
            match kind {
                0 => {}
                1 => {
                    c.name = "Free keygen".into();
                    c.created_at = Some(at(-30));
                }
                _ => {
                    c.name = "Hostile name".into();
                    c.tagline = Some("Buy my thing".into());
                    c.created_at = Some(at(start.min(0)));
                }
            }
            out.push(c);
        }
    }
    out
}

#[derive(Clone, Default)]
struct Memory {
    previous: Vec<Entry>,
    delisted: Vec<Delisted>,
    waiting: BTreeMap<String, Waiting>,
}

struct Day<'a> {
    seed: u64,
    day: i64,
    apps: &'a [App],
    policy: &'a Policy,
}

impl Day<'_> {
    fn answered(&self) -> BTreeSet<String> {
        [
            "homebrew",
            "flathub",
            "open-vsx",
            "hackernews",
            "peerpush",
            "huggingface-spaces",
            "wikidata",
        ]
        .into_iter()
        .filter(|s| answer(self.seed, s, self.day) != Answer::Silent)
        .map(str::to_owned)
        .collect()
    }

    /// Today's listings of real apps, and with `hostile` the stranger's posts too.
    fn candidates(&self, hostile: bool) -> Vec<Candidate> {
        let mut out: Vec<Candidate> = self
            .apps
            .iter()
            .filter(|a| in_answer(self.seed, a, self.day))
            .map(|a| real_candidate(a, tagline_on(self.seed, a, self.day)))
            .collect();
        if hostile {
            for app in self.apps {
                out.extend(hostile_pages(self.seed, self.day, app));
            }
            if self.day.rem_euclid(10) == 3 {
                // A section page of a platform, while one file below it is on a list.
                let mut c = real_candidate(&self.apps[0], "The real tagline");
                c.source = "peerpush".into();
                c.source_url = "https://stranger.example/section".into();
                c.url = Some("https://huggingface.co/spaces".into());
                out.push(c);
            }
        }
        out
    }

    fn threats(&self) -> Threats {
        let listed = if (20..=40).contains(&self.day) {
            LISTED_APP
        } else {
            "unrelated-list.example"
        };
        Threats::new(
            &format!("{listed}\n"),
            "https://huggingface.co/spaces/evil/x/resolve/main/a\n",
            "",
            "",
            self.policy,
        )
    }

    fn run(&self, memory: &Memory, hostile: bool) -> Outcome {
        let run = Run {
            candidates: self.candidates(hostile),
            previous: memory.previous.clone(),
            delisted: memory.delisted.clone(),
            waiting: memory.waiting.clone(),
            answered: self.answered(),
            gone_pages: BTreeSet::new(),
            big_change: self.day == -WARM_UP,
        };
        build(run, self.policy, self.threats(), at(self.day))
            .unwrap_or_else(|stop| panic!("day {} seed {}: {stop}", self.day, self.seed))
    }
}

fn remember(o: Outcome) -> Memory {
    Memory {
        previous: o.entries,
        delisted: o.delisted,
        waiting: o.waiting,
    }
}

fn same_words(a: &Entry, b: &Entry) -> bool {
    (
        &a.name,
        &a.tagline,
        &a.url,
        &a.repo_url,
        &a.license,
        &a.tags,
        &a.categories,
    ) == (
        &b.name,
        &b.tagline,
        &b.url,
        &b.repo_url,
        &b.license,
        &b.tags,
        &b.categories,
    )
}

/// Checks that an app only leaves with a reason: a takedown or a hold, or every source that listed it answered in full
/// and no longer lists it.
fn check_leavers(d: &Day, before: &Memory, out: &Outcome, problems: &mut Vec<String>) {
    for left in out.left.iter().filter(|l| l.reasons.is_empty()) {
        if out.delisted.iter().any(|x| x.key == left.key) {
            continue;
        }
        let Some(entry) = before.previous.iter().find(|e| e.key == left.key) else {
            continue;
        };
        let app = d.apps.iter().find(|a| a.key == left.key).unwrap();
        let believed_drop = entry.sources.iter().all(|s| {
            d.policy.is_complete(&s.kind)
                && d.answered().contains(&s.kind)
                && !in_answer(d.seed, app, d.day)
        });
        if !believed_drop {
            problems.push(format!(
                "day {} seed {}: {} left without a reason",
                d.day, d.seed, left.key
            ));
        }
    }
}

/// When the maker changes the tagline on their own page, and that page is listed today, the new one is published.
fn check_tagline_change(d: &Day, out: &Outcome, problems: &mut Vec<String>) {
    for e in &out.entries {
        let Some(app) = d.apps.iter().find(|a| a.key == e.key) else {
            continue;
        };
        if in_answer(d.seed, app, d.day)
            && d.day >= tagline_day(d.seed, app)
            && e.tagline.as_deref() != Some("A new tagline")
        {
            problems.push(format!(
                "day {} seed {}: {} still has {:?}",
                d.day, d.seed, e.key, e.tagline
            ));
        }
    }
}

/// One world, many days. Returns what went wrong, and how many apps were compared.
fn simulate(seed: u64) -> (Vec<String>, usize, usize) {
    let (apps, policy) = (apps(), policy());
    let mut clean = Memory::default();
    for day in -WARM_UP..0 {
        let d = Day {
            seed,
            day,
            apps: &apps,
            policy: &policy,
        };
        clean = remember(d.run(&clean, false));
    }
    let mut stranger = clean.clone();
    let (mut problems, mut compared, mut allowed) = (Vec::new(), 0, 0);
    for day in 0..DAYS {
        let d = Day {
            seed,
            day,
            apps: &apps,
            policy: &policy,
        };
        let b = d.run(&clean, false);
        let a = d.run(&stranger, true);
        check_leavers(&d, &clean, &b, &mut problems);
        check_tagline_change(&d, &b, &mut problems);

        let doubts = |o: &Outcome| -> Vec<(String, bool)> {
            o.doubted
                .iter()
                .map(|x| (x.source.clone(), x.missing > 0))
                .collect()
        };
        let mut resync = false;
        if doubts(&a) != doubts(&b) {
            // Case 1: his listings changed a source's share of lost apps.
            resync = true;
            allowed += 1;
        } else {
            for e in &b.entries {
                compared += 1;
                let Some(h) = a.entries.iter().find(|x| x.key == e.key) else {
                    problems.push(format!(
                        "day {day} seed {seed}: {} is gone in the world with the stranger",
                        e.key
                    ));
                    continue;
                };
                if same_words(e, h) {
                    continue;
                }
                let stored = clean.previous.iter().find(|x| x.key == e.key);
                if stored.is_some_and(|s| s.name != e.name) {
                    // Case 2: nobody said the stored name any more, so the oldest listing left led.
                    resync = true;
                    allowed += 1;
                } else {
                    problems.push(format!(
                        "day {day} seed {seed}: {} is {:?} {:?} {:?} {:?} with the stranger and {:?} {:?} {:?} {:?} without him",
                        e.key, h.name, h.tagline, h.url, h.license, e.name, e.tagline, e.url, e.license
                    ));
                }
            }
        }
        clean = remember(b);
        stranger = if resync { clean.clone() } else { remember(a) };
    }
    (problems, compared, allowed)
}

#[test]
fn a_stranger_cannot_rename_redirect_tag_or_take_down_an_app_over_sixty_days() {
    let (mut problems, mut compared) = (Vec::new(), 0);
    for seed in 1..=4 {
        let (p, c, _) = simulate(seed);
        problems.extend(p);
        compared += c;
    }
    assert!(
        problems.is_empty(),
        "{} problems, for example:\n{}",
        problems.len(),
        problems
            .iter()
            .take(8)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(compared > 500, "{compared} apps were compared");
}

#[test]
fn the_same_world_gives_the_same_days() {
    let a = simulate(3);
    let b = simulate(3);
    assert_eq!((a.0, a.1, a.2), (b.0, b.1, b.2));
}

// --- the two cases in which the rules let the stranger win, by hand ---------------------------------------------------------

fn entry_of(key: &str, source: &str, page: &str) -> Entry {
    let mut e = Entry {
        id: similaire_core::entry_id(key),
        key: key.into(),
        name: "Stored".into(),
        tagline: Some("Stored tagline".into()),
        problem: None,
        url: format!("https://{key}"),
        repo_url: None,
        categories: vec!["developer-tools".into()],
        tags: vec![],
        open_source: None,
        license: None,
        pricing: similaire_core::Pricing::Unknown,
        signals: similaire_core::Signals {
            stars: None,
            hn_points: None,
            users: None,
            last_activity_at: None,
            archived: false,
        },
        sources: vec![],
        first_seen_at: at(-200),
        checked_at: at(-1),
    };
    e.sources.push(similaire_core::SourceRef {
        kind: source.into(),
        url: page.into(),
    });
    e
}

#[test]
fn his_listings_can_change_whether_a_source_is_believed() {
    // Allowed by the rules: Flathub answered in full without 3 of its 20 apps, 15 percent, so the answer is not
    // believed and every app stays. His listing at the same source names one of the three, so 2 of 20 are missing, 10
    // percent is within the limit, the answer is believed and two apps leave. The apps that leave are the ones that
    // the source really dropped.
    let policy = policy();
    let apps: Vec<Entry> = (0..20)
        .map(|i| {
            entry_of(
                &format!("f{i}.example"),
                "flathub",
                &format!("https://flathub.example/f{i}"),
            )
        })
        .collect();
    let named: Vec<Candidate> = (3..20)
        .map(|i| {
            let mut c = Candidate {
                source_url: format!("https://flathub.example/f{i}"),
                ..real_candidate(
                    &App {
                        key: format!("f{i}.example"),
                        source: "flathub",
                        url: format!("https://f{i}.example"),
                        listed: (0, 0),
                        dated: true,
                    },
                    "The real tagline",
                )
            };
            c.name = "Stored".into();
            c
        })
        .collect();
    let day = |hostile: bool| {
        let mut candidates = named.clone();
        if hostile {
            let mut his = candidates[0].clone();
            his.source_url = "https://flathub.example/his".into();
            his.url = Some("https://f0.example".into());
            candidates.push(his);
        }
        let run = Run {
            candidates,
            previous: apps.clone(),
            answered: BTreeSet::from(["flathub".to_owned()]),
            ..Run::default()
        };
        let threats = Threats::new(
            "unrelated.example\n",
            "https://unrelated.example/x\n",
            "",
            "",
            &policy,
        );
        build(run, &policy, threats, at(0)).unwrap()
    };
    let clean = day(false);
    let with_him = day(true);
    assert_eq!(clean.entries.len(), 20);
    assert_eq!(clean.doubted.len(), 1);
    assert!(with_him.doubted.is_empty());
    assert_eq!(
        with_him.entries.len(),
        18,
        "the two that Flathub really dropped"
    );
}
