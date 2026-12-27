// Clippy's allow-*-in-tests only covers #[test] functions, not the helpers beside them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;
use similaire_core::{Entry, Pricing, Signals, SourceRef, entry_id};

const POLICY_FILES: [(&str, &str); 10] = [
    (
        "limits.json",
        include_str!("../../../../../policy/limits.json"),
    ),
    (
        "sources.json",
        include_str!("../../../../../policy/sources.json"),
    ),
    (
        "categories.json",
        include_str!("../../../../../policy/categories.json"),
    ),
    ("lures.txt", include_str!("../../../../../policy/lures.txt")),
    (
        "blocked_links.txt",
        include_str!("../../../../../policy/blocked_links.txt"),
    ),
    (
        "shared_hosts.txt",
        include_str!("../../../../../policy/shared_hosts.txt"),
    ),
    ("allow.txt", ""),
    ("deny.txt", ""),
    (
        "open_licenses.txt",
        include_str!("../../../../../policy/open_licenses.txt"),
    ),
    (
        "ignored_pages.txt",
        include_str!("../../../../../policy/ignored_pages.txt"),
    ),
];

const WORK_FILES: [&str; 10] = [
    "candidates.ndjson",
    "answered.json",
    "skipped.json",
    "gone_pages.txt",
    "threats/domains.txt",
    "threats/urls.txt",
    "gone_keys.txt",
    "gone_hosts.txt",
    "unread_keys.txt",
    "previous/catalog.ndjson",
];

const NOW: &str = "2026-12-25T10:00:00Z";

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// A folder with `policy/`, `work/` and `out/`, removed at the end.
struct World {
    root: PathBuf,
}

impl World {
    /// The same small world every time: ten stored apps, two of them listed again, a new one, and a young one.
    fn new() -> World {
        let root = std::env::temp_dir().join(format!(
            "similaire-gate-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        let world = World { root };
        for (name, text) in POLICY_FILES {
            world.write(&format!("policy/{name}"), text);
        }
        world.write(
            "work/candidates.ndjson",
            &lines(&[
                candidate("homebrew", "https://alpha.example", "Alpha", true),
                candidate("homebrew", "https://beta.example", "Beta", true),
                candidate("homebrew", "https://gamma.example", "Gamma", true),
                candidate("hackernews", "https://young.example", "Young", false),
            ]),
        );
        world.write("work/answered.json", "[]");
        world.write(
            "work/skipped.json",
            r#"[{"source":"wikidata","reason":"HTTP 500 from query.wikidata.org","since":null}]"#,
        );
        world.write("work/gone_pages.txt", "");
        world.write("work/threats/domains.txt", "listed.example\n");
        world.write("work/threats/urls.txt", "https://listed.example/bad\n");
        world.write("work/gone_keys.txt", "");
        world.write("work/gone_hosts.txt", "");
        world.write("work/unread_keys.txt", "");
        // Stored apps that nobody names today stay, so a single takedown is not too much of the catalog.
        let mut previous = vec![stored("alpha.example"), stored("beta.example")];
        previous.extend((0..8).map(|i| stored(&format!("filler{i}.example"))));
        world.write("work/previous/catalog.ndjson", &lines(&previous));
        world.write("work/previous/delisted.ndjson", "");
        world
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn read(&self, rel: &str) -> Option<String> {
        fs::read_to_string(self.path(rel)).ok()
    }

    fn remove(&self, rel: &str) {
        fs::remove_file(self.path(rel)).unwrap();
    }

    fn command(&self, extra: &[&str]) -> Command {
        self.command_at(NOW, extra)
    }

    fn command_at(&self, now: &str, extra: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_similaire-gate"));
        command
            .args(["--policy", self.path("policy").to_str().unwrap()])
            .args(["--work", self.path("work").to_str().unwrap()])
            .args(["--out", self.path("out").to_str().unwrap()])
            .args(["--now", now])
            .args(extra);
        command
    }

    fn run_at(&self, now: &str, extra: &[&str]) -> Output {
        self.command_at(now, extra).output().unwrap()
    }

    /// What this run wrote becomes what the next run reads as the last catalog: the release did appear.
    fn publish_last_run(&self) {
        self.write(
            "work/previous/catalog.ndjson",
            &self.read("out/catalog.ndjson").unwrap(),
        );
        self.write(
            "work/previous/delisted.ndjson",
            &self.read("out/delisted.ndjson").unwrap(),
        );
    }

    fn run(&self, extra: &[&str]) -> Output {
        self.command(extra).output().unwrap()
    }

    /// Every file under the folders the command writes to, with its contents.
    fn written(&self) -> Vec<(PathBuf, Vec<u8>)> {
        fn walk(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    // A folder is written down too: creating one is writing.
                    out.push((path.clone(), b"directory".to_vec()));
                    walk(&path, out);
                } else {
                    out.push((path.clone(), fs::read(&path).unwrap()));
                }
            }
        }
        let mut files = Vec::new();
        walk(&self.root, &mut files);
        files.sort();
        files
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // Kept on request, so another tool can read what a test wrote.
        if std::env::var_os("SIMILAIRE_KEEP_TEST_FILES").is_none() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

fn candidate(source: &str, url: &str, name: &str, dated: bool) -> String {
    let slug = name.to_lowercase().replace(' ', "-");
    let created = if dated {
        "\"2020-01-01T00:00:00Z\""
    } else {
        "null"
    };
    format!(
        r#"{{"source":"{source}","source_url":"https://{source}.example/{slug}","name":"{name}","tagline":"A small app","url":"{url}","repo_url":null,"license":null,"topics":[],"created_at":{created},"owner_created_at":null,"last_activity_at":null,"stars":null,"hn_points":null,"users":null,"archived":false}}"#
    )
}

fn stored(key: &str) -> String {
    let entry = Entry {
        id: entry_id(key),
        key: key.into(),
        name: "Stored".into(),
        tagline: Some("A stored tagline".into()),
        problem: None,
        url: format!("https://{key}/"),
        repo_url: None,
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
        sources: vec![SourceRef {
            kind: "homebrew".into(),
            url: format!("https://homebrew.example/{key}"),
        }],
        first_seen_at: "2026-01-01T00:00:00Z".parse().unwrap(),
        checked_at: "2026-12-24T00:00:00Z".parse().unwrap(),
    };
    serde_json::to_string(&entry).unwrap()
}

fn lines(items: &[String]) -> String {
    items.iter().map(|l| format!("{l}\n")).collect()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn json_lines(world: &World, rel: &str) -> Vec<Value> {
    world
        .read(rel)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

// --- what a run writes ------------------------------------------------------------------------------------------------

#[test]
fn a_run_writes_the_catalog_the_takedowns_the_report_and_the_waiting_list() {
    let world = World::new();
    let output = world.run(&[]);
    assert_eq!(code(&output), 0, "{}", text(&output.stderr));

    let catalog = json_lines(&world, "out/catalog.ndjson");
    let keys: Vec<&str> = catalog.iter().map(|e| e["key"].as_str().unwrap()).collect();
    let ids: Vec<&str> = catalog.iter().map(|e| e["id"].as_str().unwrap()).collect();
    assert_eq!(catalog.len(), 11);
    assert!(
        [
            "alpha.example",
            "beta.example",
            "gamma.example",
            "filler7.example"
        ]
        .iter()
        .all(|k| keys.contains(k))
    );
    let sorted = {
        let mut s = ids.clone();
        s.sort_unstable();
        s
    };
    assert_eq!(ids, sorted, "sorted by id");

    assert_eq!(world.read("out/delisted.ndjson").unwrap(), "");
    let waiting = json_lines(&world, "work/state/waiting.ndjson");
    assert_eq!(
        waiting,
        [serde_json::json!({"key":"young.example","first_seen":NOW,"last_seen":NOW})]
    );

    let report: Value = serde_json::from_str(&world.read("out/report.json").unwrap()).unwrap();
    assert_eq!(report["now"], NOW);
    for (field, want) in [
        ("previous", 10),
        ("published", 11),
        ("new", 1),
        ("left", 0),
        ("waiting", 1),
    ] {
        assert_eq!(report[field], want, "{field}");
    }
    assert_eq!(report["waiting_state_missing"], true);
    assert_eq!(report["sources"]["homebrew"]["listings"], 3);
    assert_eq!(report["sources"]["homebrew"]["published"], 11);
    assert_eq!(report["sources"]["hackernews"]["held"], 1);
    assert_eq!(
        report["sources"]["wikidata"]["listings"], 0,
        "every source is there"
    );
    assert_eq!(report["reasons"]["too_new"], 1);
    assert_eq!(report["doubted"], serde_json::json!([]));
    assert_eq!(report["skipped"][0]["source"], "wikidata");
    assert_eq!(report["left_apps"], serde_json::json!([]));
    assert_eq!(report["held"][0]["key"], "young.example");
    assert_eq!(report["held"][0]["reasons"], serde_json::json!(["too_new"]));
    assert!(
        report["held"][0]["source_url"]
            .as_str()
            .unwrap()
            .starts_with("https://hackernews.example/")
    );
    assert!(
        world
            .written()
            .iter()
            .all(|(p, _)| p.extension().is_none_or(|e| e != "tmp"))
    );

    // The next day the list is known, and a repeat on the same day changes nothing.
    let again = world.run(&[]);
    assert_eq!(code(&again), 0);
    let report: Value = serde_json::from_str(&world.read("out/report.json").unwrap()).unwrap();
    assert_eq!(report["waiting_state_missing"], false);
}

#[test]
fn a_takedown_is_written_with_its_reason_and_the_app_leaves() {
    let world = World::new();
    world.write("work/threats/domains.txt", "alpha.example\n");
    let output = world.run(&[]);
    assert_eq!(code(&output), 0, "{}", text(&output.stdout));
    let delisted = json_lines(&world, "out/delisted.ndjson");
    assert_eq!(
        delisted,
        [serde_json::json!({"key":"alpha.example","reason":"threat_listed","since":NOW})]
    );
    let report: Value = serde_json::from_str(&world.read("out/report.json").unwrap()).unwrap();
    assert_eq!(report["left_apps"][0]["key"], "alpha.example");
    assert_eq!(
        report["left_apps"][0]["reasons"],
        serde_json::json!(["threat_listed"])
    );
    assert_eq!(report["reasons"]["threat_listed"], 1);
}

#[test]
fn the_same_input_gives_the_same_bytes() {
    let first = World::new();
    let second = World::new();
    let mut reversed: Vec<String> = first
        .read("work/candidates.ndjson")
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    reversed.reverse();
    second.write("work/candidates.ndjson", &lines(&reversed));
    let mut previous: Vec<String> = first
        .read("work/previous/catalog.ndjson")
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    previous.reverse();
    second.write("work/previous/catalog.ndjson", &lines(&previous));
    // Some takedowns and a held app, so the lists are not empty.
    for world in [&first, &second] {
        world.write("work/threats/domains.txt", "listed.example\nbeta.example\n");
        world.write("work/gone_hosts.txt", "dead.example\n");
    }
    for world in [&first, &second] {
        assert_eq!(code(&world.run(&[])), 0);
    }
    for file in [
        "out/catalog.ndjson",
        "out/delisted.ndjson",
        "out/report.json",
        "work/state/waiting.ndjson",
    ] {
        let (a, b) = (first.read(file).unwrap(), second.read(file).unwrap());
        assert!(!a.is_empty() || file == "out/delisted.ndjson", "{file}");
        assert_eq!(a, b, "{file}");
    }
    assert!(!first.read("out/delisted.ndjson").unwrap().is_empty());
}

#[test]
fn the_first_run_needs_no_last_catalog() {
    let world = World::new();
    world.remove("work/previous/catalog.ndjson");
    world.remove("work/previous/delisted.ndjson");
    let output = world.run(&["--bootstrap"]);
    assert_eq!(code(&output), 0, "{}", text(&output.stderr));
    assert_eq!(json_lines(&world, "out/catalog.ndjson").len(), 3);
    // An empty catalog is fine too.
    let world = World::new();
    world.write("work/previous/catalog.ndjson", "");
    assert_eq!(code(&world.run(&["--bootstrap"])), 0);
}

#[test]
fn a_big_change_skips_the_size_limits() {
    let world = World::new();
    world.write(
        "work/threats/domains.txt",
        "alpha.example\nbeta.example\nfiller0.example\n",
    );
    assert_eq!(code(&world.run(&[])), 3);
    assert_eq!(code(&world.run(&["--big-change"])), 0);
}

#[test]
fn the_first_run_skips_the_size_limits_too() {
    let world = World::new();
    world.write(
        "work/threats/domains.txt",
        "alpha.example\nbeta.example\nfiller0.example\n",
    );
    assert_eq!(code(&world.run(&[])), 3);
    assert_eq!(code(&world.run(&["--bootstrap"])), 0);
}

#[test]
fn what_the_collector_says_is_followed() {
    // A page taken down is followed.
    let world = World::new();
    world.write(
        "work/gone_pages.txt",
        "https://homebrew.example/filler0.example\n",
    );
    assert_eq!(code(&world.run(&[])), 0);
    let report: Value = serde_json::from_str(&world.read("out/report.json").unwrap()).unwrap();
    assert_eq!(report["left"], 1);
    assert_eq!(report["left_apps"][0]["key"], "filler0.example");
    assert_eq!(report["left_apps"][0]["reasons"], serde_json::json!([]));

    // A complete source that answered without most of its apps is not believed, and is named.
    let world = World::new();
    world.write("work/answered.json", r#"["homebrew"]"#);
    let output = world.run(&[]);
    assert_eq!(code(&output), 0);
    let report: Value = serde_json::from_str(&world.read("out/report.json").unwrap()).unwrap();
    assert_eq!(report["published"], 11);
    assert_eq!(
        report["doubted"],
        serde_json::json!([{"source":"homebrew","missing":8,"new":0}])
    );
    assert!(text(&output.stdout).contains("doubted homebrew missing 8 new 0"));
}

#[test]
fn a_bad_policy_file_is_an_error_naming_it() {
    let world = World::new();
    world.write("policy/deny.txt", "www.evil.example\n");
    refused(&world, &[], &["policy/deny.txt", "line 1"], "zzleak");
    let world = World::new();
    world.write("policy/limits.json", "{}");
    refused(&world, &[], &["limits"], "zzleak");
}

// --- every input changes the result ------------------------------------------------------------------------------------------

fn report(world: &World) -> Value {
    serde_json::from_str(&world.read("out/report.json").unwrap()).unwrap()
}

fn catalog_keys(world: &World) -> Vec<String> {
    json_lines(world, "out/catalog.ndjson")
        .iter()
        .map(|e| e["key"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn previous_delisted_keeps_an_app_down() {
    let world = World::new();
    world.write(
        "work/previous/delisted.ndjson",
        "{\"key\":\"alpha.example\",\"reason\":\"denied\",\"since\":\"2026-12-01T00:00:00Z\"}\n",
    );
    assert_eq!(code(&world.run(&[])), 0);
    assert!(!catalog_keys(&world).contains(&"alpha.example".to_owned()));
    let delisted = json_lines(&world, "out/delisted.ndjson");
    assert_eq!(
        delisted,
        [
            serde_json::json!({"key":"alpha.example","reason":"denied","since":"2026-12-01T00:00:00Z"})
        ]
    );
    assert_eq!(
        report(&world)["left_apps"][0]["reasons"],
        serde_json::json!(["delisted"])
    );
}

const FINISHED: &str = "{\"key\":\"young.example\",\"first_seen\":\"2026-11-01T00:00:00Z\",\"last_seen\":\"2026-12-24T00:00:00Z\"}\n";

#[test]
fn the_waiting_list_of_the_last_run_lets_an_app_out_after_its_wait() {
    let world = World::new();
    world.write("work/state/waiting.ndjson", FINISHED);
    assert_eq!(code(&world.run(&[])), 0);
    assert!(catalog_keys(&world).contains(&"young.example".to_owned()));
    assert_eq!(report(&world)["waiting_state_missing"], false);
    // No catalog has it yet, so it stays on the list with its old day: the wait is not lost if the release never appears.
    let waiting = json_lines(&world, "work/state/waiting.ndjson");
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0]["key"], "young.example");
    assert_eq!(waiting[0]["first_seen"], "2026-11-01T00:00:00Z");
    assert_eq!(waiting[0]["last_seen"], NOW);
    // It is in today's catalog, so the report doesn't count it as waiting.
    assert_eq!(report(&world)["waiting"], 0);
    assert!(text(&world.run(&[]).stdout).contains("waiting 0"));
}

#[test]
fn a_catalog_that_was_never_published_costs_no_app_its_wait() {
    let world = World::new();
    world.write("work/state/waiting.ndjson", FINISHED);
    assert_eq!(code(&world.run(&[])), 0);
    // The release never appears: the next day reads the same last catalog and the list of the first run.
    assert_eq!(code(&world.run_at("2026-12-26T10:00:00Z", &[])), 0);
    assert!(catalog_keys(&world).contains(&"young.example".to_owned()));
    let entry = json_lines(&world, "out/catalog.ndjson")
        .into_iter()
        .find(|e| e["key"] == "young.example")
        .unwrap();
    assert_eq!(entry["first_seen_at"], "2026-11-01T00:00:00Z");
    assert_eq!(report(&world)["waiting"], 0);
}

#[test]
fn an_app_leaves_the_waiting_list_the_day_after_a_catalog_with_it_is_the_last_one() {
    let world = World::new();
    world.write("work/state/waiting.ndjson", FINISHED);
    assert_eq!(code(&world.run(&[])), 0);
    world.publish_last_run();
    assert_eq!(code(&world.run_at("2026-12-26T10:00:00Z", &[])), 0);
    assert!(catalog_keys(&world).contains(&"young.example".to_owned()));
    assert_eq!(world.read("work/state/waiting.ndjson").unwrap(), "");
}

#[test]
fn an_app_that_is_taken_down_meanwhile_does_not_come_back_through_the_waiting_list() {
    let world = World::new();
    world.write("work/state/waiting.ndjson", FINISHED);
    assert_eq!(code(&world.run(&[])), 0);
    // The release never appears, and the maintainers deny the app the day after.
    world.write("policy/deny.txt", "young.example\n");
    assert_eq!(code(&world.run_at("2026-12-26T10:00:00Z", &[])), 0);
    assert!(!catalog_keys(&world).contains(&"young.example".to_owned()));
    assert_eq!(world.read("work/state/waiting.ndjson").unwrap(), "");
    let delisted = json_lines(&world, "out/delisted.ndjson");
    assert!(delisted.iter().any(|d| d["key"] == "young.example"));
}

#[test]
fn gone_keys_and_gone_hosts_take_apps_down_and_are_remembered() {
    let world = World::new();
    world.write(
        "work/previous/catalog.ndjson",
        &lines(&{
            let mut all: Vec<String> = (0..8)
                .map(|i| stored(&format!("filler{i}.example")))
                .collect();
            all.extend([stored("alpha.example"), stored("github.com/o/gone")]);
            all
        }),
    );
    world.write("work/gone_keys.txt", "github.com/o/gone\n");
    world.write("work/gone_hosts.txt", "dead.example\n");
    let mut file = world.read("work/candidates.ndjson").unwrap();
    file.push_str(&format!(
        "{}\n",
        candidate("homebrew", "https://dead.example/app", "Dead", true)
    ));
    world.write("work/candidates.ndjson", &file);
    assert_eq!(code(&world.run(&[])), 0);
    let keys = catalog_keys(&world);
    assert!(
        !keys.contains(&"dead.example/app".to_owned())
            && !keys.contains(&"github.com/o/gone".to_owned())
    );
    let lines: Vec<String> = json_lines(&world, "out/delisted.ndjson")
        .iter()
        .map(|d| {
            format!(
                "{} {}",
                d["key"].as_str().unwrap(),
                d["reason"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(lines, ["dead.example gone", "github.com/o/gone gone"]);
    // Without the file the repo has no record today, and the run stops.
    world.write("work/gone_keys.txt", "");
    assert_eq!(code(&world.run(&[])), 3);
}

#[test]
fn a_repo_that_github_hides_does_not_stop_the_run() {
    let world = World::new();
    let mut all: Vec<String> = (0..8)
        .map(|i| stored(&format!("filler{i}.example")))
        .collect();
    all.extend([stored("alpha.example"), stored("github.com/o/hidden")]);
    world.write("work/previous/catalog.ndjson", &lines(&all));
    // Nobody looked the repo up, so the run stops, as it always did.
    assert_eq!(code(&world.run(&[])), 3);
    // Collect asked for it and GitHub refused: the app is not listed today, and nothing is remembered.
    world.write("work/unread_keys.txt", "# refused\ngithub.com/o/hidden\n");
    let output = world.run(&[]);
    assert_eq!(code(&output), 0, "{}", text(&output.stderr));
    assert!(!catalog_keys(&world).contains(&"github.com/o/hidden".to_owned()));
    assert_eq!(world.read("out/delisted.ndjson").unwrap(), "");
}

#[test]
fn a_listed_address_holds_an_app_whose_host_is_not_listed() {
    let world = World::new();
    world.write("work/threats/urls.txt", "https://file.example/setup\n");
    let mut file = world.read("work/candidates.ndjson").unwrap();
    file.push_str(&format!(
        "{}\n",
        candidate("homebrew", "https://file.example/", "File", true)
    ));
    world.write("work/candidates.ndjson", &file);
    assert_eq!(code(&world.run(&[])), 0);
    assert!(!catalog_keys(&world).contains(&"file.example".to_owned()));
    assert_eq!(report(&world)["reasons"]["threat_listed"], 1);
}

#[test]
fn the_policy_files_change_the_result() {
    // deny.txt takes an app down, and a dated allow.txt line lets a young one out.
    let world = World::new();
    world.write("policy/deny.txt", "gamma.example\n");
    world.write("policy/allow.txt", "young.example 2026-12-25\n");
    assert_eq!(code(&world.run(&[])), 0);
    let keys = catalog_keys(&world);
    assert!(!keys.contains(&"gamma.example".to_owned()));
    assert!(keys.contains(&"young.example".to_owned()));
    // A licence is open source only when the policy says so.
    let world = World::new();
    let mut file = world.read("work/candidates.ndjson").unwrap();
    file.push_str(&format!(
        "{}\n",
        candidate("homebrew", "https://lic.example", "Lic", true)
            .replace("\"license\":null", "\"license\":\"Freeware\"")
    ));
    world.write("work/candidates.ndjson", &file);
    assert_eq!(code(&world.run(&[])), 0);
    let lic = json_lines(&world, "out/catalog.ndjson")
        .into_iter()
        .find(|e| e["key"] == "lic.example")
        .unwrap();
    assert_eq!(lic["license"], Value::Null);
    assert_eq!(lic["open_source"], Value::Null);
}

/// The world of `World::new` with one more listing from `homebrew`.
fn world_with_listing(name: &str, url: &str) -> World {
    let world = World::new();
    let mut file = world.read("work/candidates.ndjson").unwrap();
    file.push_str(&format!("{}\n", candidate("homebrew", url, name, true)));
    world.write("work/candidates.ndjson", &file);
    world
}

/// What a policy list does to a run: the catalog of the run with the real file, and with the list replaced.
fn catalog_with_list(world: &World, file: &str, text: Option<&str>) -> Vec<String> {
    if let Some(text) = text {
        world.write(&format!("policy/{file}"), text);
    }
    let output = world.run(&[]);
    assert_eq!(code(&output), 0, "{}", self::text(&output.stderr));
    catalog_keys(world)
}

#[test]
fn shared_hosts_txt_keeps_one_bad_page_from_condemning_the_rest_of_its_host() {
    // A threat list names one page of a shared platform. Without the list of shared hosts it names all of it.
    let app = "sites.google.com/view/good".to_owned();
    for (list, published) in [(None, true), (Some("# nobody\n"), false)] {
        let world = world_with_listing("Good", "https://sites.google.com/view/good");
        world.write(
            "work/threats/urls.txt",
            "https://sites.google.com/view/evil\n",
        );
        let keys = catalog_with_list(&world, "shared_hosts.txt", list);
        assert_eq!(keys.contains(&app), published, "{list:?}");
        assert_eq!(
            report(&world)["reasons"]["threat_listed"] == 1,
            !published,
            "{list:?}"
        );
    }
}

#[test]
fn shared_hosts_txt_names_the_hosts_that_held_good_apps_in_the_first_real_run() {
    // Anyone can publish a note under app.simplenote.com, and URLhaus holds one mistaken report of a page of
    // docs.github.com. A listing of another page there must not condemn the app next to it.
    for (app, listed) in [
        (
            "https://app.simplenote.com/p/good",
            "https://app.simplenote.com/p/evil\n",
        ),
        (
            "https://docs.github.com/en/copilot/good",
            "https://docs.github.com/en/evil\n",
        ),
    ] {
        let world = world_with_listing("Good", app);
        world.write("work/threats/urls.txt", listed);
        let keys = catalog_with_list(&world, "shared_hosts.txt", None);
        let key = app.trim_start_matches("https://").to_owned();
        assert!(keys.contains(&key), "{app} is held by a page next to it");
        // The same run without the list of shared hosts holds it, so the test sees the file at work.
        let world = world_with_listing("Good", app);
        world.write("work/threats/urls.txt", listed);
        let keys = catalog_with_list(&world, "shared_hosts.txt", Some("# nobody\n"));
        assert!(!keys.contains(&key), "{app} is published without the list");
    }
}

#[test]
fn lures_txt_holds_an_app_with_bait_text() {
    for (list, published) in [(None, false), (Some("# no phrases\n"), true)] {
        let world = world_with_listing("Free keygen", "https://bait.example");
        let keys = catalog_with_list(&world, "lures.txt", list);
        assert_eq!(
            keys.contains(&"bait.example".to_owned()),
            published,
            "{list:?}"
        );
        assert_eq!(report(&world)["reasons"]["lure_text"] == 1, !published);
    }
}

#[test]
fn blocked_links_txt_holds_an_app_with_a_bad_link() {
    for (list, published) in [(None, false), (Some("# no links\n"), true)] {
        let world = world_with_listing("Short", "https://bit.ly/abc");
        let keys = catalog_with_list(&world, "blocked_links.txt", list);
        assert_eq!(
            keys.contains(&"bit.ly/abc".to_owned()),
            published,
            "{list:?}"
        );
        assert_eq!(report(&world)["reasons"]["bad_url"] == 1, !published);
    }
}

#[test]
fn ignored_pages_txt_drops_the_listings_of_a_page() {
    // The young app waits. When its page is ignored it is no listing at all: not waiting, not held, not counted.
    let world = World::new();
    assert_eq!(code(&world.run(&[])), 0);
    assert_eq!(report(&world)["waiting"], 1);
    assert_eq!(report(&world)["sources"]["hackernews"]["listings"], 1);
    let world = World::new();
    world.write(
        "policy/ignored_pages.txt",
        "# a page that gave an app a wrong name\nhttps://hackernews.example/young\n",
    );
    assert_eq!(code(&world.run(&[])), 0);
    let report = report(&world);
    assert_eq!(report["waiting"], 0);
    assert_eq!(report["held"], serde_json::json!([]));
    assert_eq!(report["sources"]["hackernews"]["listings"], 0);
    assert_eq!(world.read("work/state/waiting.ndjson").unwrap(), "");
}

#[test]
fn a_line_of_ignored_pages_that_is_no_https_address_is_an_error_with_file_and_line() {
    for line in [
        "http://zzleak.example/page",
        "zzleak.example/page",
        "https://",
    ] {
        let world = World::new();
        world.write("policy/ignored_pages.txt", &format!("# note\n{line}\n"));
        refused(
            &world,
            &[],
            &["policy/ignored_pages.txt", "line 2"],
            "zzleak",
        );
    }
    let world = World::new();
    world.remove("policy/ignored_pages.txt");
    refused(&world, &[], &["policy/ignored_pages.txt"], "zzleak");
}

#[test]
fn a_failed_write_leaves_the_old_files_alone() {
    let world = World::new();
    world.write("out/catalog.ndjson", "old catalog\n");
    // The temporary name of the report is taken by a folder, so the report can't be written at all.
    fs::create_dir_all(world.path("out/report.json.tmp")).unwrap();
    let output = world.run(&[]);
    assert_eq!(code(&output), 1);
    assert_eq!(world.read("out/catalog.ndjson").unwrap(), "old catalog\n");
    assert!(world.read("work/state/waiting.ndjson").is_none());
}

#[test]
fn an_app_twice_in_the_waiting_list_is_an_error() {
    let world = World::new();
    let line = "{\"key\":\"young.example\",\"first_seen\":\"2026-11-01T00:00:00Z\",\"last_seen\":\"2026-12-24T00:00:00Z\"}\n";
    world.write("work/state/waiting.ndjson", &format!("{line}{line}"));
    let output = world.run(&[]);
    assert_eq!(code(&output), 2);
    assert!(text(&output.stderr).contains("state/waiting.ndjson, line 2"));
}

#[test]
fn a_takedown_twice_in_the_last_takedowns_is_an_error() {
    let world = World::new();
    let line =
        "{\"key\":\"alpha.example\",\"reason\":\"denied\",\"since\":\"2026-12-01T00:00:00Z\"}\n";
    world.write("work/previous/delisted.ndjson", &format!("{line}{line}"));
    let output = world.run(&[]);
    assert_eq!(code(&output), 2);
    assert!(text(&output.stderr).contains("previous/delisted.ndjson, line 2"));
}

#[test]
fn the_first_run_may_lack_the_last_takedowns_alone() {
    let world = World::new();
    world.remove("work/previous/delisted.ndjson");
    assert_eq!(code(&world.run(&["--bootstrap"])), 0);
    assert_eq!(
        code(&world.run(&[])),
        2,
        "without --bootstrap it is an error"
    );
}

#[test]
fn a_date_with_fractions_is_written_in_whole_seconds() {
    let world = World::new();
    let output = Command::new(env!("CARGO_BIN_EXE_similaire-gate"))
        .args(["--policy", world.path("policy").to_str().unwrap()])
        .args(["--work", world.path("work").to_str().unwrap()])
        .args(["--out", world.path("out").to_str().unwrap()])
        .args(["--now", "2026-12-25T10:00:00.789Z"])
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", text(&output.stderr));
    assert_eq!(report(&world)["now"], "2026-12-25T10:00:00Z");
    let waiting = json_lines(&world, "work/state/waiting.ndjson");
    assert_eq!(waiting[0]["first_seen"], "2026-12-25T10:00:00Z");
}

#[test]
fn skipped_sources_are_sorted_in_the_report() {
    let world = World::new();
    world.write(
        "work/skipped.json",
        r#"[{"source":"wikidata","reason":"b","since":null},{"source":"flathub","reason":"z","since":"2026-12-20T00:00:00Z"},{"source":"flathub","reason":"a","since":null}]"#,
    );
    assert_eq!(code(&world.run(&[])), 0);
    let skipped = report(&world)["skipped"].clone();
    assert_eq!(
        skipped,
        serde_json::json!([
            {"source":"flathub","reason":"a","since":null},
            {"source":"flathub","reason":"z","since":"2026-12-20T00:00:00Z"},
            {"source":"wikidata","reason":"b","since":null}
        ])
    );
}

// The last full reading of a skipped source is how a person is told that a store has been quiet for days (the job alert
// of the workflow reads it from report.json). It has to be there, and it has to be a time or null.
#[test]
fn a_skipped_source_names_its_last_full_reading() {
    let world = World::new();
    world.write(
        "work/skipped.json",
        r#"[{"source":"wikidata","reason":"b","since":"2026-12-22T03:17:00+01:00"}]"#,
    );
    assert_eq!(code(&world.run(&[])), 0);
    // Whole seconds and UTC, as everything else the gate writes.
    assert_eq!(
        report(&world)["skipped"][0]["since"],
        "2026-12-22T02:17:00Z"
    );
}

#[test]
fn a_skipped_line_without_since_is_refused() {
    for skipped in [
        r#"[{"source":"wikidata","reason":"b"}]"#,
        r#"[{"source":"wikidata","reason":"b","since":"yesterday"}]"#,
        r#"[{"source":"wikidata","reason":"b","since":5}]"#,
        r#"[{"source":"wikidata","reason":"b","since":null,"more":1}]"#,
    ] {
        let world = World::new();
        world.write("work/skipped.json", skipped);
        let before = world.written();
        let output = world.run(&[]);
        assert_eq!(code(&output), 2, "{skipped}");
        assert_eq!(world.written(), before, "{skipped}");
        assert!(
            text(&output.stderr).contains("skipped.json: is not a list of {source, reason, since}"),
            "{}",
            text(&output.stderr)
        );
    }
}

// --- a stop writes nothing ----------------------------------------------------------------------------------------------

#[test]
fn a_stop_writes_nothing() {
    for case in ["removed", "unchecked"] {
        let world = World::new();
        match case {
            "removed" => world.write(
                "work/threats/domains.txt",
                "alpha.example\nbeta.example\nfiller0.example\n",
            ),
            _ => world.write(
                "work/previous/catalog.ndjson",
                &lines(&[stored("github.com/o/r"), stored("alpha.example")]),
            ),
        }
        world.write("work/state/waiting.ndjson", "");
        let before = world.written();
        let output = world.run(&[]);
        assert_eq!(code(&output), 3, "{case}");
        assert_eq!(
            world.written(),
            before,
            "{case}: nothing is written, not even a temporary file"
        );
        assert!(world.read("out/catalog.ndjson").is_none(), "{case}");
        let said = text(&output.stdout);
        assert!(said.starts_with("stopped: "), "{said}");
        assert!(said.contains("source homebrew listings 3"), "{said}");
        // The sources that sent nothing are the ones a maintainer looks for.
        assert!(said.contains("source wikidata listings 0"), "{said}");
        if case == "unchecked" {
            assert!(
                said.contains(&similaire_core::entry_id("github.com/o/r")),
                "{said}"
            );
        }
        if case == "removed" {
            assert!(said.contains("3 of the 10 apps"), "{said}");
            assert!(
                said.contains("source homebrew stored 10 would leave 3"),
                "{said}"
            );
        }
        assert!(
            !said.contains("github.com/o/r") && !said.contains("alpha.example"),
            "{said}"
        );
    }
}

#[test]
fn a_failed_write_leaves_no_temporary_file() {
    let world = World::new();
    // A folder where `report.json` should go: the move fails after the other files are written.
    fs::create_dir_all(world.path("out/report.json")).unwrap();
    let output = world.run(&[]);
    assert_eq!(code(&output), 1, "{}", text(&output.stderr));
    let leftovers: Vec<_> = world
        .written()
        .into_iter()
        .map(|(p, _)| p)
        .filter(|p| p.extension().is_some_and(|e| e == "tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

// --- bad input ----------------------------------------------------------------------------------------------------------

/// Runs the command and checks everything section 9 asks of a refusal: exit 2, nothing written, the file is named, and
/// nothing of what the file says is repeated.
fn refused(world: &World, extra: &[&str], names: &[&str], leak: &str) {
    world.write("work/state/waiting.ndjson", "");
    let before = world.written();
    let output = world.run(extra);
    let (said, err) = (text(&output.stdout), text(&output.stderr));
    assert_eq!(code(&output), 2, "{said}{err}");
    assert_eq!(world.written(), before, "nothing is written: {err}");
    for name in names {
        assert!(err.contains(name), "{name} is not named in: {err}");
    }
    let all = format!("{said}{err}").to_lowercase();
    assert!(!all.contains(&leak.to_lowercase()), "{all}");
}

#[test]
fn a_source_that_is_not_in_the_policy_is_an_error() {
    let world = World::new();
    let mut bad = lines(&[candidate(
        "homebrew",
        "https://alpha.example",
        "Alpha",
        true,
    )]);
    bad.push_str(&candidate(
        "zzleak-source",
        "https://alpha.example",
        "Alpha",
        true,
    ));
    bad.push('\n');
    world.write("work/candidates.ndjson", &bad);
    refused(&world, &[], &["candidates.ndjson", "line 2"], "zzleak");
}

#[test]
fn an_answered_source_that_is_not_in_the_policy_is_an_error() {
    let world = World::new();
    world.write("work/answered.json", r#"["homebrew","zzleak-source"]"#);
    refused(&world, &[], &["answered.json"], "zzleak");
    world.write("work/answered.json", r#"{"zzleak":1}"#);
    refused(&world, &[], &["answered.json"], "zzleak");
}

#[test]
fn a_line_that_does_not_parse_is_an_error_with_its_number() {
    let good = candidate("homebrew", "https://alpha.example", "Alpha", true);
    for bad in [
        r#"{"zzleak": "#.to_owned(),
        r#"["zzleak"]"#.to_owned(),
        good.replace("\"stars\":null", "\"stars\":\"zzleak\""),
        good.replace("\"stars\":null", "\"zzleak\":1,\"stars\":null"),
        good.replace(",\"archived\":false", ""),
    ] {
        let world = World::new();
        world.write(
            "work/candidates.ndjson",
            &format!("{good}\n{good}\n{bad}\n"),
        );
        refused(&world, &[], &["candidates.ndjson", "line 3"], "zzleak");
    }
    let world = World::new();
    world.write(
        "work/previous/catalog.ndjson",
        &format!("{}\nzzleak\n", stored("alpha.example")),
    );
    refused(
        &world,
        &[],
        &["previous/catalog.ndjson", "line 2"],
        "zzleak",
    );
    let world = World::new();
    world.write("work/previous/delisted.ndjson", "{\"key\":\"zzleak\"}\n");
    refused(
        &world,
        &[],
        &["previous/delisted.ndjson", "line 1"],
        "zzleak",
    );
    let world = World::new();
    world.write("work/state/waiting.ndjson", "zzleak\n");
    let before = world.written();
    let output = world.run(&[]);
    assert_eq!(code(&output), 2);
    assert_eq!(world.written(), before);
    assert!(text(&output.stderr).contains("state/waiting.ndjson, line 1"));
    assert!(!text(&output.stderr).contains("zzleak"));
    let world = World::new();
    world.write("work/skipped.json", "zzleak");
    refused(&world, &[], &["skipped.json"], "zzleak");
}

#[test]
fn a_key_twice_in_the_last_catalog_is_an_error() {
    let world = World::new();
    let again = lines(&[
        stored("alpha.example"),
        stored("beta.example"),
        stored("alpha.example"),
    ]);
    world.write("work/previous/catalog.ndjson", &again);
    refused(
        &world,
        &[],
        &["previous/catalog.ndjson", "line 3"],
        "alpha.example",
    );
}

#[test]
fn a_missing_file_is_an_error_except_the_waiting_list() {
    for file in WORK_FILES.iter().chain(&["previous/delisted.ndjson"]) {
        let world = World::new();
        world.remove(&format!("work/{file}"));
        refused(&world, &[], &[file], "zzleak");
    }
    for (file, _) in POLICY_FILES {
        let world = World::new();
        world.remove(&format!("policy/{file}"));
        refused(&world, &[], &[&format!("policy/{file}")], "zzleak");
    }
    let world = World::new();
    assert!(world.read("work/state/waiting.ndjson").is_none());
    assert_eq!(code(&world.run(&[])), 0);
}

#[test]
fn no_previous_catalog_is_an_error() {
    let world = World::new();
    world.remove("work/previous/catalog.ndjson");
    refused(&world, &[], &["previous/catalog.ndjson"], "zzleak");
    let world = World::new();
    world.write("work/previous/catalog.ndjson", "\n");
    refused(&world, &[], &["previous/catalog.ndjson"], "zzleak");
    refused(
        &world,
        &["--big-change"],
        &["previous/catalog.ndjson"],
        "zzleak",
    );
}

#[test]
fn an_empty_threat_list_is_an_error() {
    let page = "<!DOCTYPE html>\n<html><title>zzleak 502 Bad Gateway</title></html>\n";
    for file in ["domains.txt", "urls.txt"] {
        for body in ["", "\n# only a comment\n", page] {
            let world = World::new();
            world.write(&format!("work/threats/{file}"), body);
            refused(&world, &[], &[&format!("threats/{file}")], "zzleak");
        }
    }
    // Both an HTML page and an empty answer are caught for every list, and a list that has a name is enough.
    let world = World::new();
    world.write("work/threats/domains.txt", "# c\nevil.example\n");
    assert_eq!(code(&world.run(&[])), 0);
}

#[test]
fn wrong_arguments_are_an_error() {
    let world = World::new();
    let full: Vec<String> = world
        .command(&[])
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_similaire-gate"))
            .args(args)
            .output()
            .unwrap()
    };
    let more = |extra: &[&str]| -> Vec<String> {
        full.iter()
            .cloned()
            .chain(extra.iter().map(|a| (*a).to_owned()))
            .collect()
    };
    let mut cases: Vec<Vec<String>> = vec![
        vec![],
        more(&["--zzleak"]),
        more(&["--bootstrap", "--bootstrap"]),
        more(&["--big-change", "--big-change"]),
        more(&["--bootstrap", "--big-change"]),
        [full.clone(), full.clone()].concat(),
        more(&["zzleak"]),
    ];
    for flag in ["--policy", "--work", "--out", "--now"] {
        let at = full.iter().position(|a| a == flag).unwrap();
        let mut without = full.clone();
        without.drain(at..=at + 1);
        cases.push(without);
        let mut dangling = full.clone();
        dangling.truncate(at + 1);
        cases.push(dangling);
    }
    for now in ["zzleak", "2026-12-25", "2026-13-45T00:00:00Z"] {
        let mut bad = full.clone();
        let at = bad.iter().position(|a| a == "--now").unwrap();
        bad[at + 1] = now.to_owned();
        cases.push(bad);
    }
    for args in cases {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let before = world.written();
        let output = run(&args);
        assert_eq!(code(&output), 2, "{args:?}");
        assert_eq!(world.written(), before, "{args:?}");
        let all = format!("{}{}", text(&output.stdout), text(&output.stderr));
        assert!(all.contains("usage:"), "{args:?}: {all}");
        assert!(!all.contains("zzleak"), "{args:?}: {all}");
    }
}

#[test]
fn the_log_never_names_an_app() {
    let world = World::new();
    let mut bait = candidate(
        "hackernews",
        "https://qwertymarker.example/app",
        "Qwertymarker keygen",
        true,
    );
    bait = bait.replace("\"A small app\"", "\"Qwertymarker tagline\"");
    let listed = candidate(
        "peerpush",
        "https://listed.example/qwertymarker",
        "Qwertymarker listed",
        true,
    );
    let mut file = world.read("work/candidates.ndjson").unwrap();
    file.push_str(&format!("{bait}\n{listed}\nnot even json\n"));
    world.write("work/candidates.ndjson", &file);
    let bad = world.run(&[]);
    assert_eq!(code(&bad), 2);
    let all = format!("{}{}", text(&bad.stdout), text(&bad.stderr)).to_lowercase();
    assert!(
        !all.contains("qwertymarker") && !all.contains("not even json"),
        "{all}"
    );
    world.write(
        "work/candidates.ndjson",
        &file.replace("not even json\n", ""),
    );
    let ok = world.run(&[]);
    assert_eq!(code(&ok), 0);
    let all = format!("{}{}", text(&ok.stdout), text(&ok.stderr)).to_lowercase();
    for private in [
        "qwertymarker",
        "alpha.example",
        "listed.example",
        "young.example",
        "gamma",
    ] {
        assert!(!all.contains(private), "{private} in {all}");
    }
    assert!(all.contains("held 1"), "{all}");
    // The report is private and does name them.
    assert!(
        world
            .read("out/report.json")
            .unwrap()
            .contains("qwertymarker")
    );
}

// --- stars that look bought -------------------------------------------------------------------------------------------

/// The repo's own record from the `github` source, created `minutes` after 2026-10-01 with `stars`.
fn github_record(owner_repo: &str, minutes: u32, stars: u64) -> String {
    format!(
        r#"{{"source":"github","source_url":"https://github.com/{owner_repo}","name":"repo","tagline":"A small app","url":null,"repo_url":"https://github.com/{owner_repo}","license":"MIT","topics":[],"created_at":"2026-10-01T{:02}:{:02}:00Z","owner_created_at":"2020-01-01T00:00:00Z","last_activity_at":null,"stars":{stars},"hn_points":null,"users":null,"archived":false}}"#,
        minutes / 60,
        minutes % 60
    )
}

fn add_candidates(world: &World, extra: &[String]) {
    let mut file = world.read("work/candidates.ndjson").unwrap();
    file.push_str(&lines(extra));
    world.write("work/candidates.ndjson", &file);
}

#[test]
fn the_report_names_the_repos_with_bought_stars_and_the_log_only_counts_them() {
    let world = World::new();
    let farm: Vec<String> = [3, 1, 4, 2]
        .iter()
        .map(|i| github_record(&format!("Owner{i}/app"), *i, 100 + u64::from(*i % 3)))
        .collect();
    add_candidates(&world, &farm);
    let output = world.run(&[]);
    assert_eq!(code(&output), 0, "{}", text(&output.stderr));

    let report: Value = serde_json::from_str(&world.read("out/report.json").unwrap()).unwrap();
    assert_eq!(
        report["bought_stars"],
        serde_json::json!([
            "github.com/owner1/app",
            "github.com/owner2/app",
            "github.com/owner3/app",
            "github.com/owner4/app"
        ])
    );
    // Nothing of the four is published, held or taken down.
    assert_eq!(report["published"], 11);
    assert_eq!(report["sources"]["github"]["listings"], 0);
    assert_eq!(world.read("out/delisted.ndjson").unwrap(), "");
    // The log is public: a number, never a name.
    let log = text(&output.stdout);
    assert!(log.lines().any(|l| l == "bought_stars 4"), "{log}");
    assert!(!log.to_lowercase().contains("owner"), "{log}");
}

#[test]
fn a_run_without_a_farm_says_so() {
    let world = World::new();
    let output = world.run(&[]);
    assert_eq!(code(&output), 0);
    let report: Value = serde_json::from_str(&world.read("out/report.json").unwrap()).unwrap();
    assert_eq!(report["bought_stars"], serde_json::json!([]));
    assert!(
        text(&output.stdout).lines().any(|l| l == "bought_stars 0"),
        "{}",
        text(&output.stdout)
    );
}
