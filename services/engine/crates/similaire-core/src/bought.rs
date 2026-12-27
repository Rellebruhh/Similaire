//! Repos whose stars look bought, so that the GitHub search must not count them.
//!
//! A farm makes many repos, each under another owner, within hours of each other, and gives them nearly the same number
//! of stars. The search asks for 50 stars or more, so bought stars are the ticket into the catalog. This rule finds the
//! repos of such a farm. It is a trust decision, so the gate makes it, from every `github` record of the day.
//!
//! What a stranger can still do with it: take a young repo out of the catalog, one that nobody else lists, by buying
//! stars for three repos of other people. Any repo that the search finds will do, and it need not be theirs, as long as
//! it was created within hours of the young repo and its stars are made to match. It lasts as long as the numbers match.
//! It can't be done to an app that is in the last catalog and more than `max_age_days` old, and lookups decide nothing,
//! so naming a repo somewhere does not bring it in. The report names every repo caught (`bought_stars`), the summary of
//! the daily run shows their number, and a line in `allow.txt` ends it.
//!
//! A farm that keeps pushing does not grow into the catalog with age: neighbours count at any age, and only an app
//! that is already in the catalog is protected by its age. A farm that never got in stays out for as long as its
//! numbers match.
//!
//! How a farm gets around the rule: repos spaced further apart than `hours`, stars spread wider than `star_ratio`, or
//! fewer accounts at a time than `owners`. The rule catches the farms we have seen, not those that know it.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;

use crate::gate::candidate_key;
use crate::policy::Policy;
use crate::record::Candidate;

/// The source whose records the rule reads.
const GITHUB_SOURCE: &str = "github";
const SECONDS_PER_HOUR: i64 = 3600;
const SECONDS_PER_DAY: i64 = 86_400;
/// `star_ratio * stars` is a decimal number written as a float, so a difference that should be exactly at the limit
/// must not fall out because the product came to 29.999999999999996.
const FLOAT_SLACK: f64 = 1e-9;

/// One repo as the rule sees it.
struct Repo<'a> {
    key: &'a str,
    owner: &'a str,
    at: i64,
    stars: u64,
    /// Older than `max_age_days` and in the last catalog: counted for its neighbours, never caught.
    exempt: bool,
}

/// The first segment after `github.com/`, when a repo follows it.
fn owner_of(key: &str) -> Option<&str> {
    let (owner, repo) = key.strip_prefix("github.com/")?.split_once('/')?;
    (!owner.is_empty() && !repo.is_empty()).then_some(owner)
}

/// The keys (`github.com/owner/repo`, in lower case) of the repos whose stars look bought.
///
/// The stars of a repo look bought when, counting the repo itself, at least `owners` different owners have repos that
/// were created within `hours` hours before or after it and whose stars differ from its own by at most `star_ratio` of
/// its stars, or by at most `stars`, whichever is more. Only repos with `github_min_stars` stars or more are looked at
/// or counted, and a repo without a creation date or a number of stars is nothing. A key in `allow.txt` is never
/// caught. It still counts for its neighbours, because the numbers are what they are.
///
/// Only what the GitHub search itself returned counts, for the repo that is looked at and for its neighbours: a record
/// with `lookup` set is neither, because anybody can get other people's repos looked up. Neighbours count at any age.
/// A repo that was created more than `max_age_days` before `now` and whose app is in the last catalog (`stored`, the
/// keys of its entries, also as `#part`) is never caught, but still counts. Once for each repo: when it has several
/// records the one with the earliest date and the fewest stars stands for it, so the answer never depends on the
/// order.
///
/// The repos are sorted by date and a window moves along them, so 30,000 records are not 30,000 times 30,000
/// comparisons. Within a window the comparison stops as soon as enough owners are found.
pub fn bought_stars(
    candidates: &[Candidate],
    policy: &Policy,
    now: Timestamp,
    stored: &BTreeSet<String>,
) -> BTreeSet<String> {
    let min_stars = policy.limits.github_min_stars;
    let oldest =
        now.as_second() - i64::from(policy.limits.bought_stars.max_age_days) * SECONDS_PER_DAY;

    let in_catalog: BTreeSet<&str> = stored
        .iter()
        .map(|key| key.split_once('#').map_or(key.as_str(), |(base, _)| base))
        .collect();

    let keyed: Vec<(String, &Candidate)> = candidates
        .iter()
        .filter(|c| c.source == GITHUB_SOURCE && !c.lookup)
        .filter_map(|c| candidate_key(c, policy).map(|key| (key, c)))
        .collect();
    // One record for each repo.
    let mut records: BTreeMap<&str, (i64, u64)> = BTreeMap::new();
    for (key, c) in &keyed {
        let key = key.split_once('#').map_or(key.as_str(), |(base, _)| base);
        let (Some(created), Some(stars)) = (c.created_at, c.stars) else {
            continue;
        };
        if stars < min_stars || owner_of(key).is_none() {
            continue;
        }
        let record = (created.as_second(), stars);
        records
            .entry(key)
            .and_modify(|best| *best = (*best).min(record))
            .or_insert(record);
    }
    let mut repos: Vec<Repo> = records
        .into_iter()
        .filter_map(|(key, (at, stars))| {
            owner_of(key).map(|owner| Repo {
                key,
                owner,
                at,
                stars,
                exempt: at < oldest && in_catalog.contains(key),
            })
        })
        .collect();
    repos.sort_by(|a, b| (a.at, a.key).cmp(&(b.at, b.key)));
    farm_repos(&repos, policy).0
}

/// The repos of `repos`, sorted by date, that have neighbours enough, and how many others were looked at to find them.
fn farm_repos(repos: &[Repo], policy: &Policy) -> (BTreeSet<String>, usize) {
    let rule = &policy.limits.bought_stars;
    let window = i64::from(rule.hours) * SECONDS_PER_HOUR;
    let mut caught = BTreeSet::new();
    let mut looked_at = 0;
    // The window is repos[from..to]: made at most `window` seconds before and after the repo that is looked at.
    let (mut from, mut to) = (0, 0);
    for repo in repos {
        while repos.get(from).is_some_and(|r| r.at < repo.at - window) {
            from += 1;
        }
        while repos.get(to).is_some_and(|r| r.at <= repo.at + window) {
            to += 1;
        }
        if repo.exempt || policy.allows(repo.key) {
            continue;
        }
        // The repo's own stars decide how far the others' may be.
        let reach = (repo.stars as f64 * rule.star_ratio).max(rule.stars as f64) + FLOAT_SLACK;
        let mut owners: BTreeSet<&str> = BTreeSet::from([repo.owner]);
        for other in repos.get(from..to).unwrap_or_default() {
            if owners.len() >= rule.owners {
                break;
            }
            looked_at += 1;
            if other.stars.abs_diff(repo.stars) as f64 <= reach {
                owners.insert(other.owner);
            }
        }
        if owners.len() >= rule.owners {
            caught.insert(repo.key.to_owned());
        }
    }
    (caught, looked_at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PolicyFiles;
    use jiff::SignedDuration;

    const HOUR: i64 = 3600;

    fn policy_with(allow: &str) -> Policy {
        Policy::parse(&PolicyFiles {
            limits: include_str!("../../../../../policy/limits.json"),
            sources: include_str!("../../../../../policy/sources.json"),
            categories: include_str!("../../../../../policy/categories.json"),
            lures: "",
            blocked_links: include_str!("../../../../../policy/blocked_links.txt"),
            shared_hosts: "",
            allow,
            deny: "",
            open_licenses: "",
            ignored_pages: "",
        })
        .unwrap()
    }

    fn start() -> Timestamp {
        "2026-09-22T00:00:00Z".parse().unwrap()
    }

    /// A repo of the `github` source made `seconds` after `start()`.
    fn repo(owner_repo: &str, seconds: i64, stars: u64) -> Candidate {
        Candidate {
            source: "github".into(),
            source_url: format!("https://github.com/{owner_repo}"),
            name: "repo".into(),
            tagline: None,
            url: None,
            repo_url: Some(format!("https://github.com/{owner_repo}")),
            license: None,
            part: None,
            topics: vec![],
            created_at: Some(start() + SignedDuration::from_secs(seconds)),
            owner_created_at: None,
            last_activity_at: None,
            stars: Some(stars),
            hn_points: None,
            users: None,
            archived: false,
            lookup: false,
        }
    }

    /// `n` repos of `n` owners, made a minute apart, with 100, 101, 102, 100, 101... stars: all within two of each other.
    fn farm(n: usize) -> Vec<Candidate> {
        (0..n)
            .map(|i| repo(&format!("owner{i}/app"), i as i64 * 60, 100 + i as u64 % 3))
            .collect()
    }

    /// A hundred days after `start()`, so every repo of these tests is young.
    fn now() -> Timestamp {
        start() + SignedDuration::from_secs(100 * 24 * HOUR)
    }

    fn found(candidates: &[Candidate]) -> Vec<String> {
        bought_stars(candidates, &policy_with(""), now(), &BTreeSet::new())
            .into_iter()
            .collect()
    }

    fn keys(owner_repos: &[&str]) -> Vec<String> {
        owner_repos
            .iter()
            .map(|k| format!("github.com/{k}"))
            .collect()
    }

    #[test]
    fn three_owners_do_not_trigger_and_four_do() {
        assert_eq!(found(&farm(3)), Vec::<String>::new());
        assert_eq!(
            found(&farm(4)),
            keys(&["owner0/app", "owner1/app", "owner2/app", "owner3/app"])
        );
    }

    #[test]
    fn ten_repos_of_one_owner_count_once() {
        let many: Vec<Candidate> = (0..10)
            .map(|i| repo(&format!("same/app{i}"), i * 60, 100))
            .collect();
        assert!(found(&many).is_empty());
        // Three owners, one of them with ten repos: still three.
        let mut three = farm(2);
        three.extend(many);
        assert!(found(&three).is_empty());
        // A fourth owner makes four, and the owner with ten repos is caught with all ten.
        three.push(repo("owner9/app", 600, 101));
        assert_eq!(found(&three).len(), 13);
    }

    #[test]
    fn only_the_repos_that_have_neighbours_are_caught() {
        let mut all = farm(4);
        all.push(repo("far/away", 100 * HOUR, 100));
        all.push(repo("other/stars", 0, 5000));
        assert_eq!(found(&all).len(), 4);
    }

    #[test]
    fn the_hours_count_before_and_after_and_include_the_last_second() {
        let make = |gap: i64| {
            // Three owners at the start, the fourth `gap` seconds after them.
            let mut all: Vec<Candidate> = (0..3)
                .map(|i| repo(&format!("owner{i}/app"), 0, 100))
                .collect();
            all.push(repo("late/app", gap, 100));
            all
        };
        assert_eq!(found(&make(3 * HOUR)).len(), 4, "exactly three hours");
        assert!(found(&make(3 * HOUR + 1)).is_empty(), "a second more");
        assert_eq!(
            found(&make(-3 * HOUR)).len(),
            4,
            "exactly three hours before"
        );
        assert!(found(&make(-3 * HOUR - 1)).is_empty());
    }

    /// Four owners: the one under test with `stars`, three with the stars of `neighbours`.
    fn with_neighbours(stars: u64, neighbours: [u64; 3]) -> Vec<Candidate> {
        let mut all = vec![repo("owner0/app", 0, stars)];
        for (i, n) in neighbours.into_iter().enumerate() {
            all.push(repo(&format!("owner{}/app", i + 1), 60, n));
        }
        all
    }

    #[test]
    fn the_stars_may_differ_by_the_ratio_or_by_two_whichever_is_more() {
        // 2000 stars: 1.5 % is 30.
        assert!(
            found(&with_neighbours(2000, [2030, 1970, 2000]))
                .contains(&"github.com/owner0/app".to_owned())
        );
        assert!(
            !found(&with_neighbours(2000, [2031, 2000, 2000]))
                .contains(&"github.com/owner0/app".to_owned())
        );
        assert!(
            !found(&with_neighbours(2000, [1969, 2000, 2000]))
                .contains(&"github.com/owner0/app".to_owned())
        );
        // 100 stars: 1.5 % is 1.5, so two stars count.
        assert!(
            found(&with_neighbours(100, [102, 98, 100]))
                .contains(&"github.com/owner0/app".to_owned())
        );
        assert!(
            !found(&with_neighbours(100, [103, 100, 100]))
                .contains(&"github.com/owner0/app".to_owned())
        );
        assert!(
            !found(&with_neighbours(100, [97, 100, 100]))
                .contains(&"github.com/owner0/app".to_owned())
        );
    }

    #[test]
    fn the_ratio_is_of_the_stars_of_the_repo_that_is_looked_at() {
        // 2000 stars see 1970 (difference 30 is 1.5 % of 2000), but 1970 stars don't see 2000 (1.5 % of 1970 is 29.5).
        let all = vec![
            repo("a/app", 0, 2000),
            repo("b/app", 0, 1970),
            repo("c/app", 0, 1970),
            repo("d/app", 0, 1970),
        ];
        assert_eq!(
            found(&all),
            keys(&["a/app"]).into_iter().collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_repo_below_the_minimum_neither_counts_nor_is_caught() {
        // github_min_stars is 50. Three repos that count (50, 51, 50) and one with 49 that would make four.
        let mut all = vec![
            repo("a/app", 0, 50),
            repo("b/app", 0, 51),
            repo("c/app", 0, 50),
            repo("d/app", 0, 49),
        ];
        assert!(found(&all).is_empty());
        // A fourth that counts: the one with 49 is still not caught.
        all.push(repo("e/app", 0, 51));
        assert_eq!(found(&all), keys(&["a/app", "b/app", "c/app", "e/app"]));
        // Exactly fifty counts.
        let fifty: Vec<Candidate> = (0..4).map(|i| repo(&format!("o{i}/a"), 0, 50)).collect();
        assert_eq!(found(&fifty).len(), 4);
    }

    #[test]
    fn capitals_in_the_owner_do_not_make_another_owner() {
        let all = vec![
            repo("Same/one", 0, 100),
            repo("same/two", 0, 100),
            repo("SAME/three", 0, 100),
            repo("other/four", 0, 100),
        ];
        assert!(found(&all).is_empty());
        let mut with_fourth = all;
        with_fourth.push(repo("Third/five", 0, 100));
        // Three owners: `Same` in three spellings, `other` and `Third`.
        assert!(found(&with_fourth).is_empty());
        with_fourth.push(repo("Fourth/six", 0, 100));
        // Keys are written the way the catalog writes them.
        assert_eq!(
            found(&with_fourth),
            keys(&[
                "fourth/six",
                "other/four",
                "same/one",
                "same/three",
                "same/two",
                "third/five"
            ])
        );
    }

    #[test]
    fn a_repo_without_a_date_or_stars_neither_counts_nor_is_caught() {
        let mut all = farm(3);
        let mut undated = repo("owner3/app", 0, 100);
        undated.created_at = None;
        let mut unstarred = repo("owner4/app", 0, 100);
        unstarred.stars = None;
        all.push(undated);
        all.push(unstarred);
        assert!(found(&all).is_empty());
        all.push(repo("owner5/app", 0, 100));
        let got = found(&all);
        assert_eq!(got.len(), 4);
        assert!(!got.contains(&"github.com/owner3/app".to_owned()));
        assert!(!got.contains(&"github.com/owner4/app".to_owned()));
        // Four of them together are no farm either: no date is no day, and no stars are no number.
        let undated: Vec<Candidate> = (0..4)
            .map(|i| Candidate {
                created_at: None,
                ..repo(&format!("u{i}/app"), 0, 100)
            })
            .collect();
        assert!(found(&undated).is_empty());
        let unstarred: Vec<Candidate> = (0..4)
            .map(|i| Candidate {
                stars: None,
                ..repo(&format!("s{i}/app"), 0, 100)
            })
            .collect();
        assert!(found(&unstarred).is_empty());
    }

    #[test]
    fn a_difference_exactly_at_the_ratio_counts_whatever_the_float_says() {
        // 0.57 * 100 is 56.99999999999999 as a float, and a star count of 157 is exactly 57 away from 100.
        let limits = include_str!("../../../../../policy/limits.json")
            .replace("\"star_ratio\": 0.015", "\"star_ratio\": 0.57");
        assert!(limits.contains("0.57"));
        let policy = Policy::parse(&PolicyFiles {
            limits: &limits,
            sources: include_str!("../../../../../policy/sources.json"),
            categories: include_str!("../../../../../policy/categories.json"),
            lures: "",
            blocked_links: "",
            shared_hosts: "",
            allow: "",
            deny: "",
            open_licenses: "",
            ignored_pages: "",
        })
        .unwrap();
        let all = vec![
            repo("a/app", 0, 100),
            repo("b/app", 0, 157),
            repo("c/app", 0, 157),
            repo("d/app", 0, 157),
        ];
        assert!(bought_stars(&all, &policy, now(), &BTreeSet::new()).contains("github.com/a/app"));
        let too_far = vec![
            repo("a/app", 0, 100),
            repo("b/app", 0, 158),
            repo("c/app", 0, 158),
            repo("d/app", 0, 158),
        ];
        assert!(
            !bought_stars(&too_far, &policy, now(), &BTreeSet::new()).contains("github.com/a/app")
        );
    }

    #[test]
    fn the_order_of_the_input_does_not_matter() {
        let mut all = farm(6);
        all.extend((0..5).map(|i| repo(&format!("lone{i}/app"), (i + 1) * 20 * HOUR, 300)));
        let want = found(&all);
        assert_eq!(want.len(), 6);
        let mut reversed = all.clone();
        reversed.reverse();
        assert_eq!(found(&reversed), want);
        for shift in 1..all.len() {
            let mut turned = all.clone();
            turned.rotate_left(shift);
            assert_eq!(found(&turned), want, "{shift}");
        }
    }

    #[test]
    fn a_lookup_is_neither_counted_nor_caught() {
        // Anybody can get other people's repos looked up, so a lookup decides nothing.
        let mut lookups = farm(4);
        for r in &mut lookups {
            r.lookup = true;
        }
        assert!(found(&lookups).is_empty());
        // Three search results and the lookup of a fourth repo are three owners.
        let mut three = farm(3);
        let mut fourth = repo("owner3/app", 0, 100);
        fourth.lookup = true;
        three.push(fourth);
        assert!(found(&three).is_empty());
        // Four owners, one of them only looked up: three are counted, none is caught.
        let mut with_lookup = farm(4);
        with_lookup[3].lookup = true;
        assert!(found(&with_lookup).is_empty());
        // The lookup of a repo that the search also found changes nothing, whatever it says.
        let mut again = farm(4);
        let mut lookup = again[0].clone();
        lookup.lookup = true;
        lookup.stars = Some(5000);
        again.push(lookup);
        assert_eq!(found(&again).len(), 4);
    }

    /// `n` repos created `age` seconds before `now()`, a minute apart, the first one the oldest.
    fn aged_farm(n: i64, age: i64) -> Vec<Candidate> {
        let at = now().as_second() - start().as_second() - age;
        (0..n)
            .map(|i| repo(&format!("owner{i}/app"), at + i * 60, 100 + i as u64 % 3))
            .collect()
    }

    fn found_stored(candidates: &[Candidate], stored: &[&str]) -> Vec<String> {
        let stored: BTreeSet<String> = stored.iter().map(|k| (*k).to_owned()).collect();
        bought_stars(candidates, &policy_with(""), now(), &stored)
            .into_iter()
            .collect()
    }

    #[test]
    fn neighbours_count_at_any_age() {
        // A farm that keeps pushing is a farm in its second year too, and in its fifth.
        let year = 365 * 24 * HOUR;
        for age in [10 * 24 * HOUR, year, year + 1, 5 * year] {
            assert_eq!(found(&aged_farm(4, age)).len(), 4, "{age}");
        }
        // Old repos count for a young one: three old ones and a young one in the same hours.
        let mut mixed = aged_farm(3, 2 * year);
        let young = now().as_second() - start().as_second() - 2 * year;
        mixed.push(repo("young/app", young, 100));
        assert_eq!(found(&mixed).len(), 4);
    }

    #[test]
    fn only_an_old_repo_whose_app_is_in_the_last_catalog_is_exempt() {
        let year = 365 * 24 * HOUR;
        let stored = ["github.com/owner0/app"];
        // Four old owners, the oldest one's app is in the catalog: it is not caught, the other three are, and it still counts.
        let got = found_stored(&aged_farm(4, 2 * year), &stored);
        assert_eq!(got, keys(&["owner1/app", "owner2/app", "owner3/app"]));
        // Exactly a year old is not older than a year.
        let got = found_stored(&aged_farm(4, year), &stored);
        assert_eq!(got.len(), 4);
        let got = found_stored(&aged_farm(4, year + 1), &stored);
        assert_eq!(got.len(), 3);
        // Young and stored: caught as before.
        assert_eq!(
            found_stored(&aged_farm(4, 10 * 24 * HOUR), &stored).len(),
            4
        );
        // Old and not stored (another repo is): caught.
        assert_eq!(
            found_stored(&aged_farm(4, 2 * year), &["github.com/other/app"]).len(),
            4
        );
        // Stored as a product of the repo: the repo is exempt.
        let got = found_stored(&aged_farm(4, 2 * year), &["github.com/owner0/app#cli"]);
        assert_eq!(got.len(), 3);
        // Another repo's name that starts with the same letters is another repo.
        let got = found_stored(&aged_farm(4, 2 * year), &["github.com/owner0/app2"]);
        assert_eq!(got.len(), 4);
        // An exempt repo is not caught however many neighbours it has, and a farm of four old repos that are all
        // stored is no farm that leaves anything.
        let all = [
            "github.com/owner0/app",
            "github.com/owner1/app",
            "github.com/owner2/app",
            "github.com/owner3/app",
        ];
        assert!(found_stored(&aged_farm(4, 2 * year), &all).is_empty());
    }

    #[test]
    fn two_records_of_one_repo_are_judged_by_the_same_one_in_any_order() {
        // The search saw the repo with 100 stars, and a day later with 5000. The earlier date stands.
        let first = repo("owner3/app", 0, 100);
        let later = repo("owner3/app", 24 * HOUR, 5000);
        for order in [[&first, &later], [&later, &first]] {
            let mut all = farm(3);
            all.extend(order.into_iter().cloned());
            assert_eq!(found(&all).len(), 4);
        }
        // With the later record alone, the repo is far from the farm.
        let mut all = farm(3);
        all.push(later);
        assert!(found(&all).is_empty());
    }

    #[test]
    fn other_sources_and_other_hosts_are_not_looked_at() {
        let mut all = farm(4);
        for r in &mut all {
            r.source = "hackernews".into();
        }
        assert!(found(&all).is_empty());
        let mut elsewhere = farm(4);
        for r in &mut elsewhere {
            r.repo_url = r
                .repo_url
                .as_ref()
                .map(|u| u.replace("github.com", "gitlab.com"));
        }
        assert!(found(&elsewhere).is_empty());
    }

    #[test]
    fn a_key_in_allow_txt_is_exempt_with_or_without_a_day() {
        let all = farm(5);
        for allow in ["github.com/owner2/app", "github.com/owner2/app 2026-12-01"] {
            let got: Vec<String> = bought_stars(&all, &policy_with(allow), now(), &BTreeSet::new())
                .into_iter()
                .collect();
            assert_eq!(got.len(), 4, "{allow}");
            assert!(
                !got.contains(&"github.com/owner2/app".to_owned()),
                "{allow}"
            );
        }
        // A line for a product in the repo does not clear the repo.
        let got = bought_stars(
            &all,
            &policy_with("github.com/owner2/app#cli"),
            now(),
            &BTreeSet::new(),
        );
        assert_eq!(got.len(), 5);
    }

    #[test]
    fn thirty_thousand_records_are_found_without_comparing_all_with_all() {
        // 30,000 repos over 300 days, 3,000 owners with ten repos each, so there are neighbours but no farms.
        let all: Vec<Candidate> = (0..30_000_i64)
            .map(|i| {
                repo(
                    &format!("o{}/a{i}", i % 3000),
                    i * 7919 % (300 * 24 * HOUR),
                    50 + (i as u64 * 7919) % 3000,
                )
            })
            .collect();
        let policy = policy_with("");
        assert!(bought_stars(&all, &policy, now(), &BTreeSet::new()).len() < 30_000);
        // The same repos as the rule sees them: how many comparisons were made?
        let mut repos: Vec<Repo> = Vec::new();
        let keys: Vec<String> = all
            .iter()
            .map(|c| c.source_url.replace("https://", ""))
            .collect();
        for (c, key) in all.iter().zip(&keys) {
            repos.push(Repo {
                key,
                owner: owner_of(key).unwrap(),
                at: c.created_at.unwrap().as_second(),
                stars: c.stars.unwrap(),
                exempt: false,
            });
        }
        repos.sort_by(|a, b| (a.at, a.key).cmp(&(b.at, b.key)));
        let (_, looked_at) = farm_repos(&repos, &policy);
        // All with all would be 900 million. A window holds a handful.
        assert!(looked_at < 30_000 * 100, "{looked_at} comparisons");
    }
}
