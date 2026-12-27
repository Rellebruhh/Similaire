//! Threat lists: names and addresses that other people have reported as harmful, and what is known to be gone.
//!
//! The domain list holds about half a million names, so every question is a lookup in a set, never a scan.

use std::collections::{BTreeSet, HashSet};

use jiff::Timestamp;
use url::{Host, Url, form_urlencoded};

use crate::link::{Link, normalize_path};
use crate::policy::{Policy, Takedowns, list_lines};

const GITHUB: &str = "github.com";
const GITHUB_RAW: &str = "raw.githubusercontent.com";
const GITHUB_CODELOAD: &str = "codeload.github.com";

/// One spelling for a host name: lower case, without `www.` and a trailing dot, and in `xn--` form when it is not
/// Latin. `None` for anything that can't be a host name, and for names without a dot.
pub(crate) fn host_name(raw: &str) -> Option<String> {
    let lower = raw.trim().to_lowercase();
    let plain =
        |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.' | '_');
    let name = if lower.chars().all(plain) {
        lower
    } else if lower
        .chars()
        .any(|c| c.is_ascii() && !c.is_ascii_alphanumeric() && !matches!(c, '-' | '.' | '_'))
    {
        // Anything else would let `Url` read a path, a login or a port out of a line of a list.
        return None;
    } else {
        match Url::parse(&format!("https://{lower}/")).ok()?.host()? {
            Host::Domain(domain) => domain.to_owned(),
            _ => return None,
        }
    };
    let name = name.strip_suffix('.').unwrap_or(&name);
    let name = name.strip_prefix("www.").unwrap_or(name);
    name.contains('.').then(|| name.to_owned())
}

/// Whether a downloaded domain list has at least one name that can be used. An error page or an empty body has none, and
/// reading it as a list would treat every app as clean.
pub fn has_usable_domain(list: &str) -> bool {
    list_lines(list).any(|line| host_name(&line).is_some())
}

/// Whether a downloaded address list has at least one address that can be used.
pub fn has_usable_address(list: &str) -> bool {
    list_lines(list).any(|line| {
        Url::parse(&line)
            .ok()
            .and_then(|url| match url.host() {
                Some(Host::Domain(domain)) => host_name(domain),
                _ => None,
            })
            .is_some()
    })
}

/// A listed address: where it sits on its host.
type Address = (String, String, String);

#[derive(Debug, Clone)]
pub struct Threats {
    /// Listed names, and the hosts of listed addresses.
    domains: HashSet<String>,
    /// `(host, path, query)` of every listed address that has a path. The path is in `normalize_path` form without a
    /// trailing slash.
    addresses: BTreeSet<Address>,
    shared_hosts: HashSet<String>,
    gone_keys: HashSet<String>,
    gone_hosts: HashSet<String>,
    /// Repos that we asked GitHub about and that it refused to show us. Nobody knows whether they still exist.
    unread_keys: HashSet<String>,
    /// Apps that were taken down earlier, and what is below them.
    delisted: Takedowns,
}

/// `raw.githubusercontent.com/o/r/…` and `codeload.github.com/o/r/…` are the same place as `github.com/o/r/…`.
fn canonical_host(host: &str) -> &str {
    if host == GITHUB_RAW || host == GITHUB_CODELOAD {
        GITHUB
    } else {
        host
    }
}

/// The decoded `name=value` pairs of a query, in lower case. A listed `%42ad.ext` is the same app as `Bad.ext`.
fn query_pairs(query: &str) -> Vec<(String, String)> {
    form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.to_lowercase(), v.to_lowercase()))
        .collect()
}

/// `/owner/repo.git/x` is `/owner/repo/x`, which is how the key of a repo is written.
fn without_dot_git(path: &str) -> String {
    path.split('/')
        .enumerate()
        .map(|(i, part)| {
            if i == 2 {
                part.strip_suffix(".git").unwrap_or(part)
            } else {
                part
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn trim_slashes(path: String) -> String {
    path.trim_end_matches('/').to_owned()
}

impl Threats {
    /// `domains` and `urls` are the lists as downloaded, one entry per line. `gone_keys` and `gone_hosts` name repos
    /// and hosts that no longer exist.
    pub fn new(
        domains: &str,
        urls: &str,
        gone_keys: &str,
        gone_hosts: &str,
        policy: &Policy,
    ) -> Threats {
        let mut threats = Threats {
            domains: list_lines(domains).filter_map(|d| host_name(&d)).collect(),
            addresses: BTreeSet::new(),
            shared_hosts: policy.shared_hosts.clone(),
            gone_keys: list_lines(gone_keys).map(|k| k.to_lowercase()).collect(),
            gone_hosts: list_lines(gone_hosts)
                .filter_map(|h| host_name(&h))
                .collect(),
            unread_keys: HashSet::new(),
            delisted: policy.takedowns(),
        };
        for line in urls.lines() {
            threats.add_address(line.trim());
        }
        threats
    }

    fn add_address(&mut self, line: &str) {
        let Ok(url) = Url::parse(line) else { return };
        let Some(Host::Domain(domain)) = url.host() else {
            return;
        };
        let Some(host) = host_name(domain) else {
            return;
        };
        // Every host is compared in lower case: a path with capitals is the same page to the people who list it.
        let mut path = trim_slashes(normalize_path(url.path())).to_lowercase();
        if host == GITHUB {
            // Anyone can upload to someone else's repo here, so these addresses say nothing about the repo.
            let mut parts = path.split('/').filter(|p| !p.is_empty());
            let owner = parts.next();
            if owner == Some("user-attachments") || matches!(parts.nth(1), Some("files" | "assets"))
            {
                return;
            }
            // `github.com/owner/repo` is a repo's front page, which holds every project that people report by the
            // address they know it by. The addresses below it name a file, and those still count.
            if path.split('/').filter(|p| !p.is_empty()).count() == 2 {
                return;
            }
        }
        let host = canonical_host(&host).to_owned();
        if host == GITHUB {
            path = without_dot_git(&path);
        }
        self.domains.insert(host.clone());
        if !path.is_empty() {
            let query = form_urlencoded::Serializer::new(String::new())
                .extend_pairs(query_pairs(url.query().unwrap_or_default()))
                .finish();
            self.addresses.insert((host, path, query));
        }
    }

    /// True when the link, or something the lists say about its place, is reported as harmful.
    pub fn lists(&self, link: &Link) -> bool {
        self.lists_host(&link.host) || self.lists_path(link)
    }

    /// The host or a parent domain is listed. A listed name that is a shared platform doesn't count: one bad page
    /// there says nothing about everyone else.
    fn lists_host(&self, host: &str) -> bool {
        let mut rest = host;
        loop {
            if self.domains.contains(rest) && !self.shared_hosts.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => return false,
            }
        }
    }

    /// A listed address on the same host sits at or below the link's own path, or the link sits at or below a listed
    /// page. On a shared platform that second way needs a listed page two segments deep: `/view` alone names the
    /// whole platform's section.
    fn lists_path(&self, link: &Link) -> bool {
        let Some((_, tail)) = link.key.split_once('/') else {
            return false;
        };
        let (path, query) = tail.split_once('?').unwrap_or((tail, ""));
        let host = canonical_host(&link.host);
        let mut path = format!("/{}", path.trim_end_matches('/')).to_lowercase();
        if path == "/" {
            return false;
        }
        if host == GITHUB {
            path = without_dot_git(&path);
        }
        // On a store the query names the app, so a listed address for another app there is not this one.
        let wanted = query_pairs(query);
        let same_app = |listed: &str| {
            wanted.is_empty() || query_pairs(listed).iter().any(|pair| wanted.contains(pair))
        };
        self.listed_below(host, &path, &same_app) || self.listed_above(host, &path, &same_app)
    }

    fn listed_below(&self, host: &str, path: &str, same_app: &dyn Fn(&str) -> bool) -> bool {
        let start = (host.to_owned(), path.to_owned(), String::new());
        self.addresses
            .range(start..)
            .take_while(|(h, p, _)| h == host && p.starts_with(path))
            .filter(|(_, p, _)| {
                p.strip_prefix(path)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
            .any(|(_, _, q)| same_app(q))
    }

    fn listed_above(&self, host: &str, path: &str, same_app: &dyn Fn(&str) -> bool) -> bool {
        let shared = self.shared_hosts.contains(host);
        let parents = path
            .char_indices()
            .filter(|&(i, c)| c == '/' && i > 0)
            .filter_map(|(i, _)| path.get(..i));
        parents
            .chain(std::iter::once(path))
            .filter(|prefix| !shared || prefix.matches('/').count() >= 2)
            .any(|prefix| {
                let start = (host.to_owned(), prefix.to_owned(), String::new());
                self.addresses
                    .range(start..)
                    .take_while(|(h, p, _)| h == host && p == prefix)
                    .any(|(_, _, q)| same_app(q))
            })
    }

    /// Remembers an address that was taken down on `since`. See `Takedowns` for what it covers.
    pub fn add_delisted(&mut self, address: &str, since: Timestamp) {
        self.delisted.insert(address, Some(since));
    }

    /// The line leaves, because an app with exactly this key is published.
    pub fn remove_delisted(&mut self, address: &str) {
        self.delisted.remove(address);
    }

    /// The latest day of the takedowns that cover this key.
    pub fn delisted_since(&self, key: &str) -> Option<Timestamp> {
        self.delisted.latest_since(key)
    }

    /// An address taken down earlier covers this key.
    pub fn is_delisted(&self, key: &str) -> bool {
        self.delisted.covers(key)
    }

    /// The key is in `gone_keys`, or the host of the key is in `gone_hosts`. A `#part` is not part of the repo's name.
    pub fn is_gone(&self, key: &str) -> bool {
        let key = key.to_lowercase();
        let key = key.split_once('#').map_or(key.as_str(), |(base, _)| base);
        let host = key.split_once('/').map_or(key, |(host, _)| host);
        self.gone_keys.contains(key) || self.gone_hosts.contains(host)
    }

    /// Names the repos that we asked GitHub about and that it refused to show us, one key per line like `gone_keys`.
    #[must_use]
    pub fn with_unread(mut self, unread_keys: &str) -> Threats {
        self.unread_keys = list_lines(unread_keys).map(|k| k.to_lowercase()).collect();
        self
    }

    /// The key is in `unread_keys`. A `#part` is not part of the repo's name.
    pub fn is_unread(&self, key: &str) -> bool {
        let key = key.to_lowercase();
        let key = key.split_once('#').map_or(key.as_str(), |(base, _)| base);
        self.unread_keys.contains(key)
    }

    /// The host no longer resolves, so anyone could register it.
    pub fn is_gone_host(&self, host: &str) -> bool {
        self.gone_hosts.contains(host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::parse_link;
    use crate::policy::PolicyFiles;

    fn policy(shared: &str) -> Policy {
        Policy::parse(&PolicyFiles {
            limits: include_str!("../../../../../policy/limits.json"),
            sources: include_str!("../../../../../policy/sources.json"),
            categories: "[]",
            lures: "",
            blocked_links: "",
            shared_hosts: shared,
            allow: "",
            deny: "",
            open_licenses: include_str!("../../../../../policy/open_licenses.txt"),
            ignored_pages: "",
        })
        .unwrap()
    }

    fn link(raw: &str) -> Link {
        parse_link(raw, &[]).unwrap()
    }

    fn threats(domains: &str, urls: &str, shared: &str) -> Threats {
        Threats::new(domains, urls, "", "", &policy(shared))
    }

    #[test]
    fn host_names_have_one_spelling() {
        for (raw, want) in [
            ("Evil.Example", Some("evil.example")),
            ("www.evil.example", Some("evil.example")),
            ("evil.example.", Some("evil.example")),
            ("  evil.example  ", Some("evil.example")),
            ("b\u{fc}cher.example", Some("xn--bcher-kva.example")),
            (
                "\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.example",
                Some("xn--e1afmkfd.example"),
            ),
            ("localhost", None),
            ("www.com", None),
            ("", None),
            ("evil.example/path", None),
            ("user@evil.example", None),
            ("evil.example:8080", None),
            ("0.0.0.0 evil.example", None),
        ] {
            assert_eq!(host_name(raw).as_deref(), want, "{raw}");
        }
    }

    #[test]
    fn a_listed_name_covers_itself_www_and_subdomains_only() {
        let t = threats("listed.example\nwww.other.example\n", "", "");
        for raw in [
            "https://listed.example/",
            "https://www.listed.example/x",
            "https://app.listed.example/",
            "https://a.b.listed.example/",
            "https://other.example/",
        ] {
            assert!(t.lists(&link(raw)), "{raw}");
        }
        for raw in [
            "https://notlisted.example/",
            "https://listed.example.org/",
            "https://sub.example/",
        ] {
            assert!(!t.lists(&link(raw)), "{raw}");
        }
    }

    #[test]
    fn a_listed_parent_covers_every_level_below_it() {
        let t = threats("a.b.example\n", "", "");
        assert!(t.lists(&link("https://x.a.b.example/")));
        assert!(!t.lists(&link("https://b.example/")));
    }

    #[test]
    fn a_shared_platform_named_alone_is_ignored_but_its_listed_subdomains_count() {
        let t = threats(
            "github.io\nbad.github.io\nsites.google.com\n",
            "",
            "github.io\nsites.google.com\n",
        );
        assert!(!t.lists(&link("https://good.github.io/")));
        assert!(!t.lists(&link("https://github.io/")));
        assert!(t.lists(&link("https://bad.github.io/")));
        assert!(t.lists(&link("https://deeper.bad.github.io/")));
        assert!(!t.lists(&link("https://sites.google.com/view/good")));
    }

    #[test]
    fn the_shared_list_ignores_case_and_www() {
        let t = threats("sites.example\n", "", "WWW.Sites.Example\n");
        assert!(!t.lists(&link("https://sites.example/")));
    }

    #[test]
    fn a_listed_address_covers_what_is_at_or_below_the_link() {
        let t = threats(
            "",
            "http://shop.example:8080/files/setup?x=1\nhttp://shop.example/other/",
            "shop.example",
        );
        assert!(t.lists(&link("https://shop.example/files")));
        assert!(t.lists(&link("https://shop.example/files/setup")));
        assert!(t.lists(&link("https://shop.example/other")));
        assert!(!t.lists(&link("https://shop.example/filesystem")));
        assert!(!t.lists(&link("https://shop.example/files-old")));
        assert!(!t.lists(&link("https://shop.example/fil")));
        assert!(!t.lists(&link("https://shop.example/files/deeper/than")));
        assert!(!t.lists(&link("https://shop.example/")));
        assert!(!t.lists(&link("https://shop.example")));
        assert!(!t.lists(&link("https://other.example/files")));
    }

    #[test]
    fn a_listed_address_lists_its_whole_host_unless_the_host_is_shared() {
        let urls = "http://dropper.example/a/b.exe\nhttps://www.dropbox.com/scl/fi/abc/setup.zip";
        let t = threats("", urls, "dropbox.com");
        assert!(t.lists(&link("https://dropper.example/about")));
        assert!(t.lists(&link("https://dropper.example/")));
        assert!(t.lists(&link("https://sub.dropper.example/")));
        assert!(!t.lists(&link("https://dropbox.com/dash")));
        assert!(!t.lists(&link("https://www.dropbox.com/")));
        assert!(!t.lists(&link("https://www.dropbox.com/sclx")));
        assert!(t.lists(&link("https://www.dropbox.com/scl")));
        assert!(t.lists(&link("https://www.dropbox.com/scl/fi")));
        let strict = threats("", urls, "");
        assert!(strict.lists(&link("https://www.dropbox.com/")));
    }

    #[test]
    fn raw_files_count_as_the_repo_and_paths_ignore_case() {
        let urls = "https://raw.githubusercontent.com/Bad-Owner/Raw-Repo/main/payload.txt\n\
            https://github.com/bad-owner/bad-repo/releases/download/v1/setup.zip";
        let t = threats("", urls, "github.com\nraw.githubusercontent.com");
        assert!(t.lists(&link("https://github.com/bad-owner/raw-repo")));
        assert!(t.lists(&link("https://github.com/Bad-Owner/Bad-Repo")));
        assert!(!t.lists(&link("https://github.com/bad-owner/other-repo")));
        assert!(!t.lists(&link("https://github.com/")));
    }

    #[test]
    fn uploads_to_someone_elses_repo_say_nothing_about_that_repo() {
        let urls = "https://github.com/good/victim/files/1234567/invoice.zip\n\
            https://github.com/good/victim/assets/1/x.png\n\
            https://github.com/user-attachments/files/1/x.zip\n\
            https://github.com/good/Victim/FILES/9/y.zip";
        let t = threats("", urls, "github.com");
        assert!(!t.lists(&link("https://github.com/good/victim")));
        assert!(!t.lists(&link("https://github.com/user-attachments")));
        // A branch called files on the raw host is a real file in the repo.
        let raw = threats(
            "",
            "https://raw.githubusercontent.com/o/r/files/x.sh",
            "github.com",
        );
        assert!(raw.lists(&link("https://github.com/o/r")));
    }

    #[test]
    fn a_report_of_a_repos_front_page_names_no_file() {
        let urls = "https://github.com/front-owner/front-repo\n\
            https://github.com/Front-Owner/Dotted.git\n\
            https://github.com/front-owner/slashed/\n\
            https://GitHub.com/FRONT-OWNER/Capital?tab=readme-ov-file\n";
        let t = threats("", urls, "github.com");
        for raw in [
            "https://github.com/front-owner/front-repo",
            "https://github.com/front-owner/dotted",
            "https://github.com/front-owner/slashed",
            "https://github.com/front-owner/capital",
            "https://github.com/front-owner/front-repo/issues",
        ] {
            assert!(!t.lists(&link(raw)), "{raw}");
        }
    }

    #[test]
    fn a_file_in_a_repo_still_lists_the_repo() {
        let urls = "https://github.com/front-owner/front-repo\n\
            https://github.com/front-owner/front-repo/releases/download/v1/setup.zip\n\
            https://github.com/Front-Owner/Dotted.git/blob/main/run.sh\n\
            https://github.com/front-owner/slashed/archive/main.zip/";
        let t = threats("", urls, "github.com");
        for raw in [
            "https://github.com/front-owner/front-repo",
            "https://github.com/Front-Owner/Front-Repo.git",
            "https://github.com/front-owner/dotted",
            "https://github.com/front-owner/slashed/",
        ] {
            assert!(t.lists(&link(raw)), "{raw}");
        }
    }

    #[test]
    fn owner_pages_and_deeper_pages_are_read_as_before() {
        let t = threats(
            "",
            "https://github.com/evil-owner\nhttps://github.com/deep-owner/deep-repo/wiki",
            "github.com",
        );
        // An owner page is one segment: on a shared host that names no repo, now as before.
        assert!(!t.lists(&link("https://github.com/evil-owner/some-repo")));
        // The page itself is still held: only a repo's front page names no file.
        assert!(t.lists(&link("https://github.com/evil-owner")));
        assert!(t.lists(&link("https://github.com/Evil-Owner/")));
        assert!(t.lists(&link("https://github.com/deep-owner/deep-repo")));
        assert!(t.lists(&link("https://github.com/deep-owner/deep-repo/wiki/home")));
        assert!(!t.lists(&link("https://github.com/deep-owner/other-repo")));
    }

    #[test]
    fn a_front_page_listed_on_another_host_still_counts() {
        let t = threats("", "https://plain.example/front/page", "");
        assert!(t.lists(&link("https://plain.example/front/page")));
        let shared = threats("", "https://gitlab.com/o/r", "gitlab.com");
        assert!(shared.lists(&link("https://gitlab.com/o/r")));
    }

    #[test]
    fn codeload_addresses_are_the_repo_like_raw_files() {
        let urls = "https://codeload.github.com/Zip-Owner/Zip-Repo/zip/refs/heads/main\n\
            https://codeload.github.com/tar-owner/tar-repo.git/legacy.tar.gz/refs/heads/dev";
        let t = threats("", urls, "github.com");
        assert!(t.lists(&link("https://github.com/zip-owner/zip-repo")));
        assert!(t.lists(&link("https://github.com/tar-owner/tar-repo")));
        assert!(!t.lists(&link("https://github.com/zip-owner/other-repo")));
        assert!(!t.lists(&link("https://github.com/")));
        // The host itself is the shared platform, not a listed name.
        assert!(!t.lists(&link("https://codeload.github.com/")));
    }

    #[test]
    fn a_listed_file_in_a_gitee_project_holds_every_page_of_it() {
        let shared = include_str!("../../../../../policy/shared_hosts.txt");
        let t = threats(
            "",
            "https://gitee.com/ev/rp/releases/download/v1/x.exe",
            shared,
        );
        for raw in [
            "https://gitee.com/ev/rp",
            "https://gitee.com/ev/rp/tree/master",
            "https://gitee.com/ev/rp/wikis",
            "https://gitee.com/EV/RP.git",
        ] {
            assert!(t.lists(&link(raw)), "{raw}");
        }
        assert!(!t.lists(&link("https://gitee.com/ev/other")));
        assert!(!t.lists(&link("https://gitee.com/")));
    }

    #[test]
    fn a_shared_host_itself_stays_but_a_listed_page_on_it_is_held() {
        let shared = include_str!("../../../../../policy/shared_hosts.txt");
        let urls = "https://ntfy.sh/topic-that-spreads-malware\n\
            https://ntfy.sh/x/y/payload.exe\n\
            https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox";
        let t = threats("", urls, shared);
        assert!(!t.lists(&link("https://ntfy.sh/")));
        assert!(!t.lists(&link("https://ntfy.sh/docs")));
        assert!(t.lists(&link("https://ntfy.sh/topic-that-spreads-malware")));
        assert!(t.lists(&link("https://ntfy.sh/x/y")));
        assert!(!t.lists(&link("https://busybox.net/")));
        assert!(!t.lists(&link("https://www.busybox.net/about")));
        assert!(t.lists(&link("https://busybox.net/downloads/binaries")));
    }

    #[test]
    fn every_new_shared_host_is_named_in_the_policy() {
        let shared = policy(include_str!("../../../../../policy/shared_hosts.txt"));
        for host in [
            "web.archive.org",
            "gitee.com",
            "ntfy.sh",
            "bore.pub",
            "gofile.io",
            "pixeldrain.com",
            "sendspace.com",
            "webhook.site",
            "limewire.com",
            "docsend.com",
            "busybox.net",
            "live.sysinternals.com",
            "genspark.ai",
            "pages.cs.wisc.edu",
            "blog.naver.com",
            "example.com",
            "gh-proxy.com",
        ] {
            let t = Threats::new(host, "", "", "", &shared);
            assert!(!t.lists(&link(&format!("https://{host}/"))), "{host}");
        }
    }

    #[test]
    fn on_a_store_a_listed_address_for_another_app_is_not_this_app() {
        let urls = "https://marketplace.visualstudio.com/items?itemName=bad.ext&x=1";
        let t = threats(
            "",
            urls,
            include_str!("../../../../../policy/shared_hosts.txt"),
        );
        assert!(t.lists(&link(
            "https://marketplace.visualstudio.com/items?itemName=bad.ext"
        )));
        assert!(!t.lists(&link(
            "https://marketplace.visualstudio.com/items?itemName=good.ext"
        )));
    }

    #[test]
    fn a_link_with_only_a_query_has_no_path_to_match() {
        let t = threats("", "https://www.youtube.com/watch?v=abc", "youtube.com");
        assert!(t.lists(&link("https://www.youtube.com/watch?v=abc")));
        assert!(!t.lists(&link("https://www.youtube.com/?v=abc")));
    }

    #[test]
    fn capitals_never_hide_a_listed_page_in_either_direction() {
        let t = threats(
            "",
            "https://sites.google.com/view/Evil\nhttps://github.com/Evil/Kit2.git/info",
            "sites.google.com\ngithub.com",
        );
        assert!(t.lists(&link("https://sites.google.com/view/EVIL/Home")));
        assert!(t.lists(&link("https://sites.google.com/view/evil")));
        assert!(t.lists(&link("https://github.com/evil/kit2")));
        assert!(!t.lists(&link("https://sites.google.com/view/good")));
    }

    #[test]
    fn a_page_below_a_listed_page_is_listed_but_one_segment_on_a_shared_host_is_not_enough() {
        let t = threats(
            "",
            "https://sites.google.com/view\nhttps://sites.google.com/a/b",
            "sites.google.com",
        );
        assert!(t.lists(&link("https://sites.google.com/a/b/c/d")));
        assert!(!t.lists(&link("https://sites.google.com/view/anything")));
        let open = threats("", "https://plain.example/view", "");
        assert!(open.lists(&link("https://plain.example/view/anything")));
    }

    #[test]
    fn a_host_that_no_longer_resolves_is_known() {
        let t = Threats::new("", "", "", "www.Dead.example", &policy(""));
        assert!(t.is_gone_host("dead.example"));
        assert!(!t.is_gone_host("alive.example"));
    }

    #[test]
    fn a_list_needs_one_usable_line() {
        assert!(has_usable_domain("# c\n\nEvil.example\n"));
        assert!(has_usable_address("# c\nhttp://evil.example:8080/x\n"));
        let page = "<!DOCTYPE html>\n<html><head><title>502 Bad Gateway</title></head>\n<body>nginx</body></html>\n";
        for list in [
            "",
            "\n\n",
            "# only a comment\n",
            "nodot\n",
            page,
            "Not Found\n",
        ] {
            assert!(!has_usable_domain(list), "{list:?}");
            assert!(!has_usable_address(list), "{list:?}");
        }
        assert!(!has_usable_address("evil.example\n"));
        assert!(!has_usable_address("https://1.2.3.4/x\n"));
    }

    #[test]
    fn junk_lines_are_ignored() {
        let t = threats(
            "# c\n\nnodot\n1 2\n",
            "# c\nnot a url\nhttps://1.2.3.4/x\nhttp://[::1]/x",
            "",
        );
        assert!(!t.lists(&link("https://good.example/x")));
        assert!(t.domains.is_empty());
        assert!(t.addresses.is_empty());
    }

    #[test]
    fn unread_keys_name_a_repo_and_not_its_host() {
        let t = Threats::new("", "", "", "", &policy(""))
            .with_unread("# refused\n\nGitHub.com/Org/Repo\ngithub.com/org/other\n");
        assert!(t.is_unread("github.com/org/repo"));
        assert!(t.is_unread("github.com/ORG/repo#tool"));
        assert!(t.is_unread("github.com/org/other"));
        assert!(!t.is_unread("github.com/org/third"));
        assert!(!t.is_unread("github.com/org/repo2"));
        assert!(!t.is_unread("github.com"));
        // Nothing is unread unless a file says so, and unread is not gone.
        assert!(!Threats::new("", "", "", "", &policy("")).is_unread("github.com/org/repo"));
        assert!(!t.is_gone("github.com/org/repo"));
    }

    #[test]
    fn gone_keys_and_hosts() {
        let t = Threats::new(
            "",
            "",
            "# c\nGitHub.com/Old/Repo\n",
            "www.Dead.example\n",
            &policy(""),
        );
        assert!(t.is_gone("github.com/old/repo"));
        assert!(!t.is_gone("github.com/old/other"));
        assert!(!t.is_gone("github.com"));
        assert!(t.is_gone("dead.example"));
        assert!(t.is_gone("dead.example/app"));
        assert!(!t.is_gone("sub.dead.example"));
        assert!(!t.is_gone("dead.example.org"));
    }
}
