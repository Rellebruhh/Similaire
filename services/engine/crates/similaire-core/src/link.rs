//! Turning a link into a refusal or a canonical key.

use url::{Host, Url, form_urlencoded};

/// A link that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The address to show and follow, without fragment or tracking query.
    pub href: String,
    /// The host without `www.`.
    pub host: String,
    /// Identifies the app whichever way its link was written.
    pub key: String,
    /// Some label of the host is written in `xn--` form, so it may imitate another site.
    pub lookalike: bool,
}

/// The link was refused. Nothing more is said on purpose: callers only need to drop it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadLink;

const DOWNLOAD_EXTENSIONS: [&str; 19] = [
    "7z", "apk", "appimage", "bat", "cmd", "crx", "deb", "dmg", "exe", "iso", "jar", "msi", "pkg",
    "ps1", "rar", "rpm", "scr", "xpi", "zip",
];

/// The one query parameter that names the app on these hosts. Everywhere else the query is noise.
fn kept_parameter(host: &str) -> Option<&'static str> {
    match host {
        "play.google.com" => Some("id"),
        "marketplace.visualstudio.com" => Some("itemName"),
        "youtube.com" => Some("v"),
        _ => None,
    }
}

/// Decodes every `%xx` so `setup.ex%65` is seen as `setup.exe`. Bytes that are not valid UTF-8 are replaced.
fn percent_decode(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match escape_at(bytes, i) {
            Some(value) => {
                out.push(value);
                i += 3;
            }
            None => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The byte written as `%xx` at `at`, if there is one.
fn escape_at(bytes: &[u8], at: usize) -> Option<u8> {
    if bytes.get(at) != Some(&b'%') {
        return None;
    }
    let digit = |i: usize| bytes.get(i).and_then(|&h| char::from(h).to_digit(16));
    let value = digit(at + 1)? * 16 + digit(at + 2)?;
    u8::try_from(value).ok()
}

/// One spelling for each path: unreserved escapes decoded, other escapes in upper case, repeated slashes collapsed.
/// Threat lists and block lists are compared against this form, so every caller must use it.
pub(crate) fn normalize_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if let Some(value) = escape_at(bytes, i) {
            let c = char::from(value);
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') {
                out.push(c);
            } else {
                out.push_str(&format!("%{value:02X}"));
            }
            i += 3;
        } else {
            let c = char::from(b);
            // Url writes the path as ASCII, so a byte is a character. Anything else is kept as it came.
            if !(c == '/' && out.ends_with('/')) {
                out.push(c);
            }
            i += 1;
        }
    }
    out
}

fn is_download(decoded_path: &str) -> bool {
    // A server reads `setup.exe;v=1` as `setup.exe` (a path parameter), and Windows drops dots and spaces at the end of a
    // name, so `setup.exe.` and `setup.exe%20` are the same file. Every segment is cut before the extension is looked at.
    let cleaned: Vec<&str> = decoded_path
        .split('/')
        .map(|segment| {
            segment
                .split(';')
                .next()
                .unwrap_or("")
                .trim_end_matches(['.', ' '])
        })
        .collect();
    let lower = cleaned.join("/").trim_end_matches('/').to_lowercase();
    DOWNLOAD_EXTENSIONS.iter().any(|ext| {
        lower
            .strip_suffix(ext)
            .is_some_and(|rest| rest.ends_with('.'))
    })
}

/// How many segments of the path are the project, where it is known where the project ends: on `github.com` after the
/// owner and the repo, and on the hosts of `project_shape` after the whole project (on GitLab only when its own `-/`
/// pages begin, because groups nest and nothing else says where the project ends). A link that stops short of a whole
/// project has none.
fn project_end(host: &str, segments: &[&str], shape: Option<&Project>) -> Option<usize> {
    if host == "github.com" {
        return (segments.len() >= 2).then_some(2);
    }
    let project = shape.filter(|p| p.full)?;
    let known = !GITLAB_HOSTS.contains(&host) || project.take < segments.len();
    known.then_some(project.take)
}

/// Whether the path names a file to download.
///
/// Where the end of the project is known, only what comes after the project counts: a repo may be called `monly.apk`,
/// and the page of that repo is no file. A project name that has an escaped slash in it could smuggle a path in, so
/// then the whole path counts, as it does on every other host.
fn names_a_download(host: &str, path: &str, normal: &[&str], shape: Option<&Project>) -> bool {
    let raw: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let after_project = project_end(host, normal, shape)
        .filter(|end| {
            raw.get(..*end).is_some_and(|project| {
                project
                    .iter()
                    .all(|s| !percent_decode(s).contains(['/', '\\']))
            })
        })
        .and_then(|end| raw.get(end..));
    match after_project {
        Some(rest) => is_download(&percent_decode(&rest.join("/"))),
        None => is_download(&percent_decode(path)),
    }
}

/// The characters `schema/app.schema.json` allows after the host in `key` and `url`.
pub(crate) fn schema_path_char(c: char) -> bool {
    matches!(c, '!' | '#'..=';' | '=' | '?'..='[' | ']'..='~')
}

fn github_key(path: &str) -> String {
    let mut parts = path.split('/').filter(|p| !p.is_empty());
    let owner = parts.next();
    let repo = parts
        .next()
        .map(str::to_lowercase)
        .map(|r| r.strip_suffix(".git").map(str::to_owned).unwrap_or(r));
    let mut key = String::from("github.com");
    for part in [owner.map(str::to_lowercase), repo].into_iter().flatten() {
        if !part.is_empty() {
            key.push('/');
            key.push_str(&part);
        }
    }
    key
}

const GITLAB_HOSTS: [&str; 5] = [
    "gitlab.com",
    "gitlab.gnome.org",
    "gitlab.freedesktop.org",
    "invent.kde.org",
    "framagit.org",
];

/// Without a `.git` at the end, in any capitals.
fn without_dot_git(segment: &str) -> &str {
    if !segment.to_lowercase().ends_with(".git") {
        return segment;
    }
    segment
        .len()
        .checked_sub(4)
        .and_then(|end| segment.get(..end))
        .unwrap_or(segment)
}

/// How much of the path belongs to the project on a code host where one project has many pages.
struct Project {
    /// How many segments are the project.
    take: usize,
    /// `sourceforge.net/p/NAME` is `projects/NAME`.
    rename_first: bool,
    /// The last segment is the project's own name, so `.git` goes.
    strip_git: bool,
    /// The link names a project, not only its owner.
    full: bool,
}

/// Where the project ends, so that no page of a project escapes a listed file in the same project. `None` for every
/// other host: they keep the whole path.
fn project_shape(host: &str, segments: &[&str]) -> Option<Project> {
    let first = segments.first().map(|s| s.to_lowercase());
    let shape = |take: usize, size: usize| Project {
        take,
        rename_first: false,
        strip_git: take == size,
        full: take == size,
    };
    if GITLAB_HOSTS.contains(&host) {
        // Groups nest, so the project ends where gitlab's own pages begin.
        let end = segments
            .iter()
            .position(|s| *s == "-")
            .unwrap_or(segments.len());
        return Some(Project {
            take: end,
            rename_first: false,
            strip_git: end >= 2,
            full: end >= 2,
        });
    }
    match host {
        "codeberg.org" | "bitbucket.org" | "gitee.com" => Some(shape(segments.len().min(2), 2)),
        "huggingface.co" if first.as_deref() == Some("spaces") => Some(Project {
            strip_git: false,
            ..shape(segments.len().min(3), 3)
        }),
        "sourceforge.net" if matches!(first.as_deref(), Some("projects" | "p")) => {
            let take = segments.len().min(2);
            Some(Project {
                rename_first: take == 2,
                strip_git: false,
                ..shape(take, 2)
            })
        }
        _ => None,
    }
}

/// The segments of the project joined into a path, in lower case for a key and as written for a link.
fn render_project(segments: &[&str], project: &Project, lower: bool) -> String {
    let mut path = String::new();
    for (i, segment) in segments.iter().take(project.take).enumerate() {
        path.push('/');
        let segment = if i == 0 && project.rename_first {
            "projects"
        } else if i + 1 == project.take && project.strip_git {
            without_dot_git(segment)
        } else {
            segment
        };
        path.push_str(&if lower {
            segment.to_lowercase()
        } else {
            segment.to_owned()
        });
    }
    path
}

/// Checks a link from a stranger and gives its canonical form, or refuses it.
///
/// `blocked` holds `host/path-prefix` entries, for example `bit.ly/`. The `key` and `href` of an accepted link
/// always fit `schema/app.schema.json`.
pub fn parse_link(raw: &str, blocked: &[String]) -> Result<Link, BadLink> {
    let url = Url::parse(raw.trim()).map_err(|_| BadLink)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
    {
        return Err(BadLink);
    }
    let Some(Host::Domain(domain)) = url.host() else {
        return Err(BadLink);
    };
    // One trailing dot is the same host. More are not a host at all, and could hide an IP address.
    let full_host = domain.strip_suffix('.').unwrap_or(domain);
    let host = full_host.strip_prefix("www.").unwrap_or(full_host);
    let labels: Vec<&str> = host.split('.').collect();
    let plain_label = |l: &&str| {
        !l.is_empty()
            && l.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    };
    let numeric_last = labels
        .last()
        .is_some_and(|l| l.chars().all(|c| c.is_ascii_digit()));
    if labels.len() < 2 || !labels.iter().all(plain_label) || numeric_last {
        return Err(BadLink);
    }

    let path = url.path();
    let normal = normalize_path(path);
    let trimmed = normal.trim_end_matches('/');
    let normal_segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    let shape = project_shape(host, &normal_segments);
    if names_a_download(host, path, &normal_segments, shape.as_ref()) {
        return Err(BadLink);
    }
    let target = format!("{host}{normal}").to_lowercase();
    if blocked
        .iter()
        .map(|b| b.trim().to_lowercase())
        .any(|b| !b.is_empty() && target.starts_with(&b))
    {
        return Err(BadLink);
    }

    let query = kept_parameter(host).and_then(|name| {
        url.query_pairs().find(|(k, _)| k == name).map(|(k, v)| {
            form_urlencoded::Serializer::new(String::new())
                .append_pair(&k, &v)
                .finish()
        })
    });
    let suffix = query.map(|q| format!("?{q}")).unwrap_or_default();

    let key = if host == "github.com" {
        github_key(trimmed)
    } else if let Some(project) = shape.as_ref() {
        format!(
            "{host}{}{suffix}",
            render_project(&normal_segments, project, true)
        )
    } else if trimmed.is_empty() && !suffix.is_empty() {
        format!("{host}/{suffix}")
    } else {
        format!("{host}{trimmed}{suffix}")
    };
    // Anyone can write a page inside someone else's project, so the link stops at the project, in the capitals it was
    // written in.
    let href_path = match &shape {
        Some(project) if project.full => {
            let written: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            render_project(&written, project, false)
        }
        _ => path.to_owned(),
    };
    let href = format!("https://{full_host}{href_path}{suffix}");

    let key_tail_ok = key
        .split_once('/')
        .is_none_or(|(_, tail)| tail.chars().all(schema_path_char));
    if key.chars().count() > 512
        || href.chars().count() > 2048
        || !key_tail_ok
        || !href.chars().skip("https://".len()).all(schema_path_char)
    {
        return Err(BadLink);
    }

    Ok(Link {
        href,
        lookalike: labels.iter().any(|label| label.starts_with("xn--")),
        host: host.to_owned(),
        key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_app_has_one_key() {
        for (raw, key) in [
            ("https://www.Good.example/", "good.example"),
            ("https://good.example/app/?via=hn#top", "good.example/app"),
            (
                "https://github.com/Good-Owner/Good-App/tree/main/docs",
                "github.com/good-owner/good-app",
            ),
            (
                "https://github.com/good-owner/good-app.git",
                "github.com/good-owner/good-app",
            ),
            (
                "https://play.google.com/store/apps/details?hl=en&id=org.one",
                "play.google.com/store/apps/details?id=org.one",
            ),
        ] {
            assert_eq!(parse_link(raw, &[]).unwrap().key, key, "{raw}");
        }
    }

    #[test]
    fn flags_lookalikes_and_refuses_hidden_downloads() {
        let link = parse_link("https://www.xn--pple-43d.example/x", &[]).unwrap();
        assert!(link.lookalike);
        assert_eq!(link.host, "xn--pple-43d.example");
        assert!(!parse_link("https://good.example/", &[]).unwrap().lookalike);
        assert!(parse_link("https://good.example/a/Setup.ex%65", &[]).is_err());
        assert!(parse_link("https://good.example:443/", &[]).is_ok());
        assert!(parse_link("https://localhost/", &[]).is_err());
        let blocked = vec!["dropbox.com/s/".to_owned()];
        assert!(parse_link("https://www.dropbox.com/s/abc", &blocked).is_err());
        assert!(parse_link("https://www.dropbox.com/", &blocked).is_ok());
    }

    /// `fixtures/links.json` is shared with the harvester: its `CleanLink` reads a link once, strictly, and writes the
    /// link that it read. The gate must find exactly that host in every link that `CleanLink` lets through, or a host
    /// that the gate publishes was never asked about at the DNS filter. If this fails, make `CleanLink` stricter, not
    /// `parse_link` looser.
    #[test]
    fn links_that_the_harvester_writes_have_the_host_that_it_says() {
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../../../../../fixtures/links.json")).unwrap();
        let (mut checked, mut repos) = (0, 0);
        for case in cases.as_array().unwrap() {
            let Some(link) = case["link"].as_str() else {
                continue;
            };
            let host = case["host"].as_str().unwrap();
            let read = parse_link(link, &[]).unwrap_or_else(|_| panic!("the gate refuses {link}"));
            assert_eq!(read.host, host, "{link}");
            assert!(read.href.starts_with("https://"), "{link}");
            // The key of a GitHub repo: the harvester looks up exactly the repos that the gate keys by.
            let repo = case["repo"].as_str();
            if read.host == "github.com" {
                match repo {
                    Some(repo) => assert_eq!(read.key, repo, "{link}"),
                    None => assert!(
                        !askable_github_key(&read.key),
                        "{link}: the gate keys it as a repo that GitHub can be asked for, the harvester does not"
                    ),
                }
                repos += usize::from(repo.is_some());
            } else {
                assert_eq!(repo, None, "{link}");
            }
            checked += 1;
        }
        assert!(checked >= 20, "only {checked} links in the fixture");
        assert!(repos >= 15, "only {repos} repos in the fixture");
    }

    /// A key that GitHub can be asked about: `github.com/owner/repo` in lower case, an owner of letters, digits and
    /// hyphens that does not start with one (39 at most), a repo of letters, digits, dots, underscores and hyphens
    /// (100 at most) that is not `.` or `..`. The harvester has the same rule (`AskableKey`).
    fn askable_github_key(key: &str) -> bool {
        let Some(rest) = key.strip_prefix("github.com/") else {
            return false;
        };
        let Some((owner, repo)) = rest.split_once('/') else {
            return false;
        };
        let owner_ok = !owner.is_empty()
            && owner.len() <= 39
            && !owner.starts_with('-')
            && owner
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        let repo_ok = !repo.is_empty()
            && repo.len() <= 100
            && repo != "."
            && repo != ".."
            && repo.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.' | '_')
            });
        owner_ok && repo_ok
    }

    #[test]
    fn bad_links_in_the_fixture_are_refused() {
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../../../../../fixtures/gate-cases.json")).unwrap();
        let blocked: Vec<String> = include_str!("../../../../../policy/blocked_links.txt")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_owned)
            .collect();
        let mut checked = 0;
        for case in cases["cases"].as_array().unwrap() {
            if case["expect"] != serde_json::json!(["bad_url"]) {
                continue;
            }
            let raw = case["candidates"][0]["url"].as_str().unwrap();
            assert!(parse_link(raw, &blocked).is_err(), "{raw}");
            checked += 1;
        }
        assert!(checked > 0);
    }

    fn ok(raw: &str) -> Link {
        parse_link(raw, &[]).unwrap_or_else(|_| panic!("refused {raw}"))
    }

    #[test]
    fn href_keeps_the_host_and_path_and_one_parameter() {
        assert_eq!(
            ok("https://www.Good.example/App/?via=hn#top").href,
            "https://www.good.example/App/"
        );
        assert_eq!(ok("https://good.example").href, "https://good.example/");
        assert_eq!(
            ok("https://play.google.com/store/apps/details?hl=en&id=org.one#x").href,
            "https://play.google.com/store/apps/details?id=org.one"
        );
        assert_eq!(ok("https://www.good.example/").host, "good.example");
    }

    #[test]
    fn a_project_named_like_a_file_is_not_a_download() {
        for (raw, key) in [
            (
                "https://github.com/owner/monly.apk",
                "github.com/owner/monly.apk",
            ),
            (
                "https://github.com/Owner/Monly.APK",
                "github.com/owner/monly.apk",
            ),
            (
                "https://github.com/o/app.AppImage",
                "github.com/o/app.appimage",
            ),
            ("https://github.com/o/setup.exe/", "github.com/o/setup.exe"),
            ("https://github.com/o/r.zip/releases", "github.com/o/r.zip"),
            (
                "https://github.com/o/r.apk?tab=readme#top",
                "github.com/o/r.apk",
            ),
            ("https://github.com/o/x.apk/issues/4", "github.com/o/x.apk"),
            ("https://github.com/o/r%2Eapk", "github.com/o/r.apk"),
            (
                "https://codeberg.org/o/monly.apk",
                "codeberg.org/o/monly.apk",
            ),
            (
                "https://bitbucket.org/o/tool.exe/src",
                "bitbucket.org/o/tool.exe",
            ),
            (
                "https://gitlab.com/g/sub/tool.apk/-/issues",
                "gitlab.com/g/sub/tool.apk",
            ),
            (
                "https://huggingface.co/spaces/o/demo.zip",
                "huggingface.co/spaces/o/demo.zip",
            ),
            (
                "https://sourceforge.net/projects/tool.exe/",
                "sourceforge.net/projects/tool.exe",
            ),
        ] {
            assert_eq!(
                parse_link(raw, &[]).map(|l| l.key),
                Ok(key.to_owned()),
                "{raw}"
            );
        }
    }

    #[test]
    fn a_file_below_a_project_is_still_a_download() {
        for raw in [
            "https://github.com/o/r/releases/download/v1/x.apk",
            "https://github.com/o/x.apk/releases/download/v1/y.apk",
            "https://github.com/o/r/blob/main/setup.exe",
            "https://github.com/o/r/archive/refs/heads/main.zip",
            "https://github.com/o/r/releases/download/v1/x.ap%6B",
            "https://github.com/o/r.apk/raw/main/x.AppImage",
            // The project name can't smuggle a path in with an escaped slash.
            "https://github.com/o/r%2Freleases%2Fdownload%2Fx.apk",
            "https://github.com/o%2Fx.apk",
            // Nor can a name without a project.
            "https://github.com/x.exe",
            "https://codeberg.org/o/r.apk/raw/branch/main/x.exe",
            "https://codeberg.org/x.exe",
            "https://huggingface.co/spaces/o/n.zip/resolve/main/x.exe",
            "https://huggingface.co/o/model/resolve/main/x.zip",
            "https://gitlab.com/g/p/-/releases/x.exe",
            "https://gitlab.com/g/p/-/archive/main/p.zip",
            // Where nothing says where the project ends, nothing is a project.
            "https://gitlab.com/g/p/raw/master/x.exe",
            "https://gitlab.com/g/tool.apk",
            // Every other host.
            "https://good.example/monly.apk",
            "https://good.example/o/monly.apk",
            "https://o.github.io/monly.apk",
            "https://raw.githubusercontent.com/o/r/main/x.apk",
            "https://gist.github.com/o/monly.apk",
            "https://www.github.com.evil.example/o/monly.apk",
        ] {
            assert!(parse_link(raw, &[]).is_err(), "{raw}");
        }
    }

    #[test]
    fn named_parameters_are_kept_on_their_hosts() {
        assert_eq!(
            ok("https://marketplace.visualstudio.com/items?itemName=pub.ext&x=1").key,
            "marketplace.visualstudio.com/items?itemName=pub.ext"
        );
        assert_eq!(
            ok("https://www.youtube.com/watch?v=abc&t=3").key,
            "youtube.com/watch?v=abc"
        );
        assert_eq!(
            ok("https://good.example/watch?v=abc").key,
            "good.example/watch"
        );
    }

    #[test]
    fn a_query_right_after_the_host_still_fits_the_key_pattern() {
        assert_eq!(
            ok("https://www.youtube.com/?v=abc").key,
            "youtube.com/?v=abc"
        );
        assert_eq!(ok("https://youtube.com?v=abc").key, "youtube.com/?v=abc");
        assert_eq!(
            ok("https://play.google.com/?id=a.b").key,
            "play.google.com/?id=a.b"
        );
    }

    #[test]
    fn hosts_may_only_hold_letters_digits_and_hyphens() {
        for raw in [
            "https://my_app.example/",
            "https://a\"b.example/",
            "https://a{b}.example/",
            "https://a|b.example/",
            "https://good..example/",
            "https://.good.example/",
            "https://good.example../",
            "https://www..good.example/",
        ] {
            assert!(parse_link(raw, &[]).is_err(), "{raw}");
        }
        assert_eq!(ok("https://good.example./").host, "good.example");
        assert_eq!(ok("https://good.example./").href, "https://good.example/");
    }

    #[test]
    fn trailing_dots_cannot_hide_an_ip_address() {
        for raw in [
            "https://192.168.1.1../setup",
            "https://127.1../",
            "https://0x7f.1../",
            "https://169.254.169.254../",
            "https://192.168.1.1./",
            "https://good.123/",
        ] {
            assert!(parse_link(raw, &[]).is_err(), "{raw}");
        }
    }

    #[test]
    fn refuses_what_would_break_the_contract_by_length() {
        let long = format!("https://good.example/{}", "a".repeat(600));
        assert!(parse_link(&long, &[]).is_err());
        let ok_key = format!("https://good.example/{}", "a".repeat(400));
        assert!(parse_link(&ok_key, &[]).is_ok());
        let long_query = format!("https://www.youtube.com/watch?v={}", "a".repeat(2100));
        assert!(parse_link(&long_query, &[]).is_err());
    }

    #[test]
    fn every_download_extension_is_refused_in_any_case() {
        // Written out here on purpose: a test that loops over the constant can't notice a typo in it.
        let extensions = [
            "7z", "apk", "appimage", "bat", "cmd", "crx", "deb", "dmg", "exe", "iso", "jar", "msi",
            "pkg", "ps1", "rar", "rpm", "scr", "xpi", "zip",
        ];
        assert_eq!(extensions.len(), 19);
        for ext in extensions {
            for e in [ext.to_owned(), ext.to_uppercase()] {
                assert!(
                    parse_link(&format!("https://good.example/a/app.{e}"), &[]).is_err(),
                    "{e}"
                );
                assert!(
                    parse_link(&format!("https://good.example/a/app.{e}/"), &[]).is_err(),
                    "{e}/"
                );
            }
            assert!(
                parse_link(&format!("https://good.example/a/{ext}"), &[]).is_ok(),
                "{ext} is only a name"
            );
        }
        assert!(parse_link("https://good.example/app.exe?x=1", &[]).is_err());
        assert!(parse_link("https://good.example/app.exe#x", &[]).is_err());
    }

    #[test]
    fn the_href_limit_holds_when_the_key_is_short() {
        // Slashes collapse in the key, so only the href is long.
        let raw = format!("https://good.example/{}", "/".repeat(2100));
        assert!(parse_link(&raw, &[]).is_err());
        let fits = format!("https://good.example/{}", "/".repeat(1000));
        let link = parse_link(&fits, &[]).unwrap();
        assert_eq!(link.key, "good.example");
    }

    #[test]
    fn refuses_logins_and_ports() {
        for raw in [
            "https://:pw@good.example/",
            "https://user@good.example/",
            "https://user:pw@good.example/",
            "https://good.example:8443/",
            "http://good.example/",
            "ftp://good.example/",
            "good.example",
            "",
        ] {
            assert!(parse_link(raw, &[]).is_err(), "{raw}");
        }
    }

    #[test]
    fn the_block_list_sees_through_spelling() {
        let blocked = vec![
            "discord.com/invite/".to_owned(),
            "  Dropbox.com/s/ ".to_owned(),
            String::new(),
        ];
        for raw in [
            "https://discord.com/invite/rust",
            "https://discord.com//invite/rust-lang",
            "https://discord.com/%69nvite/rust",
            "https://discord.com/INVITE/rust",
            "https://DISCORD.com/invite/x",
            "https://www.dropbox.com/s/abc",
            "https://www.dropbox.com/%73/abc",
        ] {
            assert!(parse_link(raw, &blocked).is_err(), "{raw}");
        }
        assert!(parse_link("https://discord.com/", &blocked).is_ok());
        assert!(parse_link("https://dropbox.com/scl/x", &blocked).is_ok());
    }

    #[test]
    fn one_page_has_one_key() {
        let a = ok("https://open-vsx.org/extension/bad-owner/bad-ext").key;
        assert_eq!(
            ok("https://open-vsx.org/extension/bad%2Downer/bad-ext").key,
            a
        );
        assert_eq!(
            ok("https://open-vsx.org/extension//bad-owner/bad-ext").key,
            a
        );
        assert_eq!(ok("https://good.example/a%2fb").key, "good.example/a%2Fb");
        assert_eq!(ok("https://good.example/a%2Fb").key, "good.example/a%2Fb");
    }

    #[test]
    fn normalizes_paths() {
        assert_eq!(normalize_path("/a%2Db%7ec%2e/x"), "/a-b~c./x");
        assert_eq!(normalize_path("/a%2fb%3a%c3%a9"), "/a%2Fb%3A%C3%A9");
        assert_eq!(normalize_path("//a///b//"), "/a/b/");
        assert_eq!(normalize_path("/100%/%zz/%4"), "/100%/%zz/%4");
        assert_eq!(normalize_path(""), "");
    }

    #[test]
    fn github_keys_are_lower_case_and_have_no_git_or_slash() {
        for (raw, key) in [
            (
                "https://github.com/Good-Owner/Good-App.GIT",
                "github.com/good-owner/good-app",
            ),
            (
                "https://github.com/good-owner/good-app.git/",
                "github.com/good-owner/good-app",
            ),
            (
                "https://github.com/good-owner/.git",
                "github.com/good-owner",
            ),
            ("https://github.com/Good-Owner", "github.com/good-owner"),
            ("https://github.com/Good-Owner/", "github.com/good-owner"),
            ("https://www.GitHub.com/", "github.com"),
            (
                "https://github.com//Good-Owner//Good-App",
                "github.com/good-owner/good-app",
            ),
        ] {
            assert_eq!(ok(raw).key, key, "{raw}");
        }
    }

    #[test]
    fn one_project_has_one_key_on_other_code_hosts() {
        for (raw, key) in [
            (
                "https://gitlab.com/evil/kit/-/tree/main",
                "gitlab.com/evil/kit",
            ),
            ("https://gitlab.com/Evil/Kit/-/", "gitlab.com/evil/kit"),
            ("https://gitlab.com/evil/kit/-", "gitlab.com/evil/kit"),
            ("https://gitlab.com/evil/kit.git", "gitlab.com/evil/kit"),
            ("https://gitlab.com/evil/kit.GIT/", "gitlab.com/evil/kit"),
            // Groups nest, so only what is behind the dash is cut.
            (
                "https://gitlab.com/a/b/c/kit/-/blob/x",
                "gitlab.com/a/b/c/kit",
            ),
            ("https://gitlab.com/a/b/c/kit", "gitlab.com/a/b/c/kit"),
            ("https://gitlab.com/evil", "gitlab.com/evil"),
            ("https://gitlab.com/Evil", "gitlab.com/evil"),
            (
                "https://gitlab.gnome.org/GNOME/gimp/-/issues",
                "gitlab.gnome.org/gnome/gimp",
            ),
            (
                "https://gitlab.freedesktop.org/a/b/-/x",
                "gitlab.freedesktop.org/a/b",
            ),
            ("https://invent.kde.org/a/b/-/x", "invent.kde.org/a/b"),
            ("https://framagit.org/a/b/-/x", "framagit.org/a/b"),
            (
                "https://codeberg.org/evil/kit/src/branch/main",
                "codeberg.org/evil/kit",
            ),
            ("https://codeberg.org/Evil/Kit.git", "codeberg.org/evil/kit"),
            ("https://codeberg.org/Evil", "codeberg.org/evil"),
            (
                "https://bitbucket.org/evil/kit/src/main/x",
                "bitbucket.org/evil/kit",
            ),
            (
                "https://www.bitbucket.org/Evil/Kit/",
                "bitbucket.org/evil/kit",
            ),
            (
                "https://gitee.com/evil/kit/tree/master/src",
                "gitee.com/evil/kit",
            ),
            (
                "https://gitee.com/Evil/Kit/wikis/Home",
                "gitee.com/evil/kit",
            ),
            (
                "https://gitee.com/evil/kit/releases/tag/v1",
                "gitee.com/evil/kit",
            ),
            ("https://gitee.com/Evil/Kit.git", "gitee.com/evil/kit"),
            ("https://www.gitee.com/evil/kit/", "gitee.com/evil/kit"),
            ("https://gitee.com/Evil", "gitee.com/evil"),
            (
                "https://huggingface.co/spaces/Evil/Drainer/tree/main",
                "huggingface.co/spaces/evil/drainer",
            ),
            (
                "https://huggingface.co/spaces/Evil",
                "huggingface.co/spaces/evil",
            ),
            (
                "https://huggingface.co/Evil/Model/tree/main",
                "huggingface.co/Evil/Model/tree/main",
            ),
            (
                "https://sourceforge.net/projects/Kit/files/x/download",
                "sourceforge.net/projects/kit",
            ),
            (
                "https://sourceforge.net/p/kit/code/ci/main",
                "sourceforge.net/projects/kit",
            ),
            (
                "https://sourceforge.net/projects",
                "sourceforge.net/projects",
            ),
            ("https://sourceforge.net/p", "sourceforge.net/p"),
            // Hosts that are not on the list keep everything.
            ("https://good.example/a/b/c", "good.example/a/b/c"),
            ("https://gitlab.example/a/b/-/c", "gitlab.example/a/b/-/c"),
        ] {
            assert_eq!(ok(raw).key, key, "{raw}");
        }
    }

    #[test]
    fn an_owners_page_keeps_its_name_and_capitals_in_a_section_name_do_not_matter() {
        // `.git` is the project's own suffix: on an owner's page it is part of the name.
        assert_eq!(
            ok("https://codeberg.org/Evil.git").key,
            "codeberg.org/evil.git"
        );
        assert_eq!(ok("https://gitlab.com/Evil.git").key, "gitlab.com/evil.git");
        assert_eq!(
            ok("https://bitbucket.org/Evil.git/").key,
            "bitbucket.org/evil.git"
        );
        assert_eq!(ok("https://gitee.com/Evil.git/").key, "gitee.com/evil.git");
        assert_eq!(
            ok("https://huggingface.co/Spaces/Evil/Drainer/tree/main").key,
            "huggingface.co/spaces/evil/drainer"
        );
        assert_eq!(
            ok("https://sourceforge.net/P/Kit/code").key,
            "sourceforge.net/projects/kit"
        );
        assert_eq!(
            ok("https://sourceforge.net/PROJECTS/Kit/files").key,
            "sourceforge.net/projects/kit"
        );
    }

    #[test]
    fn the_href_of_a_project_link_stops_at_the_project_in_the_capitals_it_was_written_in() {
        for (raw, href) in [
            (
                "https://gitlab.com/Evil/Kit/-/issues/666",
                "https://gitlab.com/Evil/Kit",
            ),
            (
                "https://gitlab.com/a/B/c/Kit/-/tree/main?x=1#y",
                "https://gitlab.com/a/B/c/Kit",
            ),
            (
                "https://gitlab.com/Evil/Kit.git",
                "https://gitlab.com/Evil/Kit",
            ),
            (
                "https://invent.kde.org/Utils/Kate/-/merge_requests/1",
                "https://invent.kde.org/Utils/Kate",
            ),
            (
                "https://codeberg.org/Evil/Kit/issues/1",
                "https://codeberg.org/Evil/Kit",
            ),
            (
                "https://www.bitbucket.org/Evil/Kit/src/main/x",
                "https://www.bitbucket.org/Evil/Kit",
            ),
            (
                "https://gitee.com/Evil/Kit/tree/Master/src?x=1#y",
                "https://gitee.com/Evil/Kit",
            ),
            (
                "https://gitee.com/Evil/Kit.git",
                "https://gitee.com/Evil/Kit",
            ),
            (
                "https://gitee.com/Evil/Kit/wikis/Home",
                "https://gitee.com/Evil/Kit",
            ),
            (
                "https://huggingface.co/spaces/Evil/Drainer/discussions/3",
                "https://huggingface.co/spaces/Evil/Drainer",
            ),
            (
                "https://sourceforge.net/p/Kit/code/ci/main",
                "https://sourceforge.net/projects/Kit",
            ),
            (
                "https://sourceforge.net/projects/Kit/files/x",
                "https://sourceforge.net/projects/Kit",
            ),
            // An owner's page, another part of the platform and other hosts are kept as they are.
            ("https://gitlab.com/Evil", "https://gitlab.com/Evil"),
            ("https://codeberg.org/Evil/", "https://codeberg.org/Evil/"),
            (
                "https://huggingface.co/Evil/Model/tree/main",
                "https://huggingface.co/Evil/Model/tree/main",
            ),
            (
                "https://huggingface.co/spaces/Evil",
                "https://huggingface.co/spaces/Evil",
            ),
            (
                "https://sourceforge.net/directory/x",
                "https://sourceforge.net/directory/x",
            ),
            (
                "https://github.com/Evil/Kit/issues/1",
                "https://github.com/Evil/Kit/issues/1",
            ),
            ("https://good.example/a/B/c", "https://good.example/a/B/c"),
        ] {
            let link = ok(raw);
            assert_eq!(link.href, href, "{raw}");
            // The link and its key still agree.
            assert_eq!(ok(&link.href).key, link.key, "{raw}");
        }
    }

    #[test]
    fn lookalike_only_when_a_label_starts_with_xn() {
        assert!(!ok("https://good.example/").lookalike);
        assert!(!ok("https://a-xn--b.example/").lookalike);
        assert!(ok("https://sub.xn--pple-43d.example/").lookalike);
    }
}
