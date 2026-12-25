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

/// Decodes `%xx` so `setup.ex%65` is seen as `setup.exe`. Bytes that are not valid UTF-8 are replaced.
fn percent_decode(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let hex = |at: usize| bytes.get(at).and_then(|&h| (h as char).to_digit(16));
        if b == b'%'
            && let (Some(hi), Some(lo)) = (hex(i + 1), hex(i + 2))
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_download(path: &str) -> bool {
    let lower = path.trim_end_matches('/').to_lowercase();
    DOWNLOAD_EXTENSIONS.iter().any(|ext| {
        lower
            .strip_suffix(ext)
            .is_some_and(|rest| rest.ends_with('.'))
    })
}

fn github_key(host: &str, path: &str) -> Option<String> {
    let mut parts = path.split('/').filter(|p| !p.is_empty());
    let owner = parts.next()?;
    let repo = parts.next()?;
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    Some(format!("{host}/{owner}/{repo}").to_lowercase())
}

/// Checks a link from a stranger and gives its canonical form, or refuses it.
///
/// `blocked` holds `host/path-prefix` entries, for example `bit.ly/`.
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
    let full_host = domain.trim_end_matches('.');
    let host = full_host.strip_prefix("www.").unwrap_or(full_host);
    if !host.contains('.') || host.starts_with('.') || host.ends_with('.') {
        return Err(BadLink);
    }

    let path = url.path();
    let decoded = percent_decode(path);
    if is_download(&decoded) {
        return Err(BadLink);
    }
    let target = format!("{host}{decoded}").to_lowercase();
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
    let suffix = query.as_ref().map(|q| format!("?{q}")).unwrap_or_default();

    let key = if host == "github.com" {
        github_key(host, path)
    } else {
        None
    }
    .unwrap_or_else(|| format!("{host}{}{suffix}", path.trim_end_matches('/')));

    Ok(Link {
        href: format!("https://{full_host}{path}{suffix}"),
        lookalike: host.split('.').any(|label| label.starts_with("xn--")),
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
}
