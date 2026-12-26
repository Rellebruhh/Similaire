// Clippy's allow-*-in-tests only covers #[test] functions, not the helpers beside them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use proptest::prelude::*;
use regex::Regex;
use similaire_core::{clean_line, hides_text, matchable, parse_link};

fn schema() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../../../schema/app.schema.json")).unwrap()
}

/// The contract's own pattern, so the cleaner and the schema can't drift apart.
fn refused() -> Regex {
    let schema = schema();
    let pattern = schema["$defs"]["line"]["not"]["pattern"].as_str().unwrap();
    Regex::new(pattern).unwrap()
}

struct Contract {
    key: Regex,
    key_max: usize,
    url: Regex,
    url_max: usize,
}

fn contract() -> Contract {
    let schema = schema();
    let key = &schema["properties"]["key"];
    let https = &schema["$defs"]["https"];
    Contract {
        key: Regex::new(key["pattern"].as_str().unwrap()).unwrap(),
        key_max: key["maxLength"].as_u64().unwrap() as usize,
        url: Regex::new(https["pattern"].as_str().unwrap()).unwrap(),
        url_max: https["maxLength"].as_u64().unwrap() as usize,
    }
}

fn check_line(raw: &str, max: usize, refused: &Regex) -> Result<(), TestCaseError> {
    let out = clean_line(raw, max);
    prop_assert!(out.chars().count() <= max, "{raw:?} -> {out:?}");
    prop_assert!(!refused.is_match(&out), "{raw:?} -> {out:?}");
    prop_assert_eq!(clean_line(&out, max), out.clone());
    Ok(())
}

/// Random strings almost never hold control, format, private-use or unassigned characters, so every
/// character is tried once, alone and between letters.
#[test]
fn every_character_is_cleaned() {
    let refused = refused();
    for c in char::MIN..=char::MAX {
        for raw in [c.to_string(), format!("a{c}b"), format!("{c}{c}")] {
            check_line(&raw, 80, &refused).unwrap();
        }
    }
}

proptest! {
    #[test]
    fn cleaned_text_always_fits_the_contract(raw in any::<String>(), max in 1usize..200) {
        check_line(&raw, max, &refused())?;
    }

    #[test]
    fn cleaned_text_fits_even_from_odd_code_points(
        points in prop::collection::vec(0u32..=0x10_FFFF, 0..40),
        max in 1usize..60,
    ) {
        let raw: String = points.into_iter().filter_map(char::from_u32).collect();
        check_line(&raw, max, &refused())?;
        let line = matchable(&raw);
        // NFKC may turn a full-width bracket into a real one, and matchable must not leave one behind.
        prop_assert!(!line.contains(['<', '>']));
        let has_vs16 = line.contains('\u{fe0f}');
        prop_assert!(!has_vs16);
        prop_assert!(!line.contains("  "));
        prop_assert_eq!(line.trim(), line.as_str());
        prop_assert_eq!(matchable(&line), line.clone());
        prop_assert_eq!(hides_text(&raw), raw.chars().any(|c| matches!(c as u32, 0xE0000..=0xE007F | 0x202A..=0x202E | 0x2066..=0x2069)));
    }
}

fn url_like() -> impl Strategy<Value = String> {
    let scheme = prop_oneof![
        8 => Just("https://"),
        1 => Just("http://"),
        1 => Just("ftp://"),
        1 => Just("javascript:"),
        1 => Just("HTTPS://"),
    ];
    let host = prop_oneof![
        3 => "(www\\.)?[a-zA-Z0-9_%\"-]{0,10}\\.[a-z]{0,4}\\.?",
        2 => Just("github.com".to_owned()),
        1 => Just("gitlab.com".to_owned()),
        1 => Just("codeberg.org".to_owned()),
        1 => Just("huggingface.co".to_owned()),
        1 => Just("sourceforge.net".to_owned()),
        2 => Just("www.youtube.com".to_owned()),
        2 => Just("play.google.com".to_owned()),
        2 => Just("marketplace.visualstudio.com".to_owned()),
        1 => "[0-9a-fx.]{1,16}",
        1 => "[\\u{80}-\\u{2000}a-z]{1,6}\\.[a-z]{2,3}",
    ];
    let path = "(/[A-Za-z0-9%._~ \"<>\\\\{}|^`!$&'()*+,;=:@/-]{0,40}){0,3}";
    let query = "(\\?[A-Za-z0-9=&%._-]{0,60}((id|v|itemName)=[ -~]{0,30})?)?";
    let fragment = "(#[ -~]{0,10})?";
    (scheme, host, path, query, fragment).prop_map(|(s, h, p, q, f)| format!("{s}{h}{p}{q}{f}"))
}

proptest! {
    #[test]
    fn accepted_links_fit_the_contract_and_are_stable(raw in url_like()) {
        let contract = contract();
        if let Ok(link) = parse_link(&raw, &[]) {
            prop_assert!(raw.trim().to_ascii_lowercase().starts_with("https:"));
            prop_assert!(link.href.starts_with("https://"));
            prop_assert!(contract.key.is_match(&link.key), "{raw} -> {}", link.key);
            prop_assert!(link.key.chars().count() <= contract.key_max, "{raw}");
            prop_assert!(contract.url.is_match(&link.href), "{raw} -> {}", link.href);
            prop_assert!(link.href.chars().count() <= contract.url_max, "{raw}");
            prop_assert_eq!(parse_link(&link.href, &[]), Ok(link));
        }
    }

    #[test]
    fn nothing_that_is_not_https_is_accepted(raw in any::<String>()) {
        if parse_link(&raw, &[]).is_ok() {
            prop_assert!(raw.trim().to_ascii_lowercase().starts_with("https:"), "{raw:?}");
        }
    }
}
