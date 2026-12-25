use proptest::prelude::*;
use regex::Regex;
use similaire_core::{clean_line, parse_link};

/// The contract's own pattern, so the cleaner and the schema can't drift apart.
// Clippy's allow-*-in-tests only covers #[test] functions, not helpers beside them.
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
fn refused() -> Regex {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../../../../../schema/app.schema.json")).unwrap();
    let pattern = schema["$defs"]["line"]["not"]["pattern"].as_str().unwrap();
    Regex::new(pattern).unwrap()
}

proptest! {
    #[test]
    fn cleaned_text_always_fits_the_contract(raw in any::<String>(), max in 1usize..200) {
        let out = clean_line(&raw, max);
        prop_assert!(out.chars().count() <= max);
        prop_assert!(!refused().is_match(&out));
        prop_assert_eq!(clean_line(&out, max), out);
    }

    #[test]
    fn accepted_links_are_https(raw in any::<String>()) {
        if let Ok(link) = parse_link(&raw, &[]) {
            prop_assert!(link.href.starts_with("https://"));
        }
    }
}
