//! Turning untrusted text into one harmless line.

use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

/// Variation selector 16: it asks for the emoji form of the character before it.
const VS16: char = '\u{FE0F}';

/// Invisible characters that are not in Cf, Co or Cn, so the category test misses them.
fn is_invisible_letter_or_mark(c: char) -> bool {
    matches!(c,
        '\u{34F}'
        | '\u{115F}'..='\u{1160}'
        | '\u{17B4}'..='\u{17B5}'
        | '\u{180B}'..='\u{180D}'
        | '\u{180F}'
        | '\u{3164}'
        | '\u{FE00}'..='\u{FE0E}'
        | '\u{FFA0}'
        | '\u{E0100}'..='\u{E01EF}')
}

fn is_dropped(c: char) -> bool {
    c == '<'
        || c == '>'
        || is_invisible_letter_or_mark(c)
        || matches!(
            c.general_category(),
            GeneralCategory::Format | GeneralCategory::PrivateUse | GeneralCategory::Unassigned
        )
}

/// Turns raw text from a stranger into one line of visible characters that is at most `max_chars` long.
pub fn clean_line(raw: &str, max_chars: usize) -> String {
    let mut kept = String::with_capacity(raw.len());
    for c in raw.chars() {
        let c = if c.is_whitespace() || c.is_control() || c == '\u{2800}' {
            ' '
        } else {
            c
        };
        if is_dropped(c) {
            continue;
        }
        // Emoji need U+FE0F, but alone it is an invisible name, so it only counts after something visible.
        if c == VS16 && !kept.chars().last().is_some_and(|p| p != ' ' && p != VS16) {
            continue;
        }
        kept.push(c);
    }
    let normalized: String = kept.nfc().collect();
    let collapsed = normalized
        .split(' ')
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.chars().count() <= max_chars {
        return collapsed;
    }
    let mut cut: String = collapsed
        .chars()
        .take(max_chars.saturating_sub(1))
        .collect();
    cut.truncate(cut.trim_end().len());
    cut.push('\u{2026}');
    cut
}

/// True when the text carries characters that hide instructions or reorder what a reader sees.
pub fn hides_text(raw: &str) -> bool {
    raw.chars().any(|c| {
        matches!(c, '\u{E0000}'..='\u{E007F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
    })
}

fn is_separator(c: char) -> bool {
    c == '_'
        || c == '\u{2212}'
        || c.is_whitespace()
        || c.general_category() == GeneralCategory::DashPunctuation
}

/// A form of the text for phrase matching: no hidden characters, no case, and one space between words.
pub fn matchable(raw: &str) -> String {
    clean_line(raw, usize::MAX)
        .nfkc()
        .flat_map(char::to_lowercase)
        // NFKC can turn a full-width or small bracket into `<` or `>`, which clean_line has just removed.
        .filter(|&c| c != VS16 && c != '<' && c != '>')
        .map(|c| if is_separator(c) { ' ' } else { c })
        .collect::<String>()
        .split(' ')
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_other_scripts_and_emoji() {
        assert_eq!(clean_line("微信输入法 ✍️", 80), "微信输入法 ✍️");
        assert_eq!(clean_line("محرر نصوص", 80), "محرر نصوص");
    }

    #[test]
    fn defuses_markup_and_line_breaks() {
        assert_eq!(
            clean_line("<script>alert(1)</script>\r\n Notes", 80),
            "scriptalert(1)/script Notes"
        );
    }

    #[test]
    fn cuts_by_character_not_byte() {
        assert_eq!(
            clean_line(&"é".repeat(300), 200),
            format!("{}…", "é".repeat(199))
        );
    }

    #[test]
    fn hidden_characters_cannot_split_a_phrase() {
        assert_eq!(matchable("ＫＥＹ\u{200b}GEN_pro-2026"), "keygen pro 2026");
        assert_eq!(matchable("key\u{3164}gen"), "keygen"); // a letter, not a format character, but just as invisible
        assert_eq!(clean_line("\u{3164}\u{2800}", 80), "");
    }

    #[test]
    fn notices_invisible_instructions() {
        assert!(hides_text("Notes\u{e0072}\u{e0075}\u{e006e}"));
        assert!(hides_text("Good\u{202e}gpj.exe"));
        assert!(!hides_text("写作助手 ✍️"));
    }

    #[test]
    fn a_variation_selector_needs_something_visible_before_it() {
        assert_eq!(matchable("free\u{fe0f} robux"), "free robux");
        assert_eq!(clean_line("\u{fe0f}", 80), "");
        assert_eq!(clean_line("\u{fe0f}\u{fe0f}", 80), "");
        assert_eq!(clean_line("a \u{fe0f}b", 80), "a b");
        assert_eq!(clean_line("a\u{200b}\u{fe0f}b", 80), "a\u{fe0f}b");
        assert_eq!(clean_line("a\u{fe0f}\u{fe0f}", 80), "a\u{fe0f}");
    }

    #[test]
    fn matchable_never_brings_angle_brackets_back() {
        // NFKC turns these four into `<` or `>`, which clean_line has just removed. A second pass must change nothing.
        for c in ['\u{fe64}', '\u{fe65}', '\u{ff1c}', '\u{ff1e}'] {
            let once = matchable(&format!("a{c}b"));
            assert_eq!(once, "ab", "{c:?}");
            assert_eq!(matchable(&once), once);
        }
    }

    #[test]
    fn every_kind_of_dash_separates_words() {
        for dash in [
            '-', '\u{2010}', '\u{2011}', '\u{2013}', '\u{2014}', '\u{2212}', '\u{fe63}', '\u{ff0d}',
        ] {
            assert_eq!(
                matchable(&format!("free v{dash}bucks")),
                "free v bucks",
                "{dash:?}"
            );
        }
    }

    #[test]
    fn composes_to_nfc() {
        assert_eq!(clean_line("e\u{301}", 80), "\u{e9}");
    }

    #[test]
    fn trims_before_the_ellipsis() {
        assert_eq!(clean_line("ab cd", 4), "ab\u{2026}");
        assert_eq!(clean_line("abcd", 1), "\u{2026}");
        assert_eq!(clean_line("abcd", 4), "abcd");
    }

    #[test]
    fn hides_text_covers_every_range() {
        for c in [
            '\u{e0000}',
            '\u{e007f}',
            '\u{202a}',
            '\u{202e}',
            '\u{2066}',
            '\u{2067}',
            '\u{2068}',
            '\u{2069}',
        ] {
            assert!(hides_text(&format!("a{c}b")), "{c:?}");
        }
        for c in ['\u{e0080}', '\u{2029}', '\u{202f}', '\u{2065}', '\u{206a}'] {
            assert!(!hides_text(&format!("a{c}b")), "{c:?}");
        }
    }
}
