//! Turning untrusted text into one harmless line.

use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

/// Invisible characters that are not in Cf, Co or Cn, so the category test misses them.
fn is_invisible_letter_or_mark(c: char) -> bool {
    matches!(c,
        '\u{34F}'
        | '\u{115F}'..='\u{1160}'
        | '\u{17B4}'..='\u{17B5}'
        | '\u{180B}'..='\u{180D}'
        | '\u{180F}'
        | '\u{3164}'
        // U+FE0F stays: emoji need it.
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
    let spaced: String = raw
        .chars()
        .map(|c| {
            if c.is_whitespace() || c.is_control() || c == '\u{2800}' {
                ' '
            } else {
                c
            }
        })
        .filter(|&c| !is_dropped(c))
        .nfc()
        .collect();
    let collapsed = spaced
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

/// A form of the text for phrase matching: no hidden characters, no case, and one space between words.
pub fn matchable(raw: &str) -> String {
    clean_line(raw, usize::MAX)
        .nfkc()
        .flat_map(char::to_lowercase)
        .map(|c| {
            if c == '-' || c == '_' || c.is_whitespace() {
                ' '
            } else {
                c
            }
        })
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
}
