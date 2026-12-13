// SPDX-License-Identifier: GPL-3.0-or-later
//! Character checks that keep approval prompts honest (INV-6).
//!
//! Control characters, bidirectional overrides and invisible characters can be
//! used to make a prompt say something other than what it does. References
//! containing them are rejected; untrusted display strings (process paths)
//! are escaped.

use std::fmt::Write as _;

/// Returns true for characters that must never appear verbatim in a prompt.
pub fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'   // zero width, LRM, RLM
            | '\u{202A}'..='\u{202E}' // bidi embeddings and overrides
            | '\u{2060}'..='\u{2064}' // word joiner, invisible operators
            | '\u{2066}'..='\u{2069}' // bidi isolates
            | '\u{FEFF}'              // BOM / zero width no-break space
            | '\u{061C}'              // Arabic letter mark
            | '\u{00AD}'              // soft hyphen
            | '\u{034F}'              // combining grapheme joiner
            | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}' // Hangul fillers (blank)
            | '\u{17B4}' | '\u{17B5}' // Khmer invisible vowels
            | '\u{180B}'..='\u{180F}' // Mongolian selectors and vowel separator
            | '\u{2028}' | '\u{2029}' // line and paragraph separator
            | '\u{206A}'..='\u{206F}' // deprecated format characters
            | '\u{FFF9}'..='\u{FFFB}' // interlinear annotation
            | '\u{E000}'..='\u{F8FF}' // private use
            | '\u{E0000}'..='\u{E007F}' // tag characters
            | '\u{F0000}'..='\u{10FFFF}' // supplementary private use
        )
}

/// Escapes deceptive characters as `\u{XXXX}` so they are visible.
pub fn escape_for_display(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if is_deceptive(c) {
            let _ = write!(out, "\\u{{{:04X}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// Characters the daemon uses as markers in approval prompts. They are
/// escaped in every untrusted name (vaults, items, fields, executables) so a
/// name can never imitate a marker such as the unsigned warning.
pub const PROMPT_MARKERS: &[char] = &['⌨', '↳', '⚠', '·', '•', '←', '"'];

/// Escapes, as `\u{XXXX}`, everything in an untrusted name (vault, item,
/// field, executable, command) that could imitate prompt structure:
/// deceptive characters, the prompt markers, and every non-ASCII character
/// that is not a letter or digit (look-alike separators such as U+22C5,
/// symbols, emoji, unusual spaces, combining marks). Letters and digits of
/// any script stay readable.
pub fn escape_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if is_deceptive(c) || PROMPT_MARKERS.contains(&c) || (!c.is_ascii() && !c.is_alphanumeric()) {
            let _ = write!(out, "\\u{{{:04X}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// Truncates to at most `max` characters by replacing the middle with `…`,
/// so both the start (a path's root, a command's program) and the end (the
/// file name, the last arguments) stay visible. A third of the budget goes
/// to the start, the rest to the end.
pub fn truncate_chars_middle(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max {
        return s.to_owned();
    }
    let keep = max.saturating_sub(1);
    let head = keep / 3;
    let tail = keep - head;
    let mut out: String = s.chars().take(head).collect();
    out.push('…');
    out.extend(s.chars().skip(n - tail));
    out
}

/// Truncates to at most `max` characters, appending `…` when shortened.
pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let keep = max.saturating_sub(1);
    let mut out: String = s.chars().take(keep).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_separators_and_fillers() {
        for c in ['\u{2028}', '\u{2029}', '\u{3164}', '\u{180E}', '\u{E0041}', '\u{E000}'] {
            assert!(is_deceptive(c), "{c:?}");
        }
        assert!(!is_deceptive('é') && !is_deceptive(' ') && !is_deceptive('日'));
    }

    #[test]
    fn escapes_bidi_and_controls() {
        assert_eq!(escape_for_display("a\u{202E}b\nc"), "a\\u{202E}b\\u{000A}c");
        assert_eq!(escape_for_display("plain/path"), "plain/path");
    }

    #[test]
    fn names_cannot_contain_prompt_markers() {
        assert_eq!(escape_name("tool \u{26A0}\u{FE0F} · Apple"), "tool \\u{26A0}\\u{FE0F} \\u{00B7} Apple");
        // Look-alike separators, odd spaces and emoji are escaped too.
        for c in ['\u{22C5}', '\u{2219}', '\u{2027}', '\u{30FB}', '\u{FF65}', '\u{00A0}', '\u{3000}', '\u{1F3E0}'] {
            assert!(escape_name(&c.to_string()).starts_with("\\u{"), "{c:?}");
        }
        assert_eq!(escape_name("Café 日本 (Work-2)"), "Café 日本 (Work-2)");
        assert_eq!(escape_name("x\" (Other)"), "x\\u{0022} (Other)");
        assert_eq!(escape_name("plain"), "plain");
    }

    #[test]
    fn middle_truncation_keeps_both_ends() {
        let p = format!("/tmp/{}/payload", "d".repeat(100));
        let t = truncate_chars_middle(&p, 30);
        assert_eq!(t.chars().count(), 30);
        assert!(t.starts_with("/tmp/") && t.ends_with("/payload") && t.contains('…'), "{t}");
        assert_eq!(truncate_chars_middle("short", 30), "short");
    }

    #[test]
    fn truncates_with_marker() {
        assert_eq!(truncate_chars("abcdef", 4), "abc…");
        assert_eq!(truncate_chars("abc", 4), "abc");
        assert_eq!(truncate_chars("abcd", 4), "abcd");
    }
}
