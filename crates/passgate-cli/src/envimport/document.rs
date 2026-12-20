// SPDX-License-Identifier: GPL-3.0-or-later
//! Line-preserving env file model: every byte outside a replaced value span is
//! kept, so rewriting a file changes nothing but the values being imported.

use std::collections::HashMap;
use std::ops::Range;

use passgate_proto::SecretValue;
use zeroize::Zeroizing;

use crate::envfile;
use crate::exit::Failure;

const REFERENCE_PREFIX: &str = "pass://";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowStatus {
    Importable,
    Reference,
    Empty,
    /// A loader other than `pgate run` may read the value differently.
    Ambiguous,
    /// An earlier assignment of a key that is assigned again later.
    Superseded,
}

#[derive(Debug)]
pub struct Assignment {
    /// 1-based line number.
    pub line: usize,
    pub key: String,
    pub value: SecretValue,
    pub status: RowStatus,
}

struct Line {
    /// Line text without its ending; holds secret values, wiped on drop.
    text: Zeroizing<String>,
    /// `"\n"`, `"\r\n"` or empty (last line without newline).
    ending: String,
    /// Byte range of the value (including quotes) within `text`.
    value_span: Option<Range<usize>>,
}

pub struct Document {
    lines: Vec<Line>,
}

/// Redacted: the lines hold secret values, so only their count is shown.
impl std::fmt::Debug for Document {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Document").field("lines", &self.lines.len()).finish_non_exhaustive()
    }
}

impl Document {
    /// Parses `bytes` with the same rules as `pgate run --env-file`; fails
    /// naming line numbers only, never line content.
    pub fn parse(bytes: &[u8]) -> Result<(Document, Vec<Assignment>), Failure> {
        let text = std::str::from_utf8(bytes).map_err(|_| Failure::bad_request("env file is not valid UTF-8"))?;
        envfile::parse(text)?;

        let mut lines = Vec::new();
        let mut assignments: Vec<Assignment> = Vec::new();
        for (i, raw) in text.split_inclusive('\n').enumerate() {
            let content_len = raw.trim_end_matches(['\n', '\r']).len();
            let ending = raw[raw.trim_end_matches('\n').trim_end_matches('\r').len()..].to_owned();
            let text = Zeroizing::new(raw[..content_len].to_owned());
            let mut value_span = None;
            if let Some((key, span)) = locate(&text) {
                let value_text = &text[span.clone()];
                let (value, quote) = unquote(value_text);
                assignments.push(Assignment {
                    line: i + 1,
                    key: key.to_owned(),
                    value: SecretValue::new(value.to_owned()),
                    status: classify(value, quote),
                });
                value_span = Some(span);
            }
            lines.push(Line { text, ending, value_span });
        }

        // Only the last assignment of a key counts.
        let mut last: HashMap<String, usize> = HashMap::new();
        for (idx, a) in assignments.iter().enumerate() {
            last.insert(a.key.clone(), idx);
        }
        for (idx, a) in assignments.iter_mut().enumerate() {
            if last[&a.key] != idx {
                a.status = RowStatus::Superseded;
            }
        }
        Ok((Document { lines }, assignments))
    }

    /// Replaces the value text (quotes included) on the given 1-based lines;
    /// everything else is reproduced byte for byte.
    ///
    /// Fails, naming the line, if a replacement targets a line without a value.
    ///
    /// The output is built in one allocation of its final size, so no partial
    /// copy of the secrets is left behind by a reallocation.
    pub fn rewrite(&self, replace: &[(usize, String)]) -> Result<Zeroizing<Vec<u8>>, Failure> {
        for (n, _) in replace {
            if self.lines.get(n.wrapping_sub(1)).is_none_or(|l| l.value_span.is_none()) {
                return Err(Failure::bad_request(format!("env file line {n}: no value to replace")));
            }
        }
        let capacity = self.lines.iter().map(|l| l.text.len() + l.ending.len()).sum::<usize>()
            + replace.iter().map(|(_, new)| new.len()).sum::<usize>();
        let mut out = Zeroizing::new(String::with_capacity(capacity));
        for (i, line) in self.lines.iter().enumerate() {
            match (&line.value_span, replace.iter().rfind(|(n, _)| *n == i + 1)) {
                (Some(span), Some((_, new))) => {
                    out.push_str(&line.text[..span.start]);
                    out.push_str(new);
                    out.push_str(&line.text[span.end..]);
                }
                _ => out.push_str(&line.text),
            }
            out.push_str(&line.ending);
        }
        // Moves the buffer out (no copy); the emptied String left behind holds nothing.
        Ok(Zeroizing::new(std::mem::take(&mut *out).into_bytes()))
    }
}

/// Finds the key and the value's byte range within an assignment line, using
/// the same trimming rules as `envfile::parse`. `None` for blanks and comments.
fn locate(text: &str) -> Option<(&str, Range<usize>)> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let body_start = text.len() - text.trim_start().len();
    let body = trimmed.strip_prefix("export ").unwrap_or(trimmed);
    let body_start = body_start + (trimmed.len() - body.len());
    let eq = body.find('=')?;
    let key = body[..eq].trim();
    let after = &body[eq + 1..];
    let value = after.trim();
    let start = body_start + eq + 1 + (after.len() - after.trim_start().len());
    Some((key, start..start + value.len()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Single,
    Double,
}

fn unquote(v: &str) -> (&str, Quote) {
    for (q, kind) in [('"', Quote::Double), ('\'', Quote::Single)] {
        if let Some(inner) = v.strip_prefix(q).and_then(|x| x.strip_suffix(q)) {
            return (inner, kind);
        }
    }
    (v, Quote::None)
}

fn classify(value: &str, quote: Quote) -> RowStatus {
    if value.is_empty() {
        RowStatus::Empty
    } else if value.starts_with(REFERENCE_PREFIX) {
        RowStatus::Reference
    } else if is_ambiguous(value, quote) {
        RowStatus::Ambiguous
    } else {
        RowStatus::Importable
    }
}

fn is_ambiguous(value: &str, quote: Quote) -> bool {
    (quote == Quote::None && value.contains(" #"))
        || (quote == Quote::Double && value.contains('\\'))
        || value.contains("${")
        || value.split('$').skip(1).any(|rest| rest.starts_with(|c: char| c.is_ascii_alphabetic()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statuses(src: &str) -> Vec<(String, RowStatus)> {
        let (_, a) = Document::parse(src.as_bytes()).unwrap();
        a.into_iter().map(|a| (a.key, a.status)).collect()
    }

    #[test]
    fn ambiguous_values() {
        let got = statuses("A=abc # note\nB=\"x\\ny\"\nC=${HOME}/x\nD=$HOME\nE='$x'\nF=\"a#b\"\n");
        let want = [
            ("A", RowStatus::Ambiguous),
            ("B", RowStatus::Ambiguous),
            ("C", RowStatus::Ambiguous),
            ("D", RowStatus::Ambiguous),
            ("E", RowStatus::Ambiguous),
            ("F", RowStatus::Importable),
        ];
        assert_eq!(got, want.map(|(k, s)| (k.to_owned(), s)));
    }

    #[test]
    fn references_and_empty() {
        let got = statuses("G=pass://V/I/F\nH=\n");
        assert_eq!(got[0].1, RowStatus::Reference);
        assert_eq!(got[1].1, RowStatus::Empty);
    }

    #[test]
    fn duplicates() {
        let got = statuses("K=one\nK=\"pass://V/I/K\"\n");
        assert_eq!(got.iter().map(|g| g.1).collect::<Vec<_>>(), [RowStatus::Superseded, RowStatus::Reference]);
        let got = statuses("K=one\nK=two\n");
        assert_eq!(got.iter().map(|g| g.1).collect::<Vec<_>>(), [RowStatus::Superseded, RowStatus::Importable]);
    }

    #[test]
    fn value_with_equals() {
        let (_, a) = Document::parse(b"T=abc==\n").unwrap();
        assert_eq!(a[0].value.expose(), "abc==");
        assert_eq!(a[0].line, 1);
    }

    #[test]
    fn rewrite_is_byte_exact() {
        let src = "# c\r\n\r\nexport X=1\r\n  Y = 's' \r\nZ=last";
        let (doc, a) = Document::parse(src.as_bytes()).unwrap();
        assert_eq!(a.iter().map(|a| a.line).collect::<Vec<_>>(), [3, 4, 5]);
        let out = doc.rewrite(&[(4, "\"pass://V/T/Y\"".into())]).unwrap();
        assert_eq!(out.as_slice(), b"# c\r\n\r\nexport X=1\r\n  Y = \"pass://V/T/Y\" \r\nZ=last");
        let out = doc.rewrite(&[(5, "\"p\"".into())]).unwrap();
        assert_eq!(out.as_slice(), b"# c\r\n\r\nexport X=1\r\n  Y = 's' \r\nZ=\"p\"");
        assert_eq!(doc.rewrite(&[]).unwrap().as_slice(), src.as_bytes());
        assert_eq!(a[1].value.expose(), "s");
    }

    #[test]
    fn rejects_what_run_rejects() {
        let err = Document::parse(b"A=1\n\ngarbage\n").unwrap_err();
        assert!(err.message.contains("line 3"), "{}", err.message);
        let err = Document::parse(&[0xff]).unwrap_err();
        assert!(err.message.contains("UTF-8"), "{}", err.message);
    }

    #[test]
    fn crlf_values_exclude_the_carriage_return() {
        let (_, a) = Document::parse(b"K=one\r\nK=\"two\"\r\nM=x\r\n").unwrap();
        assert_eq!(a[0].status, RowStatus::Superseded);
        assert_eq!(a[1].status, RowStatus::Importable);
        assert_eq!(a[0].value.expose(), "one");
        assert_eq!(a[1].value.expose(), "two");
        assert_eq!(a[2].value.expose(), "x");
    }

    #[test]
    fn rewrite_rejects_lines_without_a_value() {
        let (doc, _) = Document::parse(b"# c\nA=1\n").unwrap();
        for bad in [1, 3, 0] {
            let err = doc.rewrite(&[(bad, "x".into())]).unwrap_err();
            assert!(err.message.contains(&format!("line {bad}")), "{}", err.message);
        }
    }

    #[test]
    fn debug_is_redacted() {
        let (doc, _) = Document::parse(b"A=canary-secret\n").unwrap();
        assert!(!format!("{doc:?}").contains("canary"));
    }
}
