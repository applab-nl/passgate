// SPDX-License-Identifier: GPL-3.0-or-later
//! Env file parsing for `pgate run`.

use crate::exit::Failure;

/// Parses `KEY=VALUE` lines; `#` comments and blank lines are skipped,
/// `export ` prefixes and matching surrounding quotes are removed.
pub fn parse(text: &str) -> Result<Vec<(String, String)>, Failure> {
    let mut out = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            return Err(Failure::bad_request(format!("env file line {}: expected KEY=VALUE", n + 1)));
        };
        let k = k.trim();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(Failure::bad_request(format!("env file line {}: invalid variable name", n + 1)));
        }
        let v = v.trim();
        let v = ['"', '\'']
            .iter()
            .find_map(|q| v.strip_prefix(*q).and_then(|x| x.strip_suffix(*q)))
            .unwrap_or(v);
        out.push((k.to_owned(), v.to_owned()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lines() {
        let got = parse("# c\n\nA=1\nexport B = \"pass://V/I/f\"\nC='x y'\n").unwrap();
        assert_eq!(got, vec![("A".into(), "1".into()), ("B".into(), "pass://V/I/f".into()), ("C".into(), "x y".into())]);
        assert!(parse("NOVALUE").is_err());
        assert!(parse("BAD-NAME=1").is_err());
    }
}
