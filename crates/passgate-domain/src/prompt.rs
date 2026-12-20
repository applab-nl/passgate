// SPDX-License-Identifier: GPL-3.0-or-later
//! Approval prompt text (INV-5, INV-6).
//!
//! The daemon builds the prompt from the request itself; the client cannot
//! supply any of its text except reference names, which are validated by
//! the parser. The text is deterministic and bounded so the OS dialog stays
//! readable. Truncation never removes the operation line or the requester
//! line; only item lists and the ancestor chain are shortened, always with
//! an explicit marker.
//!
//! Layout (compact, because the OS dialog shows it in bold):
//!
//! ```text
//! Read password of "Github" (Work)
//! ⌨ zsh · Apple · com.apple.zsh · pid 42
//! ↳ herdr-core ← Terminal
//! ```
//!
//! The markers `⌨`, `↳` and `⚠️` only label lines; trust is stated in words
//! (`Apple`, the signing identity, `UNSIGNED`). They are escaped wherever they
//! appear in an untrusted name, so a name cannot imitate them.

use serde::{Deserialize, Serialize};

use crate::identity::{CodeSignature, ELIDED_PID, ProcessIdentity};
use crate::operation::{AccessRequest, Operation, PolicyChange};
use crate::refs::ItemRef;
use crate::sanitize::{escape_name, truncate_chars, truncate_chars_middle};

/// Maximum characters per line.
pub const MAX_LINE_CHARS: usize = 120;
/// Maximum number of item lines before "… and N more".
pub const MAX_ITEM_LINES: usize = 5;
/// Maximum characters of the whole rendered prompt.
pub const MAX_PROMPT_CHARS: usize = 1000;
/// Maximum ancestors shown on the chain line.
pub const MAX_CHAIN_SHOWN: usize = 3;

/// Marker of the requester line (signed requester).
pub const REQUESTER_MARK: &str = "⌨";
/// Marker of the requester line for an unsigned requester.
pub const UNSIGNED_MARK: &str = "\u{26A0}\u{FE0F}";
/// Marker of the ancestor chain line.
pub const CHAIN_MARK: &str = "↳";

/// Prompt text shown in the OS biometric dialog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPrompt {
    /// First line: what will happen.
    pub title: String,
    /// Further lines: items, requester, chain.
    pub body_lines: Vec<String>,
}

impl ApprovalPrompt {
    /// The prompt as one string, lines joined with `\n`.
    pub fn render(&self) -> String {
        std::iter::once(self.title.as_str())
            .chain(self.body_lines.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn line(s: &str) -> String {
    truncate_chars(s, MAX_LINE_CHARS)
}

/// `prefix` plus as many of `names` as fit in one line. When some do not fit
/// the line ends with `… and N more` (N = names not shown), so a long list is
/// never cut off silently.
fn field_list_line(prefix: &str, names: &[String]) -> String {
    let full = format!("{prefix}{}", names.join(", "));
    if full.chars().count() <= MAX_LINE_CHARS {
        return full;
    }
    for shown in (0..names.len()).rev() {
        let list = names[..shown].join(", ");
        let sep = if list.is_empty() { "" } else { " " };
        let candidate = format!("{prefix}{list}{sep}… and {} more", names.len() - shown);
        if candidate.chars().count() <= MAX_LINE_CHARS {
            return candidate;
        }
    }
    line(&format!("{prefix}… and {} more", names.len()))
}

/// Per-field budgets (characters, after escaping). They are chosen so that
/// no line built from them exceeds [`MAX_LINE_CHARS`], so the trailing parts
/// of a line (signer, `UNSIGNED`, pid, command) are never cut off by the
/// line cap; only the untrusted field itself is shortened, visibly.
const NAME_MAX: usize = 32; // vault, item, field, file name, ancestor
const SIGNER_MAX: usize = 40; // signing identity
const TEAM_MAX: usize = 12; // team id (10 characters when genuine)
const PATH_MAX: usize = 60; // unsigned executable path, inject output path
const COMMAND_MAX: usize = 60; // run command

fn name(s: &str) -> String {
    truncate_chars(&escape_name(s), NAME_MAX)
}

/// `password of "Github" (Work)` or `all fields of "Github" (Work)`.
fn describe_ref(r: &ItemRef) -> String {
    let what = r.field().map_or_else(|| "all fields".to_owned(), name);
    format!("{what} of \"{}\" ({})", name(r.item()), name(r.vault()))
}

fn item_ref(r: &ItemRef) -> String {
    format!("\"{}\" ({})", name(r.item()), name(r.vault()))
}

fn secrets(n: usize) -> String {
    if n == 1 { "1 secret value".to_owned() } else { format!("{n} secret values") }
}

/// Item lines that fit in `budget` characters (newlines included). The
/// "… and N more" marker always states exactly how many were left out.
fn item_lines<'a>(refs: impl ExactSizeIterator<Item = &'a ItemRef>, budget: usize) -> Vec<String> {
    const MARKER_RESERVE: usize = 24; // "\n… and 99999 more" fits
    let total = refs.len();
    let mut out = Vec::new();
    let mut used = 0;
    for r in refs.take(MAX_ITEM_LINES) {
        let l = line(&format!("• {}", describe_ref(r)));
        let cost = l.chars().count() + 1;
        let remaining_after = total - out.len() - 1;
        let reserve = if remaining_after > 0 { MARKER_RESERVE } else { 0 };
        if used + cost + reserve > budget {
            break;
        }
        used += cost;
        out.push(l);
    }
    if out.len() < total {
        out.push(format!("… and {} more", total - out.len()));
    }
    out
}

/// Title; for a single target the item is named in the title itself.
fn title_for(op: &Operation) -> String {
    let single = |targets: &std::collections::BTreeSet<ItemRef>| {
        if targets.len() == 1 { targets.iter().next().map(describe_ref) } else { None }
    };
    let t = match op {
        Operation::ListVaults => "List your Proton Pass vaults".to_owned(),
        Operation::ListItems { vault: Some(v) } => format!("List items in vault \"{}\"", name(v)),
        Operation::ListItems { vault: None } => "List items in all vaults".to_owned(),
        Operation::Read { targets } => match single(targets) {
            Some(d) => format!("Read {d}"),
            None => format!("Read {}:", secrets(targets.len())),
        },
        // The command / output file stays in the title; items go on their
        // own lines so a long item name can never push them out of view.
        Operation::Run { targets, command } => format!(
            "Give {} to command \"{}\"",
            secrets(targets.len()),
            truncate_chars_middle(&escape_name(command), COMMAND_MAX)
        ),
        Operation::Inject { targets, output } => format!(
            "Write {} into file \"{}\"",
            secrets(targets.len()),
            truncate_chars_middle(&escape_name(output), PATH_MAX)
        ),
        Operation::Create { vault, kind, title, .. } => {
            format!("Create {} item \"{}\" ({})", kind.as_str(), name(title), name(vault))
        }
        Operation::Edit { target, .. } => format!("Edit {}", item_ref(target)),
        Operation::Delete { target } => format!("Delete {}", item_ref(target)),
        Operation::Login => "Log in to Proton Pass".to_owned(),
        Operation::Logout => "Log out of Proton Pass and wipe local data".to_owned(),
        Operation::ChangePolicy { change } => match change {
            PolicyChange::GrantTtl(s) => format!("Change grant lifetime to {s} seconds"),
            PolicyChange::AllowRun(b) => format!("{} run and inject", if *b { "Enable" } else { "Disable" }),
            PolicyChange::AllowWrites(b) => format!("{} writes", if *b { "Enable" } else { "Disable" }),
            PolicyChange::PromptSound(Some(s)) => format!("Turn on prompt sound ({})", s.name()),
            PolicyChange::PromptSound(None) => "Turn off prompt sound".to_owned(),
            PolicyChange::PromptSoundRepeat(0) => "Play prompt sound once".to_owned(),
            PolicyChange::PromptSoundRepeat(s) => format!("Repeat prompt sound every {s} seconds"),
        },
        Operation::ReadAudit => "Read the Passgate audit log".to_owned(),
    };
    line(&t)
}

/// `⌨ zsh · Apple · com.apple.zsh · pid 42`,
/// `⌨ claude · com.anthropic.claude (TEAMID) · pid 42` or, for unsigned code,
/// `⚠️ /full/path · UNSIGNED · pid 42`. Trust is stated in words; the markers
/// only label the line and cannot appear in names (they are escaped).
///
/// Signed code always shows its verified signing identifier next to the file
/// name. The file name alone can be chosen freely: a copy of `/bin/sh` saved
/// as `git` keeps Apple's signature, but shows as `git · Apple · com.apple.sh`.
/// `·` is escaped in names, so a signing id cannot imitate the Apple form.
fn requester_line(who: &ProcessIdentity) -> String {
    let l = match &who.code_signature {
        CodeSignature::Apple { signing_id } => format!(
            "{REQUESTER_MARK} {} · Apple · {} · pid {}",
            name(&who.name()),
            truncate_chars(&escape_name(signing_id), SIGNER_MAX),
            who.pid
        ),
        // Malformed (no team): never trusted, shown like unsigned code.
        CodeSignature::Signed { team_id, .. } if team_id.is_empty() => format!(
            "{UNSIGNED_MARK} {} · UNSIGNED · pid {}",
            truncate_chars_middle(&escape_name(&who.executable.display().to_string()), PATH_MAX),
            who.pid
        ),
        CodeSignature::Signed { team_id, signing_id } => format!(
            "{REQUESTER_MARK} {} · {} ({}) · pid {}",
            name(&who.name()),
            truncate_chars(&escape_name(signing_id), SIGNER_MAX),
            truncate_chars(&escape_name(team_id), TEAM_MAX),
            who.pid
        ),
        CodeSignature::Unsigned => format!(
            "{UNSIGNED_MARK} {} · UNSIGNED · pid {}",
            truncate_chars_middle(&escape_name(&who.executable.display().to_string()), PATH_MAX),
            who.pid
        ),
    };
    line(&l)
}

/// `↳ herdr-core ← Terminal`: the ancestors (requester excluded), with
/// repeated adjacent names collapsed and `launchd` (pid 1) dropped. A longer
/// chain shows its nearest name and its [`MAX_CHAIN_SHOWN`]` - 1` farthest
/// names, which hold the real origin, with `…` for the middle:
/// `↳ sh ← … ← claude ← Terminal`. `None` when nothing is left.
fn chain_line(who: &ProcessIdentity) -> Option<String> {
    // `None` marks ancestors that were left out. Real names cannot read `…`:
    // it is escaped.
    let mut names: Vec<Option<&str>> = Vec::new();
    for a in who.ancestors.iter().filter(|a| a.pid != 1) {
        let n = (a.pid != ELIDED_PID).then_some(a.name.as_str());
        if names.last() != Some(&n) {
            names.push(n);
        }
    }
    if names.iter().all(Option::is_none) {
        return None;
    }
    if names.len() > MAX_CHAIN_SHOWN {
        let far = names.split_off(names.len() - (MAX_CHAIN_SHOWN - 1));
        names.truncate(1);
        names.push(None);
        names.extend(far);
        names.dedup_by(|a, b| a.is_none() && b.is_none());
    }
    let shown: Vec<String> = names.iter().map(|n| n.map_or_else(|| "…".to_owned(), name)).collect();
    Some(line(&format!("{CHAIN_MARK} {}", shown.join(" ← "))))
}

/// Builds the prompt for a request. Pure and deterministic.
///
/// Always contains: the operation (title, naming the item when there is
/// one), every item up to [`MAX_ITEM_LINES`] plus a count of the rest, the
/// requester with its signing status and pid, and the ancestor chain. Edits
/// list changed field names, never values.
pub fn prompt_for(req: &AccessRequest) -> ApprovalPrompt {
    let who = &req.requester;
    let title = title_for(&req.operation);
    let tail: Vec<String> = std::iter::once(requester_line(who)).chain(chain_line(who)).collect();
    let fixed: usize = title.chars().count() + tail.iter().map(|l| l.chars().count() + 1).sum::<usize>();
    let mut body = Vec::new();
    match &req.operation {
        Operation::Read { targets } if targets.len() > 1 => {
            body.extend(item_lines(targets.iter(), MAX_PROMPT_CHARS.saturating_sub(fixed)));
        }
        Operation::Run { targets, .. } | Operation::Inject { targets, .. } => {
            body.extend(item_lines(targets.iter(), MAX_PROMPT_CHARS.saturating_sub(fixed)));
        }
        Operation::Edit { diff, .. } => {
            let names: Vec<_> = diff.changed_fields.iter().map(|f| name(f)).collect();
            let names = if names.is_empty() { "none".to_owned() } else { names.join(", ") };
            body.push(line(&format!("Fields changed (values hidden): {names}")));
        }
        Operation::Create { fields, .. } if !fields.is_empty() => {
            let names: Vec<_> = fields.iter().map(|f| name(f)).collect();
            body.push(field_list_line("Fields (values hidden): ", &names));
        }
        _ => {}
    }
    body.extend(tail);
    // Title and every line are capped at MAX_LINE_CHARS and item lines are
    // budgeted, so the whole prompt stays within MAX_PROMPT_CHARS.
    ApprovalPrompt { title, body_lines: body }
}

#[cfg(test)]
mod tests;
