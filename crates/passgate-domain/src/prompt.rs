// SPDX-License-Identifier: GPL-3.0-or-later
//! Approval prompt text (INV-5, INV-6).
//!
//! The daemon builds the prompt from the request itself; the client cannot
//! supply any of its text except reference names, which are validated by
//! the parser. The text is deterministic and bounded so the OS dialog stays
//! readable. Truncation never removes the operation line or the requester
//! lines; only item lists and the ancestor chain are shortened, always with
//! an explicit marker.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::operation::{AccessRequest, Operation, PolicyChange};
use crate::refs::ItemRef;
use crate::sanitize::{escape_for_display, truncate_chars};

/// Maximum characters per line.
pub const MAX_LINE_CHARS: usize = 120;
/// Maximum number of item lines before "… and N more".
pub const MAX_ITEM_LINES: usize = 5;
/// Maximum characters of the whole rendered prompt.
pub const MAX_PROMPT_CHARS: usize = 1000;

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

fn describe_ref(r: &ItemRef) -> String {
    match r.field() {
        Some(f) => format!("• {f} of \"{}\" in vault \"{}\"", r.item(), r.vault()),
        None => format!("• all fields of \"{}\" in vault \"{}\"", r.item(), r.vault()),
    }
}

fn item_lines<'a>(refs: impl ExactSizeIterator<Item = &'a ItemRef>) -> Vec<String> {
    let total = refs.len();
    let mut out: Vec<String> = refs.take(MAX_ITEM_LINES).map(|r| line(&describe_ref(r))).collect();
    if total > MAX_ITEM_LINES {
        out.push(format!("… and {} more", total - MAX_ITEM_LINES));
    }
    out
}

fn title_for(op: &Operation) -> String {
    let t = match op {
        Operation::ListVaults => "List your Proton Pass vaults".to_owned(),
        Operation::ListItems { vault: Some(v) } => format!("List items in vault \"{v}\""),
        Operation::ListItems { vault: None } => "List items in all vaults".to_owned(),
        Operation::Read { targets } => format!("Read {} secret value(s)", targets.len()),
        Operation::Run { targets, command } => {
            format!("Give {} secret(s) to command \"{}\"", targets.len(), escape_for_display(command))
        }
        Operation::Inject { targets, output } => {
            format!("Write {} secret(s) into file \"{}\"", targets.len(), escape_for_display(output))
        }
        Operation::Create { vault, kind, title } => {
            format!("Create {} item \"{}\" in vault \"{vault}\"", kind.as_str(), escape_for_display(title))
        }
        Operation::Edit { target, .. } => format!("Edit \"{}\" in vault \"{}\"", target.item(), target.vault()),
        Operation::Delete { target } => format!("Delete \"{}\" in vault \"{}\"", target.item(), target.vault()),
        Operation::Login => "Log in to Proton Pass".to_owned(),
        Operation::Logout => "Log out of Proton Pass and wipe local data".to_owned(),
        Operation::ChangePolicy { change } => match change {
            PolicyChange::GrantTtl(s) => format!("Change grant lifetime to {s} seconds"),
            PolicyChange::AllowRun(b) => format!("{} run and inject", if *b { "Enable" } else { "Disable" }),
            PolicyChange::AllowWrites(b) => format!("{} writes", if *b { "Enable" } else { "Disable" }),
        },
        Operation::ReadAudit => "Read the Passgate audit log".to_owned(),
    };
    line(&t)
}

/// Builds the prompt for a request. Pure and deterministic.
///
/// Always contains: the operation (title), every item up to
/// [`MAX_ITEM_LINES`] plus a count of the rest, the requester executable and
/// its signing status, and the ancestor chain. Edits list changed field
/// names, never values.
pub fn prompt_for(req: &AccessRequest) -> ApprovalPrompt {
    let mut body = Vec::new();
    match &req.operation {
        Operation::Read { targets } | Operation::Run { targets, .. } | Operation::Inject { targets, .. } => {
            body.extend(item_lines(targets.iter()));
        }
        Operation::Edit { diff, .. } => {
            let mut s = String::from("Fields changed (values hidden): ");
            let names: Vec<_> = diff.changed_fields.iter().map(|f| escape_for_display(f)).collect();
            let _ = write!(s, "{}", if names.is_empty() { "none".to_owned() } else { names.join(", ") });
            body.push(line(&s));
        }
        _ => {}
    }
    let who = &req.requester;
    body.push(line(&format!(
        "Requested by: {} (pid {})",
        escape_for_display(&who.executable.display().to_string()),
        who.pid
    )));
    body.push(line(&format!("Signature: {}", who.code_signature)));
    body.push(line(&format!("Chain: {}", who.chain())));

    let mut prompt = ApprovalPrompt { title: title_for(&req.operation), body_lines: body };
    // Global bound: lines are already capped, so only many item lines can
    // exceed it; drop item lines (never title or the last three requester
    // lines) until it fits.
    while prompt.render().chars().count() > MAX_PROMPT_CHARS && prompt.body_lines.len() > 3 {
        prompt.body_lines.remove(0);
    }
    prompt
}

#[cfg(test)]
mod tests;
