# 0015: Env import

- Status: accepted (2026-12-20).

## Context
`pgate env import` turns a `.env` file into one Proton Pass item with one hidden field per variable, then rewrites the file to `pass://` references. Creating the item and filling its fields as separate requests would need one approval per step and could leave a half-filled item behind.

## Decision
- `NewItem` gains `fields: Vec<FieldChange>` (`#[serde(default)]`: a v2 frame is refused on its protocol version before decoding, so the default only covers a v3 sender that omits the key, which then creates no extra fields). A create is still one request, one approval prompt and one backend call, so an item is never half-filled. `PROTOCOL_VERSION` is 3. Decoding stays strict (INV-13).
- The domain operation carries the field names only (`Operation::Create { fields: Vec<String> }`). The prompt lists the names on one line capped at `MAX_LINE_CHARS`, ending in `… and N more` when they do not all fit. The audit record lists the names too. Values never reach the prompt, the audit log or any log (INV-6, INV-9).
- The daemon validates before it evaluates the request, so a bad request gets no prompt: at most `MAX_NEW_ITEM_FIELDS` (200) fields, every name accepted by `new_field_problem` (a valid `pass://` field segment that does not shadow a built-in field of the kind), and no name repeated ignoring case.
- Fields created this way are hidden (secret) custom fields. The new `ItemKind::Custom` has no built-in fields besides title and note.
- The CLI side adds the `dialoguer` crate (0.12, default features off, MIT; pulls in `console` and `shell-words`) for the checklist of `env import`. It draws on stderr, so stdout stays reserved for secrets. Esc and Ctrl-C abort without changes. Rejected: hand-rolled terminal prompts, which would add untested raw-mode code to a security tool; a full-screen TUI framework, which is far more code for one list.
- `env import` refuses to run without a terminal on stdin and stderr. Only `insecure-dev` builds have a test checklist (`PGATE_TEST_ENV_IMPORT_SELECT=preselected`) that skips that check; release builds contain neither the selector nor the variable name.
- Rejected: create then edit. It needs two approvals and leaves a partial item when the second fails.

## Consequences
- Older clients and daemons refuse each other's frames on the version mismatch, as at every bump.
- A backend must store every field of a create or fail the whole create.
