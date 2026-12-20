# Env import: design

Date: 2026-12-20. Status: implemented.

## Why
The owner is moving every local secret into Proton Pass, reached only through
`pgate run` / `pgate inject` after Touch ID. The threat model: coding agents
leaking secrets from `.env` files, and malware (compromised packages, plugins,
programs) harvesting them from disk. A scan of `~/projects` found about 30 active
`.env` files with literal secrets.

Moving them by hand, or with a script around `pgate item create`, costs one Touch
ID prompt per value (a single file can hold 6), produces Login items with an
empty, meaningless password field, and needs a helper that handles plaintext
values outside Passgate. Passgate should do the whole move itself: read the
file, let the user pick the secrets, store them as one recognizable item with
one prompt, and hand back the same file with references.

## Goals
- New command `pgate env import <FILE> --vault <VAULT> [--title <TITLE>]
  [--type custom|login|note]`.
  - Reads and parses `FILE` in `pgate`. Values never appear in argv, stdout,
    stderr or logs.
  - Shows an interactive checklist (see "Selection") and refuses to run without
    a terminal on both stdin and stderr.
  - Creates one item in `VAULT` titled `TITLE`, with one **Hidden** extra field
    per selected variable, named exactly as the variable. Its note says where the
    values came from: `Imported from <absolute path of FILE>`.
  - One Touch ID prompt for the whole file. Following INV-6 it shows the
    vault, title, type and field names, never values.
  - Result: `FILE` is rewritten in place: every selected value replaced by
    `"pass://<VAULT>/<TITLE>/<KEY>"` (double-quoted, because vault and title may
    contain spaces). Everything else (comments, blank lines, order, `export`
    prefixes, unselected lines, trailing newline) stays byte for byte.
  - The rewrite is atomic (temp file in the same directory, mode 0600, fsync,
    rename) and happens only after the daemon confirms creation. There is no
    stdout mode: `pgate env import .env > .env` would empty the file before
    `pgate` reads it, and stdout would show every unselected value.
  - Backup (owner's decision): before the rewrite, the original is copied to
    `<FILE>.pgate-backup` (mode 0600, created exclusively; an existing backup is
    an error, checked before the prompt). The backup is a plaintext copy of the
    secrets, so (our call) when `FILE` is inside a git work tree the command
    checks with git that the backup path is ignored, and refuses before the
    prompt if it is not, naming the line to add to `.gitignore`. On success it
    tells the user to delete the backup once `pgate run` works with the new
    file.
  - `--type` defaults to `custom` (Proton Pass "Other" template: title, note and
    the added fields only). `login` and `note` are accepted. The fields go into
    the item's extra fields, and the item's own password and username fields stay
    empty.
- `pgate item create --type custom` also works, creating an empty Other item with
  the title and an optional note from `--password-stdin` (same one-line rule as
  for notes). The default of `item create` stays `login`.
- The default for `--title`: `<name of FILE's parent directory> <file name>`,
  e.g. `cvmeister .env.local`. Shown in the checklist header so the user sees it
  before confirming.

## Non-goals
- Credit card, identity, SSH key and wifi item types (they have fixed fields
  that env variables don't map onto).
- Non-interactive use (no `--yes`, no `--key` list). An agent cannot run this
  command; it can write a script of `pgate env import` lines for the user to run.
- The agent skill that plans a multi-project migration (follow-up, outside this
  repo's code).
- Updating an existing item or merging into one. Lines that are already
  `pass://` references are never offered (owner's decision), so re-running on
  an imported file finds only what was left unselected.
- Text or TOTP field kinds; sections inside Custom items.
- Multi-line values.
- Checking git history or `.gitignore` for leaked secrets.

## Anti-goals
- Any path where a secret value is printed, logged, put in argv, shown in the
  checklist (not even a prefix), or written anywhere other than into the new item,
  the git-ignored backup and the unselected lines of the file. Losing data: the original file must never be changed
  unless the item was created with every selected field.
- Weakening any invariant: creation is a write, so it always needs a fresh
  Touch ID prompt (INV-4) and is refused when `allow-writes` is off.
- Passgate guessing silently: the heuristic only pre-ticks rows; the user
  confirms each run in the checklist and in the Touch ID prompt.

## Constraints
- INV-6: the prompt for a create with fields lists the field names, within the
  existing item-line budget and with the `… and N more` marker.
- INV-9: values read from the file are wrapped in `SecretString` immediately
  after parsing and are never `Debug`/`Display`ed. They travel to the daemon as
  `SecretValue` like `item edit` values do.
- INV-13: the create message gains a bounded list of fields (strict decoding).
  Set a maximum field count (proposal: 200) and rely on the existing frame size
  limit.
- `pass://` references allow no `/` in the vault, title or field name and no
  leading/trailing whitespace (`crates/passgate-domain/src/refs.rs`). The command
  refuses a title or variable name that would not form a valid reference, before
  any prompt.
- New dependency for the checklist must pass `cargo-deny` and be GPL-3.0
  compatible. Prefer a small multi-select crate over a full-screen TUI framework.
- Item title collisions: Passgate selects items by title, so a second item with
  the same title makes references ambiguous. The command refuses if the vault
  already has an item with that title (the check is a read, approved inside the
  same create request by the daemon, not a separate prompt).

## Approaches
1. **Chosen: `pgate` parses and selects, the daemon creates the item with all
   fields in one request.** The create request (`NewItem`) gets an optional list
   of fields; the Proton adapter passes them to upstream
   `create_custom` / `create_login` / `create_note` as `extra_fields` of kind
   Hidden. `pgate` writes the rewritten text only after success. One prompt per
   file, no half-filled item.
2. Rejected: the daemon reads the file. It would need access to project
   directories, and the checklist has to run in the user's terminal anyway.
3. Rejected: compose existing commands (`item create`, then `item edit
   --set`). Two prompts per file and an item that exists half-filled between
   them.

## Selection
Rows: one per `KEY=VALUE` line with a non-empty value that is not already a
`pass://` reference. Comments, blank lines, empty values and references are not
shown. Each row: name, value length, and a shape hint, never characters of the
value.

Shape hints (first match wins): `pass:// reference` (not shown), `URL with
credentials` (`scheme://user:pass@…`), `local URL` (localhost / 127.0.0.1
without credentials), `URL`, `number`, `boolean`, `path`, `looks random`
(length ≥ 20 with mixed character classes, or a known prefix such as `sk-`,
`ghp_`, `xox`, `AKIA`, `eyJ`), `text`.

Pre-ticked when any of:
- shape is `URL with credentials` or `looks random`;
- name contains (case-insensitive) KEY, SECRET, TOKEN, PASSWORD, PASSWD, PASS,
  PWD, PRIVATE, DSN, AUTH, CREDENTIAL, SALT, SIGNING.

Then forced unticked, with the reason shown, for public-by-design values:
names ending in `_ANON_KEY` or `_PUBLISHABLE_KEY` / `_PUBLISHABLE_DEFAULT_KEY`,
names starting with `NEXT_PUBLIC_`, `PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, and
`local URL` / `number` / `boolean` / `path` shapes.

Controls: arrows move, space toggles, `a` toggles all, enter confirms, Esc or
Ctrl-C aborts without changes. Header: file, vault, title, type. Nothing
selected → exit without prompting.

## Parsing
Extend `crates/passgate-cli/src/envfile.rs` with a line-preserving parser that
keeps, for each line: the raw text, and for assignments the byte range of the
value (including its quotes) so it can be replaced in place. Same accepted syntax
as `pgate run --env-file` today (`export ` prefix, matching surrounding quotes,
`#` comments); `pgate run`'s parser is not changed.

- Whole file must load (owner's decision): if `pgate run --env-file` would
  reject `FILE` (a line without `=`, an invalid name, a multi-line value such as
  a PEM key), the command refuses before any prompt and lists those line numbers
  (never their content) so the user can fix them by hand. The rewritten file
  therefore always loads with `pgate run --env-file`.
- Ambiguous values (our call): where the project's own loader (dotenv,
  Next.js, docker compose) may read the value differently from `envfile::parse`,
  the row is shown as `not importable (ambiguous)` and left as is, so Passgate
  never stores a different secret from the one the app used. Ambiguous means:
  an unquoted value containing ` #` (inline comment), a double-quoted value
  containing a backslash (escapes), or a value containing `${` or `$` followed
  by a letter (expansion).
- Duplicated key: only the last assignment (the one loaders use) is offered;
  earlier ones are left as is and noted.
- Field names (our call): a key that would not form a valid reference field, or
  that equals (case-insensitively, as `Item::field` matches) a built-in field
  name of the chosen type (e.g. `title`, `note`, `password`, `username`), is
  shown as not importable.

## Failure behaviour
- No terminal: exit with a usage error before reading the file
  ("env import needs an interactive terminal; run it yourself").
- Prompt denied or timed out (exit 3), title exists, daemon error: no item, file
  untouched, nothing printed to stdout.
- Upstream creates the item but the response is lost: the user may end up with
  an item but an unchanged file. Report it plainly; re-running then fails on the
  title check, which points at the item.
- Backup or rewrite fails after creation: `FILE` is unchanged (atomic rename),
  the item exists. Say so on stderr, name the item, and print nothing to stdout.
  The user deletes the item or retries after fixing the cause.

## Docs and tests
- README: `pgate env import` under usage; `item create --type custom`.
- `docs/MANUAL_TESTS.md`: a Touch ID step for import (prompt shows field names,
  no values).
- Tests (testkit fake vault): field list reaches the backend as Hidden extra
  fields; prompt lists names and never values (INV-6/INV-9 test naming); refused
  without a terminal; refused with allow-writes off; title collision; byte-exact
  rewrite incl. comments, export, quotes, missing trailing newline;
  heuristic table tests; rewrite and backup only after success; backup refused
  when not git-ignored or already present; files `pgate run` rejects are
  refused before the prompt; ambiguous values not offered; existing references
  not offered; the rewritten file loads with `envfile::parse`.
- ADR in `docs/decisions/0015-env-import.md` for the protocol change and the new
  dependency.

## Left to the builder
- Choice of the multi-select crate (within the constraints above).
- Exact name of the field-list type in the protocol and domain.
- Audit record content (names only, as for edits).
- How the title-collision check is wired into the create operation in the
  daemon, as long as it costs no extra prompt and fails closed.
