# Env import Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `pgate env import <FILE>` moves the secrets of a `.env` file into one Proton Pass item (default type Custom/"Other") with one Touch ID prompt and rewrites the file in place with `pass://` references; `pgate item create --type custom` also works.

**Architecture:** `pgate` parses the file, classifies rows, shows a multi-select checklist on the terminal, and sends one `Request::Create` whose `NewItem` now carries a list of Hidden fields. The daemon validates the field names before prompting, lists them in the prompt (names only), and the backend creates the item with all fields in one upstream call, refusing an existing title. After `Response::Created`, `pgate` writes a git-ignored backup and atomically rewrites the file.

**Tech Stack:** Rust 2024, tokio, serde, secrecy/zeroize, clap, `dialoguer` (new, checklist), insta, assert_cmd, nextest.

**Spec:** `docs/superpowers/specs/2026-12-20-env-import-design.md`

## Global Constraints

- Invariants in `HANDOVER.md` §3 hold, especially INV-4 (writes always need a fresh prompt), INV-6 (prompt lists field names, never values), INV-9 (no secrets in argv/logs/Debug), INV-11 (fail closed), INV-13 (bounded, strict IPC).
- Values read from the file are wrapped in `SecretValue`/`SecretString` right after parsing; never `Debug`/`Display`ed; never printed to stdout or stderr, not even a prefix.
- Field kind is always Hidden. Max fields per item: `200` (`MAX_NEW_ITEM_FIELDS`).
- Rewritten value: `"pass://<VAULT>/<TITLE>/<KEY>"` (double-quoted). All other bytes of the file unchanged.
- Default `--type` for `env import`: `custom`. Default for `item create`: stays `login`.
- Default title: `<parent directory name> <file name>`.
- Backup: `<FILE>.pgate-backup`, mode 0600, created exclusively, must be git-ignored when inside a git work tree; checked before the prompt.
- Item note: `Imported from <absolute path of FILE>`.
- No stdout output mode; refuse unless stdin and stderr are terminals.
- New dependency passes `cargo deny check`, GPL-3.0 compatible.
- Tests for invariants are named `invN_…`. Local gate: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --features passgate-daemon/insecure-dev,passgate-cli/insecure-dev`.

## Review Focus

1. **CRLF files** (written on Windows or by some editors): the rewrite must keep `\r\n` on every line and the value must not include `\r`. Test in Task 5.
2. **Values containing `=`** (base64 padding, URLs with query strings): split at the first `=` only; the stored value keeps the rest. Test in Task 5.
3. **`FILE` is a symlink** (shared `.env` linked into several projects): an atomic rename would replace the link with a regular file. Expected: refuse before the prompt, naming the link target. Test in Task 7.
4. **A key assigned twice, last one already a `pass://` reference**: nothing offered for that key, and the earlier literal line is reported as "earlier assignment left as is" so the user knows plaintext remains. Test in Task 5.
5. **Non-UTF-8 file or more than 200 importable rows ticked**: refuse with a clear message before any prompt (the CLI checks the count too, so the daemon's limit is never the first to say so). Tests in Tasks 5 and 8.

## Execution status

Executed subagent-driven on branch `feat/env-import`. Ticked steps are done and reviewed. Final whole-branch review: one Critical (`--type login` sent a note Proton refuses) and follow-ups fixed in 06d84b8..6755162, re-reviewed clean. Owner ran MANUAL_TESTS D8 (D8.1–D8.12) with a signed local build on 2026-12-20: all passed. Rebased onto main (repo moved to the dviersel account) before shipping.

| Task | Status | Commits |
|---|---|---|
| 1 Domain | done, reviewed | 7308406 |
| 2 Protocol and daemon | done, reviewed (1 fix round) | 0b67d11, d960d56 |
| 3 Backends | done, reviewed | e233e44 |
| 4 `item create --type custom` | done, reviewed | 225c2dc, f38eb94 |
| 5 Env document | done, reviewed (1 fix round) | d269b7c, 4dfce5d |
| 6 Classification | done, reviewed | 34fae1b |
| 7 Backup and rewrite | done, reviewed (2 fix rounds) | 1610aaf, 3cc53da, e994b97 |
| 8 `env import` command | done, reviewed; manual Touch ID check (MANUAL_TESTS D8) passed | 4e30f29, a907286 |

### Changes from the plan (rulings during execution)
- Task 1/2: the create prompt's `Fields (values hidden): …` line is capped at `MAX_LINE_CHARS` and, when not all names fit, ends with `… and N more` (spec INV-6 wording). The create audit record lists field names (`fields: A,B`), never values.
- Task 2: tests strengthened: a live read grant does not cover a create with fields (new prompt required); RED evidence recorded for the pre-prompt validation.
- Task 3: the Proton adapter checks for an existing active item with the same title before creating (exact match, as `matching::select_item`).
- Task 4: the rule "a note or custom item takes no username, url or password" lives only in the backends; the testkit fake vault mirrors Proton (also for Note). No CLI duplicate.
- Task 5: `Document`/`Line` have no derived `Debug` (hand-written, redacted: line count only); raw line text is `Zeroizing<String>`. `rewrite` returns `Result` and refuses a replacement for a line without a value (out of range, 0, comment), checked before building output, so plaintext can never be left behind silently. CRLF value tests added.
- Task 6: `blocked` precedence: status Ambiguous → `"ambiguous value"`, else `new_field_problem`; Reference/Empty/Superseded → `"not importable"`; blocked rows are never preselected. Boolean shape also accepts yes/no/on/off.
- Task 7: `commit` takes `&[u8]` (caller owns `Zeroizing` buffers); temp file `.pgate-tmp-<pid>-<nanos>` in the same directory, `create_new`, mode 0600; partial backup/temp files are removed only if this process created them; if the rename fails the backup is kept and the original untouched.
- Task 7 (security review): git runs hardened: `-c core.fsmonitor=false -c core.hooksPath=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, `LC_ALL=C`, `GIT_DIR`/`GIT_WORK_TREE`/`GIT_INDEX_FILE` removed, stdin null. The user's global config (global excludes) is kept. `check-ignore` reads the index (no `--no-index`), so a backup path that is already tracked counts as not ignored and is refused (second security review).
- Task 7 (INV-11): "outside a git work tree" only when git is missing or says "not a git repository"; any other git failure (e.g. dubious ownership, broken `.git`) refuses the import.
- Task 8: order is terminal check → `preflight` → read (canonical `Target.path`, into `Zeroizing<Vec<u8>>`) → parse → checklist → rewrite + self-check → one create request → backup + atomic rewrite. `rewrite` returns `Zeroizing<Vec<u8>>`. Superseded lines are listed on stderr; ambiguous/reserved rows are listed as not importable and are not selectable. The summary mentions mode 0600. The tracked-backup refusal mentions `git rm --cached`. `dialoguer` draws on stderr; Esc/Ctrl-C in the checklist exit 0 with "aborted, nothing changed"; Ctrl-C while waiting for the daemon exits 1 and says to check whether the item exists. The test-only `PresetSelector` exists only with the `insecure-dev` feature.
- Task 8 (implementer addition, reviewed): before the prompt the rewritten file is re-parsed and must read back exactly the new references, so a title that would break the file is refused before anything is created.
- Final review: `env import --type login` stores no source note (Proton logins take none); the daemon refuses kind/field mismatches (login+note, note|custom+username/url/password) before the prompt; keys that differ only in case are refused before the checklist naming both lines; if the file changes while the prompt is open, the item is kept but the file is not rewritten and no backup is written.
- Task 8 consequence: a re-run refuses while `<FILE>.pgate-backup` exists (preflight runs first); delete the backup once `pgate run` works, as the summary says.

### Deferred minor findings (for the final review)
- Audit/edit field names are joined with `,` although `validate_segment` allows commas (pre-existing pattern; env keys cannot contain commas).
- `item create --type note|custom --username …` is refused only after the Touch ID prompt (pre-existing for note).
- `me.items` decrypts the whole vault on each create (one create per file, acceptable).
- Classification: spaces count as a symbol, so long prose values pre-tick as "looks random" (spec-literal; the user can untick). Test breadth: other random prefixes, 19/20 length boundary, `127.0.0.1`.
- `K=pass://… # x` is classified Reference before ambiguity (never offered, harmless).
- Task 8: an unexpected daemon response lacks the "file unchanged, check whether the item exists" hint; the self-check should also run `envfile::parse`; the self-check refusal names only the title (vault too); no CLI test pins preflight-before-checklist; two literals not asserted absent from stderr; the end-to-end INV test is not named `inv6_/inv9_`; the default title follows a symlinked file's target directory; MANUAL_TESTS lacks a positive git-ignored case; pre-existing `cargo deny` license-not-encountered warnings.

---

### Task 1: Domain — Custom kind, field names on Create, prompt line, field-name rules

**Files:**
- Modify: `crates/passgate-domain/src/operation.rs` (ItemKind, Operation::Create)
- Modify: `crates/passgate-domain/src/prompt.rs:146-148, 250-258`
- Modify: `crates/passgate-domain/src/naming.rs`
- Modify: `crates/passgate-domain/src/test_support.rs:56`
- Test: `crates/passgate-domain/src/prompt/tests.rs`, `operation.rs` tests, `naming.rs` tests (+ insta snapshots)

**Interfaces:**
- Produces:
  - `ItemKind::Custom`, `ItemKind::Custom.as_str() == "custom"`.
  - `Operation::Create { vault: String, kind: ItemKind, title: String, fields: Vec<String> }` (names only).
  - `pub const MAX_NEW_ITEM_FIELDS: usize = 200;` in `naming.rs`.
  - `pub fn new_field_problem(kind: ItemKind, name: &str) -> Option<&'static str>` in `naming.rs`: `None` if usable; otherwise a short reason: `"not a valid reference field"` (fails `validate_segment`), or `"reserved field name"` (case-insensitive match with a built-in name for that kind: all kinds `title`, `note`; login also `username`, `password`, `email`, `url`, `urls`, `totp`, `totp_uri`).

- [x] **Step 1: Write failing tests**
  - `operation.rs`: `assert_eq!(ItemKind::Custom.as_str(), "custom");`
  - `naming.rs`: `new_field_problem(ItemKind::Custom, "API_KEY") == None`; `new_field_problem(ItemKind::Login, "PASSWORD") == Some("reserved field name")`; `new_field_problem(ItemKind::Custom, "PASSWORD") == None`; `new_field_problem(ItemKind::Custom, "Note") == Some("reserved field name")`; `new_field_problem(ItemKind::Custom, "a/b") == Some("not a valid reference field")`.
  - `prompt/tests.rs`: `inv6_create_prompt_lists_field_names`: `Operation::Create { vault: "Local secrets", kind: Custom, title: "cvmeister .env.local", fields: ["ANTHROPIC_API_KEY","STRIPE_WEBHOOK_SECRET"] }` → title `Create custom item "cvmeister .env.local" (Local secrets)`, a body line `Fields (values hidden): ANTHROPIC_API_KEY, STRIPE_WEBHOOK_SECRET`; snapshot. `inv6_create_prompt_field_list_is_bounded`: 200 fields of 40 chars → total length within `MAX_PROMPT_CHARS` and ends with the existing truncation marker. Existing Create cases get `fields: vec![]` and render no Fields line.
- [x] **Step 2: Run** `cargo nextest run -p passgate-domain` — expect compile failures/FAIL.
- [x] **Step 3: Implement.** Add the variant/field; in the prompt body, `Operation::Create { fields, .. } if !fields.is_empty()` pushes `Fields (values hidden): …` using the same name escaping and the remaining char budget as the Edit line (truncate with the existing marker). Update `test_support.rs` and every `Operation::Create` construction in the workspace (`grep -rn "Operation::Create" crates`).
- [x] **Step 4: Run** `cargo nextest run -p passgate-domain`, review and accept snapshots with `cargo insta review` — PASS.
- [x] **Step 5: Commit** `✨ feat(domain): custom item kind and field names on create`

### Task 2: Protocol and daemon — fields on NewItem, validation before prompt

**Files:**
- Modify: `crates/passgate-proto/src/messages.rs:45-62` (NewItem), `crates/passgate-proto/src/lib.rs:21`
- Modify: `crates/passgate-daemon/src/handlers.rs:101-111` (operation_for), request validation spot used for other bad requests
- Modify: every `NewItem { … }` construction (`grep -rn "NewItem {" crates`)
- Create: `docs/decisions/0015-env-import.md`
- Test: `crates/passgate-proto/src/codec/tests.rs`, `crates/passgate-daemon/tests/invariants.rs`, `crates/passgate-daemon/tests/inv9_logs.rs`

**Interfaces:**
- Consumes: Task 1 `Operation::Create{fields}`, `new_field_problem`, `MAX_NEW_ITEM_FIELDS`.
- Produces: `NewItem { …, #[serde(default)] pub fields: Vec<FieldChange> }` (reuses proto `FieldChange { field, value: SecretValue }`). `PROTOCOL_VERSION = 3`.

- [x] **Step 1: Write failing tests**
  - codec: round-trip a `NewItem` with two fields; decoding a v2-shaped `NewItem` (no `fields` key) yields `fields: vec![]`. The 201-field limit is enforced in the daemon (test below), not the codec.
  - `invariants.rs`: `inv6_create_with_fields_prompt_shows_names_not_values` (fake backend `prompts()` last entry contains `API_KEY` and not the canary value); `inv4_create_with_fields_needs_fresh_approval_and_allow_writes` (allow-writes off → denied, `h.prompts()` unchanged); `create_with_invalid_field_name_is_refused_before_prompt` (`"a/b"` and duplicate names case-insensitively → bad request, no prompt); `create_with_too_many_fields_is_refused_before_prompt` (201).
  - `inv9_logs.rs`: a create with a canary-valued field leaves no canary in logs or audit.
- [x] **Step 2: Run** `cargo nextest run -p passgate-proto -p passgate-daemon --features passgate-daemon/insecure-dev` — FAIL.
- [x] **Step 3: Implement.** `operation_for` maps `Request::Create(n)` to `Operation::Create { fields: n.fields.iter().map(|f| f.field.clone()).collect(), … }`. Before evaluation, reject (fail closed, no prompt) when `fields.len() > MAX_NEW_ITEM_FIELDS`, any `new_field_problem(kind, name)` is `Some`, or names repeat case-insensitively. Bump `PROTOCOL_VERSION` to 3 and fix version tests. ADR 0015: protocol v3 `NewItem.fields`, why one request (one prompt, no half-filled item), field kind Hidden, `dialoguer` dependency choice (Task 8).
- [x] **Step 4: Run** the same command — PASS.
- [x] **Step 5: Commit** `✨ feat(proto): create items with hidden fields in one request`

### Task 3: Backends — create Custom items with fields, refuse existing title

**Files:**
- Modify: `crates/passgate-testkit/src/fake_vault.rs:197-225`, `crates/passgate-backend-fake` if it wraps create
- Modify: `crates/passgate-proton/src/vault.rs:320-360`
- Test: `crates/passgate-testkit` tests, `crates/passgate-proton/src/vault.rs` (or a sibling `create.rs` unit test module)

**Interfaces:**
- Consumes: Task 2 `NewItem.fields`, Task 1 `ItemKind::Custom`.
- Produces: `VaultPort::create` semantics: an item whose fields are readable via `Item::field(name)`; `Err(VaultError::Invalid("an item titled \"<title>\" already exists in \"<vault>\""))` when the vault has an active item with exactly that title (exact match, same as `matching::select_item`).
- Pure helper in proton: `fn hidden_extra_fields(fields: &[FieldChange]) -> Vec<CustomFieldPayload>` (Hidden content), used for login/note/custom payloads.

- [x] **Step 1: Write failing tests**
  - fake vault: create Custom `"proj .env"` with fields `A`, `B` and note → `read_item` returns kind `"custom"`, fields `A`, `B`, `note`; second create with same title → `VaultError::Invalid` containing `already exists`; Login with `fields` → readable as extra fields, password absent.
  - proton unit: `hidden_extra_fields` yields `CustomFieldContentPayload::Hidden` for each, names preserved, order preserved.
- [x] **Step 2: Run** `cargo nextest run -p passgate-testkit -p passgate-proton` — FAIL.
- [x] **Step 3: Implement.** Fake vault: store fields; title check over items of that vault. Proton: before creating, `me.items(h, vault)` and refuse an active item with equal title; `ItemKind::Custom` → `h.client.create_custom(&share_id, CustomItemCreatePayload { title, note, sections: vec![], extra_fields: hidden_extra_fields(&fields) }, None)`; login/note pass `extra_fields` too. Custom rejects `username`/`url`/`password` like Note does.
- [x] **Step 4: Run** — PASS.
- [x] **Step 5: Commit** `✨ feat(proton): create custom items with hidden fields`

### Task 4: CLI — `item create --type custom`

**Files:**
- Modify: `crates/passgate-cli/src/commands.rs:182-203` (KindArg, mapping), `crates/passgate-cli/src/main.rs:117-137` (help text)
- Test: `crates/passgate-cli/tests/cli.rs`

**Interfaces:**
- Consumes: `ItemKind::Custom`, `NewItem.fields` (send `vec![]`).
- Produces: `KindArg::Custom`.

- [x] **Step 1: Failing test** `item_create_custom_with_note_from_stdin`: `pgate item create --vault Work --type custom --title X --password-stdin` with stdin `hello\n` → exit 0; then `pgate item view pass://Work/X` (or the fake's inspection used elsewhere in cli.rs) shows kind custom and no password field. `--type custom --username u` → exit non-zero, message mentions username.
- [x] **Step 2: Run** `cargo nextest run -p passgate-cli --features passgate-cli/insecure-dev,passgate-daemon/insecure-dev item_create_custom` — FAIL.
- [x] **Step 3: Implement** mapping: Custom → `(None, secret)` for `(password, note)`; help text `Read the password (login) or note text (note, custom) from stdin.`
- [x] **Step 4: Run** — PASS.
- [x] **Step 5: Commit** `✨ feat(cli): item create --type custom`

### Task 5: Env file document model (line-preserving parse)

**Files:**
- Create: `crates/passgate-cli/src/envimport/mod.rs`, `crates/passgate-cli/src/envimport/document.rs`
- Modify: `crates/passgate-cli/src/main.rs` or `lib.rs` (module declaration)
- Test: unit tests in `document.rs`

**Interfaces:**
- Consumes: `crate::envfile::parse` (unchanged) for the "file must load" check.
- Produces:
  ```rust
  pub struct Document { /* raw lines with their endings */ }
  pub struct Assignment { pub line: usize /*1-based*/, pub key: String, pub value: SecretValue, pub status: RowStatus }
  pub enum RowStatus { Importable, Reference, Empty, Ambiguous, Superseded /*earlier duplicate*/ }
  impl Document {
      pub fn parse(bytes: &[u8]) -> Result<(Document, Vec<Assignment>), Failure>;
      pub fn rewrite(&self, replace: &[(usize /*line*/, String /*new value text*/)]) -> Result<Vec<u8>, Failure>; // see Execution status: returns Zeroizing<Vec<u8>> after Task 8
  }
  ```
  `parse` fails (bad request, line numbers only, never content) when the bytes are not UTF-8 or when `envfile::parse` rejects the text.

- [x] **Step 1: Failing tests** (values in tests are dummies):
  - `ambiguous_values`: `A=abc # note` → Ambiguous; `B="x\ny"` (literal backslash) → Ambiguous; `C=${HOME}/x` and `D=$HOME` → Ambiguous; `E='$x'` → Ambiguous (conservative); `F="a#b"` → Importable.
  - `references_and_empty`: `G=pass://V/I/F` → Reference; `H=` → Empty.
  - `duplicates`: `K=one` then `K="pass://V/I/K"` → first Superseded, second Reference; `K=one` then `K=two` → first Superseded, second Importable.
  - `value_with_equals`: `T=abc==` → value `abc==`.
  - `rewrite_is_byte_exact`: input with comment, blank line, `export X=1`, `Y='s'`, CRLF line endings and no trailing newline; replacing Y's line with `"pass://V/T/Y"` changes only that value span; `export ` and `\r\n` kept; last line keeps missing newline.
  - `rejects_what_run_rejects`: a line `garbage` → Err mentioning `line 3`; bytes `[0xff]` → Err mentioning UTF-8.
- [x] **Step 2: Run** `cargo nextest run -p passgate-cli envimport::document` — FAIL.
- [x] **Step 3: Implement.** Split with `split_inclusive('\n')`; for each assignment record the byte span of the value (after `=`, trimmed, including quotes). Quote stripping and key rules identical to `envfile::parse`. Ambiguity rules exactly as listed in the spec's Parsing section.
- [x] **Step 4: Run** — PASS.
- [x] **Step 5: Commit** `✨ feat(cli): line-preserving env document for import`

### Task 6: Row classification (shape hints and pre-selection)

**Files:**
- Create: `crates/passgate-cli/src/envimport/classify.rs`
- Test: unit tests in the same file (table-driven)

**Interfaces:**
- Consumes: `Assignment` (Task 5), `new_field_problem` (Task 1).
- Produces:
  ```rust
  pub enum Shape { UrlWithCredentials, LocalUrl, Url, Number, Boolean, Path, LooksRandom, Text }
  pub struct Row { pub line: usize, pub key: String, pub len: usize, pub shape: Shape, pub preselected: bool, pub note: Option<&'static str> /* e.g. "public by design" */, pub blocked: Option<&'static str> /* not importable reason */ }
  pub fn classify(kind: ItemKind, a: &Assignment) -> Row;
  impl Shape { pub fn label(self) -> &'static str; }
  ```
  Labels: `URL with credentials`, `local URL`, `URL`, `number`, `boolean`, `path`, `looks random`, `text`. `len` is the char count of the value.

- [x] **Step 1: Failing tests** (dummy values): `postgres://u:p@db.example.com/x` → UrlWithCredentials, preselected; `http://localhost:3000` → LocalUrl, not preselected; `3000` → Number; `true` → Boolean; `./certs/x.pem` → Path; `sk-` + 30 chars → LooksRandom, preselected; 24-char mixed-case+digit string under name `FOO` → LooksRandom, preselected; `hello` under `API_KEY` → preselected by name; `SUPABASE_ANON_KEY` with a JWT-like value → not preselected, note `public by design`; `NEXT_PUBLIC_SENTRY_DSN` → not preselected; `MY_PASSWORD` with value `5432` → not preselected (number shape forces untick); Login kind + key `PASSWORD` → blocked `reserved field name`; status Ambiguous → blocked `ambiguous value`.
- [x] **Step 2: Run** `cargo nextest run -p passgate-cli envimport::classify` — FAIL.
- [x] **Step 3: Implement** with the spec's exact rules (Selection section): name tokens KEY, SECRET, TOKEN, PASSWORD, PASSWD, PASS, PWD, PRIVATE, DSN, AUTH, CREDENTIAL, SALT, SIGNING; random prefixes `sk-`, `ghp_`, `xox`, `AKIA`, `eyJ`; random = len ≥ 20 with at least three of {lower, upper, digit, symbol}; forced untick for suffixes `_ANON_KEY`, `_PUBLISHABLE_KEY`, `_PUBLISHABLE_DEFAULT_KEY`, prefixes `NEXT_PUBLIC_`, `PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, and shapes LocalUrl/Number/Boolean/Path.
- [x] **Step 4: Run** — PASS.
- [x] **Step 5: Commit** `✨ feat(cli): classify env rows for import`

### Task 7: Backup and atomic rewrite

**Files:**
- Create: `crates/passgate-cli/src/envimport/write.rs`
- Test: unit tests using `tempfile` and a `git init` temp repo (skip the git cases if `git` is missing, with a printed note)

**Interfaces:**
- Produces:
  ```rust
  pub struct Target { pub path: PathBuf /*canonical*/, pub backup: PathBuf }
  pub fn preflight(file: &Path) -> Result<Target, Failure>;   // before any prompt
  pub fn commit(t: &Target, original: &[u8], rewritten: &[u8]) -> Result<(), Failure>; // after Created
  ```
  `preflight` refuses: symlink (`symlink_metadata`), backup already exists, inside a git work tree (`git -C <dir> rev-parse --is-inside-work-tree`) and `git check-ignore -q <backup>` exits non-zero → message `add "<file name>.pgate-backup" (or "*.pgate-backup") to .gitignore`. `commit` writes the backup with `OpenOptions::create_new` + mode 0600 + fsync, then temp file in the same dir (0600) + fsync + rename over `path`.

- [x] **Step 1: Failing tests**: `preflight_refuses_symlink`; `preflight_refuses_existing_backup`; `preflight_refuses_unignored_backup_in_git` (repo without ignore rule); `preflight_accepts_ignored_backup` (`.gitignore` has `*.pgate-backup`); `preflight_accepts_outside_git`; `commit_writes_backup_and_rewrites_atomically` (backup bytes == original, file bytes == rewritten, both mode 0600).
- [x] **Step 2: Run** `cargo nextest run -p passgate-cli envimport::write` — FAIL.
- [x] **Step 3: Implement** as specified above.
- [x] **Step 4: Run** — PASS.
- [x] **Step 5: Commit** `✨ feat(cli): backup and atomic rewrite for env import`

### Task 8: `pgate env import` command, checklist, docs

**Files:**
- Modify: `crates/passgate-cli/src/main.rs` (new `Env(EnvCmd)` with `Import { file: PathBuf, #[arg(long)] vault: String, #[arg(long)] title: Option<String>, #[arg(long="type", value_enum, default_value="custom")] kind: KindArg }`)
- Create: `crates/passgate-cli/src/envimport/command.rs`, `crates/passgate-cli/src/envimport/checklist.rs`
- Modify: `Cargo.toml` (workspace dep `dialoguer`, default-features off unless needed), `crates/passgate-cli/Cargo.toml`, completions if generated from clap
- Modify: `README.md` (usage: `pgate env import`, `item create --type custom`), `docs/MANUAL_TESTS.md` (Touch ID step: prompt shows vault, title, type, field names, no values; backup created and git-ignored; `pgate run --env-file` works with the result)
- Test: `crates/passgate-cli/tests/cli.rs`

**Interfaces:**
- Consumes: Tasks 4–7 (`Document`, `classify`, `Row`, `preflight`, `commit`), `NewItem.fields`.
- Produces: `pub trait Selector { fn select(&self, header: &str, rows: &[Row]) -> Result<Option<Vec<usize>>, Failure>; }` (`None` = aborted); `DialoguerSelector` in `checklist.rs`; under `cfg(feature = "insecure-dev")` only, a `PresetSelector` chosen when env `PGATE_TEST_ENV_IMPORT_SELECT=preselected` is set, which also skips the terminal check — the release binary has no way around the terminal check.

Flow in `command.rs`: terminal check (`std::io::stdin().is_terminal() && std::io::stderr().is_terminal()`, else exit 2 with `env import needs an interactive terminal; run it yourself`) → read bytes → `Document::parse` → `preflight` → title default and `ItemRef::new(vault, title, Some(key))` validation → `classify` → print blocked/superseded rows to stderr (line, name, reason) → `select` (header: file, vault, title, type; labels `NAME  len N  shape  [note]`, preselected ticked; blocked rows not selectable) → nothing selected or aborted → exit 0, no changes → selected > 200 → refuse → `Request::Create(NewItem { kind, title, vault, note: Some("Imported from <abs path>"), fields, .. })` → on `Created`: `rewrite` + `commit`; stderr summary `Moved N values to pass://<vault>/<title>. Backup: <path>. Delete it once \`pgate run --env-file <file> -- …\` works.` → on error/denied: nothing written, existing exit codes (3 for denied).

- [x] **Step 1: Failing tests** (`cli.rs`, fake daemon harness, dummy values):
  - `env_import_refuses_without_terminal` (no preset env) → exit 2, stderr contains `interactive terminal`, file unchanged.
  - `env_import_moves_preselected_values` (preset): file with `API_KEY=dummyvalue123`, `PORT=3000`, `# c`, `NEXT_PUBLIC_X=y` → exit 0; file now has `API_KEY="pass://Work/<dir> .env/API_KEY"`, other lines byte-identical; backup equals original; `pgate run --env-file <file> -- sh -c 'test "$API_KEY" = dummyvalue123'` exits 0; `assert_no_canary` on stdout/stderr with a canary value.
  - `env_import_denied_leaves_file_untouched` → exit 3, no backup.
  - `env_import_existing_title_refused` → non-zero, file untouched, no backup.
  - `env_import_refuses_more_than_200` → 201 `KEY_n` rows → refused before prompt (fake prompt count unchanged).
  - `env_import_rerun_offers_nothing_new` → second run: no rows, exit 0, message `nothing to import`.
- [x] **Step 2: Run** `cargo nextest run -p passgate-cli --features passgate-cli/insecure-dev,passgate-daemon/insecure-dev env_import` — FAIL.
- [x] **Step 3: Implement** the command, `DialoguerSelector` (`dialoguer::MultiSelect` on stderr term, `items_checked`), preset selector, docs. Run `cargo deny check`.
- [x] **Step 4: Run** the full local gate from Global Constraints — PASS; `cargo deny check` clean.
- [x] **Step 5: Manual check** on a throwaway file with a real terminal and Touch ID (`docs/MANUAL_TESTS.md` new step).
- [x] **Step 6: Commit** `✨ feat(cli): pgate env import`
