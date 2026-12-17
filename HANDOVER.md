# HANDOVER: Passgate, a Touch ID gated client for Proton Pass

Owner: Dylan van Iersel
Date of handover: 2026-12-13
Audience: Claude Code, working autonomously in this directory
Language of code, docs and commits: English (this becomes an open-source project)

Read this whole document before writing any code. It contains every decision already made, the security requirements, the architecture, the test strategy and the build order. Do not reopen decisions listed under "Decisions already made" unless you find a hard technical blocker; if you do, record it as a new ADR (see section 12) and pick the closest alternative that keeps all security invariants.

---

## 0. How to work on this project

1. **Work in vertical slices** (section 10). Every slice ends with something that works end-to-end, all tests green, and a commit. Do not build layers horizontally.
2. **Domain model first.** Pure domain types and rules before adapters. Package by feature inside crates.
3. **Keep going without asking** whenever this document gives you an answer or a default. When something truly needs the human (Apple signing material, a Proton login, a physical Touch ID test), write it to `HUMAN_TODO.md` with exact steps, continue with fakes, and move on to work that is not blocked. Only stop completely if a blocker leaves no useful work at all.
4. **Record decisions** you make yourself as short ADRs in `docs/decisions/NNNN-title.md` (context, decision, consequences).
5. **Keep a progress log** in `docs/PROGRESS.md`: per slice, what is done, what is verified, what is pending on the human.
6. **First action:** create `CLAUDE.md` in the repo root that says: "Read HANDOVER.md first. Follow its conventions (section 11) and security invariants (section 3). Update docs/PROGRESS.md after every slice."
7. **Never** install or run Proton's `pass-cli` binary. You may read its source (section 4).
8. **Never** print, log, commit or paste real secrets. Automated tests never use a real Proton account.
9. Use git from the start. Commit per meaningful step with conventional commit messages (`feat:`, `fix:`, `test:`, `docs:`, `chore:`).

---

## 1. Goal

Build an open-source command-line client for Proton Pass in Rust where **no local process can read, list or change anything in Proton Pass without the owner confirming it with Touch ID**, while still being convenient enough for scripts and AI coding agents.

It replaces Proton's official `pass-cli` for this user. The problem with `pass-cli`: it stores its session key in the OS keyring and every process running as the user can call it, so all secrets are open to every local process, including AI agents with a shell.

The model to emulate is 1Password's `op` CLI with biometric unlock, but stricter: approval is per request, shown with full context (which process, which item, which operation), with a short reuse window scoped to the same process and the same item.

### Non-goals (v1)

- Windows support.
- A Linux backend implementation (but the architecture must make one possible; see section 8).
- GUI apps, browser autofill, SSH agent, attachments, sharing and permission management, organization admin features.
- Protection against root/admin, kernel compromise, physical attacks on an unlocked machine, or compromise of Proton's servers.
- Protecting the Proton Pass desktop app or browser extension, which are separate access paths (document this in the README).

---

## 2. Naming

- Project name: **Passgate**. Tagline: "A Touch ID gated command-line client for Proton Pass. Unofficial, not affiliated with Proton AG."
- CLI binary: **`pgate`**
- Daemon binary: **`pgated`**
- macOS app bundle containing the daemon: **`Passgate.app`**, bundle id `nl.applab.passgate` (placeholder; read the final value from `packaging/macos/config.env`, see section 9).
- Crate prefix: `passgate-`.

Why not "Proton Pass CLI" / `pp`: "Proton Pass CLI" is the name of Proton's own official product, and an unofficial project must not use it. `pp` is already taken on Unix by the Perl PAR Packager (packaged in Debian, Arch, openSUSE). Never use Proton's logo or brand styling. Refer to Proton only descriptively ("for Proton Pass").

Keep the names in one place (`crates/passgate-domain/src/naming.rs` constants plus `packaging/macos/config.env`) so a rename is cheap.

---

## 3. Threat model and security invariants

### Assets
- Item contents (passwords, notes, custom fields, TOTP secrets) and item metadata (titles, URLs, usernames, vault names).
- Proton session tokens and the user's decrypted keys.
- The local encryption key protecting the local cache and session.

### Adversary
Any process running as the same OS user as the owner. This explicitly includes AI coding agents (Claude Code, Cursor, etc.) with full shell access, malicious npm/pip packages, and compromised dev tools. They can read and write every file the user can, run any binary, replace binaries in user-writable paths, set environment variables, create Unix sockets, and call `pgate` as often as they like.

### Trust boundary
The daemon `pgated`, running from the signed and notarized `Passgate.app` with hardened runtime, plus the Secure Enclave and the OS-rendered Touch ID prompt. Everything else, including `pgate` itself, is untrusted.

### Security invariants (each one must be covered by tests; reference the INV id in test names or doc comments)

- **INV-1 No access without approval.** Every operation that reveals item data or metadata, or changes anything, requires a valid approval: either a fresh Touch ID confirmation for exactly this request, or an unexpired grant (INV-4).
- **INV-2 Nothing readable at rest.** Every byte the daemon persists (session, cache database, config, audit log) is encrypted or authenticated with a key that can only be unwrapped by a Secure Enclave private key whose access control requires biometry (`.biometryCurrentSet`). Deleting or re-enrolling fingerprints invalidates it (re-login required; that is acceptable and must be documented).
- **INV-3 Only the genuine daemon can use the Secure Enclave key.** The key lives in the data-protection keychain under a keychain access group bound to the Passgate team ID. A different or re-signed binary cannot use it.
- **INV-4 Grants are narrow.** A grant created by an approval covers only: the same requesting process identity (section 6.3), the same item(s), the same operation kind, and only read operations. Default lifetime 60 seconds, configurable 0..=300. Writes (create, edit, delete) never use grants; they always require a fresh confirmation.
- **INV-5 Approvals are bound to the request.** The Touch ID prompt text is generated by the daemon from the request itself. An approval is consumed by exactly one request (plus the grant it creates). No replay, no transfer to another request.
- **INV-6 Context is honest and complete.** The prompt shows: operation, item(s) and vault, the requesting process (executable path, code-signing identity or "unsigned"), and the ancestor chain up to the login session (for example `bash <- claude <- zsh <- Terminal`). For writes it shows a masked diff (field names changed; secret values never shown).
- **INV-7 The CLI holds nothing.** `pgate` never stores tokens, keys or secrets on disk, and never caches anything.
- **INV-8 The CLI only talks to the genuine daemon.** Before sending a request, `pgate` verifies the peer of the socket (macOS: audit token via `LOCAL_PEERTOKEN`, then code-signature requirement check against the Passgate team ID). If verification fails, it refuses and says why.
- **INV-9 No secrets in argv, logs or crash output.** Secret values are wrapped in `secrecy::SecretString`/`SecretBox` everywhere, never implement `Debug`/`Display` in clear, are zeroized on drop, and are never accepted as command-line arguments (use stdin or interactive prompt). `tracing` output is reviewed by a test that greps for known test secrets.
- **INV-10 Config cannot be weakened silently.** Policy settings (grant lifetime, enabled operations) are stored in the daemon's encrypted store and changing them requires a fresh Touch ID confirmation. Files in user-writable locations are never trusted as policy.
- **INV-11 Fail closed.** Any error in identification, approval, crypto or IPC parsing results in denial, never in access.
- **INV-12 Tamper-evident audit.** Every decision (approved, denied, served from grant, expired) is appended to an audit log that is hash-chained and HMAC-authenticated with a key derived from the local key. Values are never logged.
- **INV-13 Bounded IPC.** All IPC frames have a maximum size, a protocol version, strict decoding (unknown fields rejected), and timeouts. Malformed input closes the connection.

### Known residual risks (document in `docs/THREAT_MODEL.md`, do not try to "fix" them)
- A secret that has been handed to a process is in that process. With `pgate run`, the child process environment can be read by other processes of the same user on some systems.
- An approved grant can be abused within its window by the same process.
- A user who approves blindly is not protected. The prompt design (INV-6) is the mitigation.
- The Proton Pass desktop app and browser extension are separate access paths.

---

## 4. Upstream facts you must build on

Proton's `pass-cli` is open source (GPL-3.0-or-later) at `https://github.com/protonpass/pass-cli`. Proton does **not** accept external contributions there (their CONTRIBUTING.md says the code is published for transparency only). So we do not fork and we do not send PRs; we **depend on its library crate**.

What was verified by reading the source (main branch, version 2.8.1, December 2026):

- It is a Cargo workspace with crates `pass` (the core client library), `pass-db` (SQLCipher storage via rusqlite with `bundled-sqlcipher-vendored-openssl`), `pass-fs`, `pass-derive` (proc macros), `pass-cli` (the binary).
- Workspace dependencies come partly from **Proton's own Cargo registry**:
  ```toml
  # .cargo/config.toml in their repo
  [registries]
  proton = { index = "sparse+https://rust-registry.proton.me/index/" }
  ```
  `muon` (HTTP/API client, version 7.x) and `proton-crypto` / `proton-crypto-account` come from that registry. `proton-pass-common` and `proton-pass-types` come from `https://github.com/protonpass/proton-pass-common.git` at a pinned tag.
- `pass` supports **external (third-party) clients** officially:
  - `ClientConfig::new(base_dir, app_name)` produces client id `external-pass-<sanitized app name>` and app header `external-pass-<name>@<version>`.
  - There is a `first-party` feature used only by Proton's own CLI (client id `cli-pass`). **Never enable `first-party`.** We identify as `external-pass-passgate`.
  - Feature `tokio-runtime` provides the native async runtime.
- `pass` is built with ports and adapters. Traits we plug into (verify exact signatures in the source):
  - `pass::domain::features::local_key_provider::LocalKeyProvider` with `async fn get_key(&self) -> Result<LocalKey>` and `async fn remove_key(&self) -> Result<()>`. `LocalKey` wraps `Vec<u8>` and is `Zeroize`/`ZeroizeOnDrop`.
  - `pass::auth::storage::SessionStorage` with `load`, `save`, `exists`, `delete`, optional `cross_process_lock`.
  - `CredentialProvider` and `AuthEventHandler` in `pass/src/auth/callbacks.rs` (password, TOTP, extra password prompts).
  - `DataStorage`, `FsStorage`, `ShareKeyStorage`, `FolderKeyStorage`, `TelemetryHandler` and others in `pass/src/domain/features/`.
- `pass-cli/src` shows how everything is wired: login (web login flow and interactive), item view, `run`, `inject` with `pass://vault/item/field` references, telemetry. **Read it to learn the wiring; do not copy its key storage approach.**

### How to depend on it
1. Clone it read-only for reference into `vendor-ref/pass-cli` (add `vendor-ref/` to `.gitignore`).
2. In our workspace `Cargo.toml`, depend on `pass` and `pass-db` as git dependencies pinned to the latest release **tag** (not a branch). Record the tag in `docs/decisions/0002-upstream-pin.md`.
3. Add the `proton` registry to our `.cargo/config.toml` exactly as above.
4. Enable `pass` features: `tokio-runtime`. Not `first-party`. Not `internal`.
5. Disable telemetry: implement `TelemetryHandler` as a no-op, or use whatever opt-out `pass` offers (check `pass-cli` for `PROTON_PASS_DISABLE_TELEMETRY` handling and mirror the mechanism in code, not via env var).

### Things not verified that slice 0 must answer
- Whether `rust-registry.proton.me` is publicly reachable without credentials. (If not: stop, write `HUMAN_TODO.md`, and continue with slices that only need the fake vault.)
- Whether `pass` encrypts the session blob itself before calling `SessionStorage::save`, or whether we must. Either way INV-2 must hold; if `pass` does not encrypt, our `SessionStorage` adapter encrypts with AES-256-GCM under a key derived (HKDF-SHA256, distinct info strings) from the local key.
- Which `pass` APIs to call for: web login, logout, list vaults, list items, get item, create item, update item, delete item, resolve `pass://` references. Write the mapping into `docs/UPSTREAM_API.md`.
- Whether the web login flow needs anything beyond opening a URL.

---

## 5. Decisions already made

| # | Decision |
|---|----------|
| D1 | Own application on top of the `pass` crate. No fork, no PR to Proton. |
| D2 | License GPL-3.0-or-later (required by the dependency). Add `LICENSE`, SPDX headers, and an "unofficial, not affiliated with Proton AG" disclaimer in README. |
| D3 | Architecture: untrusted thin CLI (`pgate`) + trusted daemon (`pgated`) inside a signed, notarized, hardened-runtime app bundle, talking over a Unix domain socket. |
| D4 | Approval granularity: per request, with a reuse grant scoped to (requesting process identity, item set, read operation kind). Default 60 s, max 300 s, 0 disables grants. Writes always need fresh approval. |
| D5 | macOS is the first and only shipped platform. Key protection via Secure Enclave key with `.biometryCurrentSet`; owner has an Apple Developer Program account. |
| D6 | Platform security is behind two compile-time backend traits (`ApprovalBackend`, `KeyGuard`) plus `PeerIdentifier`. No runtime plugin loading. A public conformance test suite defines what a backend must guarantee, so others can contribute Linux (and later Windows) backends. |
| D7 | The daemon refuses to start with a non-production backend (the fake backend) unless built with the cargo feature `insecure-dev`, and then prints a loud warning on every start and every request. Release builds must not include that feature (CI check). |
| D8 | Secret reference syntax compatible with pass-cli: `pass://<vault>/<item>/<field>`. |
| D9 | No secrets in argv. Values for writes come from stdin (`--stdin`) or an interactive no-echo prompt. |
| D10 | The "requesting process" is the **caller of `pgate`** (its parent), not `pgate` itself, because `pgate` is short-lived. See 6.3. |
| D11 | Telemetry to Proton disabled. |

---

## 6. Architecture

```mermaid
flowchart LR
  subgraph U["User session (untrusted)"]
    A["Agents, scripts, shells"] --> C["pgate (thin CLI)"]
  end
  subgraph T["Passgate.app (trusted, hardened runtime)"]
    D["pgated: IPC server"] --> P["Policy + grants (domain)"]
    P --> AP["ApprovalBackend (Touch ID)"]
    P --> V["VaultPort (pass crate adapter)"]
    V --> K["KeyGuard (Secure Enclave)"]
    P --> L["Audit log"]
  end
  C -- "Unix socket, peer verified both ways" --> D
  V -- "HTTPS, E2E encrypted" --> API["Proton API"]
```

### 6.1 Workspace layout

```
passgate/
  Cargo.toml                    # workspace, shared lints and deps
  .cargo/config.toml            # proton registry
  rust-toolchain.toml           # pin stable toolchain that `pass` requires
  deny.toml                     # cargo-deny: licenses (GPL-compatible), advisories, bans
  CLAUDE.md, HANDOVER.md, HUMAN_TODO.md, README.md, LICENSE
  docs/
    THREAT_MODEL.md  ARCHITECTURE.md  BACKENDS.md  UPSTREAM_API.md
    MANUAL_TESTS.md  MIGRATION_FROM_PASS_CLI.md  PROGRESS.md
    decisions/
  crates/
    passgate-domain/            # pure: no I/O, no async, no OS calls
    passgate-proto/             # IPC messages + framing codec
    passgate-backend-api/       # traits + conformance test suite (as a library)
    passgate-backend-fake/      # scriptable fake backend for tests (insecure-dev only)
    passgate-backend-macos/     # Touch ID, Secure Enclave, peer identification, code signing checks
    passgate-proton/            # VaultPort implementation on top of `pass` + `pass-db`
    passgate-daemon/            # bin: pgated
    passgate-cli/               # bin: pgate
    passgate-testkit/           # shared fixtures, fake vault, test secrets, log scanner
  fuzz/                         # cargo-fuzz targets
  packaging/macos/              # Info.plist, entitlements, LaunchAgent plist, scripts
  .github/workflows/            # CI
```

Inside each crate, organize modules **by feature** (`approval/`, `grants/`, `audit/`, `items/`, `session/`), not by technical layer.

### 6.2 Domain model (`passgate-domain`)

Pure types and functions. Suggested core (adapt names if needed, keep the semantics):

- `ItemRef { vault: VaultSelector, item: ItemSelector, field: Option<FieldName> }` plus a parser for `pass://` references with strict validation.
- `ResolvedItem { share_id, item_id, vault_name, title }` (identifiers after lookup).
- `Operation` enum: `ListVaults`, `ListItems { vault }`, `Read { items: BTreeSet<ResolvedItemId>, fields }`, `Run { refs }`, `Inject { refs }`, `Create { vault, kind }`, `Edit { item, changes: MaskedDiff }`, `Delete { item }`, `Login`, `Logout`, `ChangePolicy { change }`.
- `OperationKind` derived from `Operation` (used for grant matching): `List`, `Read`, `Write`, `Admin`.
- `ProcessIdentity { pid, pid_version_or_start_time, executable: PathBuf, code_signature: CodeSignature, ancestors: Vec<ProcessSummary> }` where `CodeSignature` is `Signed { team_id, signing_id }` or `Unsigned`.
- `AccessRequest { id: RequestId, requester: ProcessIdentity, operation: Operation, received_at }`.
- `Grant { requester_key: RequesterKey, items: BTreeSet<ResolvedItemId>, kind: OperationKind::Read | List, expires_at }`. `RequesterKey` = (pid, pid_version/start_time, executable).
- `Policy { grant_ttl: Duration (0..=300 s), allow_run: bool, allow_writes: bool }` with validated constructor.
- `Decision`: `Allow { via: Fresh | Grant(GrantId) }`, `NeedsApproval { prompt: ApprovalPrompt }`, `Deny { reason }`.
- `ApprovalPrompt { title, body_lines }` generated deterministically from the request (INV-5, INV-6). Max length rules so the OS prompt stays readable; truncate safely with an explicit marker.
- `AuditEvent` with no secret values.

Core pure functions (property-tested):
- `fn evaluate(req: &AccessRequest, grants: &GrantSet, policy: &Policy, now: Instant) -> Decision`
- `fn grant_after_approval(req: &AccessRequest, policy: &Policy, now: Instant) -> Option<Grant>` (never for writes, admin or when ttl is 0)
- `fn prompt_for(req: &AccessRequest) -> ApprovalPrompt`
- `GrantSet::expire(now)`, `GrantSet::revoke_for(requester)`.

### 6.3 Requesting process identity (decision D10)

`pgate` is a new short-lived process on every call, so the meaningful identity is its caller.

- The daemon gets the **audit token of the `pgate` client** from the socket (`getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, ...)`), extracts pid and pidversion, and verifies the client is still alive with the same pidversion.
- It then reads the client's parent pid and the parent's pidversion (`proc_pidinfo` with `PROC_PIDTBSDINFO` or `PROC_PIDT_SHORTBSDINFO`), the parent's executable path (`proc_pidpath`), and its code-signing info (`SecCodeCopyGuestWithAttributes` with pid plus pidversion, or audit token where available, then `SecCodeCopySigningInformation`).
- The **requester** is that parent. The ancestor chain (up to 8 levels or launchd) is collected for display only.
- Grants match on (requester pid, requester pidversion, requester executable). pidversion protects against pid reuse.
- If the parent has exited or anything cannot be determined: deny (INV-11).
- A loop inside one script (`for x in ...; do pgate get ...; done`) shares one requester and benefits from the grant. Separate tool calls by an agent usually get a new shell and therefore need new approval; that is intended.

### 6.4 IPC protocol (`passgate-proto`)

- Unix domain socket at `~/Library/Application Support/Passgate/pgated.sock` (directory mode 0700).
- Framing: 4-byte big-endian length + payload, max 1 MiB, then CBOR or postcard via serde (choose one, record ADR). Every message carries `protocol_version`. Decoding is strict (`deny_unknown_fields`).
- One request per connection keeps the state machine simple: connect, verify peer (both sides), send request, receive zero or more progress messages (for example "waiting for Touch ID"), receive final response, close.
- Timeouts: request read 5 s, approval wait 60 s, total 90 s.
- Secret values in responses are wrapped so they are zeroized after writing to stdout.

### 6.5 Daemon (`pgated`)

Features (modules): `ipc`, `peer`, `approval`, `grants`, `vault`, `session`, `policy`, `audit`, `lifecycle`.

- Runs as a LaunchAgent from `Passgate.app/Contents/MacOS/pgated`, started on demand via the socket or at login (choose; record ADR; on-demand via `launchd` socket activation is preferred if workable).
- Holds the unwrapped local key in memory only while needed: while handling an approved request or while at least one grant is alive. When the last grant expires, zeroize the key and drop decrypted caches. The memory holding keys is `mlock`ed where possible.
- Refuses to run if not code-signed with the expected team id, unless built with `insecure-dev` (D7).
- Serializes approvals: one Touch ID prompt at a time; queue others with a limit (for example 4) and reject beyond that to prevent prompt flooding.
- Rate-limit denied or cancelled prompts per requester (for example after 3 cancellations within 60 s, auto-deny that requester for 60 s and audit it). This prevents agents from spamming prompts until the user taps by reflex.

### 6.6 Approval and key protection on macOS (`passgate-backend-macos`)

- **Key hierarchy**
  1. A Secure Enclave P-256 private key, created once at first login, `kSecAttrTokenIDSecureEnclave`, `kSecAttrIsPermanent = true`, access control flags `privateKeyUsage | biometryCurrentSet`, stored with `kSecAttrAccessGroup = <TEAMID>.nl.applab.passgate` and `kSecUseDataProtectionKeychain = true`.
  2. A random 256-bit **local key** (the key handed to `pass` via `LocalKeyProvider` and used for our own HKDF-derived subkeys). It is stored only in wrapped form: encrypted to the Secure Enclave public key with `SecKeyCreateEncryptedData` using `eciesEncryptionCofactorVariableIVX963SHA256AESGCM`, written to `~/Library/Application Support/Passgate/local.key.wrapped`.
  3. Unwrapping calls `SecKeyCreateDecryptedData`, which needs Touch ID. The prompt is shown first by `LAContext.evaluateAccessControl` on the key's access control with the daemon-generated prompt text (INV-5/6), so the user sees what they approve and a timeout can dismiss it (ADR 0014); the decrypt then uses that context via `kSecUseAuthenticationContext`. Set `touchIDAuthenticationAllowableReuseDuration = 0`.
- **Approval for each request** is therefore physically a Secure Enclave decrypt: no Touch ID, no key, no data. When a grant is alive and the key is still in memory, requests matching the grant are served without a new prompt (by design D4).
- **Approval when the key is already in memory but the request needs fresh approval:** still perform a fresh `LAContext.evaluateAccessControl` / Secure Enclave operation (for example decrypt the wrapped key again and compare) so a fresh approval is always a hardware-enforced biometric event, not just a UI dialog.
- Fallback to device passcode: **not allowed** by default (`biometryCurrentSet` only). Document how a user without working Touch ID recovers (logout and login again).
- **Peer verification for INV-8** (in `pgate`): get the daemon's audit token via `LOCAL_PEERTOKEN`, then `SecCodeCopyGuestWithAttributes` and `SecCodeCheckValidity` with requirement `anchor apple generic and certificate leaf[subject.OU] = "<TEAMID>" and identifier "nl.applab.passgate.daemon"`.
- Candidate crates (verify maintenance and API coverage, pick, record ADR): `security-framework` (SecKey, access control, Secure Enclave token), `objc2`, `objc2-foundation`, `objc2-local-authentication`, `objc2-security`, `libc` for `getsockopt`/`proc_pidinfo`. Keep all `unsafe` in this crate only, each block with a `// SAFETY:` comment.

### 6.7 Vault adapter (`passgate-proton`)

- Implements our `VaultPort` trait (defined in domain or backend-api): `login_web() -> LoginUrl + completion future`, `logout()`, `status()`, `list_vaults()`, `list_items(vault)`, `resolve(ItemRef) -> ResolvedItem`, `read(ResolvedItem, fields) -> SecretFields`, `create(...)`, `edit(...)`, `delete(...)`.
- Wires `pass` with: `ClientConfig::new(base_dir, "passgate")`, our `LocalKeyProvider` (backed by `KeyGuard`), our encrypted `SessionStorage`, `pass-db` for `DataStorage`, a `CredentialProvider` that relays prompts (password, TOTP, extra password) back to the interactive `pgate login` session over IPC, and a no-op telemetry handler.
- A `FakeVault` implementation of `VaultPort` lives in `passgate-testkit` and is used in all automated tests above the adapter.

### 6.8 CLI (`pgate`)

Thin, stateless. Commands (clap derive, `--json` output option where useful, stable exit codes documented in README):

| Command | Operation | Notes |
|---|---|---|
| `pgate login` | Login | Web login: prints URL and opens browser; interactive prompts relayed over IPC. Requires Touch ID enrolment of the SE key on first run. |
| `pgate logout` | Logout | Remote logout plus wipe of local state and SE key. |
| `pgate status` | none | Daemon reachable, signed, logged in, policy. Reveals no item data; no approval needed. |
| `pgate vault list` | ListVaults | Approval or grant. |
| `pgate item list [--vault V]` | ListItems | Approval or grant. |
| `pgate get <pass://ref>` | Read | Prints the single field value to stdout without trailing newline unless `--newline`. |
| `pgate item view <ref> [--fields a,b]` | Read | Human or JSON output; secret fields masked unless `--reveal`. |
| `pgate run [--env-file F] -- <cmd...>` | Run | Resolves all `pass://` values in env and env file, **one** approval showing all refs, then execs child with them. Child is not a grant holder. |
| `pgate inject -i template -o out` | Inject | Same approval semantics as run; output file mode 0600; refuses to overwrite without `--force`. |
| `pgate item create --vault V --type login --title T [--username U] [--url URL] --password-stdin` | Create | Fresh approval always. |
| `pgate item edit <ref> --set field=- (value from stdin)` | Edit | Fresh approval always, masked diff in prompt. |
| `pgate item delete <ref>` | Delete | Fresh approval always. Moves to trash if Proton supports it; record behaviour. |
| `pgate policy show` / `pgate policy set grant-ttl 60` | ChangePolicy | Show needs none; set needs fresh approval. |
| `pgate audit tail [-n 50]` | Admin read | Requires approval (audit reveals item titles). |

---

## 7. Test strategy (expected to be extensive and solid)

Tooling: `cargo nextest`, `proptest`, `insta` (snapshot tests for prompts and CLI output), `cargo-llvm-cov`, `cargo-fuzz`, `cargo-deny`, `cargo-audit`, `clippy` with `-D warnings`.

1. **Domain unit and property tests** (`passgate-domain`): target 100 % line and branch coverage of `evaluate`, grant logic and the `pass://` parser. Properties to cover at least:
   - Writes never produce grants and never match grants.
   - A grant never matches a different requester key, a superset of items, or a different operation kind.
   - Expired grants never match; ttl 0 never creates grants.
   - `prompt_for` is deterministic, always mentions operation, every item, requester executable and signature status; output length within limits; truncation never hides the operation or the requester.
   - Parser round-trips valid refs and rejects injection attempts (control characters, newlines, `..`, empty segments, overlong input).
2. **Proto tests**: round-trip every message; reject oversize frames, wrong version, unknown fields, truncated frames. Fuzz targets for the decoder (`fuzz/fuzz_targets/decode_frame.rs`) run in CI for a short time and longer locally.
3. **Backend conformance suite** (`passgate-backend-api::conformance`): a set of test functions every backend must pass, for example: denies when the user cancels, denies on timeout, key is unusable without approval, a wrapped key from another installation cannot be unwrapped, peer identity reports pid reuse correctly. The fake backend runs it in CI; the macOS backend runs the subset that can be automated and the rest is in `docs/MANUAL_TESTS.md`.
4. **Daemon integration tests** with fake backend + `FakeVault` over a real socket in a temp dir, covering every INV:
   - `inv1_read_without_approval_is_denied`, `inv1_list_without_approval_is_denied`
   - `inv4_grant_reused_by_same_requester_same_item`
   - `inv4_grant_not_reused_by_other_process`, `..._other_item`, `..._after_expiry`, `..._for_writes`
   - `inv5_approval_cannot_be_replayed`
   - `inv6_prompt_contains_requester_and_items` (snapshot)
   - `inv9_no_secret_in_logs`: run scenarios with known canary secrets and scan all captured `tracing` output, stderr and audit files for the canaries.
   - `inv10_policy_change_requires_fresh_approval`
   - `inv11_identification_failure_denies`, `inv11_backend_error_denies`
   - `inv12_audit_chain_detects_tampering` (modify, delete, reorder lines)
   - `inv13_oversize_frame_closes_connection`, `inv13_slowloris_times_out`
   - prompt flood: queue limit and cancellation rate limiting.
5. **CLI tests** with `assert_cmd` against a test daemon: exit codes, stdout/stderr content, JSON output schema, `run` environment injection, `inject` file modes, refusal when the daemon signature check fails (simulated via the fake backend's peer verifier).
6. **Proton adapter tests**: contract tests for `VaultPort` that run against `FakeVault` always, and against the real `pass` stack only when `PASSGATE_E2E=1` is set with a dedicated test account (never in CI by default). Mock the HTTP layer where `pass`/`muon` allow it (check `pass/src/test_tools` and `muon-test`). Upstream-drift test: a small test that compiles against the `pass` APIs we use, so a tag bump fails loudly.
7. **Manual test script** `docs/MANUAL_TESTS.md`: numbered steps with expected results for everything that needs a finger or real signing: first login, Touch ID prompt content, cancel, grant reuse in a loop script, fingerprint re-enrolment invalidates the key, re-signed daemon cannot use the key, fake socket is refused by `pgate`, notarized install on a clean user account.
8. **CI** (`.github/workflows/ci.yml`): macOS runner (build, clippy, tests with fake backend, coverage report, cargo-deny, cargo-audit, fuzz smoke run) and ubuntu runner (everything except the macOS backend), plus a check that release builds do not enable `insecure-dev`.

---

## 8. Extension mechanism for other platforms (Linux etc.)

Write `docs/BACKENDS.md` for contributors. Content:

- Backends are crates implementing `ApprovalBackend`, `KeyGuard` and `PeerIdentifier` from `passgate-backend-api`, selected at compile time via `cfg(target_os)` and cargo features. No dynamic loading.
- A backend is acceptable only if it passes the conformance suite and documents how it meets INV-1, 2, 3, 5, 6, 8 and 11 on its platform.
- Recommended Linux design (to be implemented by a contributor, not in v1):
  - `pgated` runs as a dedicated system user (for example `passgate`) with state in a directory only that user can read, so processes of the human user cannot read files or memory of the daemon.
  - The socket is group-accessible; the daemon identifies clients with `SO_PEERCRED` plus pidfd and `/proc/<pid>/stat` start time (pid reuse protection).
  - Approval via polkit with a dedicated action; the session's polkit agent shows the daemon-built message and authenticates with fingerprint via fprintd (or password, configurable).
  - Optional: seal the local key with the TPM (`systemd-creds` or `tss-esapi`) for protection at rest.
  - `pgate` verifies the daemon by checking that the socket peer uid is the `passgate` system user (INV-8).
  - Note: FIDO2 `hmac-secret` with user presence is a possible additional factor, but the touch carries no context, so it must not be the only approval mechanism.
- Ship `passgate-backend-linux` as an empty skeleton crate that does not compile into the daemon unless a feature is enabled, with TODOs pointing to this section, so contributors have a starting point.

---

## 9. macOS packaging, signing and distribution

Create `packaging/macos/` with:

- `config.env` (committed, no secrets): `TEAM_ID=`, `BUNDLE_ID=nl.applab.passgate`, `DAEMON_ID=nl.applab.passgate.daemon`, `SIGNING_IDENTITY="Developer ID Application: ..."`, `NOTARY_PROFILE=passgate-notary`. Values left empty are filled in by the human (put the steps in `HUMAN_TODO.md`).
- `Info.plist` for `Passgate.app` (LSUIElement true, no Dock icon).
- `pgated.entitlements`: hardened runtime defaults (no `get-task-allow`, no `disable-library-validation`, no `allow-dyld-environment-variables`), `keychain-access-groups` = `$(TEAM_ID).nl.applab.passgate`.
- `embedded.provisionprofile` placeholder and instructions: a Developer ID provisioning profile that includes the keychain access group is required for the Secure Enclave key with an access group. Steps in `HUMAN_TODO.md`.
- `nl.applab.passgate.plist` LaunchAgent.
- Scripts (bash, `set -euo pipefail`):
  - `build-app.sh`: cargo build `--release` for `aarch64-apple-darwin` (and `x86_64` if Touch ID Intel Macs matter; Apple silicon first), assemble the bundle.
  - `sign.sh`: `codesign --options runtime --timestamp --entitlements ... --sign "$SIGNING_IDENTITY"`; then `codesign --verify --strict --deep` and `spctl -a -vv`.
  - `notarize.sh`: `xcrun notarytool submit --keychain-profile "$NOTARY_PROFILE" --wait`, then `xcrun stapler staple`.
  - `install-dev.sh`: copy to `/Applications`, install `pgate` symlink into `/usr/local/bin` or `~/.local/bin`, load the LaunchAgent with `launchctl bootstrap gui/$(id -u)`.
  - `uninstall.sh`.
- Distribution target for v1: signed and notarized `.pkg` or zip in GitHub Releases, plus a Homebrew cask in a personal tap (formula skeleton in `packaging/homebrew/`).
- Install `pgate` (the CLI) in a location not writable by the user without admin rights (`/usr/local/bin` via the pkg) and document why: agents could otherwise replace it. Note in the threat model that replacing `pgate` gains nothing because of INV-7 and INV-8, but a malicious replacement could still show misleading terminal output, while the OS Touch ID prompt text remains authoritative. Teach that in the README: **trust the Touch ID dialog, not the terminal.**

---

## 10. Build order (vertical slices with acceptance criteria)

### Slice 0: Upstream spike
- Clone `pass-cli` into `vendor-ref/`. Create a throwaway binary `spikes/upstream-spike` that depends on `pass` (git tag), configures `ClientConfig::new(.., "passgate")`, uses an insecure in-memory `LocalKeyProvider`, and can (when run manually by the human) log in via web login and print vault names.
- Write `docs/UPSTREAM_API.md` (API mapping, section 4 open questions answered) and ADR 0002 (pin).
- **Done when:** it compiles; automated parts pass; the manual run is either done or listed in `HUMAN_TODO.md`. If the Proton registry is unreachable: document, then do slice 1 completely on fakes.

### Slice 1: Walking skeleton on fakes
- Workspace, lints, CI, `deny.toml`, `rust-toolchain.toml`, README skeleton, LICENSE, CLAUDE.md, docs skeletons.
- `passgate-domain` with full test suite (section 7.1).
- `passgate-proto`, `passgate-backend-api` (traits + conformance), `passgate-backend-fake`, `passgate-testkit` with `FakeVault`.
- `pgated` and `pgate` with `status` and `get` working end-to-end over a real socket with the fake backend (`insecure-dev`).
- **Done when:** `pgate get pass://Test/Github/password` returns the fake value after a scripted fake approval; denied without; all INV tests that apply so far are green.

### Slice 2: macOS backend
- Secure Enclave key, wrap/unwrap, LAContext prompt with daemon text, peer identification (`LOCAL_PEERTOKEN`, proc info, code signing info), daemon signature verification in `pgate`.
- Packaging scripts and `HUMAN_TODO.md` signing steps.
- **Done when:** unit tests pass; with signing material available, a manual run shows a Touch ID prompt with correct context; without it, everything is prepared and listed in `HUMAN_TODO.md`.

### Slice 3: Real Proton read path
- `passgate-proton` adapter: login, logout, status, list vaults, list items, get, item view. Encrypted session storage. Credential prompts relayed over IPC.
- **Done when:** contract tests green on `FakeVault`; E2E checklist in `MANUAL_TESTS.md` ready; on the owner's Mac, login and `get` work with Touch ID.

### Slice 4: Grants, policy and audit
- Grant window, policy storage and `pgate policy`, audit log with hash chain and `pgate audit tail`, prompt flood protection.
- **Done when:** all related INV tests are green and a loop script needs one Touch ID per item.

### Slice 5: `run` and `inject`
- **Done when:** one approval for all refs, child gets values, files 0600, no secrets in argv or logs (canary tests).

### Slice 6: Writes
- create, edit, delete with masked diff prompt and stdin-only values.
- **Done when:** writes always prompt, never use grants, tests and manual steps pass.

### Slice 7: Hardening and release
- Fuzzing campaign, coverage report, `THREAT_MODEL.md`, `BACKENDS.md`, `MIGRATION_FROM_PASS_CLI.md` (how to remove `pass-cli`: `pass-cli logout`, uninstall via Homebrew, delete `~/Library/Application Support/proton-pass-cli/`, remove the `ProtonPassCLI` Keychain item, revoke leftover sessions in Proton account settings), README with clear security model, release workflow, Homebrew cask, Linux skeleton crate.
- **Done when:** a clean macOS user account can install the notarized build and complete the manual test script.

---

## 11. Conventions

- Rust edition 2024, stable toolchain pinned in `rust-toolchain.toml` at the version `pass` needs (check its `Cargo.toml`/CI).
- Workspace lints: `unsafe_code = "forbid"` in every crate except `passgate-backend-macos` (and later Linux backend) where it is `deny` with targeted `#[allow]` plus `// SAFETY:`; clippy `pedantic` warn, `-D warnings` in CI; `missing_docs` warn on public API of library crates.
- Errors: `thiserror` in libraries, `anyhow` only in binaries. Error messages never include secret values.
- Async: `tokio`. No blocking calls on the runtime; Security framework calls that may block (Touch ID) run in `spawn_blocking`.
- Secrets: `secrecy` + `zeroize` everywhere; no `Clone` on secret types unless required; no `Debug`.
- Logging: `tracing` with level from config, default `info`, never log request payloads.
- Output: secret to stdout only; everything else to stderr; `--json` for machine-readable output.
- Files the daemon creates: directory 0700, files 0600, created atomically (write temp, fsync, rename).
- Dependencies: prefer well-maintained crates; every new dependency is checked by `cargo-deny`; licenses must be GPL-3.0 compatible.
- Every public function in domain and backend-api has doc comments explaining the security property it supports.

---

## 12. Things that need the human (copy into `HUMAN_TODO.md` when you reach them)

1. Apple Team ID, and a "Developer ID Application" certificate in the login keychain.
2. A Developer ID provisioning profile for `nl.applab.passgate` with the keychain access group (download from the Apple Developer portal; place at `packaging/macos/embedded.provisionprofile`, which is gitignored).
3. `xcrun notarytool store-credentials passgate-notary` with an app-specific password or API key.
4. Decide the final bundle id prefix (default `nl.applab.passgate`).
5. A Proton account for E2E testing. Strongly preferred: a separate test vault or account, not the main vault.
6. Physical Touch ID steps in `docs/MANUAL_TESTS.md`.
7. GitHub repository name and visibility (default: `passgate`, public, once slice 7 is done; private until then).

When you list a human step, give exact commands and where the result must go, and continue with other work.

---

## 13. Definition of done (v1)

- All slices 0 to 7 done, or blocked items clearly documented in `HUMAN_TODO.md` with everything else complete.
- `cargo nextest run --workspace` green on macOS and Linux CI; clippy clean; cargo-deny clean; fuzz smoke runs clean.
- Every invariant INV-1 to INV-13 has at least one automated test or, where impossible, a manual test with expected result.
- README explains: what Passgate is, the security model in plain language, install, quick start (`pgate login`, `pgate get`, `pgate run`), how grants work, limitations, unofficial status.
- `pass-cli` is not required at any point to build, test or run Passgate.
