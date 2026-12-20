# Threat model

## Assets
- Item contents: passwords, notes, custom fields, TOTP secrets.
- Item metadata: titles, URLs, usernames, vault names.
- Proton session tokens and the user's decrypted keys.
- The local key, which encrypts the session, the SQLCipher cache and the upstream key files, and authenticates the policy and the audit log.

## Adversary
Any process running as the owner's user: AI coding agents with a shell, malicious npm/pip packages, compromised dev tools. It can read and write every file the user can, run any binary, replace binaries in user-writable paths, set environment variables, create Unix sockets and call `pgate` as often as it likes.

## Trust boundary
`pgated` running from the signed, notarized, hardened-runtime `Passgate.app`, the Secure Enclave, and the OS-rendered Touch ID dialog. Everything else is untrusted, including `pgate`.

## Invariants and where they are enforced

| | Invariant | Enforcement | Tests |
|---|---|---|---|
| INV-1 | No access without approval | `passgate_domain::evaluate`. Data operations need a fresh approval or a matching grant. The vault adapter fails closed while the key cell is empty. | `decision/tests.rs`, `tests/invariants.rs` (`inv1_*`), testkit contract |
| INV-2 | Nothing readable at rest | The session, SQLCipher DB and upstream key files are encrypted with the local key. The policy and audit log are HMAC-authenticated with HKDF subkeys. The local key is stored only wrapped by the Secure Enclave key (`biometryCurrentSet`). | `policy_store`, `audit` unit tests, macOS manual tests |
| INV-3 | Only the genuine daemon can use the SE key | Data-protection keychain plus an access group bound to the team ID. The daemon refuses to start unless it is signed by the team. | conformance `foreign_wrapped_key_is_rejected`, manual A4 |
| INV-4 | Grants are narrow | A grant is scoped to (pid, pidversion, executable) × exact references × grant class. Reads and lists only. TTL is 0..=300 s. | `decision/tests.rs` properties, `inv4_*` |
| INV-5 | Approvals are bound to the request | The prompt text is built by the daemon. `ApprovalTicket` is single-use and request-bound. Every unlock is a new hardware operation with reuse duration 0. | `inv5_*`, conformance `every_unlock_needs_fresh_approval` |
| INV-6 | Context is honest and complete | `prompt_for`: deterministic, bounded and escaped. References with control, bidi or invisible characters are rejected. | prompt snapshots and properties, `hostile_executable_path_is_escaped` |
| INV-7 | The CLI holds nothing | `pgate` writes only `inject` output files that the user asked for. | code review, CLI tests |
| INV-8 | The CLI only talks to the genuine daemon | Audit token of the peer plus a code-signing requirement check, before any request is sent. | `inv8_refuses_unverified_daemon`, manual A5 |
| INV-9 | No secrets in argv, logs or crash output | `SecretValue` and `LocalKey` redact `Debug` and zeroize. Values come from stdin. | `inv9_no_secret_in_logs` (canaries) |
| INV-10 | Config cannot be weakened silently | HMAC policy file bound to a generation kept in the daemon's keychain access group (ADR 0013). Missing, forged or rolled back → strictest policy. Changes need a fresh approval. | `inv10_*` |
| INV-11 | Fail closed | Every error path denies: identification, backend, crypto, IPC. | `inv11_*` |
| INV-12 | Tamper-evident audit | HMAC hash chain plus an authenticated head. Tampering is recorded and surfaced. | `audit` tests, `inv12_*` |
| INV-13 | Bounded IPC | 1 MiB frames, versioned, strict CBOR, 5 s request read, 90 s total, one request per connection. | proto tests, `inv13_*`, fuzz targets |

## Known residual risks (by design, not fixed)
- **A secret handed to a process is in that process.** With `pgate run`, the child's environment may be readable by other processes of the same user on some systems.
- **A grant can be abused within its window by the same process.** It is limited to the same pid, pidversion and executable, the same references and the same operation class. Set `grant-ttl 0` to disable grants.
- **Blind approval.** A user who approves without reading is not protected. The prompt design is the mitigation.
- **Other Proton access paths.** The Proton Pass desktop app and browser extension are not covered.
- **Audit events while locked** are kept in memory until the next unlock and are lost if the daemon dies first (ADR 0005). Rolling back the audit log and its head together to an older consistent pair is not detected.
- **Unverified policy display.** Before the first unlock, `pgate policy show` reads the policy file without verifying it. That file can only make the daemon deny or prompt, never allow (ADR 0006).
- **Unverified prompt sound.** While locked, the daemon reads the prompt sound settings from the unverified policy file. Tampering can only silence or change the chime, never grant access (ADR 0014).
- **Replacing `pgate`.** It is installed in `/usr/local/bin`, which is not user-writable. A malicious replacement elsewhere on `PATH` gains nothing (INV-7, INV-8), but it can print misleading terminal output. The Touch ID dialog text is authoritative. With Homebrew on Apple silicon, `/opt/homebrew/bin` is user-writable, so prefer the `.pkg` install or call `/usr/local/bin/pgate` explicitly.
- **Requester granularity.** The requester is `pgate`'s parent. A shell loop shares one requester, so one approval serves the loop. Separate agent tool calls usually spawn new shells and need new approvals. An agent that keeps one long-lived shell gets grant reuse within the TTL.
- **`env import` backup.** `pgate env import` leaves the original file, plaintext values included, at `<file>.pgate-backup` (mode 0600) until the user deletes it. Inside a git work tree it refuses unless the backup would be git-ignored and untracked, so the backup is not committed by accident; it is still readable by the user's own processes until removed.
- **Out of scope:** root or admin, kernel compromise, physical attacks on an unlocked machine, compromise of Proton's servers.
