# Progress

Status per slice (HANDOVER section 10). "Verified" means covered by automated tests on this Mac unless noted.

## Slice 0: Upstream spike
- Done: `pass-cli` cloned read-only into `vendor-ref/` (gitignored). `pass` and `pass-db` build as git deps at tag 2.8.1 (ADR 0002). Proton's registry is publicly reachable. `docs/UPSTREAM_API.md` answers the open questions:
  - `pass` encrypts the session itself.
  - Web login is a fork URL plus polling; there is no callback server.
  - Telemetry is off via `NoopTelemetryHandler`.
  - Password/TOTP login is not public (ADR 0008).
- Spike: `spikes/upstream-spike` (insecure in-memory key; web login, then lists vault names).
- Pending on the human: running the spike against a test account (HUMAN_TODO 2).

## Slice 1: Walking skeleton on fakes
- Done: workspace, lints, rustfmt, `deny.toml`, CI workflow, LICENSE, README, docs, ADRs 0001-0009. Crates: `passgate-domain` (unit, property and snapshot tests), `passgate-proto`, `passgate-backend-api` (traits and conformance suite), `passgate-backend-fake`, `passgate-testkit` (`FakeVault`, canaries, contract tests), `pgated`, `pgate`.
- Verified: `pgate get pass://Test/Github/password` returns the fake value after a scripted approval and exits 3 without one (CLI tests and manual run). Every invariant has daemon integration tests over a real socket: INV-1, 4, 5, 6, 9, 10, 11, 12 and 13, prompt flood and rate limiting. INV-8 has a CLI test.
- Security review findings fixed: prompt escaping, an exact truncation count, the deceptive-character set, grant classes, audit head verification, the queue slot RAII guard, and audit buffer priorities.

## Slice 2: macOS backend — done (manual Touch ID steps pending on the human)
- `passgate-backend-macos`:
  - Secure Enclave key (`biometryCurrentSet`, team access group) with an ECIES-wrapped local key.
  - LAContext prompts carrying the daemon text, with no reuse window and no passcode fallback.
  - `LOCAL_PEERTOKEN` peer identification, with pidversion and unique-id checks against pid reuse.
  - SecCode signature checks, `MacDaemonVerifier` and `verify_own_signature` (ADR 0010).
- `production` feature in `pgated` and `pgate`. The team id is compiled in, and `production` cannot be combined with `insecure-dev`.
- Packaging scripts, entitlements, LaunchAgent and the HUMAN_TODO signing steps.
- Verified on this Mac without signing:
  - 16 backend tests (peer identification over a real socket, Apple binary signature, unsigned refusal, error mapping, file modes).
  - An unsigned production `pgated` refuses to start (INV-3).
  - A production `pgate` refuses a fake daemon with exit 5 (INV-8).
- Verified with the signed, notarized build (2026-12-13): it is accepted as "Notarized Developer ID". The signed `pgate` reports the installed daemon as `verified`. The background agent is registered through SMAppService (ADR 0007): Login Items & Extensions and the "App Background Activity" notification both show "Passgate".
- Unverified until signed and tested with a finger: Secure Enclave enrolment and unlock, the dialog text, and invalidation after fingerprint re-enrolment. See MANUAL_TESTS A and HUMAN_TODO 1.

## Slice 3: Real Proton read path — done (live E2E pending on the human)
- `passgate-proton` covers login (web, relayed through IPC), logout, status, list vaults and items, read (with TOTP), create, edit and delete.
- The session is stored encrypted with the local key. Upstream error text is never forwarded. The cache is cleared every operation and dropped on lock.
- Tests: 30, including the `FakeVault`-equivalent contract test with a locked key cell, an upstream drift test (compile-time API check) and an opt-in E2E contract test.
- Verified on the owner's Mac with the signed build (2026-12-13):
  - `pgate login` showed a Touch ID dialog with the daemon-built text (operation, requester `/bin/zsh` with its pid, Apple signature, parent chain), then completed the web login.
  - `pgate get pass://…/password` returned the value after Touch ID.
- Also verified by the owner: grant reuse within the TTL (B6), a new terminal tab needs a new approval (C2), and three cancellations block the requester without a prompt (C3).
- Compact approval dialog (single item in the title, `⌨` requester line, `↳` chain line, `⚠️ … · UNSIGNED` for unsigned code; markers and look-alikes escaped in names) verified by the owner on the signed build.
- Pending: the rest of MANUAL_TESTS A and B–E.

## Slice 4: Grants, policy and audit — done
- Grant window, authenticated policy with strictest fallback, HMAC audit chain with an authenticated head, buffered audit while locked (drops are counted, Allowed and Tampered are never evicted), and prompt flood protection (one prompt, 4 queued, cancellation rate limit).
- Verified: `inv4_*`, `inv10_*`, `inv12_*`, `prompt_flood_*`, and `loop_script_needs_one_approval_per_item` (10 reads of 2 items give exactly 2 prompts).

## Slice 5: `run` and `inject` — done
- One approval for all references; the child receives the values in its environment; inject output files are 0600 and never overwritten without `--force`; values never appear in argv or logs (`inv9_no_secret_in_logs` canary scan, CLI tests).

## Slice 6: Writes — done
- create, edit and delete with a masked-diff prompt; values only from stdin; writes always prompt and never use grants (`inv4_grant_not_reused_for_writes`, `writes_*`, `inv6_edit_prompt_shows_masked_diff`).

## Slice 7: Hardening and release — done except items that need the human
- Fuzzing: `decode_frame` and `parse_ref` ran 60 s each with no findings (8.0M and 9.4M execs). CI runs a fuzz smoke test on every push.
- Coverage: domain, proto and daemon at 88% lines and 88% regions (`cargo llvm-cov`).
- Docs: THREAT_MODEL, BACKENDS, MIGRATION_FROM_PASS_CLI, ARCHITECTURE, README and MANUAL_TESTS (A–E).
- Release: a CI workflow that separates build, signing and publishing, with actions pinned to SHAs; a Homebrew cask skeleton; the Linux skeleton crate (fails closed, behind `experimental`).
- `cargo deny` is clean with documented exceptions.
- Blockers for a public release:
  - upstream `muon` has no license (HUMAN_TODO 6);
  - the clean-account install (MANUAL_TESTS E) needs the notarized build.

## Invariant coverage
| INV | Automated | Manual |
|---|---|---|
| 1 | `inv1_*`, proton `inv1_get_key_fails_when_locked`, contract tests | A2, B5 |
| 2 | policy and audit store tests, session file mode tests | A3, B2 |
| 3 | conformance `foreign_wrapped_key_is_rejected`, unsigned daemon refuses to start | A4 |
| 4 | `inv4_*`, domain property tests | C1, C2 |
| 5 | `inv5_*`, conformance `every_unlock_needs_fresh_approval` | A1 |
| 6 | `inv6_*`, prompt snapshots and properties | A1, D5 |
| 7 | CLI tests (only inject writes files) | D2 |
| 8 | `inv8_refuses_unverified_daemon`, production pgate vs fake daemon (exit 5) | A5 |
| 9 | `inv9_no_secret_in_logs` | D3 |
| 10 | `inv10_*` | C4, C5 |
| 11 | `inv11_*`, macOS peer-identification failure tests | A6 |
| 12 | `inv12_*`, audit unit tests | C6 |
| 13 | `inv13_*`, proto tests, fuzz targets | — |

## Totals (2026-12-13)
All crates also `cargo check` for x86_64 Linux (the macOS backend compiles empty there). 156 tests pass across the workspace (`cargo nextest run --workspace --exclude upstream-spike --features passgate-daemon/insecure-dev,passgate-cli/insecure-dev`); 3 manual macOS tests are ignored. Clippy is clean with `-D warnings` for both the fake and production feature sets. `cargo deny check` is clean.
