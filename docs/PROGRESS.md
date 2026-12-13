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

## Slice 2: macOS backend
- In progress.

## Slice 3: Real Proton read path
- In progress.

## Slices 4-7
- Grants, policy, audit (slice 4), and run/inject (slice 5) and writes (slice 6) on the fake vault, are implemented and tested as part of the skeleton. Each slice is verified again below once the real backends are wired in.
