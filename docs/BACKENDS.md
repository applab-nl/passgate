# Writing a platform backend

Passgate keeps platform security behind compile-time traits in `passgate-backend-api` (D6). There is no dynamic loading.

| Trait | Side | Guarantees it must provide |
|---|---|---|
| `ApprovalBackend` | daemon | Shows the daemon-built prompt verbatim in an OS-rendered dialog and returns success only after a fresh user action for this call (INV-1, INV-5, INV-6). |
| `KeyGuard` | daemon | Stores the 256-bit local key only in wrapped form. Unwrapping requires a fresh biometric (or equivalent) confirmation that shows the prompt, with no reuse window. Only the genuine daemon can unwrap (INV-2, INV-3). Also keeps the policy generation where only the genuine daemon can write it, readable without a prompt, cleared by `enroll` and `destroy` (INV-10, ADR 0013). |
| `PeerIdentifier` | daemon | Identifies the *parent* of the connected client using kernel data only, with pid-reuse protection. Fails on any doubt (INV-11). |
| `DaemonVerifier` | CLI | Accepts the socket peer only if it is the genuine daemon (INV-8). |

## Acceptance criteria
1. Passes `passgate_backend_api::conformance::run_all` with a `Harness` (scripted user where the platform allows it; otherwise document the manual equivalent in `docs/MANUAL_TESTS.md`).
2. Documents how it meets INV-1, 2, 3, 5, 6, 8 and 11 on its platform.
3. Selected via `cfg(target_os)` plus a cargo feature in `pgated`/`pgate`. Release CI proves the fake backend is not linked.

## Recommended Linux design (contributions welcome; skeleton in `crates/passgate-backend-linux`)
- Run `pgated` as a dedicated system user (for example `passgate`) with state in a directory only that user can read. Processes of the human user then cannot read the daemon's files or memory.
- Make the socket group-accessible. Identify clients with `SO_PEERCRED` plus a pidfd, and use the start time in `/proc/<pid>/stat` to protect against pid reuse.
- Approve via polkit with a dedicated action (for example `nl.applab.passgate.approve`). The session's polkit agent shows the daemon-built message and authenticates with a fingerprint via fprintd (or a password, configurable).
- Optional: seal the local key with the TPM (`systemd-creds` or `tss-esapi`) for protection at rest.
- `pgate` verifies the daemon by checking that the socket peer uid is the `passgate` system user.
- FIDO2 `hmac-secret` with user presence can be an additional factor, but the touch carries no context, so it must never be the only approval mechanism.
