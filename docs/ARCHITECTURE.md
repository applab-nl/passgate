# Architecture

See HANDOVER.md section 6 for the original design. Summary of what is built:

| Crate | Role |
|---|---|
| `passgate-domain` | Pure rules: `ItemRef` parser, `Operation`, `evaluate`, grants (`GrantSet`, `GrantClass`), `Policy`, `prompt_for`, `CancellationLimiter`, audit events. No I/O. |
| `passgate-proto` | CBOR frames `{v, msg}`, 1 MiB cap, strict decoding, `SecretValue`, default paths. |
| `passgate-backend-api` | `ApprovalBackend`, `KeyGuard`, `PeerIdentifier`, `DaemonVerifier`, `VaultPort`, `KeyCell`, `LocalKey`, conformance suite. |
| `passgate-backend-macos` | Touch ID (`LAContext`), Secure Enclave wrap/unwrap, `LOCAL_PEERTOKEN` peer identification, code-signing checks. |
| `passgate-backend-fake` | INSECURE scriptable backend for tests and `insecure-dev` builds. |
| `passgate-backend-linux` | Skeleton only (see BACKENDS.md). |
| `passgate-proton` | `VaultPort` on top of Proton's `pass` + `pass-db`. |
| `passgate-daemon` | `pgated`: connection handling, access control (`access.rs`), handlers, policy store, audit log. |
| `passgate-cli` | `pgate`: thin client. |
| `passgate-testkit` | `FakeVault`, canary secrets, `VaultPort` contract tests. |

## Request flow
1. `pgate` connects to `pgated.sock` (0700 directory, 0600 socket), verifies the daemon (INV-8) and sends one `Request`.
2. `pgated` identifies the requester from the kernel (audit token → parent process → code signature) and reads the request within 5 s.
3. `Request` → `Operation`. `evaluate` returns one of three outcomes:
   - Allow from a grant: the key is already in memory, serve.
   - Deny: policy disables the operation, or the requester is rate limited.
   - Needs approval: one prompt at a time and at most 4 queued; `KeyGuard::unlock(prompt)` (Touch ID + Secure Enclave decrypt) puts the key in the `KeyCell`, the policy MAC is verified, and a grant is created for reads.
4. The vault adapter serves the request. Audit events are appended; while locked they are buffered.
5. When no grant is alive and no request is active, the key is zeroized and the vault adapter drops its caches (`on_lock`).

## Files in the state directory (`~/Library/Application Support/Passgate`, 0700)
`pgated.sock`, `local.key.wrapped` (SE-wrapped local key), `policy.json` (HMAC), `audit.log` + `audit.head` (HMAC chain), `proton/` (session and SQLCipher DB encrypted with the local key, plus upstream key files encrypted by `pass`).
