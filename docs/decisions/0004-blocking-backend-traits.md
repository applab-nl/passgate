# 0004: Synchronous backend traits

- Status: accepted (2026-12-13)

## Context
Touch ID and Secure Enclave calls block until the user acts.

## Decision
`ApprovalBackend`, `KeyGuard`, `PeerIdentifier` and `DaemonVerifier` are synchronous `Send + Sync` traits. The daemon calls approval and key methods through `tokio::task::spawn_blocking` with a 60 s timeout. A late result after the timeout is dropped, and the key it may carry is zeroized on drop. Peer identification is quick and runs in `block_in_place`.

## Consequences
Backends stay free of async runtimes, which makes FFI simpler. A timed-out OS prompt can stay on screen until the OS dismisses it, but its result is never used.
