# 0005: Audit records while locked are buffered

- Status: accepted (2026-12-13)

## Context
INV-12 requires an HMAC hash-chained audit log keyed from the local key. Many decisions happen while the key is not in memory (a cancelled prompt, for example), and any key stored without biometric protection would let other processes forge records.

## Decision
- Events are queued in memory (at most 10,000) and appended at the next unlock, before the request is served.
- An authenticated head file (MAC of the last record) detects truncation.
- `pgate audit tail` verifies the whole chain and prepends a `WARNING:` line describing the first problem it finds.

## Consequences
- Events queued while locked are lost if the daemon dies before the next unlock. This is documented in `THREAT_MODEL.md`.
- Rolling back both the log and the head file to an older consistent pair is not detected. This is also documented.
