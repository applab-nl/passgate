# 0001: CBOR for IPC payloads

- Status: accepted (2026-12-13)

## Context
Section 6.4 asks for length-prefixed frames with CBOR or postcard and strict decoding (unknown fields rejected, INV-13).

## Decision
Use CBOR via `ciborium`. Every frame is `{v, msg}`. The decoder first reads the envelope into `ciborium::Value`, rejects trailing bytes and wrong versions, then deserializes `msg` with `#[serde(deny_unknown_fields)]` on every struct.

## Consequences
- postcard is positional and cannot tell an unknown field from the next value, so it cannot honour `deny_unknown_fields`. CBOR is self-describing and can.
- Frames are a little larger. That doesn't matter at one request per connection.
- `pass://` references are validated during deserialization (`ItemRef` is `try_from = "String"`), so invalid references never reach the daemon logic.
