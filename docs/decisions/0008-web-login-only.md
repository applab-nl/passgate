# 0008: Web login only

- Status: accepted (2026-12-13)

## Context
Upstream password/SRP/TOTP login lives in `pass::internal`. That module is gated by the `internal` feature and is not part of the public source.

## Decision
`pgate login` uses the web login fork flow. The daemon sends the URL to `pgate`, which prints it and opens the browser. The daemon then polls for up to 10 minutes, so login connections get an 11-minute budget. If the account needs a Proton Pass extra password, it is relayed as a hidden prompt over IPC.

## Consequences
No password ever passes through Passgate. Headless machines need a browser on any device to complete the login.
