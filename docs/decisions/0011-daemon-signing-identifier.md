# 0011: The daemon's signing identifier is the bundle id

- Status: accepted (2026-12-13)

## Context
HANDOVER section 1 planned a separate code-signing identifier for the daemon (`<prefix>.daemon`). `pgated` is the main executable of `Passgate.app` (`CFBundleExecutable`). A bundle's code signature is stored in its main executable, so signing the bundle replaces whatever identifier `pgated` was signed with. The first signed build showed this: `pgated` ended up as `nl.applab.passgate`, and the `.daemon` requirement failed.

## Decision
`DAEMON_SIGNING_ID` equals `BUNDLE_ID` (`nl.applab.passgate`). `sign.sh` signs the bundle once, with the entitlements, and does not sign `pgated` separately. `pgate` keeps its own identifier (`nl.applab.passgate.cli`).

## Consequences
- The INV-8 requirement is `anchor apple generic and certificate leaf[subject.OU] = "<TEAM>" and identifier "nl.applab.passgate"`. It is still unambiguous: only the daemon carries this identifier under our team.
- This matches the App ID and the provisioning profile, so the keychain access group needs no extra setup.
- `DAEMON_ID` in `packaging/macos/config.env` is no longer used.
