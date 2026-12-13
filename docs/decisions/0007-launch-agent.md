# 0007: Background agent registered by the app (SMAppService), RunAtLoad and KeepAlive

- Status: accepted (2026-12-13), revised the same day

## Context
Section 6.5 prefers on-demand start through launchd socket activation, if that is workable. The first version installed a classic plist in `~/Library/LaunchAgents`. macOS records such a "legacy agent" under the signing certificate's name. For an individual Developer ID that is the owner's personal name, which then appears in the "App Background Activity" notification and in Login Items & Extensions. `AssociatedBundleIdentifiers` did not re-assign the existing record.

## Decision
- The agent plist ships inside the signed bundle at `Passgate.app/Contents/Library/LaunchAgents/nl.applab.passgate.plist`. It uses `BundleProgram` (`Contents/MacOS/pgated`), `RunAtLoad`, `KeepAlive` and `ProcessType=Interactive`.
- The app registers the plist itself through `SMAppService.agent(plistName:)`: `pgated --register`, `--unregister` and `--agent-status`. `install-dev.sh`, `uninstall.sh` and the Homebrew cask call these. Registration runs as the user, never as root.
- The daemon binds its own socket in the 0700 state directory, as before. No socket activation.

## Consequences
- macOS attributes the background item to Passgate.app. The plist is covered by the code signature, so it cannot be edited without breaking the signature.
- Registration only works when run from inside the bundle, because `SMAppService` uses the main bundle. `--register` reports `NotFound` otherwise.
- If the user turns the item off in Login Items, the status becomes `RequiresApproval` and `pgate` exits with "daemon not reachable" (4) until the item is turned back on.
- Socket activation would need `launch_activate_socket` FFI and a second socket ownership model, for little gain: an idle daemon holds no key and almost no memory.
- The signing certificate's name still appears in the code signature itself (`codesign -dv`, Gatekeeper). Only an Organization developer account changes that.
