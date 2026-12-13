# 0007: LaunchAgent with RunAtLoad and KeepAlive

- Status: accepted (2026-12-13)

## Context
Section 6.5 prefers on-demand start via launchd socket activation if that is workable.

## Decision
v1 runs `pgated` as a LaunchAgent with `RunAtLoad` and `KeepAlive`, and the daemon binds its own socket in the 0700 state directory.

## Consequences
- Socket activation needs `launch_activate_socket` FFI, which would add `unsafe` and a second socket ownership model for little gain: an idle daemon holds no key and almost no memory.
- If socket activation is added later, it goes in `passgate-backend-macos` behind the same `bind` step.
