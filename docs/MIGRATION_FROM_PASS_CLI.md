# Migrating from Proton's pass-cli

Passgate replaces `pass-cli` for command-line use. `pass://vault/item/field` references work the same way. Field names are matched case-insensitively, as in `pass-cli`. Passgate is stricter in two ways: a title that matches more than one item is an error, and trashed items are never matched.

## Remove pass-cli
1. `pass-cli logout` (revokes the session server-side).
2. Uninstall it: `brew uninstall pass-cli`, or delete the binary if you used the install script.
3. Delete its local data: `rm -rf ~/Library/Application\ Support/proton-pass-cli/`
4. Remove its Keychain item: open Keychain Access, search for `ProtonPassCLI`, and delete the entries. Or run `security delete-generic-password -s ProtonPassCLI` until it reports that nothing was found.
5. In your Proton account settings (Security → Sessions), revoke any leftover `pass-cli` sessions.
6. Remove `PROTON_PASS_*` variables from shell profiles and CI.

## Command mapping
| pass-cli | pgate |
|---|---|
| `pass-cli login` | `pgate login` (web login only; ADR 0008) |
| `pass-cli item view pass://V/I/f` | `pgate get pass://V/I/f`, or `pgate item view pass://V/I --fields f --reveal` |
| `pass-cli run -- cmd` | `pgate run -- cmd` (one Touch ID for all references) |
| `pass-cli inject -i t -o o` | `pgate inject -i t -o o` (output mode 0600, `--force` to overwrite) |
| `pass-cli vault list` / `item list` | `pgate vault list` / `pgate item list --vault V` |
