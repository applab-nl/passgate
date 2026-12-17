# Signing and notarizing with secrets from pgate

Instructions for Claude (or a person) to set up macOS code signing and notarization in **another project**, with the secrets guarded by Passgate. Afterwards, signing and notarizing each ask for Touch ID instead of the login keychain password, and no other process running as the user can use the signing key without that approval.

The reference implementation is Passgate's own packaging (paths relative to https://github.com/applab-nl/passgate):

| File | Role |
|---|---|
| `packaging/macos/setup-release-secrets.sh` | one-time: dedicated signing keychain, password in Proton Pass, self-check |
| `packaging/macos/sign.sh` | unlock through pgate, `codesign --keychain`, lock on exit |
| `packaging/macos/notarize.sh` + `notary-submit.sh` | `notarytool` under `pgate run`, key in a private temp file |
| `packaging/macos/common.sh`, `config.env`, `config.local.env` | tracked defaults, gitignored personal values |

Adapt them; don't reinvent them. Everything below explains why they look the way they do.

## Prerequisites (check, don't assume)

- Passgate installed and logged in: `pgate status` shows the daemon `verified` and logged in. If not, stop and ask the user.
- The user is at the Mac: every pgate secret read is a Touch ID prompt. Say before each step how many prompts to expect.
- The project's Developer ID Application identity is in the login keychain: `security find-identity -v -p codesigning`. **Several identities can share a name** (same person, same or different teams). Ask which one the project uses and pin it by its **SHA-1 hash**, never by name.
- The notary API key (App Store Connect → Integrations → Team Keys, Developer role). Ask the user where it is. Usually it already lives in a Proton Pass item with fields such as `Private Key`, `Key ID` and `Issuer ID`. Use the item as it is; don't ask the user to restructure it.

Never print a secret, never put one in argv, never commit one. Personal values (team id, identity hash, `pass://` references) go into a gitignored `config.local.env`, sourced after the tracked `config.env`.

## Signing: a dedicated keychain per identity

The signing key moves into its own keychain, for example `~/Library/Keychains/<project>-signing.keychain-db`. Its random password lives in Proton Pass, and the keychain stays locked except while signing. Use **one keychain and one Pass item per project or identity**, so a build of one project can unlock only its own key.

One-time setup (the user runs it in a normal Terminal; see `setup-release-secrets.sh`):

1. Read the password item with `pgate get pass://<vault>/<item>/password`. Exit code 6 means not found: generate `openssl rand -hex 32` and store it with `printf '%s\n' "$PW" | pgate item create --vault <vault> --type login --title <item> --password-stdin`. Store before creating the keychain, so the password is never lost. Reusing an existing item makes the script safe to rerun.
2. Create, configure and unlock the keychain via `security -i` (see the pitfalls below), then `security set-keychain-settings -l -u -t 300 <kc>` and add it to the user search list, keeping the existing entries.
3. `security export -k login.keychain-db -t identities -f pkcs12 -P <throwaway> -o <private tmp>`. macOS asks for the login password, once per identity: this is the user's last password prompt. Import with `-T /usr/bin/codesign`, then delete every identity in the new keychain whose hash isn't the pinned one. List them with `security find-identity <keychain>`, without `-v` or `-p codesigning`: the export also copies expired identities and ones that cannot sign code, and an expired one's line ends in `(CSSMERR_TP_CERT_EXPIRED)`. Then check that exactly the pinned identity is left. A name pin is resolved to its hash first and refused if several valid identities share the name.
4. `set-key-partition-list -S apple-tool:,apple:,codesign: -s -k <pw> <kc>` (via `security -i`), then lock.
5. **Self-check**: fetch the password again with `pgate get` and unlock with it. Fail loudly if that doesn't work, before writing `config.local.env`. A mismatch otherwise only shows up at release time.
6. Append `SIGNING_KEYCHAIN=...` and `SIGNING_KEYCHAIN_PASSWORD_REF=pass://...` to `config.local.env`.

Every signing run (see `sign.sh`):

```sh
trap 'security lock-keychain "$SIGNING_KEYCHAIN"' EXIT
PW="$(pgate get "$SIGNING_KEYCHAIN_PASSWORD_REF")"
printf 'unlock-keychain -p "%s" "%s"\n' "$PW" "$SIGNING_KEYCHAIN" | security -i
unset PW
codesign --force --options runtime --timestamp --sign "$SIGNING_IDENTITY" --keychain "$SIGNING_KEYCHAIN" <target>
```

Under `set -u` on macOS bash 3.2, expand an optional args array as `${KC[@]+"${KC[@]}"}`. Keep a fallback to the login keychain when `SIGNING_KEYCHAIN` is unset, so a fresh checkout still builds.

Once a release has signed successfully from the new keychain, suggest deleting the identity from the login keychain (`security delete-identity -Z <hash> login.keychain-db`), with a `.p12` backup in Proton Pass first. Ask before deleting; never do it unasked.

## Notarizing: `pgate run` with references

`pgate run` resolves every environment variable whose value is a `pass://` reference, after one Touch ID. Vault and item names may contain spaces and dots.

```sh
NOTARY_KEY="pass://<vault>/<item>/Private Key" \
NOTARY_KEY_ID="pass://<vault>/<item>/Key ID" \
NOTARY_ISSUER_ID="pass://<vault>/<item>/Issuer ID" \
  pgate run -- packaging/macos/notary-submit.sh <zip>
```

`notary-submit.sh` writes the key into a `mktemp -d` directory under `umask 077`, removed by `trap ... EXIT`, because `notarytool --key` only takes a path. It accepts the key as PEM, with or without line breaks (a single-line field may have flattened them, so it rebuilds the PEM: strip headers and whitespace, `fold -w 64`, add `-----BEGIN/END PRIVATE KEY-----`), or as base64. Submit with `--key --key-id --issuer --wait`, then `stapler staple` and `spctl -a -vv`.

To check the references without revealing anything, print only shapes inside `pgate run`: whether the key contains `-----BEGIN`, its line count, the Key ID length (10) and the Issuer ID length (36).

## Pitfalls we hit (don't repeat them)

- **`security` reads passwords from the terminal, not from stdin.** `printf pw | security unlock-keychain kc` works in a non-interactive shell (so it passes your test), but in the user's Terminal it prompts and waits. Always send commands through `security -i`: `printf 'unlock-keychain -p "%s" "%s"\n' "$PW" "$KC" | security -i`. The password then appears neither in argv nor at a prompt, and a wrong password still gives a non-zero exit code (51). Refuse passwords containing `"` or `\`.
- **Don't touch the locked keychain to "check" it.** `security show-keychain-info` or `find-identity` on it pops up a GUI password dialog the user can't answer. If that happens, tell them to click Cancel. Check through pgate, or only check that the file exists.
- **pgate exit codes**: 3 denied or cancelled, 4 daemon not reachable, 6 not found, 7 not logged in. Branch on them; don't treat every failure alike.
- **zsh**: unquoted heredocs and `(scope)` in commit messages can glob. Write commit messages to a file and use `git commit -F`.
- `pgate item create --password-stdin` reads **one line**, so multi-line secrets must be stored base64 or pasted in the Proton Pass app.
- A CI release workflow that triggers on tags runs, and fails, when you push a tag from a local release. Guard it (for example `if: vars.APPLE_TEAM_ID != ''`) or remove it.

## Done when

- `sign.sh` signs with one Touch ID and no password prompt, and the keychain is locked afterwards.
- `notarize.sh` notarizes with one Touch ID; the result is "Notarized Developer ID" (`spctl -a -vv`).
- `config.local.env` is gitignored, and no secret, identity name or team id appears in tracked files.
- The project's release docs describe the one-time setup and the expected prompts.
