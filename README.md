# Passgate

**A Touch ID gated command-line client for Proton Pass. Unofficial, not affiliated with Proton AG.**

Passgate (`pgate`) lets scripts, shells and AI coding agents use secrets from Proton Pass. **No local process can read, list or change anything without you confirming it with Touch ID.** Every confirmation shows exactly which process asks, for which items, and for what.

It is an alternative to Proton's official `pass-cli`. `pass-cli` stores its session key in the login keychain, so any process running as you, AI agents included, can read all your secrets without asking.

> Trust the Touch ID dialog, not the terminal. The dialog text is written by the signed daemon. Terminal output can be faked by anything running as you.

## How it works

```
agents / scripts / shells ──> pgate (thin, untrusted) ──unix socket, verified──> pgated (signed, hardened)
                                                                                    │  policy, grants, audit
                                                                                    │  Touch ID + Secure Enclave
                                                                                    └─ Proton API (end-to-end encrypted)
```

- `pgated` runs from a signed, notarized `Passgate.app`. It holds your Proton session encrypted under a key that only the **Secure Enclave** can unwrap, and only after **Touch ID** (`biometryCurrentSet`).
- `pgate` stores nothing. Before sending a request it checks that the process behind the socket is the genuine, signed daemon.
- Each request is approved separately. The Touch ID dialog shows the operation, every item, the requesting process with its code signature and pid, and its parent chain:
  ```
  Passgate is trying to read password of "GitHub" (Work)
  ⌨ zsh · Apple · com.apple.zsh · pid 49953
  ↳ claude ← Terminal
  ```
  Signed requesters always show their verified signing identifier, so a renamed copy of a signed binary cannot pass for another program. Unsigned requesters are flagged with `⚠️ … · UNSIGNED`. A long parent chain keeps its nearest process and its origin (such as `Terminal`) and leaves out the middle, so wrapper processes cannot hide where a request came from. In vault, item and process names, these markers and any look-alike symbols (including emoji) are shown escaped as `\u{…}`, so a name cannot imitate them. Long names are shortened field by field, so the signer, `UNSIGNED`, pid and command are always visible; long paths and commands keep their start and end.
- **Grants**: after you approve a read, *the same process* may repeat *the same read* without prompting for up to 60 s (configurable from 0 to 300 s). Writes, policy changes, login and logout always prompt.
- A process that cancels 3 prompts within 60 s is auto-denied for 60 s, so an agent cannot spam you until you tap out of habit.
- Every decision goes into a tamper-evident audit log (HMAC hash chain). Secret values are never logged.

## Install

Requirements: macOS 13 (Ventura) or later on Apple silicon, Touch ID with at least one enrolled finger, and a Proton account with Proton Pass.

With Homebrew:

```sh
brew install --cask dviersel/tap/passgate
```

This installs the app and registers its background agent. It also puts `pgate` in `/usr/local/bin`, owned by root, and asks for your password to do so. It refuses if that folder is writable by your user, and it checks `pgate`'s signature first.

Or by hand:

1. Download `Passgate-<version>.zip` from [GitHub Releases](https://github.com/dviersel/passgate/releases) and check it against the `.sha256` file next to it.
2. Unzip it and install both parts owned by root, so that a process running as you cannot replace them:
   ```sh
   sudo ditto Passgate.app /Applications/Passgate.app
   sudo install -m 0755 -o root -g wheel pgate /usr/local/bin/pgate
   /Applications/Passgate.app/Contents/MacOS/pgated --register   # starts the background daemon
   pgate status                                                  # should report the daemon as verified
   ```
   macOS then lists Passgate under System Settings → General → Login Items & Extensions.

Both binaries are signed with a Developer ID and notarized by Apple.

### Build from source

Passgate only works when it is signed, because the CLI and the daemon check each other's code signature. To build it yourself you need your own Apple Developer ID. See [docs/RELEASING.md](docs/RELEASING.md), then:

```sh
packaging/macos/build-app.sh && packaging/macos/sign.sh && packaging/macos/install-dev.sh
```

For development without signing, `cargo nextest run --workspace --features passgate-daemon/insecure-dev,passgate-cli/insecure-dev` runs the test suite against a fake backend.

### Uninstall

Log out first. Logging out revokes the Proton session and deletes the Secure Enclave key, and it needs the daemon, so do it before removing anything:

```sh
pgate logout
brew uninstall --cask --zap passgate      # Homebrew; --zap also deletes ~/Library/Application Support/Passgate
packaging/macos/uninstall.sh              # manual or source installs: logs out, then removes everything
```

## Quick start

```sh
pgate login                                   # web login in your browser; enrols the Secure Enclave key
pgate get pass://Work/GitHub/password         # Touch ID, then prints the value (no newline)
pgate run --env-file .env -- npm run deploy   # one Touch ID for every pass:// value in .env and the environment
pgate inject -i config.tpl -o config.yml      # fills {{ pass://... }} placeholders; output file is mode 0600
pgate item list --vault Work                  # Touch ID
pgate env import .env --vault Work            # checklist, one Touch ID; moves the values into an item, rewrites .env
pgate status                                  # no Touch ID; shows no item data
```

All commands: `login`, `logout`, `status`, `vault list`, `item list|view|create|edit|delete`, `get`, `run`, `inject`, `env import`, `policy show|set`, `audit tail`, `completions`. Add `--json` for machine-readable output. Secret values are never accepted as arguments: `item create --password-stdin` and `item edit --set password=-` read them from stdin.

`item create --type login|note|custom` picks the item type (default `login`). A `custom` item is Proton Pass's "Other" type: a title, a note (from `--password-stdin`) and nothing else.

### Moving an env file into Proton Pass

```sh
pgate env import .env.local --vault Work [--title "myapp .env.local"] [--type custom|login|note]
```

`env import` moves the literal values of an env file into one new item, then rewrites the file so `pgate run --env-file` reads them from Proton Pass:

1. It lists every `KEY=VALUE` line in a checklist showing the name, the value's length and a shape hint (`looks random`, `URL with credentials`, `number`, …), never the value. Likely secrets are pre-ticked; public-by-design names (`NEXT_PUBLIC_*`, `*_ANON_KEY`, …) are not. Space toggles, `a` toggles all, Enter confirms, Esc aborts.
2. One Touch ID prompt shows the vault, title, type and the field names. On approval the daemon creates the item (default type `custom`, title `<directory> <file name>`) with one hidden field per selected value and the note `Imported from <path>`. With `--type login` it stores no note, since Proton Pass gives a login item none.
3. The original file is copied to `<file>.pgate-backup` (mode 0600). Each selected value is replaced by `"pass://<vault>/<title>/<KEY>"`; comments, order and unselected lines stay byte for byte. The rewritten file is mode 0600.

It refuses before the prompt when there is no terminal (an agent cannot run it), when `pgate run` could not load the file, when the backup already exists, or when the file is in a git work tree and the backup would not be ignored (add `*.pgate-backup` to `.gitignore`). It also refuses when the vault already has an item with that title. Lines that are already `pass://` references, empty values and values another loader might read differently (inline `#` comments, `$VAR` expansion, backslash escapes) are never moved. Delete the backup once `pgate run --env-file <file> -- …` works.

### Shell completion

`pgate completions <shell>` prints a completion script for `bash`, `zsh`, `fish`, `elvish` or `powershell`. It completes commands, flags and file paths. It never completes vault or item names, because listing them needs Touch ID.

```sh
# zsh: any directory on $fpath; run `compinit` after adding it
pgate completions zsh > ~/.zsh/completions/_pgate
# bash (needs bash-completion)
pgate completions bash > ~/.local/share/bash-completion/completions/pgate
# fish
pgate completions fish > ~/.config/fish/completions/pgate.fish
```

Generate the script again after upgrading Passgate to pick up new commands.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | error |
| 2 | usage error |
| 3 | denied (not approved, cancelled, timed out, rate limited, disabled by policy) |
| 4 | daemon not reachable |
| 5 | daemon failed verification: refusing to talk to it |
| 6 | vault, item or field not found |
| 7 | not logged in |
| 8 | invalid request |

### Policy

```
pgate policy show
pgate policy set grant-ttl 0        # every read prompts
pgate policy set allow-run false    # disable run/inject
pgate policy set allow-writes false
pgate policy set prompt-sound Glass  # chime while a Touch ID prompt waits
pgate policy set prompt-sound-repeat 5  # repeat every 5 s until the prompt ends
```

Changing the policy needs Touch ID. The policy file is authenticated: if it is edited or deleted, the daemon falls back to the strictest policy.

| Setting | Default | Values |
|---|---|---|
| `grant-ttl` | 60 | 0 to 300 seconds |
| `allow-run` | true | `true`, `false` |
| `allow-writes` | true | `true`, `false` |
| `prompt-sound` | `off` | `off`, or a macOS system sound: Basso, Blow, Bottle, Frog, Funk, Glass, Hero, Morse, Ping, Pop, Purr, Sosumi, Submarine, Tink |
| `prompt-sound-repeat` | 0 | 0 (play once) or 5 to 55 seconds |

The sound plays only while the Touch ID dialog is on screen. The dialog closes when the 60 s approval timeout fires, and the sound stops with it.

## Security model in short

Protected against: any process running as you, including AI coding agents with full shell access, malicious packages and compromised dev tools. Read `docs/THREAT_MODEL.md` for the details and the limits:

- A secret handed to a process is in that process (and, with `run`, in the child's environment).
- An approved grant can be used by the same process until it expires.
- If you approve blindly, nothing protects you. Read the dialog.
- Root, kernel compromise, physical attacks on an unlocked Mac and a compromised Proton are out of scope.
- **The Proton Pass desktop app and browser extension are separate access paths. Passgate does not protect them.**
- If you change your enrolled fingerprints, the key becomes invalid: run `pgate logout` and `pgate login`. Passcode fallback is deliberately disabled.

## Status

Early release (0.1). macOS on Apple silicon only. A Linux backend is possible: see `docs/BACKENDS.md`. The manual hardware tests that are still open are listed in `docs/MANUAL_TESTS.md`.

## Documentation

- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): what Passgate protects against, and what it doesn't
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): the crates, the daemon and the trust boundaries
- [docs/decisions/](docs/decisions/): architecture decision records
- [docs/MIGRATION_FROM_PASS_CLI.md](docs/MIGRATION_FROM_PASS_CLI.md): moving from Proton's `pass-cli`
- [docs/RELEASING.md](docs/RELEASING.md): signing, notarizing and releasing, and the known licence risk
- [docs/MANUAL_TESTS.md](docs/MANUAL_TESTS.md): the hardware checks that CI cannot run

## License

GPL-3.0-or-later (required by Proton's `pass` library, which Passgate builds on). Some of Proton's upstream crates declare no licence; see [docs/RELEASING.md](docs/RELEASING.md#known-release-risks). Proton and Proton Pass are trademarks of Proton AG. This project is not affiliated with or endorsed by Proton AG.
