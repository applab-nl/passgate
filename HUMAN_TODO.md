# HUMAN_TODO

Steps only the owner can do. Each has exact commands and says where the result goes. Everything else is automated or prepared.

## 1. Apple signing material (blocks slice 2 manual tests and releases)

1. Find your **Team ID**: https://developer.apple.com/account → Membership details. Put it in `packaging/macos/config.env` as `TEAM_ID=XXXXXXXXXX`.
2. Make sure a **Developer ID Application** certificate is in your login keychain:
   `security find-identity -v -p codesigning | grep "Developer ID Application"`
   Copy the full quoted name into `SIGNING_IDENTITY="Developer ID Application: Your Name (TEAMID)"` in `config.env`.
3. **Confirm the bundle id prefix** (default `nl.architectancy.passgate`). If you change it, update `BUNDLE_ID`/`DAEMON_ID`/`CLI_ID` in `config.env` **and** the constants in `crates/passgate-domain/src/naming.rs`.
4. **Developer ID provisioning profile** with the keychain access group. The Secure Enclave key lives in the data-protection keychain under `TEAMID.nl.architectancy.passgate`, and that needs a profile:
   - developer.apple.com → Certificates, IDs & Profiles → Identifiers → **+** → App IDs → App, Bundle ID (explicit) `nl.architectancy.passgate`, then save.
   - Profiles → **+** → Distribution → **Developer ID**. Pick that App ID and your Developer ID certificate, then download it.
   - Save it as `packaging/macos/embedded.provisionprofile` (gitignored).
5. **Notary credentials**:
   `xcrun notarytool store-credentials passgate-notary --apple-id you@example.com --team-id TEAMID`
   Use an app-specific password from appleid.apple.com, or `--key/--key-id/--issuer` for an App Store Connect API key. The profile name must match `NOTARY_PROFILE` in `config.env`.
6. Build, sign, install:
   ```
   packaging/macos/build-app.sh && packaging/macos/sign.sh && packaging/macos/install-dev.sh
   ```
   Then run `docs/MANUAL_TESTS.md` sections A (macOS backend) and B (Proton).

## 2. Proton test account (blocks slice 3 E2E)

- Strongly preferred: a separate Proton account or at least a separate vault named `PassgateTest` with an item `Sample` holding a `password` field. Never use your main vault for E2E.
- E2E runs only by hand: `pgate login` with the signed build, then
  `PASSGATE_E2E=1 PASSGATE_E2E_REF="pass://PassgateTest/Sample" cargo test -p passgate-proton --test e2e -- --nocapture`
  (the test reuses the session that `pgate login` stored. See MANUAL_TESTS.md B).
- Optional upstream spike (insecure, throwaway key): `cargo run -p upstream-spike`. It prints a login URL and lists vault names. Use the test account.

## 3. Physical Touch ID tests

Follow `docs/MANUAL_TESTS.md`: prompt content, cancel, grant reuse in a loop, fingerprint re-enrolment invalidates the key, a re-signed daemon cannot use the key, a fake socket is refused, and a clean-account install.

## 4. GitHub repository

The remote `origin` is set to `https://github.com/dviersel/passgate.git`. Nothing has been pushed. Decide visibility (default: private until slice 7, then public) and push when ready. CI (`.github/workflows/ci.yml`) runs on push.

## 5. Homebrew tap (release)

Create `dviersel/homebrew-tap`, copy `packaging/homebrew/passgate.rb` to `Casks/passgate.rb`, and fill in the version and sha256 printed by `notarize.sh`.

## 6. Upstream license clarification (blocks public binary releases)

`cargo deny` found that `muon 7.1.0`, `muon-rest 0.1.0` and `proton-os-interface 0.4.3` (Proton's HTTP/API client on `rust-registry.proton.me`, pulled in by `pass`) have **no license field and no license file**. `pass`, `pass-db`, `pass-fs` and `proton-pass-*` are GPL-3.0 (repository LICENSE). `proton-crypto*`, `proton-srp`, `proton-rpgp` and `gopenpgp-sys` are MIT. Building from source is fine for personal use. Before distributing binaries, ask Proton under which license `muon` is distributed (for example in a GitHub issue on protonpass/pass-cli, or via Proton support), then update `deny.toml` (`[[licenses.clarify]]`) to match.

Also accepted for now, all inside Proton's crypto stack (`deny.toml` lists them with reasons): RUSTSEC-2023-0071 (rsa Marvin), RUSTSEC-2025-0144, RUSTSEC-2026-0387 and RUSTSEC-2026-0620. Re-check on every upstream bump.
