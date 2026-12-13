# HUMAN_TODO

Steps only the owner can do. Each has exact commands and says where the result goes. Everything else is automated or prepared.

## 1. Apple signing material (blocks slice 2 manual tests and releases)

1. Find your **Team ID**: https://developer.apple.com/account → Membership details. Put it in `packaging/macos/config.env` as `TEAM_ID=XXXXXXXXXX`.
2. Make sure a **Developer ID Application** certificate is in your login keychain:
   `security find-identity -v -p codesigning | grep "Developer ID Application"`
   Copy the full quoted name into `SIGNING_IDENTITY="Developer ID Application: Your Name (TEAMID)"` in `config.env`.
3. **Bundle id prefix:** `nl.applab.passgate` (confirmed). If it ever changes, update `BUNDLE_ID`/`DAEMON_ID`/`CLI_ID` in `config.env` **and** the constants in `crates/passgate-domain/src/naming.rs`.
4. **Developer ID provisioning profile** with the keychain access group. The Secure Enclave key lives in the data-protection keychain under `TEAMID.nl.applab.passgate`, and that needs a profile:
   - developer.apple.com → Certificates, IDs & Profiles → Identifiers → **+** → App IDs → App, Bundle ID (explicit) `nl.applab.passgate`, then save.
   - Profiles → **+** → Distribution → **Developer ID**. Pick that App ID and your Developer ID certificate, then download it.
   - Save it as `packaging/macos/embedded.provisionprofile` (gitignored).
5. **Notary credentials** (App Store Connect API key; no password needed):
   1. Go to https://appstoreconnect.apple.com/access/integrations/api, open **Team Keys** and click **+**. Name it `passgate-notary` and give it the **Developer** role.
   2. Download the `.p8` file. Apple lets you download it **only once**. Keep it outside the repo, for example `~/.appstoreconnect/AuthKey_<KEYID>.p8` (`chmod 600` it).
   3. Note the **Key ID** (in the key's row) and the **Issuer ID** (the UUID at the top of the page).
   4. Store the credentials in your login keychain:
      ```
      xcrun notarytool store-credentials passgate-notary \
        --key ~/.appstoreconnect/AuthKey_<KEYID>.p8 \
        --key-id <KEYID> \
        --issuer <ISSUER-UUID>
      ```
      The profile name must match `NOTARY_PROFILE` in `config.env` (default `passgate-notary`).
   5. Check: `xcrun notarytool history --keychain-profile passgate-notary` prints an empty list, not an error.

   The same Key ID, Issuer ID and `.p8` are the release workflow's `NOTARY_KEY_ID`, `NOTARY_ISSUER_ID` and `NOTARY_KEY_P8_BASE64` (`base64 -i AuthKey_<KEYID>.p8`) GitHub secrets.
6. Build, sign, install:
   ```
   packaging/macos/build-app.sh && packaging/macos/sign.sh && packaging/macos/install-dev.sh
   ```
   Then run `docs/MANUAL_TESTS.md` sections A (macOS backend) and B (Proton).

## 2. Proton test account (blocks slice 3 E2E)

- Strongly preferred: a separate Proton account or at least a separate vault named `PassgateTest` with an item `Sample` holding a `password` field. Never use your main vault for E2E.
- E2E of the Proton adapter (no Apple signing needed; uses an INSECURE throwaway key, so test account only):
  ```
  cargo run -p upstream-spike -- login --e2e-dir /tmp/passgate-e2e     # opens a web login URL, lists vault names, writes e2e.key (0600)
  PASSGATE_E2E=1 PASSGATE_E2E_DIR=/tmp/passgate-e2e PASSGATE_E2E_REF="pass://PassgateTest/Sample/password" \
    cargo test -p passgate-proton --test e2e_contract -- --nocapture
  ```
  Afterwards, revoke the session in Proton account settings and run `rm -rf /tmp/passgate-e2e`.
- After the signed build is installed: `pgate login` and MANUAL_TESTS section B.

## 3. Physical Touch ID tests

Follow `docs/MANUAL_TESTS.md`: prompt content, cancel, grant reuse in a loop, fingerprint re-enrolment invalidates the key, a re-signed daemon cannot use the key, a fake socket is refused, and a clean-account install.

## 4. GitHub repository

The remote `origin` is set to `https://github.com/dviersel/passgate.git`. Nothing has been pushed. Decide visibility (default: private until slice 7, then public) and push when ready. CI (`.github/workflows/ci.yml`) runs on push.

## 5. Homebrew tap (release)

Create `dviersel/homebrew-tap`, copy `packaging/homebrew/passgate.rb` to `Casks/passgate.rb`, and fill in the version and sha256 printed by `notarize.sh`.

## 6. Upstream license clarification (blocks public binary releases)

`cargo deny` found that `muon 7.1.0`, `muon-rest 0.1.0` and `proton-os-interface 0.4.3` (Proton's HTTP/API client on `rust-registry.proton.me`, pulled in by `pass`) have **no license field and no license file**. `pass`, `pass-db`, `pass-fs` and `proton-pass-*` are GPL-3.0 (repository LICENSE). `proton-crypto*`, `proton-srp`, `proton-rpgp` and `gopenpgp-sys` are MIT. Building from source is fine for personal use. Before distributing binaries, ask Proton under which license `muon` is distributed (for example in a GitHub issue on protonpass/pass-cli, or via Proton support), then update `deny.toml` (`[[licenses.clarify]]`) to match.

Also accepted for now, all inside Proton's crypto stack (`deny.toml` lists them with reasons): RUSTSEC-2023-0071 (rsa Marvin), RUSTSEC-2025-0144, RUSTSEC-2026-0387 and RUSTSEC-2026-0620. Re-check on every upstream bump.
