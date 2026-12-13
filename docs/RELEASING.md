# Building, signing and releasing

Passgate's security depends on code signing. The daemon checks the CLI's signature, the CLI checks the daemon's, and the Secure Enclave key is bound to the signed daemon. So every build you run yourself must be signed with a Developer ID. These steps need an Apple Developer account and a Mac with Apple silicon.

## 1. Signing material (once)

1. Find your **Team ID** at https://developer.apple.com/account under Membership details.
2. Make sure a **Developer ID Application** certificate is in your login keychain:
   `security find-identity -v -p codesigning | grep "Developer ID Application"`
3. Create `packaging/macos/config.local.env`. It is gitignored and overrides `config.env`:
   ```sh
   TEAM_ID=XXXXXXXXXX
   SIGNING_IDENTITY=<SHA-1 hash or full name from step 2>
   ```
4. **Bundle id prefix**: `nl.applab.passgate`. If you change it, update `BUNDLE_ID` and `CLI_ID` in `config.env` **and** the constants in `crates/passgate-domain/src/naming.rs`.
5. **Developer ID provisioning profile** with the keychain access group. The Secure Enclave key lives in the data-protection keychain under `TEAMID.nl.applab.passgate`, which needs a profile:
   - developer.apple.com → Certificates, IDs & Profiles → Identifiers → **+** → App IDs → App, explicit Bundle ID `nl.applab.passgate`.
   - Profiles → **+** → Distribution → **Developer ID**. Pick that App ID and your certificate, then download the profile.
   - Save it as `packaging/macos/embedded.provisionprofile` (gitignored).
6. **Notary API key**: at https://appstoreconnect.apple.com/access/integrations/api, open **Team Keys** and add a key with the **Developer** role. Download the `.p8` (Apple lets you do this only once) to `~/.appstoreconnect/private_keys/AuthKey_<KEYID>.p8`, run `chmod 600` on it, and note the **Issuer ID**.

## 2. Secrets through Passgate (once, recommended)

Once Passgate is installed and `pgate login` has been done, it can guard its own release secrets. After this setup, signing and notarizing each ask for Touch ID instead of your login password.

**Notary key.** Keep the API key in a Proton Pass item and point `config.local.env` at its fields:

```sh
NOTARY_KEY_REF="pass://<vault>/<item>/Private Key"      # the .p8 contents (PEM, line breaks optional) or base64
NOTARY_KEY_ID_REF="pass://<vault>/<item>/Key ID"
NOTARY_ISSUER_ID_REF="pass://<vault>/<item>/Issuer ID"
```

**Signing key.** Run once, in a normal Terminal:

```sh
packaging/macos/setup-release-secrets.sh <vault>
```

It:

- creates `~/Library/Keychains/passgate-signing.keychain-db` with a random password and stores that password in Proton Pass as `passgate-signing-keychain`. The keychain locks on sleep and after 5 minutes.
- copies your Developer ID identity into the new keychain. macOS asks for your login password here, for the last time.
- adds the `pass://` references to `config.local.env`.

`sign.sh` then fetches the keychain password with `pgate get` and hands it to `security -i` on stdin, so it is never in argv. It signs, then locks the keychain again. `notarize.sh` runs `notarytool` under `pgate run`, with the key in a private temp file that is deleted afterwards. When signing from the new keychain works, you can delete the identity from your login keychain.

Without this setup, `sign.sh` uses the login keychain. `notarize.sh` then uses a `notarytool` keychain profile, created with `xcrun notarytool store-credentials passgate-notary --key <p8> --key-id <KEYID> --issuer <issuer-id>`.

To set up the same pgate-guarded signing in another project, see [PGATE_SIGNING.md](PGATE_SIGNING.md).

## 3. Build and install for development

```sh
packaging/macos/build-app.sh && packaging/macos/sign.sh && packaging/macos/notarize.sh
packaging/macos/install-dev.sh   # needs sudo: run it in a normal Terminal
```

Then follow `docs/MANUAL_TESTS.md`.

## 4. Release

1. Bump `version` in `Cargo.toml` and merge to `main`.
2. On a clean `main` that matches `origin/main`, run:
   ```sh
   packaging/macos/release.sh
   ```
   It builds, signs and notarizes, then pushes the tag `v<version>` and creates a GitHub release with `Passgate-<version>.zip` and its `.sha256`.
3. Update `packaging/homebrew/passgate.rb` with the new version and sha256, and copy it to `applab-nl/homebrew-tap` as `Casks/passgate.rb` through a PR on the tap. The project's ship-it skill does steps 2 and 3 after a version-bump PR merges.

`.github/workflows/release.yml` is the CI equivalent. It builds with no secrets, then signs, then publishes, each in a separate job. It is skipped until the repository variable `APPLE_TEAM_ID` and the secrets listed in its header are set.

## Known release risks

- **Upstream licence.** `muon`, `muon-rest` and `proton-os-interface` are Proton's HTTP/API client crates, pulled in by `pass`. They declare no licence. `pass` and the `proton-pass-*` crates are GPL-3.0, and Proton's crypto crates are MIT. Binary releases are published with this as an accepted risk until Proton clarifies the licence. When it does, update `deny.toml` (`[[licenses.clarify]]`).
- **Accepted advisories** in Proton's crypto stack: RUSTSEC-2023-0071 (rsa Marvin), RUSTSEC-2025-0144, RUSTSEC-2026-0387 and RUSTSEC-2026-0620. `deny.toml` gives the reasons. Check them again on every upstream bump.

## End-to-end tests against Proton

`crates/passgate-proton/tests/e2e_contract.rs` runs against the real service with a **dedicated test account** and is skipped unless `PASSGATE_E2E=1`. Its doc comment explains the setup.
