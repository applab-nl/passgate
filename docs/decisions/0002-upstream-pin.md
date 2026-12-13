# 0002: Upstream pin

- Status: accepted (2026-12-13)

## Context
Passgate depends on Proton's `pass` and `pass-db` library crates (D1). Proton publishes them only in the `pass-cli` repository and takes no external contributions.

## Decision
- Depend on `pass` and `pass-db` as git dependencies of `https://github.com/protonpass/pass-cli`, pinned to tag **2.8.1** (tag object `c067476b`, commit `cf3395e8`).
- `pass` features: `tokio-runtime` only. Never `first-party` (Proton's own client id) or `internal` (its source is not public).
- `.cargo/config.toml` declares Proton's registry `proton = { index = "sparse+https://rust-registry.proton.me/index/" }`. On 2026-12-13 it was publicly reachable without credentials (HTTP 200 on `config.json` and on the `muon` index entry), and `muon 7.1.0` and `proton-crypto*` downloaded anonymously.
- Bumping the tag needs a new ADR, a review of the upstream diff for the APIs listed in `docs/UPSTREAM_API.md`, and green upstream-drift tests in `passgate-proton`.

## Consequences
- The upstream stack (SQLCipher, OpenSSL vendored, PGP) is heavy. It is kept out of the workspace `default-members` so the domain, daemon and CLI build fast on fakes.
- Reproducibility depends on Proton keeping the tag and the registry available. `Cargo.lock` pins exact versions and checksums.
- `cargo deny` (2026-12-13): the GPL and MIT upstream crates are compatible. `muon`, `muon-rest` and `proton-os-interface` declare no license, binary releases ship with this as an accepted risk until Proton clarifies (see `docs/RELEASING.md`). Four RustSec advisories in Proton's crypto stack are accepted with reasons in `deny.toml`.
