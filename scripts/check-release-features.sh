#!/usr/bin/env bash
# D7: fail if a release build of pgated or pgate links the insecure fake backend.
set -euo pipefail
cd "$(dirname "$0")/.."
for pkg in passgate-daemon passgate-cli; do
  if cargo tree -e normal -p "$pkg" --target all 2>/dev/null | grep -q "passgate-backend-fake\|passgate-testkit"; then
    echo "ERROR: $pkg links the fake backend or testkit without insecure-dev" >&2
    exit 1
  fi
done
for bin in target/release/pgated target/release/pgate; do
  if [ -f "$bin" ] && strings "$bin" | grep -q "fake (INSECURE)"; then
    echo "ERROR: $bin contains the fake backend" >&2
    exit 1
  fi
done
echo "release guard: OK (no insecure-dev code linked)"
