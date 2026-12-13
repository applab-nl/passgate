#!/usr/bin/env bash
# Shared helpers for the packaging scripts.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck source=config.env
source "$HERE/config.env"
# Local overrides (gitignored): TEAM_ID, SIGNING_IDENTITY, release secret refs.
if [ -f "$HERE/config.local.env" ]; then
  # shellcheck source=/dev/null
  source "$HERE/config.local.env"
fi
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
DIST="$ROOT/target/dist"
APP="$DIST/Passgate.app"

require() {
  local name="$1" value="${!1:-}"
  if [ -z "$value" ] || [[ "$value" == *": " ]]; then
    echo "ERROR: $name is not set in packaging/macos/config.local.env (see docs/RELEASING.md)" >&2
    exit 1
  fi
}

render() { # render <template> <output>
  sed -e "s/__TEAM_ID__/${TEAM_ID}/g" -e "s/__BUNDLE_ID__/${BUNDLE_ID}/g" -e "s/__VERSION__/${VERSION}/g" "$1" > "$2"
}
