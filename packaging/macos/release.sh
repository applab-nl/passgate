#!/usr/bin/env bash
# Builds, signs and notarizes Passgate locally, tags v$VERSION on main and
# publishes the zip to a GitHub release. Secrets come from pgate (Touch ID)
# when setup-release-secrets.sh has been run. See docs/RELEASING.md.
set -euo pipefail
source "$(dirname "$0")/common.sh"
TAG="v$VERSION"
ZIP="$DIST/Passgate-$VERSION.zip"
cd "$ROOT"
[ "$(git branch --show-current)" = main ] || { echo "ERROR: release from main" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "ERROR: working tree is not clean" >&2; exit 1; }
git fetch origin main --quiet
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || { echo "ERROR: main is not in sync with origin/main" >&2; exit 1; }
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null || git ls-remote --exit-code --tags origin "$TAG" >/dev/null; then
  echo "ERROR: tag $TAG already exists; bump the version in Cargo.toml" >&2; exit 1
fi

"$HERE/build-app.sh"
"$HERE/sign.sh"
"$HERE/notarize.sh"

git tag -a "$TAG" -m "Passgate $VERSION"
git push origin "$TAG"
gh release create "$TAG" "$ZIP" "$ZIP.sha256" --verify-tag --title "Passgate $VERSION" --generate-notes
echo "Released $TAG. Update the Homebrew cask sha256: $(cut -d' ' -f1 "$ZIP.sha256")"
