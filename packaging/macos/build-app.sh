#!/usr/bin/env bash
# Builds release binaries (never with insecure-dev) and assembles Passgate.app.
set -euo pipefail
source "$(dirname "$0")/common.sh"
require TEAM_ID
cd "$ROOT"
for arch in $ARCHS; do
  PASSGATE_TEAM_ID="$TEAM_ID" cargo build --release --locked --target "$arch" -p passgate-daemon -p passgate-cli --features passgate-daemon/production,passgate-cli/production
done
scripts/check-release-features.sh
rm -rf "$APP" && mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
first=$(echo $ARCHS | awk '{print $1}')
if [ "$(echo $ARCHS | wc -w)" -gt 1 ]; then
  lipo -create $(for a in $ARCHS; do echo "target/$a/release/pgated"; done) -output "$APP/Contents/MacOS/pgated"
  lipo -create $(for a in $ARCHS; do echo "target/$a/release/pgate"; done) -output "$DIST/pgate"
else
  cp "target/$first/release/pgated" "$APP/Contents/MacOS/pgated"
  cp "target/$first/release/pgate" "$DIST/pgate"
fi
render "$HERE/Info.plist" "$APP/Contents/Info.plist"
mkdir -p "$APP/Contents/Library/LaunchAgents"
render "$HERE/nl.applab.passgate.plist" "$APP/Contents/Library/LaunchAgents/$BUNDLE_ID.plist"
echo "Built $APP and $DIST/pgate ($VERSION)"
