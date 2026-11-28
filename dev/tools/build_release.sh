#!/bin/sh
# Builds the release folder and ZIP from the repository root: only the plugin, no dev/, docs/ or git files.
# Usage (from the repository root): dev/tools/build_release.sh
set -eu
ROOT=$(pwd)
[ -f "$ROOT/setup.php" ] || { echo "run this from the repository root" >&2; exit 1; }
VERSION=$(sed -n "s/^define('PLUGIN_SOFTWAREDECK_VERSION', '\([0-9.]*\)');/\1/p" "$ROOT/setup.php")
OUT="$ROOT/release"
rm -rf "$OUT" && mkdir -p "$OUT/softwaredeck"
for item in setup.php hook.php composer.json LICENSE README.md CHANGELOG.md THIRD-PARTY-NOTICES.md src templates public locales; do
  cp -R "$ROOT/$item" "$OUT/softwaredeck/"
done
find "$OUT/softwaredeck" -name '.DS_Store' -delete
(cd "$OUT" && zip -r -X -q "softwaredeck-$VERSION.zip" softwaredeck)
echo "release/softwaredeck-$VERSION.zip"
