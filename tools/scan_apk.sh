#!/usr/bin/env bash
# Extract an APK (ZIP) and run cfgx on every interesting part.
# usage: tools/scan_apk.sh sample.apk [extra cfgx options]
set -euo pipefail
apk="${1:?usage: scan_apk.sh sample.apk [cfgx options]}"; shift || true
here="$(cd "$(dirname "$0")/.." && pwd)"
cfgx="$here/build/cfgx"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
unzip -q -o "$apk" -d "$out"     # extraction only, nothing is executed
find "$out" -type f \( -name '*.dex' -o -name 'AndroidManifest.xml' \
     -o -path '*/assets/*' -o -path '*/res/raw/*' -o -name '*.so' \) | sort | while read -r f; do
  echo
  echo "########  ${f#$out/}"
  "$cfgx" "$f" "$@" || true
done
