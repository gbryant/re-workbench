#!/usr/bin/env bash
# make-ghidra-dev-app.sh - (re)generate a double-clickable Ghidra-dev.app that launches the vendored
# custom Ghidra (12.3-DEV) via tools/ghidra-dev (which sets JAVA_HOME to the right JDK). Mirrors the
# thin-wrapper pattern of /Applications/Ghidra.app, but points at OUR build, not Homebrew's.
#
#   tools/make-ghidra-dev-app.sh [dest_dir]     # default dest: /Applications
#
# Idempotent: rewrites the bundle in place. The launcher hardcodes the absolute path to this repo's
# tools/ghidra-dev (resolved at build time), so the .app can live anywhere.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAUNCHER="$ROOT/tools/ghidra-dev"
DEST="${1:-/Applications}"
APP="$DEST/Ghidra-dev.app"
VER="$(sed -n 's/^application\.version=//p' "$ROOT/vendor/ghidra-12.3-dev/ghidra_12.3_DEV/Ghidra/application.properties" 2>/dev/null)"
VER="${VER:-12.3-DEV}"

[[ -x "$LAUNCHER" ]] || { echo "launcher not found/executable: $LAUNCHER" >&2; exit 1; }

echo "building $APP  (Ghidra $VER -> $LAUNCHER)"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDisplayName</key><string>Ghidra $VER</string>
  <key>CFBundleExecutable</key><string>Ghidra-dev</string>
  <key>CFBundleIconFile</key><string>ghidra.icns</string>
  <key>CFBundleIdentifier</key><string>local.wrapper.ghidra-dev</string>
  <key>CFBundleName</key><string>Ghidra-dev</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VER</string>
  <key>CFBundleVersion</key><string>$VER</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

# Thin launcher: delegate to tools/ghidra-dev (sets JAVA_HOME + opens the GUI). Path baked at build time.
cat > "$APP/Contents/MacOS/Ghidra-dev" <<LAUNCH
#!/bin/bash
# Double-clickable wrapper for the vendored custom Ghidra ($VER). The real work (JDK selection,
# launching the patched build) is in the repo's tools/ghidra-dev.  Regenerate with
# tools/make-ghidra-dev-app.sh if the repo moves.
exec "$LAUNCHER" "\$@"
LAUNCH
chmod +x "$APP/Contents/MacOS/Ghidra-dev"

# Reuse the Homebrew app's icon if it's around (purely cosmetic).
for icns in /Applications/Ghidra.app/Contents/Resources/ghidra.icns \
            "$ROOT/vendor/ghidra-12.3-dev/ghidra_12.3_DEV/support/ghidra.ico"; do
  if [[ -f "$icns" && "$icns" == *.icns ]]; then cp "$icns" "$APP/Contents/Resources/ghidra.icns"; break; fi
done

# Refresh Launch Services + icon cache so Finder shows it promptly.
touch "$APP"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister \
  -f "$APP" 2>/dev/null || true

echo "done: $APP"
echo "  double-click it, or:  open -a '$APP'"