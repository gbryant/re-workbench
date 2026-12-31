#!/bin/sh
# Reproducible build for CrackMe #6 (exception-VM; distributed checks + detect-and-poison).
set -e
cd "$(dirname "$0")"

DEFS="$(xcrun --show-sdk-path)/usr/include/mach/mach_exc.defs"
rm -f ./mach_exc.defs
cp "$DEFS" ./mach_exc.defs
chmod u+w ./mach_exc.defs
mig -arch arm64 ./mach_exc.defs >/dev/null

python3 gen.py

mkdir -p CrackMe7.app/Contents/MacOS
clang -arch arm64 -O1 crackme7.c mach_excServer.c -o CrackMe7.app/Contents/MacOS/CrackMe7

cat > CrackMe7.app/Contents/Info.plist <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>CrackMe7</string>
<key>CFBundleIdentifier</key><string>local.ctf.crackme7</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleName</key><string>CrackMe7</string>
<key>CFBundleVersion</key><string>1</string>
</dict></plist>
PLIST

codesign -f -s - CrackMe7.app
echo "built + signed CrackMe7.app"
