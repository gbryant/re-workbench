#!/bin/sh
# Reproducible build for CrackMe #5 (exception-driven VM keygen-me).
# Regenerates sources from gen.py, runs mig, compiles, bundles, ad-hoc signs.
set -e
cd "$(dirname "$0")"

DEFS="$(xcrun --show-sdk-path)/usr/include/mach/mach_exc.defs"
rm -f ./mach_exc.defs
cp "$DEFS" ./mach_exc.defs
chmod u+w ./mach_exc.defs
mig -arch arm64 ./mach_exc.defs >/dev/null   # -> mach_exc.h mach_excServer.c mach_excUser.c

python3 gen.py                               # -> crackme5.c keygen.py CrackMe5.truth.json

mkdir -p CrackMe5.app/Contents/MacOS
clang -arch arm64 -O1 crackme5.c mach_excServer.c -o CrackMe5.app/Contents/MacOS/CrackMe5

cat > CrackMe5.app/Contents/Info.plist <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>CrackMe5</string>
<key>CFBundleIdentifier</key><string>local.ctf.crackme5</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleName</key><string>CrackMe5</string>
<key>CFBundleVersion</key><string>1</string>
</dict></plist>
PLIST

codesign -f -s - CrackMe5.app
echo "built + signed CrackMe5.app"
