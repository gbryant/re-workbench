#!/bin/sh
# Package the exception-VM crackmes (#5-#7) for sharing.
# Rebuilds each from source, then assembles a SPOILER-FREE distribution: only the .app
# bundles + the player README. Produces per-crackme zips (one upload each for crackmes.one)
# and a combined zip (for a GitHub release). gen.py / keygen.py / *.truth.json / source are
# NEVER copied.
set -e
cd "$(dirname "$0")"            # ctf/dist
CTF="$(cd .. && pwd)"
OUT="$(pwd)/build"
rm -rf "$OUT"; mkdir -p "$OUT"

for n in 5 6 7; do
    SRC="$CTF/crackme$n"
    echo ">> building CrackMe$n"
    ( cd "$SRC" && sh build.sh >/dev/null )
    APP="CrackMe$n.app"
    # copy ONLY the signed bundle (no sources/answers)
    ditto "$SRC/$APP" "$OUT/$APP"
    # per-crackme upload: the app + the shared README
    ( cd "$OUT" && zip -q -r -X "CrackMe$n.zip" "$APP" )
    # stash a copy of the README alongside each for crackmes.one convenience
done

cp README.md "$OUT/README.md"
# combined bundle for a GitHub release / Reddit link
( cd "$OUT" && zip -q -r -X "exception-vm-crackmes.zip" CrackMe5.app CrackMe6.app CrackMe7.app README.md )

echo
echo "distribution ready in: $OUT"
ls -lh "$OUT" | awk 'NR>1{printf "  %-34s %s\n", $9, $5}'
echo
echo "verify NO spoilers leaked into the zips:"
for n in 5 6 7; do
    bad=$(unzip -Z1 "$OUT/CrackMe$n.zip" | grep -iE 'truth|keygen|gen\.py|\.c$|mach_exc|build\.sh' || true)
    if [ -n "$bad" ]; then echo "  !! CrackMe$n.zip contains: $bad"; else echo "  CrackMe$n.zip: clean (app only)"; fi
done
