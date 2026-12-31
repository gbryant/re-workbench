#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""keyforge.py - generate a real keypair whose PUBLIC key encodes to an exact byte
length, so you can swap it into a binary in place (same-size overwrite, nothing shifts).

Companion to pubkey-scan.py. The scanner tells you a key's form, length and slack;
this makes you a replacement that fits. You keep the matching PRIVATE key, so you can
mint licenses/signatures the patched binary will accept.

The length problem (and why grinding fixes it)
-----------------------------------------------
A raw RSA modulus (keysize/8 bytes) and a raw Ed25519 key (32 bytes) are already a
fixed length for a given algorithm - no work needed. The variable one is the PEM/DER
text form: DER encodes the modulus as an INTEGER, which strips leading zero bytes and
adds a 0x00 sign byte when the top bit is set, so an occasional ~2047-bit modulus
encodes a byte short and the base64 shifts. Fix: keep generating keys until the
encoding lands on the exact target length. Most keys hit the common length first try.

Keys are generated with openssl (RSA with e=65537, or Ed25519) - genuine, secure keys.
This is challenge-prep tooling: it writes the private key in the clear to the output dir.

Usage
-----
  # Auto: read the target key's form+length straight from the binary (uses pubkey-scan)
  ./keyforge.py --like SomeApp.app

  # Explicit forms:
  ./keyforge.py rsa --form pem --length 450           # match a 450-byte PEM region
  ./keyforge.py rsa --form raw-modulus --bits 2048     # 256 raw modulus bytes (fixed)
  ./keyforge.py ed25519 --form raw                     # 32 raw key bytes (fixed)
  ./keyforge.py rsa --form der                         # full SubjectPublicKeyInfo DER

  Options: --bits N (RSA, default 2048), --attempts N (grind cap, default 500),
           --out DIR (default ./forged-key), --at 0xVA (disambiguate --like).
"""
import argparse
import os
import subprocess
import sys

BEGIN = b"-----BEGIN PUBLIC KEY-----"
END = b"-----END PUBLIC KEY-----"


def openssl(args, stdin=None):
    try:
        p = subprocess.run(["openssl"] + args, input=stdin,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        sys.exit("error: openssl not found on PATH")
    if p.returncode != 0:
        sys.exit("openssl %s failed:\n%s" % (" ".join(args),
                                             p.stderr.decode("utf-8", "replace")))
    return p.stdout


def gen_priv(algo, bits):
    if algo == "rsa":
        return openssl(["genpkey", "-algorithm", "RSA",
                        "-pkeyopt", "rsa_keygen_bits:%d" % bits])
    if algo == "ed25519":
        return openssl(["genpkey", "-algorithm", "ed25519"])
    sys.exit("error: unknown algorithm %r (use rsa or ed25519)" % algo)


def encode_pub(priv, form):
    """Return (blob_bytes_to_patch, measured_length). The blob is exactly what you
    write over the region; measured_length is the span pubkey-scan reports for that
    form (so --length values from the scanner line up)."""
    if form == "pem":
        out = openssl(["pkey", "-pubout"], priv)          # full armored PEM (+ trailing \n)
        b = out.find(BEGIN)
        e = out.find(END)
        if b < 0 or e < 0:
            sys.exit("error: openssl did not emit a PEM public key")
        core = out[b:e + len(END)]                        # BEGIN..END----- , no trailing \n
        return core, len(core)
    if form == "raw-modulus":
        out = openssl(["rsa", "-noout", "-modulus"], priv)  # 'Modulus=<HEX>\n'
        hexs = out.split(b"=", 1)[1].strip()
        raw = bytes.fromhex(hexs.decode())
        return raw, len(raw)
    if form == "raw":                                      # Ed25519 raw public key
        der = openssl(["pkey", "-pubout", "-outform", "DER"], priv)
        return der[-32:], 32
    if form == "der":                                      # full SubjectPublicKeyInfo
        der = openssl(["pkey", "-pubout", "-outform", "DER"], priv)
        return der, len(der)
    sys.exit("error: unknown form %r" % form)


def forge(algo, form, target_len, bits, attempts):
    """Grind until encode_pub() yields target_len (or just once if target_len is None).
    Returns (priv_pem, blob, length, tries, lengths_seen)."""
    from collections import Counter
    seen = Counter()
    for tries in range(1, attempts + 1):
        priv = gen_priv(algo, bits)
        blob, length = encode_pub(priv, form)
        seen[length] += 1
        if target_len is None or length == target_len:
            return priv, blob, length, tries, seen
    return None, None, None, attempts, seen


# ---------------------------------------------------------------------------
# --like : pull the target's form+length (and VAs) from pubkey-scan.py
# ---------------------------------------------------------------------------
def scan_like(path, at_va):
    import json
    scanner = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pubkey-scan.py")
    if not os.path.isfile(scanner):
        sys.exit("error: pubkey-scan.py not found next to keyforge.py (needed for --like)")
    out = subprocess.run([sys.executable, "-I", scanner, path, "--json"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if out.returncode != 0:
        sys.exit("scanner failed:\n%s" % out.stderr.decode("utf-8", "replace"))
    data = json.loads(out.stdout.decode("utf-8", "replace"))
    hits = [h for h in data["hits"] if h["confidence"] == "strong" and h.get("swap_target_len")]
    if at_va is not None:
        hits = [h for h in hits if h.get("vaddr") == at_va]
    if not hits:
        sys.exit("error: --like found no strong app public key%s in %s\n"
                 "       (try pubkey-scan.py directly; use --at 0xVA to pick one)"
                 % (" at that VA" if at_va is not None else "", path))

    def classify(h):
        algo = h["algorithm"]
        if "PEM" in h["kind"]:
            return "rsa" if "RSA" in algo else "rsa", "pem"
        if algo.startswith("RSA"):
            return "rsa", "raw-modulus"
        if algo.startswith("Ed25519"):
            return "ed25519", "raw"
        sys.exit("error: --like: unsupported key form %r; set --form explicitly" % algo)

    algo, form = classify(hits[0])
    length = hits[0]["swap_target_len"]
    # all the physical places this same key sits (e.g. one per fat slice)
    targets = [(h.get("arch"), h.get("vaddr"), h["file_offset"], h["region"],
                h.get("extra", {}).get("slack")) for h in hits]
    return algo, form, length, targets


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Forge a real keypair whose public key is an exact byte length, "
                    "for an in-place same-size swap into a binary.")
    ap.add_argument("algo", nargs="?", choices=["rsa", "ed25519"],
                    help="key algorithm (omit when using --like)")
    ap.add_argument("--form", choices=["pem", "raw-modulus", "raw", "der"],
                    help="public-key encoding to match (omit when using --like)")
    ap.add_argument("--length", type=int,
                    help="exact target byte length to grind to (PEM/DER). Raw forms "
                         "are naturally fixed, so --length only verifies them.")
    ap.add_argument("--bits", type=int, default=2048, help="RSA key size (default 2048)")
    ap.add_argument("--attempts", type=int, default=500, help="grind cap (default 500)")
    ap.add_argument("--out", default="forged-key", help="output dir (default ./forged-key)")
    ap.add_argument("--like", metavar="PATH",
                    help="read the target form+length from this binary / .app via pubkey-scan")
    ap.add_argument("--at", metavar="0xVA",
                    help="with --like, pick the key at this virtual address")
    args = ap.parse_args(argv)

    targets = None
    algo, form, target_len = args.algo, args.form, args.length

    if args.like:
        at_va = int(args.at, 0) if args.at else None
        algo, form, target_len, targets = scan_like(args.like, at_va)
        print("from %s:" % args.like)
        print("  detected %s %s key, swap target %d bytes, at:" % (algo, form, target_len))
        for arch, va, off, region, slack in targets:
            sl = "" if slack is None else "  (slack %d)" % slack
            print("    %-7s VA 0x%x  file 0x%x  %s%s"
                  % (arch or "?", va or 0, off, region, sl))
        print()

    if not algo or not form:
        ap.error("give an algorithm and --form, or use --like")
    if form in ("pem", "der") and target_len is None:
        ap.error("--form %s needs a --length to match (or use --like)" % form)
    if form in ("raw", "raw-modulus"):
        if form == "raw" and algo != "ed25519":
            ap.error("--form raw is for ed25519")
        if form == "raw-modulus" and algo != "rsa":
            ap.error("--form raw-modulus is for rsa")

    grind_target = target_len if form in ("pem", "der") else None
    priv, blob, length, tries, seen = forge(algo, form, grind_target, args.bits, args.attempts)

    if priv is None:
        print("FAILED to hit length %d in %d attempts." % (target_len, args.attempts))
        print("lengths seen: %s" % ", ".join("%d(x%d)" % (l, c)
                                              for l, c in sorted(seen.items())))
        print("the target length may be unreachable for this algorithm/bits; "
              "check the scanner's number or pad the region's slack instead.")
        sys.exit(1)

    # verify fixed-length forms against an explicit --length if given
    if form in ("raw", "raw-modulus") and target_len is not None and length != target_len:
        # extremely rare short RSA modulus - regrind to the exact length
        priv, blob, length, t2, seen = forge(algo, form, None, args.bits, 1)
        while length != target_len and t2 < args.attempts:
            priv, blob, length, _x, _s = forge(algo, form, None, args.bits, 1)
            t2 += 1
        tries += t2

    os.makedirs(args.out, exist_ok=True)
    priv_path = os.path.join(args.out, "private.pem")
    with open(priv_path, "wb") as f:
        f.write(priv)
    ext = {"pem": "pem", "der": "der", "raw-modulus": "modulus.bin", "raw": "ed25519.bin"}[form]
    pub_path = os.path.join(args.out, "public." + ext)
    with open(pub_path, "wb") as f:
        f.write(blob)
    hex_path = os.path.join(args.out, "public.hex")
    hexstr = blob.hex()
    with open(hex_path, "w") as f:
        f.write(hexstr + "\n")

    print("forged %s %s public key: %d bytes%s (%d attempt%s)"
          % (algo, form, length,
             " - MATCHES target %d" % target_len if target_len is not None else "",
             tries, "" if tries == 1 else "s"))
    print("  private key : %s   (keep this - sign licenses with it)" % priv_path)
    print("  public blob : %s" % pub_path)
    print("  hex (patch) : %s" % hex_path)
    print()
    preview = hexstr if len(hexstr) <= 96 else hexstr[:96] + "..."
    print("  %s" % preview)
    print()
    if targets:
        print("patch it in (same bytes into every slice):")
        for arch, va, off, region, slack in targets:
            print("  triage.py patch <project> swapkey 0x%x $(cat %s)   # %s"
                  % (va or 0, hex_path, arch or "?"))
    else:
        print("patch it in with the VA pubkey-scan reported:")
        print("  triage.py patch <project> swapkey <VA> $(cat %s)" % hex_path)
    print()
    _sign_hint(algo, priv_path)


def _sign_hint(algo, priv_path):
    print("to mint a license the patched binary will accept, sign with the private key")
    print("(exact command depends on the challenge's verify scheme - examples):")
    if algo == "rsa":
        print("  openssl dgst -sha256 -sign %s -out license.sig license.txt" % priv_path)
    else:
        print("  openssl pkeyutl -sign -inkey %s -rawin -in license.txt -out license.sig"
              % priv_path)


if __name__ == "__main__":
    main()
