#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""keysign.py - sign (and verify) data with a forged private key, to mint licenses /
challenge-responses that a binary carrying the matching PUBLIC key will accept.

Companion to keyforge.py (makes the keypair) and pubkey-scan.py (finds/places the
public key). Pipeline for a crackme:

    pubkey-scan.py App.app          # find the embedded pubkey + its region/length
    keyforge.py --like App.app      # forge a length-matched keypair (keep private.pem)
    triage.py patch ... <pubhex>    # swap your public key into the binary
    keysign.py --message "USER"     # sign a license with your private key -> it verifies

The verify step in the target decides the scheme, so this supports the common ones:
  - Ed25519 / Ed448 : pure EdDSA (signs the message itself, no pre-hash)
  - RSA             : hash-and-sign, PKCS#1 v1.5 (default) or PSS (--pss); --hash picks the digest
  - ECDSA           : hash-and-sign; DER signature (default) or raw r||s (--sig-encoding raw)

The key type is auto-detected from the key. After signing, it self-verifies with the
derived public key and tells you, so you know the license is good before you ship it.

Message comes from --message TEXT, --in FILE, --in-hex HEX, or stdin.
Signature is written raw to --out (default ./license.sig) with .hex and .b64 beside it,
and the hex/base64 are printed (embed whichever form the challenge's license expects).

Uses the openssl on PATH (Homebrew OpenSSL recommended; ships Ed25519 + PSS).
Challenge-prep tooling - no fuss about key-file permissions.
"""
import argparse
import base64
import os
import subprocess
import sys
import tempfile


def openssl(args, stdin=None, want_rc=False):
    try:
        p = subprocess.run(["openssl"] + args, input=stdin,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        sys.exit("error: openssl not found on PATH")
    if want_rc:
        return p.returncode, p.stdout, p.stderr
    if p.returncode != 0:
        sys.exit("openssl %s failed:\n%s" % (" ".join(args),
                                             p.stderr.decode("utf-8", "replace")))
    return p.stdout


def detect_algo(keyfile, pubin=False):
    args = ["pkey", "-in", keyfile, "-noout", "-text"]
    if pubin:
        args.insert(1, "-pubin")
    rc, out, err = openssl(args, want_rc=True)
    t = (out + err)
    if b"ED25519" in t:
        return "ed25519"
    if b"ED448" in t:
        return "ed448"
    if b"2 primes" in t or b"RSA" in t.upper()[:40] or b"RSA Private" in t or b"RSA Public" in t:
        return "rsa"
    if b"ASN1 OID" in t or b"NIST CURVE" in t or b"id-ecPublicKey" in t:
        return "ec"
    # last resort: an RSA key reads cleanly as rsa
    rc2, _o, _e = openssl((["rsa", "-pubin"] if pubin else ["rsa"]) +
                          ["-in", keyfile, "-noout"], want_rc=True)
    if rc2 == 0:
        return "rsa"
    sys.exit("error: could not determine key type of %s (use --algo)" % keyfile)


def key_field_bytes(keyfile, pubin=False):
    """EC field size in bytes, parsed from the key text (for raw r||s)."""
    args = ["pkey", "-in", keyfile, "-noout", "-text"]
    if pubin:
        args.insert(1, "-pubin")
    _rc, out, err = openssl(args, want_rc=True)
    import re
    m = re.search(rb"\((\d+) bit\)", out + err)
    return (int(m.group(1)) + 7) // 8 if m else None


def read_message(args):
    if args.message is not None:
        return args.message.encode("utf-8")
    if args.in_hex is not None:
        return bytes.fromhex(args.in_hex.strip().replace(" ", ""))
    if args.infile is not None:
        with open(args.infile, "rb") as f:
            return f.read()
    if not sys.stdin.isatty():
        return sys.stdin.buffer.read()
    sys.exit("error: no message - use --message TEXT, --in FILE, --in-hex HEX, or pipe stdin")


def _tmp(data):
    f = tempfile.NamedTemporaryFile(delete=False)
    f.write(data); f.close()
    return f.name


# ---------------------------------------------------------------------------
# ECDSA DER <-> raw r||s
# ---------------------------------------------------------------------------
def der_ecdsa_to_raw(der, field_bytes):
    if der[0] != 0x30:
        raise ValueError("not an ECDSA DER signature")
    i = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7f)
    out = b""
    for _ in range(2):
        if der[i] != 0x02:
            raise ValueError("bad INTEGER in ECDSA sig")
        ln = der[i + 1]; i += 2
        v = der[i:i + ln]; i += ln
        v = v.lstrip(b"\x00")
        out += v.rjust(field_bytes, b"\x00")
    return out


# ---------------------------------------------------------------------------
# sign / verify
# ---------------------------------------------------------------------------
def do_sign(keyfile, msg, algo, hashalg, pss, sig_encoding):
    msgf = _tmp(msg)
    sigf = tempfile.NamedTemporaryFile(delete=False); sigf.close()
    try:
        if algo in ("ed25519", "ed448"):
            openssl(["pkeyutl", "-sign", "-inkey", keyfile, "-rawin",
                     "-in", msgf, "-out", sigf.name])
        else:
            cmd = ["dgst", "-" + hashalg, "-sign", keyfile]
            if algo == "rsa" and pss:
                cmd += ["-sigopt", "rsa_padding_mode:pss",
                        "-sigopt", "rsa_pss_saltlen:-1"]
            cmd += ["-out", sigf.name, msgf]
            openssl(cmd)
        with open(sigf.name, "rb") as f:
            sig = f.read()
        if algo == "ec" and sig_encoding == "raw":
            fb = key_field_bytes(keyfile) or 32
            sig = der_ecdsa_to_raw(sig, fb)
        return sig
    finally:
        os.unlink(msgf); os.unlink(sigf.name)


def do_verify(pubfile, msg, sig, algo, hashalg, pss, sig_encoding):
    msgf = _tmp(msg)
    sig_to_check = sig
    if algo == "ec" and sig_encoding == "raw":
        sys.exit("error: verify with raw r||s not supported here - verify the DER form")
    sigf = _tmp(sig_to_check)
    try:
        if algo in ("ed25519", "ed448"):
            rc, out, err = openssl(["pkeyutl", "-verify", "-pubin", "-inkey", pubfile,
                                    "-rawin", "-in", msgf, "-sigfile", sigf],
                                   want_rc=True)
        else:
            cmd = ["dgst", "-" + hashalg, "-verify", pubfile]
            if algo == "rsa" and pss:
                cmd += ["-sigopt", "rsa_padding_mode:pss",
                        "-sigopt", "rsa_pss_saltlen:-1"]
            cmd += ["-signature", sigf, msgf]
            rc, out, err = openssl(cmd, want_rc=True)
        return rc == 0
    finally:
        os.unlink(msgf); os.unlink(sigf)


def derive_pub(keyfile):
    pub = openssl(["pkey", "-in", keyfile, "-pubout"])
    return _tmp(pub)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] not in ("sign", "verify") and not argv[0].startswith("-")):
        argv = ["sign"] + argv
    elif argv and argv[0].startswith("-"):
        argv = ["sign"] + argv

    ap = argparse.ArgumentParser(description="Sign/verify data with a forged key to "
                                             "mint licenses a patched binary accepts.")
    sub = ap.add_subparsers(dest="cmd")

    def common(p):
        p.add_argument("--algo", choices=["rsa", "ed25519", "ed448", "ec"],
                       help="override key-type detection")
        p.add_argument("--hash", dest="hashalg", default="sha256",
                       help="digest for RSA/ECDSA (default sha256; ignored for Ed*)")
        p.add_argument("--pss", action="store_true",
                       help="RSA-PSS padding instead of PKCS#1 v1.5")
        p.add_argument("--sig-encoding", choices=["der", "raw"], default="der",
                       help="ECDSA signature form: DER (default) or raw r||s")
        p.add_argument("--message", help="message text (utf-8)")
        p.add_argument("--in", dest="infile", help="message from file")
        p.add_argument("--in-hex", dest="in_hex", help="message from a hex string")

    ps = sub.add_parser("sign", help="sign a message")
    common(ps)
    ps.add_argument("--key", default=os.path.join("forged-key", "private.pem"),
                    help="private key (default ./forged-key/private.pem)")
    ps.add_argument("--out", default="license.sig", help="signature output (default ./license.sig)")

    pv = sub.add_parser("verify", help="verify a signature")
    common(pv)
    pv.add_argument("--key", help="private key (its public half is used)")
    pv.add_argument("--pubkey", help="public key (PEM)")
    pv.add_argument("--sig", required=True, help="signature file to check (raw bytes)")

    args = ap.parse_args(argv)
    msg = read_message(args)

    if args.cmd == "verify":
        if not args.pubkey and not args.key:
            ap.error("verify needs --pubkey or --key")
        if args.pubkey:
            pubfile = args.pubkey
            algo = args.algo or detect_algo(pubfile, pubin=True)
            tmp_pub = None
        else:
            algo = args.algo or detect_algo(args.key)
            pubfile = derive_pub(args.key); tmp_pub = pubfile
        with open(args.sig, "rb") as f:
            sig = f.read()
        try:
            ok = do_verify(pubfile, msg, sig, algo, args.hashalg, args.pss, args.sig_encoding)
        finally:
            if tmp_pub:
                os.unlink(tmp_pub)
        print("signature: %s (%s%s over %d-byte message)"
              % ("VALID" if ok else "INVALID", algo,
                 "" if algo.startswith("ed") else "/%s%s" % (args.hashalg,
                 "/pss" if (algo == "rsa" and args.pss) else ""), len(msg)))
        sys.exit(0 if ok else 2)

    # --- sign ---
    if not os.path.isfile(args.key):
        sys.exit("error: private key not found: %s\n       (run keyforge.py first, or pass --key)"
                 % args.key)
    algo = args.algo or detect_algo(args.key)
    sig = do_sign(args.key, msg, algo, args.hashalg, args.pss, args.sig_encoding)

    with open(args.out, "wb") as f:
        f.write(sig)
    with open(args.out + ".hex", "w") as f:
        f.write(sig.hex() + "\n")
    b64 = base64.b64encode(sig).decode()
    with open(args.out + ".b64", "w") as f:
        f.write(b64 + "\n")

    scheme = algo if algo.startswith("ed") else "%s/%s%s%s" % (
        algo, args.hashalg, "/pss" if (algo == "rsa" and args.pss) else "",
        "/raw" if (algo == "ec" and args.sig_encoding == "raw") else "")
    print("signed %d-byte message with %s key  [%s]" % (len(msg), algo, scheme))
    print("  signature : %s  (%d bytes)" % (args.out, len(sig)))
    print("  also      : %s.hex  %s.b64" % (args.out, args.out))
    print()
    print("  hex    : %s" % (sig.hex() if len(sig) <= 80 else sig.hex()[:80] + "..."))
    print("  base64 : %s" % (b64 if len(b64) <= 80 else b64[:80] + "..."))
    print()

    # self-verify so you know it's good before embedding it
    pubfile = derive_pub(args.key)
    try:
        if algo == "ec" and args.sig_encoding == "raw":
            # the emitted sig is raw r||s; verify the equivalent DER form
            der_sig = do_sign(args.key, msg, algo, args.hashalg, args.pss, "der")
            ok = do_verify(pubfile, msg, der_sig, algo, args.hashalg, args.pss, "der")
            print("  self-check: raw r||s emitted; DER form verifies -> %s"
                  % ("OK" if ok else "FAILED - do not ship"))
        else:
            ok = do_verify(pubfile, msg, sig, algo, args.hashalg, args.pss, "der")
            print("  self-check: verifies against this key's public half -> %s"
                  % ("OK" if ok else "FAILED - do not ship"))
    finally:
        os.unlink(pubfile)


if __name__ == "__main__":
    main()
