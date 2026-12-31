#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pubkey-scan.py - find embedded public keys in a binary and report WHERE they live.

Why this exists
---------------
In a crackme (or any hardened app) the public key used to verify a license/signature
is usually compiled in as a fixed-size blob. Swapping that key for one you control is
the low-guard attack path (see docs: you re-sign ad-hoc and the code checksums never
fire). Before you can swap it you have to find it and know what section it's in -
read-only vs writable, inside __TEXT vs __DATA, and whether it's a clean same-size
overwrite target. That's what this tool reports.

What it does
------------
Scans a Mach-O (fat or thin; falls back to a flat scan for other formats) for public
keys and, for each candidate, prints:
  - how it was found + a confidence  (strong / medium / weak)
  - the algorithm and key size, when known
  - the file offset you'd patch, the virtual address, and the segment,section
  - the SWAP TARGET: offset+length of the raw key material (modulus / EC point /
    raw Ed25519 key) - the same-size region you overwrite.

Detection layers
----------------
  strong : PEM / OpenSSH text, or a DER SubjectPublicKeyInfo carrying a known
           algorithm OID (RSA, EC, Ed25519/Ed448/X25519). Algorithm + size are exact.
  medium : (reserved) a DER SPKI-looking SEQUENCE whose OID we don't recognize.
  weak   : a raw high-entropy blob whose length matches a common key size. Noisy;
           shown only with --raw. The code-signature blob and __LINKEDIT are skipped
           so they don't drown everything.

It NEVER executes the target. Read-only. Stdlib only (python3 -I safe).

Usage
-----
  ./pubkey-scan.py <binary | App.app>          text + DER scan, per-arch report
  ./pubkey-scan.py <path> --raw                also report raw high-entropy blobs
  ./pubkey-scan.py <path> --arch arm64         limit to one fat slice
  ./pubkey-scan.py <path> --json               machine-readable output
  ./pubkey-scan.py <path> --context 32         bytes of hex preview per hit
"""
import argparse
import math
import os
import plistlib
import re
import struct
import sys
from collections import Counter

# ---------------------------------------------------------------------------
# Mach-O constants
# ---------------------------------------------------------------------------
LC_SEGMENT        = 0x01
LC_SEGMENT_64     = 0x19
LC_CODE_SIGNATURE = 0x1d

# sections that hold instructions / metadata, not candidate key data (for --raw)
CODE_SECTS = {"__text", "__stubs", "__stub_helper", "__auth_stubs",
              "__unwind_info", "__eh_frame", "__got", "__auth_got",
              "__la_symbol_ptr", "__nl_symbol_ptr"}

CPU_ARCH_ABI64 = 0x01000000
CPU_TYPES = {
    7:  "x86", 7 | CPU_ARCH_ABI64: "x86_64",
    12: "arm", 12 | CPU_ARCH_ABI64: "arm64", 12 | 0x02000000: "arm64_32",
    18: "ppc", 18 | CPU_ARCH_ABI64: "ppc64",
}


def arch_name(cputype, cpusubtype):
    base = CPU_TYPES.get(cputype, "cpu0x%x" % cputype)
    if cputype == (12 | CPU_ARCH_ABI64):          # arm64 subtype disambiguation
        sub = cpusubtype & 0x00ffffff
        if sub == 2:
            return "arm64e"
        if sub == 1:
            return "arm64"                         # arm64 v8
    return base


# ---------------------------------------------------------------------------
# Known algorithm OIDs, as the raw bytes they appear as inside a DER AlgId.
# (tag 0x06 = OBJECT IDENTIFIER, then length, then the encoded arc.)
# ---------------------------------------------------------------------------
OID_RSA      = bytes.fromhex("06092a864886f70d010101")   # rsaEncryption
OID_EC       = bytes.fromhex("06072a8648ce3d0201")       # id-ecPublicKey
OID_ED25519  = bytes.fromhex("06032b6570")               # id-Ed25519
OID_ED448    = bytes.fromhex("06032b6571")               # id-Ed448
OID_X25519   = bytes.fromhex("06032b656e")               # id-X25519
OID_X448     = bytes.fromhex("06032b656f")               # id-X448

CURVE_OIDS = {
    bytes.fromhex("06082a8648ce3d030107"): "P-256 (secp256r1)",
    bytes.fromhex("06052b81040022"):       "P-384 (secp384r1)",
    bytes.fromhex("06052b81040023"):       "P-521 (secp521r1)",
    bytes.fromhex("06052b8104000a"):       "secp256k1",
    bytes.fromhex("06052b81040021"):       "P-224 (secp224r1)",
}


# ---------------------------------------------------------------------------
# tiny DER helpers
# ---------------------------------------------------------------------------
def der_len(b, i):
    """Read a DER length at b[i]; return (length, index_after_length)."""
    n = b[i]; i += 1
    if n < 0x80:
        return n, i
    k = n & 0x7f
    if k == 0 or k > 4 or i + k > len(b):
        raise ValueError("bad DER length")
    val = 0
    for _ in range(k):
        val = (val << 8) | b[i]; i += 1
    return val, i


# ---------------------------------------------------------------------------
# A candidate hit (offsets are slice-relative until we absolutize for display)
# ---------------------------------------------------------------------------
class Hit:
    def __init__(self, kind, conf, algo, found_via, off, key_off=None, key_len=None,
                 extra=None):
        self.kind = kind            # short label, e.g. "RSA-2048 public key"
        self.conf = conf            # strong / medium / weak
        self.algo = algo            # human algorithm string
        self.found_via = found_via
        self.off = off              # slice-relative offset of the whole structure
        self.key_off = key_off      # slice-relative offset of raw key material (swap target)
        self.key_len = key_len      # length of that material
        self.extra = extra or {}


# ---------------------------------------------------------------------------
# Detectors over a slice's bytes (offsets returned are slice-relative)
# ---------------------------------------------------------------------------
PEM_RE = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]*?(?:PUBLIC KEY|CERTIFICATE))-----(.*?)-----END \1-----",
    re.DOTALL)
SSH_RE = re.compile(
    rb"(ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp\d+) AAAA[0-9A-Za-z+/]{20,}={0,3}")


def detect_text(buf):
    hits = []
    for m in PEM_RE.finditer(buf):
        label = m.group(1).decode("ascii", "replace")
        algo = "PEM " + label
        klen = None
        try:
            import base64
            der = base64.b64decode(re.sub(rb"\s", b"", m.group(2)), validate=False)
            info = parse_spki(der, 0)
            if info:
                algo = "PEM %s (%s)" % (label, info[0])
                klen = info[2]
        except Exception:
            pass
        hits.append(Hit("public key (PEM text)", "strong", algo,
                        "PEM armor", m.start(),
                        key_off=m.start(), key_len=m.end() - m.start(),
                        extra={"note": "text/variable-length - not an ideal same-size "
                                       "swap target; prefer the raw embedded form",
                               "decoded_key_len": klen}))
    for m in SSH_RE.finditer(buf):
        algo = m.group(1).decode()
        hits.append(Hit("public key (OpenSSH text)", "strong", "OpenSSH " + algo,
                        "OpenSSH authorized-key line", m.start(),
                        key_off=m.start(), key_len=m.end() - m.start(),
                        extra={"note": "text/variable-length"}))
    return hits


def parse_spki(b, seq_start):
    """Given a buffer and the offset of a SubjectPublicKeyInfo SEQUENCE, return
    (algorithm_str, key_material_offset, key_bits/len). Best-effort; None on failure.
    key_material_offset is relative to `b`."""
    try:
        if b[seq_start] != 0x30:
            return None
        _, i = der_len(b, seq_start + 1)      # i -> AlgorithmIdentifier SEQUENCE
        if b[i] != 0x30:
            return None
        alg_len, j = der_len(b, i + 1)        # j -> first OID inside AlgId
        alg_end = j + alg_len
        algid = b[i:alg_end]
        bitstr = alg_end                      # BIT STRING follows AlgId
        if b[bitstr] != 0x03:
            return None
        _, bs = der_len(b, bitstr + 1)        # bs -> unused-bits byte (expect 0x00)
        payload = bs + 1                      # start of the key material
        if OID_RSA in algid:
            # payload = RSAPublicKey ::= SEQUENCE { modulus INTEGER, exponent INTEGER }
            if b[payload] != 0x30:
                return None
            _, k = der_len(b, payload + 1)
            if b[k] != 0x02:
                return None
            mlen, m = der_len(b, k + 1)
            mod_off, mod_len = m, mlen
            if b[mod_off] == 0x00:            # strip DER sign pad
                mod_off += 1; mod_len -= 1
            return ("RSA, %d-bit" % (mod_len * 8), mod_off, mod_len)
        if OID_EC in algid:
            curve = next((name for sig, name in CURVE_OIDS.items() if sig in algid),
                         "unknown curve")
            return ("EC %s" % curve, payload, len(b) - payload if bitstr else 0)
        for sig, name in ((OID_ED25519, "Ed25519"), (OID_ED448, "Ed448"),
                          (OID_X25519, "X25519"), (OID_X448, "X448")):
            if sig in algid:
                return (name, payload, 32 if name in ("Ed25519", "X25519") else 57)
    except Exception:
        return None
    return None


def _find_spki(buf, oid_pos):
    """From an OID match, walk back to the OUTER SubjectPublicKeyInfo SEQUENCE and
    return (seq_start, parsed_info). We try parse_spki at each candidate start and
    accept the first that validates - this naturally skips the inner AlgorithmIdentifier
    SEQUENCE (which also contains the OID but whose first child is the OID, not a
    nested SEQUENCE, so parse_spki rejects it)."""
    for back in range(2, 16):
        s = oid_pos - back
        if s < 0:
            break
        if buf[s] != 0x30:
            continue
        info = parse_spki(buf, s)
        if info and info[1] >= oid_pos:      # key material must sit after the OID
            return s, info
    return None, None


def detect_der(buf):
    hits = []
    specs = [
        (OID_RSA,     "RSA"),
        (OID_EC,      "EC"),
        (OID_ED25519, "Ed25519"),
        (OID_ED448,   "Ed448"),
        (OID_X25519,  "X25519"),
        (OID_X448,    "X448"),
    ]
    seen = set()
    for oid, label in specs:
        start = 0
        while True:
            p = buf.find(oid, start)
            if p < 0:
                break
            start = p + 1
            seq, info = _find_spki(buf, p)
            if seq is None or not info:
                continue
            if seq in seen:
                continue
            seen.add(seq)
            algo, koff, klen = info
            nice = algo.split(",")[0].split()[0]
            hits.append(Hit("%s public key" % nice, "strong", algo,
                            "DER SubjectPublicKeyInfo (%s OID)" % label, seq,
                            key_off=koff, key_len=klen,
                            extra={"spki_len_hint": True}))
    return hits


_PAD_BYTES = frozenset((0x00, 0x20, 0x09, 0x0a, 0x0d))   # NUL + ASCII whitespace


def slack_after(buf, pos, cap=8192):
    """Count consecutive NUL/whitespace bytes starting at buf[pos] - the room you'd
    have to pad a replacement key out to the original byte count (the 'pad budget').
    Returns (count, capped_bool)."""
    n = 0
    end = min(len(buf), pos + cap)
    while pos + n < end and buf[pos + n] in _PAD_BYTES:
        n += 1
    return n, (pos + n >= pos + cap)


def shannon(b):
    if not b:
        return 0.0
    n = len(b)
    return -sum((c / n) * math.log2(c / n) for c in Counter(b).values())


def detect_raw(buf, scan_regions):
    """Heuristic: high-entropy blobs sized like RSA moduli / big keys, inside data
    sections only. Returns Hits. scan_regions: list of (start, end) slice-relative."""
    hits = []
    reported = []
    sizes_thr = [(512, 7.2), (384, 7.0), (256, 7.0), (128, 6.3)]
    for (rs, re_) in scan_regions:
        for size, thr in sizes_thr:
            if size > (re_ - rs):
                continue
            i = rs
            step = 8
            while i + size <= re_:
                w = buf[i:i + size]
                if shannon(w) >= thr:
                    if any(not (i + size <= a or b <= i) for (a, b) in reported):
                        i += step; continue
                    reported.append((i, i + size))
                    rsa_shape = (w[0] & 0x80) and (w[-1] & 1)
                    note = "high-entropy blob (len~%d)" % size
                    if rsa_shape and size in (128, 256, 384, 512):
                        note += " - RSA-modulus-shaped (top bit set, odd)"
                    hits.append(Hit("raw key-shaped blob", "weak",
                                    "unknown (%d bytes)" % size,
                                    note, i, key_off=i, key_len=size))
                    i += size
                else:
                    i += step
    return hits


# ---------------------------------------------------------------------------
# Mach-O parsing
# ---------------------------------------------------------------------------
def parse_slice(data, base, size):
    """Parse one Mach-O image at data[base:base+size]. Returns dict or None."""
    raw = data[base:base + 4]
    hdrs = {
        b"\xcf\xfa\xed\xfe": ("<", True),  b"\xfe\xed\xfa\xcf": (">", True),
        b"\xce\xfa\xed\xfe": ("<", False), b"\xfe\xed\xfa\xce": (">", False),
    }
    if raw not in hdrs:
        return None
    en, is64 = hdrs[raw]
    cputype, cpusubtype = struct.unpack_from(en + "ii", data, base + 4)
    ncmds = struct.unpack_from(en + "I", data, base + 16)[0]
    off = base + (32 if is64 else 28)
    sections, segments, codesig = [], [], None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from(en + "II", data, off)
        if cmdsize == 0:
            break
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            if cmd == LC_SEGMENT_64:
                segname = data[off + 8:off + 24].split(b"\x00")[0].decode("ascii", "replace")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(en + "QQQQ", data, off + 24)
                nsects = struct.unpack_from(en + "I", data, off + 64)[0]
                sp = off + 72; ssz = 80
            else:
                segname = data[off + 8:off + 24].split(b"\x00")[0].decode("ascii", "replace")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(en + "IIII", data, off + 24)
                nsects = struct.unpack_from(en + "I", data, off + 48)[0]
                sp = off + 56; ssz = 68
            segments.append({"seg": segname, "fileoff": fileoff, "filesize": filesize,
                             "vmaddr": vmaddr, "vmsize": vmsize})
            for _s in range(nsects):
                sect = data[sp:sp + 16].split(b"\x00")[0].decode("ascii", "replace")
                if cmd == LC_SEGMENT_64:
                    addr, ssize = struct.unpack_from(en + "QQ", data, sp + 32)
                    soff = struct.unpack_from(en + "I", data, sp + 48)[0]
                else:
                    addr, ssize = struct.unpack_from(en + "II", data, sp + 32)
                    soff = struct.unpack_from(en + "I", data, sp + 40)[0]
                sections.append({"seg": segname, "sect": sect, "addr": addr,
                                 "size": ssize, "off": soff})
                sp += ssz
        elif cmd == LC_CODE_SIGNATURE:
            dataoff, datasize = struct.unpack_from(en + "II", data, off + 8)
            codesig = (dataoff, datasize)
        off += cmdsize
    return {"base": base, "size": size, "is64": is64, "endian": en,
            "cputype": cputype, "cpusubtype": cpusubtype,
            "arch": arch_name(cputype, cpusubtype),
            "sections": sections, "segments": segments, "codesig": codesig}


def parse_file(data):
    """Return a list of slice dicts. Fat -> multiple; thin -> one; else []."""
    if len(data) < 8:
        return []
    magic = data[:4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):   # fat (fields big-endian)
        fat64 = magic == b"\xca\xfe\xba\xbf"
        nfat = struct.unpack_from(">I", data, 4)[0]
        out = []
        p = 8
        for _ in range(nfat):
            if fat64:
                ct, cs, foff, fsz, _al = struct.unpack_from(">iiQQI", data, p); p += 32
            else:
                ct, cs, foff, fsz, _al = struct.unpack_from(">iiIII", data, p); p += 20
            sl = parse_slice(data, foff, fsz)
            if sl:
                out.append(sl)
        return out
    sl = parse_slice(data, 0, len(data))
    return [sl] if sl else []


def locate(sl, rel):
    """Map a slice-relative offset to (region_str, vaddr_or_None)."""
    for s in sl["sections"]:
        if s["off"] <= rel < s["off"] + s["size"]:
            va = s["addr"] + (rel - s["off"])
            return ("%s,%s" % (s["seg"], s["sect"]), va)
    cs = sl["codesig"]
    if cs and cs[0] <= rel < cs[0] + cs[1]:
        return ("__LINKEDIT (code signature)", None)
    for sg in sl["segments"]:
        if sg["fileoff"] <= rel < sg["fileoff"] + sg["filesize"]:
            va = sg["vmaddr"] + (rel - sg["fileoff"])
            tag = "header/load commands" if sg["seg"] == "__TEXT" and rel < min(
                [s["off"] for s in sl["sections"] if s["seg"] == "__TEXT"] or [1 << 62]) else "(segment gap)"
            return ("%s %s" % (sg["seg"], tag), va)
    return ("(outside mapped segments)", None)


def data_scan_regions(sl):
    """Slice-relative (start,end) ranges worth raw-scanning: data-ish sections,
    excluding code and the code signature."""
    regions = []
    cs = sl["codesig"]
    for s in sl["sections"]:
        if s["sect"] in CODE_SECTS or s["size"] == 0 or s["off"] == 0:
            continue
        a, b = s["off"], s["off"] + s["size"]
        if cs and not (b <= cs[0] or cs[0] + cs[1] <= a):
            continue
        regions.append((a, b))
    return regions


# ---------------------------------------------------------------------------
# bundle resolution
# ---------------------------------------------------------------------------
def resolve_target(path):
    if os.path.isdir(path):
        info = os.path.join(path, "Contents", "Info.plist")
        if os.path.isfile(info):
            try:
                with open(info, "rb") as f:
                    exe = plistlib.load(f).get("CFBundleExecutable")
                if exe:
                    cand = os.path.join(path, "Contents", "MacOS", exe)
                    if os.path.isfile(cand):
                        return cand
            except Exception:
                pass
        sys.exit("error: %s is a directory but no Contents/MacOS executable found" % path)
    return path


# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------
def hexpreview(data, abs_off, n):
    chunk = data[abs_off:abs_off + n]
    return " ".join("%02x" % c for c in chunk) + (" ..." if n < 64 else "")


def run(path, want_raw, only_arch, ctx, as_json, include_sig):
    target = resolve_target(path)
    with open(target, "rb") as f:
        data = f.read()
    slices = parse_file(data)

    results = []       # (slice_or_None, hit, abs_off, region, va)
    suppressed = {}    # arch -> count of code-signature cert-chain keys hidden

    if not slices:
        # Non-Mach-O: flat scan, offsets only.
        for h in detect_text(data) + detect_der(data):
            if h.key_off is not None and h.key_len:
                n, capped = slack_after(data, h.key_off + h.key_len)
                h.extra["slack"] = n
                h.extra["slack_capped"] = capped
            results.append((None, h, h.off, "(non-Mach-O: offset only)", None))
        _emit(target, data, None, results, suppressed, ctx, as_json, flat=True)
        return

    for sl in slices:
        if only_arch and sl["arch"] != only_arch:
            continue
        buf = data[sl["base"]:sl["base"] + sl["size"]]
        cs = sl["codesig"]
        hits = detect_text(buf) + detect_der(buf)
        if want_raw:
            hits += detect_raw(buf, data_scan_regions(sl))
        hits.sort(key=lambda h: h.off)
        for h in hits:
            key_rel = h.key_off if h.key_off is not None else h.off
            # By default hide keys inside the code-signature blob: those are the OS
            # code-signing certificate chain (present in every signed binary), not an
            # app key. --include-signature shows them.
            if cs and not include_sig and cs[0] <= key_rel < cs[0] + cs[1]:
                suppressed[sl["arch"]] = suppressed.get(sl["arch"], 0) + 1
                continue
            if h.key_len:
                n, capped = slack_after(buf, key_rel + h.key_len)
                h.extra["slack"] = n
                h.extra["slack_capped"] = capped
            region, va = locate(sl, key_rel)
            abs_off = sl["base"] + key_rel
            results.append((sl, h, abs_off, region, va))
    _emit(target, data, slices, results, suppressed, ctx, as_json, flat=False,
          only_arch=only_arch)


def _emit(target, data, slices, results, suppressed, ctx, as_json, flat, only_arch=None):
    if as_json:
        import json
        out = {"target": target, "arches": [], "hits": []}
        if slices:
            out["arches"] = [{"arch": s["arch"], "file_offset": s["base"],
                              "size": s["size"]} for s in slices]
        for sl, h, abs_off, region, va in results:
            out["hits"].append({
                "arch": sl["arch"] if sl else None,
                "kind": h.kind, "confidence": h.conf, "algorithm": h.algo,
                "found_via": h.found_via, "file_offset": abs_off,
                "vaddr": va, "region": region,
                "swap_target_len": h.key_len, "extra": h.extra,
            })
        out["suppressed_code_signature_keys"] = suppressed
        print(json.dumps(out, indent=2))
        return

    print("target: %s  (%d bytes)" % (target, len(data)))
    if slices:
        print("format: Mach-O %s" % ("fat (%d slices)" % len(slices)
                                     if len(slices) > 1 else "thin"))
    else:
        print("format: not Mach-O - flat scan, no section mapping")
    print()

    by_arch = {}
    for row in results:
        key = row[0]["arch"] if row[0] else "(flat)"
        by_arch.setdefault(key, []).append(row)

    if slices:
        for sl in slices:
            if only_arch and sl["arch"] != only_arch:
                continue
            rows = by_arch.get(sl["arch"], [])
            print("== %s slice @ file 0x%x (size 0x%x) ==" % (sl["arch"], sl["base"], sl["size"]))
            if not rows:
                print("   no app public-key candidates")
                _suppressed_note(suppressed, sl["arch"])
                print("   (try --raw for high-entropy blobs)\n")
                continue
            for _sl, h, abs_off, region, va in rows:
                _print_hit(data, h, abs_off, region, va, ctx)
            _suppressed_note(suppressed, sl["arch"])
            print()
    else:
        for _sl, h, abs_off, region, va in by_arch.get("(flat)", []):
            _print_hit(data, h, abs_off, region, va, ctx)

    total = len(results)
    strong = sum(1 for r in results if r[1].conf == "strong")
    print("summary: %d candidate(s), %d strong." % (total, strong))
    if any(r[1].key_len for r in results if r[1].conf == "strong"):
        print("to patch one in place (same-size swap): use its VA with")
        print("    triage.py patch <project> <name> <VA> <new-key-hex>")


def _suppressed_note(suppressed, arch):
    n = suppressed.get(arch, 0)
    if n:
        print("   (%d RSA key%s inside the code-signature certificate chain hidden "
              "- these are the OS signing certs, not an app key; --include-signature "
              "to show)" % (n, "" if n == 1 else "s"))


def _print_hit(data, h, abs_off, region, va, ctx):
    print("[%s] %s" % (h.conf, h.kind))
    print("    algorithm  : %s" % h.algo)
    print("    found via  : %s" % h.found_via)
    print("    file offset: 0x%x" % abs_off)
    if va is not None:
        print("    VA         : 0x%x" % va)
    print("    region     : %s" % region)
    if h.key_len:
        writ = "writable" if region.startswith("__DATA") else (
               "read-only (patch on disk is fine)" if region.startswith("__TEXT") else "")
        print("    swap target: %d bytes at file 0x%x%s"
              % (h.key_len, abs_off, ("  [%s]" % writ) if writ else ""))
        if "slack" in h.extra:
            n = h.extra["slack"]
            cap = "+" if h.extra.get("slack_capped") else ""
            if n:
                print("    slack      : %d%s trailing 00/whitespace bytes after it "
                      "(pad budget: a replacement up to %d bytes stays same-size)"
                      % (n, cap, h.key_len + n))
            else:
                print("    slack      : 0 bytes (packed; replacement must match %d "
                      "bytes exactly)" % h.key_len)
    if h.extra.get("note"):
        print("    note       : %s" % h.extra["note"])
    if ctx:
        print("    preview    : %s" % hexpreview(data, abs_off, ctx))
    print()


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Scan a Mach-O (or any) binary for embedded public keys and report "
                    "which segment/section each one lives in.")
    ap.add_argument("path", help="binary, or a .app bundle (its main executable is used)")
    ap.add_argument("--raw", action="store_true",
                    help="also report raw high-entropy blobs sized like keys (noisy)")
    ap.add_argument("--arch", metavar="NAME",
                    help="limit to one fat slice (e.g. arm64, arm64e, x86_64)")
    ap.add_argument("--context", type=int, default=16, metavar="N",
                    help="bytes of hex preview per hit (default 16; 0 to disable)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--include-signature", action="store_true",
                    help="also show RSA keys inside the code-signature cert chain "
                         "(the OS signing certs; hidden by default)")
    args = ap.parse_args(argv)
    if not os.path.exists(args.path):
        sys.exit("error: no such path: %s" % args.path)
    run(args.path, args.raw, args.arch, args.context, args.json, args.include_signature)


if __name__ == "__main__":
    main()
