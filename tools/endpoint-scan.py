#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""endpoint-scan.py - find embedded URLs / endpoints in a binary and report WHERE they
live, how big the slot is, and (with --fit) the exact bytes to repoint one at your server.

Why this exists
---------------
A license/update check often hits a hardcoded URL. Repointing that URL at a server you
control is a low-guard attack path (the sibling of swapping an embedded public key - see
pubkey-scan.py). Like a key, a URL is a compiled-in string, so the in-place swap only works
if your replacement FITS THE SLOT. This tool finds each URL, says what section and container
it's in (plain C string vs a length-prefixed CFString - which changes whether you may
shrink/grow it), how much slack the slot has, and with --fit emits a same-length replacement
pointing at your host plus the triage.py patch command.

What it reports per URL
-----------------------
  - the URL and whether it looks like a real endpoint or boilerplate (w3.org, Apple DTDs, ...)
  - file offset, virtual address, and segment,section
  - length, the terminator, and SLACK (trailing NUL/pad = how much you could grow it)
  - container: plain C string (shrink freely, NUL-pad) vs CFString (a length field you must
    keep consistent - so prefer an EXACT-length replacement)
  - https -> a reminder that a real repoint usually also needs the pinned cert/pubkey defeated
    (run pubkey-scan.py); http -> a dumb redirect may be enough.

--fit <host|url>
----------------
For each real endpoint, build a replacement that drops into the slot in place (same byte
length, so a CFString length field stays valid and nothing shifts): keeps the original scheme
and path, swaps in your host, pads to the exact length with an ignorable query string, or
reports by how much it's over if your host is too long (then use an IP or --http).

It NEVER executes the target. Read-only. Stdlib only (python3 -I safe).

Usage
-----
  ./endpoint-scan.py <binary | App.app>
  ./endpoint-scan.py <path> --fit 10.0.0.5:8443        # repoint every endpoint at your host
  ./endpoint-scan.py <path> --fit http://10.0.0.5:8443/ --http
  ./endpoint-scan.py <path> --at 0x1000c0400 --fit ...   # just the URL at this VA
  ./endpoint-scan.py <path> --all                       # include boilerplate URLs
  ./endpoint-scan.py <path> --arch arm64 | --json | --context 24
"""
import argparse
import os
import plistlib
import re
import struct
import sys
from urllib.parse import urlsplit, urlunsplit

# --------------------------------------------------------------------------- Mach-O constants
LC_SEGMENT, LC_SEGMENT_64, LC_CODE_SIGNATURE = 0x01, 0x19, 0x1d
CPU_ARCH_ABI64 = 0x01000000
CPU_TYPES = {7: "x86", 7 | CPU_ARCH_ABI64: "x86_64", 12: "arm",
             12 | CPU_ARCH_ABI64: "arm64", 12 | 0x02000000: "arm64_32",
             18: "ppc", 18 | CPU_ARCH_ABI64: "ppc64"}
_PAD_BYTES = frozenset((0x00, 0x20, 0x09, 0x0a, 0x0d))

# A URL, then everything up to the first non-URL byte (NUL / quote / space / control stop it).
URL_RE = re.compile(rb"(?:https?|wss?|ftp)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")
# Hosts/paths that are almost always build boilerplate, not an endpoint you'd repoint.
NOISE_HOSTS = ("w3.org", "apple.com", "icloud.com", "adobe.com", "ns.adobe.com", "purl.org",
               "gnu.org", "openssl.org", "xmlsoap.org", "oasis-open.org", "iptc.org",
               "example.com", "example.org", "example.net")
# NB: loopback (localhost / 127.0.0.1) is intentionally NOT boilerplate here - it's the usual
# repoint target, so a rescan must show it by default.
NOISE_SUBSTR = ("schemas.", "/dtd", "xmlns", "ns.adobe", "doctype")


def arch_name(cputype, cpusubtype):
    base = CPU_TYPES.get(cputype, "cpu0x%x" % cputype)
    if cputype == (12 | CPU_ARCH_ABI64):
        sub = cpusubtype & 0x00ffffff
        return "arm64e" if sub == 2 else "arm64" if sub == 1 else base
    return base


def slack_after(buf, pos, cap=4096):
    """NUL/whitespace bytes starting at buf[pos] - room to GROW the string in place."""
    n, end = 0, min(len(buf), pos + cap)
    while pos + n < end and buf[pos + n] in _PAD_BYTES:
        n += 1
    return n, (pos + n >= pos + cap)


# --------------------------------------------------------------------------- Mach-O parsing
def parse_slice(data, base, size):
    raw = data[base:base + 4]
    hdrs = {b"\xcf\xfa\xed\xfe": ("<", True), b"\xfe\xed\xfa\xcf": (">", True),
            b"\xce\xfa\xed\xfe": ("<", False), b"\xfe\xed\xfa\xce": (">", False)}
    if raw not in hdrs:
        return None
    en, is64 = hdrs[raw]
    ncmds = struct.unpack_from(en + "I", data, base + 16)[0]
    cputype, cpusubtype = struct.unpack_from(en + "ii", data, base + 4)
    off = base + (32 if is64 else 28)
    sections, segments, codesig = [], [], None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from(en + "II", data, off)
        if cmdsize == 0:
            break
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            seg = data[off + 8:off + 24].split(b"\x00")[0].decode("ascii", "replace")
            if cmd == LC_SEGMENT_64:
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(en + "QQQQ", data, off + 24)
                nsects = struct.unpack_from(en + "I", data, off + 64)[0]
                sp, ssz = off + 72, 80
            else:
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(en + "IIII", data, off + 24)
                nsects = struct.unpack_from(en + "I", data, off + 48)[0]
                sp, ssz = off + 56, 68
            segments.append({"seg": seg, "fileoff": fileoff, "filesize": filesize,
                             "vmaddr": vmaddr, "vmsize": vmsize})
            for _s in range(nsects):
                sect = data[sp:sp + 16].split(b"\x00")[0].decode("ascii", "replace")
                if cmd == LC_SEGMENT_64:
                    addr, ssize = struct.unpack_from(en + "QQ", data, sp + 32)
                    soff = struct.unpack_from(en + "I", data, sp + 48)[0]
                else:
                    addr, ssize = struct.unpack_from(en + "II", data, sp + 32)
                    soff = struct.unpack_from(en + "I", data, sp + 40)[0]
                sections.append({"seg": seg, "sect": sect, "addr": addr, "size": ssize, "off": soff})
                sp += ssz
        elif cmd == LC_CODE_SIGNATURE:
            codesig = struct.unpack_from(en + "II", data, off + 8)
        off += cmdsize
    return {"base": base, "size": size, "is64": is64, "endian": en,
            "arch": arch_name(cputype, cpusubtype), "sections": sections,
            "segments": segments, "codesig": codesig}


def parse_file(data):
    if len(data) < 8:
        return []
    magic = data[:4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        fat64 = magic == b"\xca\xfe\xba\xbf"
        nfat = struct.unpack_from(">I", data, 4)[0]
        out, p = [], 8
        for _ in range(nfat):
            if fat64:
                _ct, _cs, foff, fsz, _al = struct.unpack_from(">iiQQI", data, p); p += 32
            else:
                _ct, _cs, foff, fsz, _al = struct.unpack_from(">iiIII", data, p); p += 20
            sl = parse_slice(data, foff, fsz)
            if sl:
                out.append(sl)
        return out
    sl = parse_slice(data, 0, len(data))
    return [sl] if sl else []


def locate(sl, rel):
    """slice-relative offset -> (region_str, vaddr_or_None, section_dict_or_None)."""
    for s in sl["sections"]:
        if s["off"] <= rel < s["off"] + s["size"]:
            return ("%s,%s" % (s["seg"], s["sect"]), s["addr"] + (rel - s["off"]), s)
    for sg in sl["segments"]:
        if sg["fileoff"] <= rel < sg["fileoff"] + sg["filesize"]:
            return ("%s (segment gap)" % sg["seg"], sg["vmaddr"] + (rel - sg["fileoff"]), None)
    return ("(outside mapped segments)", None, None)


def cfstrings(sl, data):
    """Parse __cfstring records (64-bit: isa, flags, data_ptr, length @ +0/+8/+16/+24).
    Returns list of {data_ptr, length, len_field_rel}. Best-effort; [] on 32-bit."""
    out = []
    if not sl["is64"]:
        return out
    en = sl["endian"]
    for s in sl["sections"]:
        if s["sect"] != "__cfstring":
            continue
        start = sl["base"] + s["off"]
        for i in range(s["size"] // 32):
            rec = start + i * 32
            try:
                _isa, _flags, data_ptr, length = struct.unpack_from(en + "QQQQ", data, rec)
            except struct.error:
                break
            out.append({"data_ptr": data_ptr, "length": length,
                        "len_field_rel": (rec + 24) - sl["base"]})
    return out


def image_base(sl):
    """The slice's image base (so a chained-fixup 'image offset' can be turned into a VA)."""
    for sg in sl["segments"]:
        if sg["seg"] == "__TEXT":
            return sg["vmaddr"]
    vms = [sg["vmaddr"] for sg in sl["segments"] if sg["vmaddr"] > 0]
    return min(vms) if vms else 0


def cfstring_for(cfs, urlva, url_len, ibase):
    """Find the CFString record wrapping a URL at urlva. Returns (record, how): how='ptr' when the
    data pointer resolves to urlva - confident, and handles the chained-fixup encoding by reading
    the low 36 bits as an image offset (VA - image_base); how='len' for a weaker unique-length
    match; (None, None) otherwise. A 'ptr' match is required before we patch a length field."""
    off = urlva - ibase
    for r in cfs:
        p = r["data_ptr"]
        if p == urlva or (p & ((1 << 36) - 1)) == off or (p & 0xFFFFFFFFFF) == (urlva & 0xFFFFFFFFFF):
            return r, "ptr"
    for r in cfs:                                  # weaker: unique length match (won't drive a length patch)
        if r["length"] == url_len:
            return r, "len"
    return None, None


# --------------------------------------------------------------------------- helpers
def resolve_target(path):
    if os.path.isdir(path):
        info = os.path.join(path, "Contents", "Info.plist")
        if os.path.isfile(info):
            try:
                with open(info, "rb") as f:
                    exe = plistlib.load(f).get("CFBundleExecutable")
                cand = os.path.join(path, "Contents", "MacOS", exe or "")
                if exe and os.path.isfile(cand):
                    return cand
            except Exception:
                pass
        sys.exit("error: %s is a directory with no Contents/MacOS executable" % path)
    return path


def is_boilerplate(url):
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        host = ""
    u = url.lower()
    if any(host == h or host.endswith("." + h) or host == h for h in NOISE_HOSTS):
        return True
    return any(s in u for s in NOISE_SUBSTR)


def clean_url(b):
    """Decode a matched URL and strip trailing punctuation that isn't really part of it."""
    s = b.decode("ascii", "replace")
    return s.rstrip(").,;'\"")


def build_fit(original, fit_spec, slot_len, allow_http):
    """A same-length replacement URL pointing at fit_spec, preserving the original path, query
    and fragment verbatim (so `?a=b&c=d#frag`, `%20`, etc. survive - only the host changes).
    Pads to the EXACT slot length by lengthening the query, never corrupting an existing param
    or the fragment. Returns (replacement, err)."""
    o = urlsplit(original)
    if "://" in fit_spec:                               # full URL given: take its host (and path/query if present)
        f = urlsplit(fit_spec)
        scheme, netloc = (f.scheme or o.scheme), f.netloc
        if f.path or f.query or f.fragment:
            path, query, frag = f.path, f.query, f.fragment
        else:
            path, query, frag = o.path, o.query, o.fragment
    else:                                               # host[:port] only: keep original path/query/fragment
        scheme, netloc, path, query, frag = o.scheme, fit_spec, o.path, o.query, o.fragment

    def assemble(sch, q, p=None):
        return urlunsplit((sch, netloc, p if p is not None else path, q, frag))  # joins with correct ?,#

    base = assemble(scheme, query)
    if allow_http and scheme == "https":                # force https->http (saves a byte; even when it already fits)
        scheme = "http"
        base = assemble(scheme, query)
    if len(base) > slot_len:
        return None, ("too long by %d byte(s): %r is %d, slot is %d - use a shorter host/IP%s"
                      % (len(base) - slot_len, base, len(base), slot_len,
                         " or --http" if (o.scheme == "https" and not allow_http) else ""))
    return base, None                                   # clean URL; padding (if any) is decided at patch time


def pad_url(clean, slot):
    """Valid-char pad a clean URL to exactly `slot` bytes (safe for ANY container: the result is a
    valid URL of the original length). Used only as the fallback when we can't fix a length field."""
    pad = slot - len(clean)
    if pad <= 0:
        return clean[:slot]
    o = urlsplit(clean)
    if o.query:
        newq = o.query + ("a" if pad == 1 else "&" + "a" * (pad - 1))
        rep = urlunsplit((o.scheme, o.netloc, o.path, newq, o.fragment))
    elif pad >= 2:
        rep = urlunsplit((o.scheme, o.netloc, o.path, "a" * (pad - 1), o.fragment))
    else:                                               # pad == 1, no query: a lone "?" won't survive urlunsplit
        rep = urlunsplit((o.scheme, o.netloc, o.path + "/", o.query, o.fragment))
    return rep if len(rep) == slot else (rep[:slot] if len(rep) > slot else rep + "a" * (slot - len(rep)))


def fit_edits(h, clean):
    """Byte edits that drop `clean` into the slot in place, CLEAN (no visible padding) when we can:
      - plain C string (no CFString points at it): write the short URL + NUL, NUL-filled to the slot.
      - CFString with a CONFIDENT pointer match: same, plus fix its length field to the new length.
    Safe fallback (a CFString we matched only by length): valid-char pad to the exact slot, leaving
    the length field untouched. Returns (edits, effective_url)."""
    slot, blob = h["length"], clean.encode("ascii", "replace")
    cf = h.get("cf")
    can_fix_len = cf is not None and h.get("cf_match") == "ptr" and h.get("cf_len_va") is not None
    if cf is not None and not can_fix_len:              # ambiguous CFString: keep exact length, don't touch it
        padded = pad_url(clean, slot)
        return [{"at": "0x%x" % h["va"], "bytes": padded.encode("ascii", "replace").hex(),
                 "note": "rehost -> " + padded}], padded
    nulpad = blob + b"\x00" * (slot - len(blob))        # short URL + NUL, NUL-filled over the rest of the slot
    edits = [{"at": "0x%x" % h["va"], "bytes": nulpad.hex(), "note": "rehost -> " + clean}]
    if can_fix_len:
        edits.append({"at": "0x%x" % h["cf_len_va"], "bytes": len(blob).to_bytes(8, "little").hex(),
                      "note": "CFString length %d -> %d" % (cf["length"], len(blob))})
    return edits, clean


# --------------------------------------------------------------------------- scan
def scan(path, want_all, only_arch, at_va, fit_spec, allow_http):
    target = resolve_target(path)
    with open(target, "rb") as f:
        data = f.read()
    slices = parse_file(data)
    results = []  # dict per hit
    if not slices:                                   # non-Mach-O: flat scan, offsets only
        for m in URL_RE.finditer(data):
            url = clean_url(m.group(0))
            results.append(dict(arch=None, url=url, abs_off=m.start(), va=None,
                                region="(non-Mach-O: offset only)", length=len(url),
                                slack=0, container="?", boiler=is_boilerplate(url)))
        return target, data, None, results

    for sl in slices:
        if only_arch and sl["arch"] != only_arch:
            continue
        buf = data[sl["base"]:sl["base"] + sl["size"]]
        cfs = cfstrings(sl, data)
        ibase = image_base(sl)
        for m in URL_RE.finditer(buf):
            url = clean_url(m.group(0))
            ln = len(url)
            rel = m.start()
            region, va, sect = locate(sl, rel)
            if at_va is not None and va != at_va:
                continue
            sl_after, _cap = slack_after(buf, rel + ln)
            term = buf[rel + ln:rel + ln + 1]
            cf, how = cfstring_for(cfs, va, ln, ibase) if (va is not None and cfs) else (None, None)
            cf_len_va = locate(sl, cf["len_field_rel"])[1] if cf is not None else None
            if cf is not None:
                container = "CFString (len field @0x%x =%d, match=%s)" % (cf_len_va or 0, cf["length"], how)
            elif term == b"\x00":
                container = "C string (NUL-terminated)"
            else:
                container = "C string (no NUL at end: 0x%s)" % (term.hex() or "eof")
            results.append(dict(arch=sl["arch"], url=url, abs_off=sl["base"] + rel, va=va,
                                region=region, length=ln, slack=sl_after, container=container,
                                cf=cf, cf_match=how, cf_len_va=cf_len_va, boiler=is_boilerplate(url)))
    return target, data, slices, results


# --------------------------------------------------------------------------- reporting
def main(argv=None):
    ap = argparse.ArgumentParser(description="Find embedded URLs/endpoints in a Mach-O (or any) "
                                 "binary, report their section/slot, and with --fit emit a "
                                 "same-length replacement pointing at your server.")
    ap.add_argument("path", help="binary, or a .app bundle (its main executable is used)")
    ap.add_argument("--fit", metavar="HOST|URL", help="emit a same-length replacement at this "
                    "host[:port] or full URL, + the triage.py patch command")
    ap.add_argument("--http", action="store_true", help="force https->http on every endpoint "
                    "(downgrade even when https already fits; saves a byte and avoids TLS)")
    ap.add_argument("--at", metavar="0xVA", help="only the URL at this virtual address")
    ap.add_argument("--all", action="store_true", help="include boilerplate URLs (w3.org, DTDs, ...)")
    ap.add_argument("--arch", metavar="NAME", help="limit to one fat slice (arm64, arm64e, x86_64)")
    ap.add_argument("--context", type=int, default=0, metavar="N", help="bytes of hex preview per hit")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--emit-patch", action="store_true", help="with --fit: print a triage.py patch "
                    "spec (all endpoints at once) to stdout - pipe into `triage.py patch <proj> "
                    "<name> --from -`, then `build`. One command for every URL.")
    args = ap.parse_args(argv)
    if not os.path.exists(args.path):
        sys.exit("error: no such path: %s" % args.path)
    at_va = int(args.at, 0) if args.at else None

    target, data, slices, results = scan(args.path, args.all, args.arch, at_va, args.fit, args.http)

    # attach fit replacements
    for h in results:
        h["fit"] = h["fit_err"] = None
        if args.fit and not h["boiler"] and h["va"] is not None and h["url"].count("://"):
            rep, err = build_fit(h["url"], args.fit, h["length"], args.http)
            h["fit"], h["fit_err"] = rep, err

    shown = [h for h in results if args.all or not h["boiler"]]

    if args.emit_patch:                                  # batch: one patch spec for every endpoint
        if not args.fit:
            sys.exit("--emit-patch requires --fit <host|url>")
        rows = [h for h in shown if not h["boiler"] and h["va"] is not None and h["fit"]]
        arches = {h["arch"] for h in rows if h["arch"]}
        if len(arches) > 1:                              # fat: emit one slice's VAs (they differ per arch)
            pick = args.arch or ("arm64" if "arm64" in arches else sorted(arches)[0])
            rows = [h for h in rows if h["arch"] == pick]
            print("note: fat binary - emitting the '%s' slice (pass --arch to match your project)"
                  % pick, file=sys.stderr)
        import json
        edits = []
        for h in rows:
            es_, _eff = fit_edits(h, h["fit"])
            edits.extend(es_)
        print(json.dumps({"edits": edits}, indent=2))
        for h in shown:                                  # tell the user (on stderr) what didn't fit
            if not h["boiler"] and h["fit_err"]:
                print("skipped %s: %s" % (h["url"], h["fit_err"]), file=sys.stderr)
        print("\n%d edit(s) -> pipe into: triage.py patch <project> rehost --from -   (then: build)"
              % len(edits), file=sys.stderr)
        return

    if args.json:
        import json
        out = {"target": target,
               "arches": [s["arch"] for s in slices] if slices else [],
               "endpoints": [{k: v for k, v in h.items() if k != "cf"} for h in shown]}
        print(json.dumps(out, indent=2, default=lambda o: None))
        return

    print("target: %s  (%d bytes)" % (target, len(data)))
    if slices:
        print("format: Mach-O %s" % ("fat, %d slices" % len(slices) if len(slices) > 1 else "thin"))
    else:
        print("format: not Mach-O - flat scan, no section mapping")
    boiler_n = sum(1 for h in results if h["boiler"])
    print()

    if not shown:
        print("no endpoint URLs found" + ("" if args.all else
              (" (%d boilerplate hidden; --all to show)" % boiler_n if boiler_n else "")))
        return

    # group by arch for readability
    arches = []
    for h in shown:
        if h["arch"] not in arches:
            arches.append(h["arch"])
    for arch in arches:
        rows = [h for h in shown if h["arch"] == arch]
        if slices:
            print("== %s ==" % (arch or "(flat)"))
        rows.sort(key=lambda h: (h["boiler"], h["abs_off"]))
        for h in rows:
            tag = "boilerplate" if h["boiler"] else "endpoint"
            print("[%s] %s" % (tag, h["url"]))
            if h["va"] is not None:
                print("    VA         : 0x%x    file 0x%x" % (h["va"], h["abs_off"]))
            else:
                print("    file offset: 0x%x" % h["abs_off"])
            print("    region     : %s" % h["region"])
            budget = h["length"] + h["slack"]
            print("    slot       : %d bytes + %d slack  (grow up to ~%d, or shrink freely)"
                  % (h["length"], h["slack"], budget))
            print("    container  : %s" % h["container"])
            if h["url"].lower().startswith("https"):
                print("    note       : https - your server just needs a cert the client trusts "
                      "(use a real cert for the host, or install your own CA like zap-exfil.py "
                      "does). Only if the app PINS a cert/pubkey must you also swap/patch the pin "
                      "(pubkey-scan.py). Or avoid TLS with --http.")
            if h["cf"] and h["cf_match"] == "len":
                print("    reminder   : CFString matched only by length (pointer not decoded) - the "
                      "fit keeps the EXACT length and won't touch the length field, to stay safe")
            if args.context:
                chunk = data[h["abs_off"]:h["abs_off"] + args.context]
                print("    preview    : %s" % " ".join("%02x" % c for c in chunk))
            if args.fit and not h["boiler"]:
                if h["fit"]:
                    edits, eff = fit_edits(h, h["fit"])
                    how = "clean" if eff == h["fit"] else "padded to slot"
                    print("    fit        : %s  (%s; slot %d bytes)" % (eff, how, h["length"]))
                    for e in edits:
                        print("    patch cmd  : triage.py patch <project> rehost %s %s   # %s"
                              % (e["at"], e["bytes"], e["note"]))
                elif h["fit_err"]:
                    print("    fit        : can't - %s" % h["fit_err"])
            print()

    n_end = sum(1 for h in shown if not h["boiler"])
    msg = "summary: %d endpoint(s)" % n_end
    if boiler_n and not args.all:
        msg += ", %d boilerplate hidden (--all)" % boiler_n
    print(msg)
    if args.fit:
        print("fit repoints in place (clean short URL + NUL fill, and a CFString length fix when "
              "matched); nothing shifts. After patching, build: triage.py build <project> rehost")
    elif n_end:
        print("to repoint one at your server:  endpoint-scan.py %s --fit <your-host:port>"
              % os.path.basename(args.path))


if __name__ == "__main__":
    main()
