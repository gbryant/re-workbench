#!/usr/bin/env python3
"""export_tree.py - dump a whole binary into a compact, grep-friendly folder tree using PyGhidra.

Run:  uv run python export_tree.py <binary> --out <dir> [--resume] [--max-bytes 60000]

Tree convention (all addresses are 0x%08x, lowercase, same everywhere):
  meta.json      arch, sha256, tool versions, counts, conventions
  INDEX.tsv      one row per function: addr size name callers callees lines tags imports
  calls.tsv      caller_addr callee_addr           (internal call graph, deduped)
  imports.tsv    lib symbol caller_addrs(comma)    (external symbols and who calls them)
  strings.tsv    addr text referencing_fn_addrs    (defined strings, text escaped/truncated)
  layout.tsv     name start size fileoffset init write   (memory blocks -> file offsets, for patching;
                 fileoffset is into the imported/thinned binary, or -1 when the block has no file bytes)
  fn/<addr>.c    one function: 1 header line + decompiled C
  fn header:     // <addr> <name> size=<n> callers=<addr,..> callees=<addr:name,..> imports=<sym,..>
  asm/<addr>.s.gz  (default; --no-asm to skip) gzip'd disassembly of one function: per-instruction
                 addr, raw bytes, mnemonic+operands, and any EOL comment (e.g. resolved [Class selector]).
                 Addresses match fn/<addr>.c exactly.
Tags in INDEX: thunk, ext-call (calls an import), str (references strings), big (> max-bytes, truncated),
               nodecomp (decompiler failed), objc (has resolved ObjC message sends),
               objc-gap (has raw objc_msgSend* calls with no resolved selector; ObjC breadcrumb),
               objc-skip (the patched analyzer logged why it skipped a send: see objc_skips.tsv).
  objc_skips.tsv: func call target reason detail   (reasons: too-few-params, no-receiver, no-selector,
               no-receiver-no-selector, stub-selector-unresolved, decompile-failed, exception).
               Only produced by the patched Ghidra (vendor/patches); stock Ghidra leaves it empty.
               Calls to stubs an earlier analysis pass already renamed are NOT listed (benign); they are
               counted in meta.json objc.stub_already_renamed_calls.
  fn header also carries objc=<R>resolved/<U>raw for ObjC functions. analysis.log = Ghidra's analysis messages.
  meta.json "objc" = totals. Gaps are detected by absence (Ghidra's guard skips silently), not by Ghidra reporting.
"""
import argparse
import gzip
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path


def fmt(addr):
    return "0x%08x" % int(addr.getOffset())


def disasm_function(listing, f, CommentType):
    """Render one function's disassembly from Ghidra's listing, address-aligned to fn/<addr>.c.
    Each line: <addr>  <raw bytes>  <mnemonic + operands>   ; <EOL comment, if any>."""
    out = []
    for cu in listing.getCodeUnits(f.getBody(), True):
        a = "0x%08x" % cu.getAddress().getOffset()
        try:
            hexb = " ".join("%02x" % (b & 0xff) for b in cu.getBytes())
        except Exception:
            hexb = ""
        try:
            eol = listing.getComment(CommentType.EOL, cu.getAddress())
        except Exception:
            eol = None
        out.append(f"{a}  {hexb:<24}{str(cu)}" + (f"   ; {eol}" if eol else ""))
    return "\n".join(out)


def esc(s, limit=200):
    s = s.replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n")
    return s[:limit] + ("..." if len(s) > limit else "")


def ghidra_props(ghidra_dir):
    props = {}
    f = Path(ghidra_dir, "Ghidra/application.properties")
    if f.exists():
        for line in f.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()
    return props


def setup_env(ghidra_dir=None):
    """Pick the Ghidra install and a JDK new enough for it (reads application.java.min)."""
    if ghidra_dir:
        os.environ["GHIDRA_INSTALL_DIR"] = str(ghidra_dir)
    if not os.environ.get("GHIDRA_INSTALL_DIR"):
        candidates = ["/opt/homebrew/opt/ghidra/libexec"]
        # any brew-installed version, newest first (no hardcoded version pin)
        candidates += sorted((str(p) for p in Path("/opt/homebrew/Cellar/ghidra").glob("*/libexec")),
                             reverse=True)
        for p in candidates:
            if Path(p, "Ghidra/application.properties").exists():
                os.environ["GHIDRA_INSTALL_DIR"] = p
                break
    if not os.environ.get("GHIDRA_INSTALL_DIR"):
        sys.exit("Ghidra not found. Install it (e.g. `brew install ghidra`) and set GHIDRA_INSTALL_DIR\n"
                 "to its libexec dir (the folder containing Ghidra/application.properties).")
    props = ghidra_props(os.environ["GHIDRA_INSTALL_DIR"])
    need = int(props.get("application.java.min", "21").split(".")[0])
    for n in sorted({21, 25, 26, 27}):
        if n >= need and Path(f"/opt/homebrew/opt/openjdk@{n}/bin/java").exists():
            os.environ["JAVA_HOME"] = f"/opt/homebrew/opt/openjdk@{n}"
            break
    else:
        if not os.environ.get("JAVA_HOME"):
            sys.exit(f"Ghidra needs Java >= {need}; none found under /opt/homebrew/opt/openjdk@N")
    return props


class Heartbeat:
    """Prints a status line every `every` seconds so long silent phases never look hung."""
    def __init__(self, every=15):
        import threading
        self.every, self.phase, self.detail = every, "starting", (lambda: "")
        self.t0, self._stop = time.time(), threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def set(self, phase, detail=None):
        self.phase, self.detail = phase, detail or (lambda: "")
        print(f"[export] {phase}", flush=True)

    def _run(self):
        while not self._stop.wait(self.every):
            try:
                d = self.detail()
            except Exception:
                d = ""
            el = int(time.time() - self.t0)
            print(f"[export] ...{self.phase} ({el//60}m{el%60:02d}s elapsed){(' - ' + d) if d else ''}", flush=True)

    def stop(self):
        self._stop.set()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--out", required=True)
    ap.add_argument("--resume", action="store_true", help="skip fn/*.c files that already exist")
    ap.add_argument("--max-bytes", type=int, default=60000, help="truncate decompiled C above this size")
    ap.add_argument("--decomp-timeout", type=int, default=60, help="seconds per function")
    ap.add_argument("--min-size", type=int, default=0, help="skip decompiling functions smaller than N bytes")
    ap.add_argument("--no-asm", dest="asm", action="store_false",
                    help="skip per-function disassembly (asm/<addr>.s.gz is written by default)")
    ap.add_argument("--no-analyze", action="store_true")
    ap.add_argument("--ghidra-dir", help="Ghidra install dir (default: $GHIDRA_INSTALL_DIR or a Homebrew install)")
    ap.add_argument("--analysis-timeout", type=int, default=0,
                    help="stop Ghidra auto-analysis after N seconds and keep partial results (default: no limit)")
    ap.add_argument("--heartbeat", type=int, default=15, help="seconds between status lines (default 15)")
    args = ap.parse_args()

    props = setup_env(args.ghidra_dir)
    binary = Path(args.binary).resolve()
    out = Path(args.out).resolve()
    (out / "fn").mkdir(parents=True, exist_ok=True)
    if args.asm:
        (out / "asm").mkdir(parents=True, exist_ok=True)
    gver = props.get("application.version", "unknown") + ("-" + props["application.release.name"]
                                                          if props.get("application.release.name") else "")
    proj = out.parent / f"{out.name}.ghidra-{gver}"      # per-Ghidra-version cache; never mixed
    proj.mkdir(exist_ok=True)

    import contextlib
    import pyghidra
    pyghidra.start()
    t0 = time.time()
    hb = Heartbeat(args.heartbeat)
    hb.set(f"importing {binary.name} into Ghidra (project cache: {proj})")
    with contextlib.ExitStack() as stack:
        from ghidra.app.decompiler import DecompInterface, DecompileOptions
        from ghidra.util.task import TaskMonitor
        from ghidra.program.model.listing import CommentType
        project = pyghidra.open_project(str(proj), "p", create=True)
        stack.callback(project.close)
        prog_path = "/" + binary.name
        if project.getProjectData().getFile(prog_path) is None:
            loader = pyghidra.program_loader().project(project).source(str(binary)).name(binary.name)
            with loader.load() as results:
                results.save(pyghidra.task_monitor())
        prog = stack.enter_context(pyghidra.program_context(project, prog_path))
        marker = proj / "analyzed"
        skips = []          # (func, call, target, reason, detail) from the patched analyzer's ObjC-skip lines

        def norm_addr(x):
            try:
                return "0x%08x" % int(x, 16)
            except ValueError:
                return x
        skips_file = out / "objc_skips.tsv"
        if marker.exists() and skips_file.exists():          # cached analysis: reuse earlier result
            for line in skips_file.read_text().splitlines()[1:]:
                parts = line.split("\t")
                if len(parts) >= 5:
                    skips.append(tuple(parts[:5]))
        if not args.no_analyze and not marker.exists():
            from jpype import JInt, JClass
            from ghidra.pyghidra import PyGhidraTaskMonitor
            from ghidra.app.plugin.core.analysis import AutoAnalysisManager
            # a real monitor (not DUMMY) so we can read which analyzer is running and its progress
            amon = PyGhidraTaskMonitor(JInt(args.analysis_timeout or 7 * 86400), None)
            runtime = JClass("java.lang.Runtime").getRuntime()
            seen = {"cpu": time.process_time(), "wall": time.time(), "funcs": 0, "funcs_at": time.time()}

            def analysis_detail():
                bits = []
                n = prog.getFunctionManager().getFunctionCount()
                if n != seen["funcs"]:
                    seen["funcs"], seen["funcs_at"] = n, time.time()
                still = int(time.time() - seen["funcs_at"])
                bits.append(f"{n} functions" + (f" (unchanged {still//60}m{still%60:02d}s)" if still >= 30 else ""))
                msg = str(amon.getMessage() or "").strip()
                if msg:
                    mx, pr = int(amon.getMaximum()), int(amon.getProgress())
                    bits.append(f"now: {msg[:70]}" + (f" [{pr}/{mx}]" if mx > 0 and not amon.isIndeterminate() else ""))
                try:
                    done = len([t for t in str(AutoAnalysisManager.getAnalysisManager(prog).getTaskTimesString()).splitlines() if "secs" in t])
                    bits.append(f"{done} analyzer runs finished")
                except Exception:
                    pass
                cpu, wall = time.process_time(), time.time()
                bits.append(f"cpu {100 * (cpu - seen['cpu']) / max(wall - seen['wall'], 1e-6):.0f}%")
                seen["cpu"], seen["wall"] = cpu, wall
                bits.append(f"heap {(runtime.totalMemory() - runtime.freeMemory()) // (1 << 20)}MB")
                return ", ".join(bits)
            hb.set("running Ghidra auto-analysis (usually the longest step)", analysis_detail)
            try:
                with pyghidra.transaction(prog, "enable objc failure log"):
                    pyghidra.analysis_properties(prog).setBoolean(
                        "Objective-C Message Analyzer.Log message fix failures", True)
            except Exception as e:
                print(f"[export] note: could not enable ObjC failure logging ({e})", flush=True)
            logs = {f: f.stat().st_size for f in (Path.home() / "Library/ghidra").glob("*/application.log")}
            t_an = time.time()
            try:
                pyghidra.analyze(prog, amon)
            except Exception as e:
                print(f"[export] analysis stopped early ({type(e).__name__}); continuing with partial results", flush=True)
            if args.analysis_timeout and time.time() - t_an >= args.analysis_timeout - 3:
                print(f"[export] analysis hit the {args.analysis_timeout}s limit; partial results kept", flush=True)
            captured = []
            for f, before in logs.items():
                try:
                    if f.stat().st_size > before:
                        with open(f, "rb") as fh:
                            fh.seek(before)
                            captured.append(fh.read().decode("utf-8", "replace"))
                except OSError:
                    pass
            skip_re = re.compile(r"ObjC-skip func=(\S+) call=(\S+) target=(\S+) reason=(\S+) detail=(.*)")
            for m_ in skip_re.finditer("\n".join(captured)):
                skips.append(tuple(norm_addr(x) if i < 3 else x.strip() for i, x in enumerate(m_.groups())))
            (out / "analysis.log").write_text(
                "\n".join(l[:300] for l in "\n".join(captured).splitlines())[:3_000_000] + "\n")
            prog.save("analyzed", pyghidra.task_monitor())
            marker.write_text("ok\n")
        mon = TaskMonitor.DUMMY
        print(f"[export] analysis ready in {time.time()-t0:.0f}s: {prog.getLanguageID()} "
              f"{prog.getCompilerSpec().getCompilerSpecID()}", flush=True)
        fm, listing, refs = prog.getFunctionManager(), prog.getListing(), prog.getReferenceManager()

        funcs = [f for f in fm.getFunctions(True) if not f.isExternal()]
        ext_funcs = list(fm.getExternalFunctions())
        by_entry = {fmt(f.getEntryPoint()): f for f in funcs}
        print(f"[export] {len(funcs)} functions, {len(ext_funcs)} external symbols", flush=True)

        def containing(addr):
            f = fm.getFunctionContaining(addr)
            return f if f is not None and not f.isExternal() else None

        hb.set('collecting imports')
        # ---- imports: external symbol -> calling functions (direct refs + via thunks)
        import_callers = {}      # (lib, sym) -> set(addr)
        fn_imports = {}          # fn addr -> set(sym)
        for ef in ext_funcs:
            loc = ef.getExternalLocation()
            lib = loc.getLibraryName() if loc else "?"
            sym = ef.getName()
            callers = set()
            for r in refs.getReferencesTo(ef.getEntryPoint()):
                c = containing(r.getFromAddress())
                if c:
                    callers.add(fmt(c.getEntryPoint()))
            import_callers.setdefault((lib, sym), set()).update(callers)
        for f in funcs:
            if f.isThunk():
                tgt = f.getThunkedFunction(True)
                if tgt is not None and tgt.isExternal():
                    loc = tgt.getExternalLocation()
                    key = (loc.getLibraryName() if loc else "?", tgt.getName())
                    c_set = import_callers.setdefault(key, set())
                    for c in f.getCallingFunctions(mon):
                        c_set.add(fmt(c.getEntryPoint()))
        for (lib, sym), callers in import_callers.items():
            for a in callers:
                fn_imports.setdefault(a, set()).add(sym)

        hb.set('collecting strings and cross-references')
        # ---- strings: addr -> text, referencing functions
        strings, fn_strings = [], {}
        for d in listing.getDefinedData(True):
            if not d.hasStringValue():
                continue
            v = d.getValue()
            if v is None:
                continue
            users = set()
            for r in refs.getReferencesTo(d.getAddress()):
                c = containing(r.getFromAddress())
                if c:
                    users.add(fmt(c.getEntryPoint()))
            strings.append((fmt(d.getAddress()), str(v), sorted(users)))
            for u in users:
                fn_strings.setdefault(u, set()).add(fmt(d.getAddress()))

        hb.set('building call graph')
        # ---- call graph
        calls, callers_of, callees_of = set(), {}, {}
        for f in funcs:
            a = fmt(f.getEntryPoint())
            for c in f.getCalledFunctions(mon):
                if c.isExternal():
                    continue
                b = fmt(c.getEntryPoint())
                calls.add((a, b))
                callees_of.setdefault(a, []).append((b, c.getName()))
                callers_of.setdefault(b, []).append(a)

        # ---- Objective-C breadcrumbs: resolved vs raw (unannotated) objc_msgSend call sites
        raw_re = re.compile(r"(?:PTR_)?_{0,2}objc_msgSend\w*")
        stub_re = re.compile(r"objc_stub::\w+\(")

        def objc_counts(f, code):
            """(resolved, raw) or None when not applicable (the stubs/thunks themselves).
            resolved = call sites the analyzer resolved: max(EOL comments '[Class selector]', objc_stub:: calls)
            raw      = objc_msgSend calls still visible in the decompiled C (no selector resolved)."""
            ns = f.getParentNamespace()
            if f.isThunk() or f.getName().lstrip("_").startswith("objc_msgSend") or \
                    (ns is not None and ns.getName() == "objc_stub"):
                return None
            resolved = 0
            for a_ in listing.getCommentAddressIterator(CommentType.EOL, f.getBody(), True):
                c = listing.getComment(CommentType.EOL, a_)
                if c and c.startswith("["):
                    resolved += 1
            stub_calls = len(stub_re.findall(code)) if code else 0
            return max(resolved, stub_calls), len(raw_re.findall(code)) if code else 0
        objc_total = {"resolved": 0, "raw": 0, "gap_functions": 0, "functions_with_objc": 0,
                      "skipped_sends": len(skips), "skips_by_reason": {}}
        already_renamed = 0
        try:
            for m_ in re.finditer(r"ObjC-skip-summary stub-already-renamed=(\d+)", (out / "analysis.log").read_text(errors="replace")):
                already_renamed += int(m_.group(1))
        except OSError:
            pass
        objc_total["stub_already_renamed_calls"] = already_renamed
        fn_skips = {}
        for sf_, sc_, st_, sr_, sd_ in skips:
            fn_skips.setdefault(sf_, {}).setdefault(sr_, 0)
            fn_skips[sf_][sr_] += 1
            objc_total["skips_by_reason"][sr_] = objc_total["skips_by_reason"].get(sr_, 0) + 1

        # ---- decompile
        ifc = DecompInterface()
        ifc.setOptions(DecompileOptions())
        ifc.openProgram(prog)
        index, total, t1 = [], len(funcs), time.time()
        prog_state = {"i": 0}

        def _dec_detail():
            i = prog_state["i"]
            el = time.time() - t1
            return f"{i}/{total} functions" + (f", eta ~{int(el/i*(total-i))//60}m" if i else "")
        hb.set(f"decompiling {total} functions", _dec_detail)
        for i, f in enumerate(funcs, 1):
            prog_state["i"] = i
            a = fmt(f.getEntryPoint())
            size = int(f.getBody().getNumAddresses())
            callers = sorted(set(callers_of.get(a, [])))
            callees = sorted(set(callees_of.get(a, [])))
            imps = sorted(fn_imports.get(a, []))
            tags = []
            if f.isThunk():
                tags.append("thunk")
            if imps:
                tags.append("ext-call")
            if a in fn_strings:
                tags.append("str")
            path = out / "fn" / f"{a}.c"
            if args.asm:
                asm_path = out / "asm" / f"{a}.s.gz"
                if not asm_path.exists():          # independently resumable from the .c files
                    try:
                        asm_text = disasm_function(listing, f, CommentType)
                    except Exception as e:
                        asm_text = f"// disassembly failed: {type(e).__name__}: {e}"
                    with gzip.open(asm_path, "wt", encoding="utf-8") as zf:
                        zf.write(f"// {a} {f.getName()} size={size} (disassembly; addresses match fn/{a}.c)\n")
                        zf.write(asm_text + "\n")
            lines = 0
            oc = None
            if args.resume and path.exists():
                lines = path.read_text(errors="replace").count("\n")
                _txt = path.read_text(errors="replace")
                if "// [truncated" in _txt[-200:]:
                    tags.append("big")
                oc = objc_counts(f, _txt.split("\n", 1)[-1])
            elif size < args.min_size:
                tags.append("skipped")
            else:
                code = None
                try:
                    res = ifc.decompileFunction(f, args.decomp_timeout, mon)
                    if res.decompileCompleted():
                        code = res.getDecompiledFunction().getC()
                except Exception:
                    code = None
                if code is None:
                    tags.append("nodecomp")
                    code = "// decompilation failed\n"
                if len(code.encode()) > args.max_bytes:
                    code = code[: args.max_bytes].rsplit("\n", 1)[0] + "\n// [truncated: > max-bytes]\n"
                    tags.append("big")
                oc = objc_counts(f, code)
                objc_part = f" objc={oc[0]}resolved/{oc[1]}raw" if oc else ""
                if a in fn_skips:
                    objc_part += " objc_skips=" + ",".join(f"{r}:{n}" for r, n in sorted(fn_skips[a].items()))
                header = (f"// {a} {f.getName()} size={size} callers={','.join(c for c in callers[:12])}"
                          f"{'+' + str(len(callers) - 12) if len(callers) > 12 else ''} "
                          f"callees={','.join(f'{b}:{n}' for b, n in callees[:20])}"
                          f"{'+' + str(len(callees) - 20) if len(callees) > 20 else ''} "
                          f"imports={','.join(imps[:15])}{objc_part}\n")
                path.write_text(header + code.strip() + "\n")
                lines = code.count("\n") + 1
            if a in fn_skips:
                tags.append("objc-skip")
            if oc is not None and (oc[0] or oc[1]):
                objc_total["functions_with_objc"] += 1
                objc_total["resolved"] += oc[0]
                objc_total["raw"] += oc[1]
                tags.append("objc")
                if oc[1]:
                    tags.append("objc-gap")
                    objc_total["gap_functions"] += 1
            index.append((a, size, f.getName(), len(callers), len(callees), lines,
                          ",".join(tags) or "-", ",".join(imps[:5]) or "-"))
            if i % 1000 == 0 or i == total:
                el = time.time() - t1
                print(f"[export] decompiled {i}/{total}  ({el:.0f}s, eta {el/i*(total-i):.0f}s)", flush=True)
        ifc.dispose()

        hb.set('writing tables')
        # ---- write tables
        with open(out / "INDEX.tsv", "w") as fh:
            fh.write("addr\tsize\tname\tcallers\tcallees\tlines\ttags\timports\n")
            for row in sorted(index):
                fh.write("\t".join(esc(str(x), 120) for x in row) + "\n")
        with open(out / "objc_skips.tsv", "w") as fh:
            fh.write("func\tcall\ttarget\treason\tdetail\n")
            for row in sorted(skips):
                fh.write("\t".join(esc(str(x), 200) for x in row) + "\n")
        with open(out / "calls.tsv", "w") as fh:
            fh.write("caller\tcallee\n")
            for a, b in sorted(calls):
                fh.write(f"{a}\t{b}\n")
        with open(out / "imports.tsv", "w") as fh:
            fh.write("lib\tsymbol\tcallers\n")
            for (lib, sym), cs in sorted(import_callers.items()):
                fh.write(f"{esc(lib,80)}\t{esc(sym,120)}\t{','.join(sorted(cs))}\n")
        with open(out / "strings.tsv", "w") as fh:
            fh.write("addr\ttext\tfunctions\n")
            for a, t, users in sorted(strings):
                fh.write(f"{a}\t{esc(t)}\t{','.join(users)}\n")
        # ---- memory layout: block -> file offset, so a VA can be mapped to a byte in the file for patching
        mem = prog.getMemory()
        with open(out / "layout.tsv", "w") as fh:
            fh.write("name\tstart\tsize\tfileoffset\tinit\twrite\n")
            for b in mem.getBlocks():
                try:
                    fo = int(mem.getAddressSourceInfo(b.getStart()).getFileOffset())
                except Exception:
                    fo = -1
                fh.write(f"{esc(b.getName(), 80)}\t{fmt(b.getStart())}\t{int(b.getSize())}\t{fo}\t"
                         f"{int(b.isInitialized())}\t{int(b.isWrite())}\n")
        h = hashlib.sha256()
        with open(binary, "rb") as bf:
            for chunk in iter(lambda: bf.read(1 << 20), b""):
                h.update(chunk)
        (out / "meta.json").write_text(json.dumps({
            "binary": str(binary), "sha256": h.hexdigest(), "language": str(prog.getLanguageID()),
            "compiler": str(prog.getCompilerSpec().getCompilerSpecID()),
            "ghidra": os.environ.get("GHIDRA_INSTALL_DIR"), "ghidra_version": props.get("application.version"), "functions": len(funcs),
            "objc": objc_total, "external_symbols": len(ext_funcs), "strings": len(strings), "calls": len(calls),
            "asm": bool(args.asm),
            "image_base": str(prog.getImageBase()), "export_seconds": round(time.time() - t0),
            "addr_format": "0x%08x", "fn_header": "// addr name size=N callers=.. callees=addr:name,.. imports=..",
        }, indent=2) + "\n")
    hb.stop()
    print(f"[export] done in {time.time()-t0:.0f}s -> {out}", flush=True)


if __name__ == "__main__":
    main()
