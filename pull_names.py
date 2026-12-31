#!/usr/bin/env python3
"""pull_names.py - read function names OUT of an existing Ghidra project (via PyGhidra) into JSON.

The mirror of apply_names.py: when you rename functions in the Ghidra GUI (by hand, or with an LLM
naming plugin), this pulls those names back so triage's names.json overlay can absorb them. By default
it returns only USER_DEFINED function names (the ones someone/something deliberately set — which is also
what apply_names.py writes, so the round-trip is symmetric); pass --include-analysis to also take
ANALYSIS/IMPORTED names (demangled, signature-derived, debug-info).

Run (normally invoked by `triage.py pull-names`):
  .venv-dev/bin/python pull_names.py --project-dir <...tree.ghidra-VER> --out <names.json> \
      --ghidra-dir <ghidra install> [--program <name>] [--include-analysis]

Writes a JSON list [{"addr","name","source"}] to --out. Progress on stdout as `[pull] ...` lines.
Needs the project NOT open in the Ghidra GUI (the lock is project-wide).
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from export_tree import setup_env  # noqa: E402

DEFAULTISH = re.compile(r"^(FUN|SUB|LAB|UNK|thunk_FUN|thunk_SUB)_[0-9A-Fa-f]+$")


def log(msg):
    print(f"[pull] {msg}", flush=True)


def find_program_file(project, want=None):
    root = project.getProjectData().getRootFolder()
    progs = []

    def walk(folder):
        for f in folder.getFiles():
            if str(f.getContentType()) == "Program":
                progs.append(f)
        for sub in folder.getFolders():
            walk(sub)

    walk(root)
    if not progs:
        return None
    if want:
        for f in progs:
            if str(f.getName()) == want:
                return f
        return None
    return progs[0] if len(progs) == 1 else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project-dir", required=True)
    ap.add_argument("--out", required=True, help="write the pulled names (JSON list) here")
    ap.add_argument("--program", help="program node name (default: the only program)")
    ap.add_argument("--ghidra-dir")
    ap.add_argument("--include-analysis", action="store_true",
                    help="also take ANALYSIS/IMPORTED names, not just USER_DEFINED")
    args = ap.parse_args()

    proj = Path(args.project_dir).resolve()
    if not proj.is_dir():
        sys.exit(f"[pull] project dir not found: {proj}")

    setup_env(args.ghidra_dir)
    import contextlib
    import pyghidra
    pyghidra.start()
    from ghidra.program.model.symbol import SourceType

    wanted = {SourceType.USER_DEFINED}
    if args.include_analysis:
        wanted |= {SourceType.ANALYSIS, SourceType.IMPORTED}

    log(f"opening project {proj.name}")
    out = []
    with contextlib.ExitStack() as stack:
        try:
            project = pyghidra.open_project(str(proj), "p", create=False)
        except Exception as e:
            sys.exit(f"[pull] could not open project (is it open in the Ghidra GUI? close it first): {e}")
        stack.callback(project.close)
        dfile = find_program_file(project, args.program)
        if dfile is None:
            sys.exit("[pull] no program found in project"
                     + (f" named {args.program!r}" if args.program else "; pass --program <name>"))
        log(f"program: {dfile.getPathname()}")
        prog = stack.enter_context(pyghidra.program_context(project, str(dfile.getPathname())))

        fm = prog.getFunctionManager()
        for f in fm.getFunctions(True):
            if f.isExternal() or f.isThunk():
                continue
            sym = f.getSymbol()
            if sym is None or sym.getSource() not in wanted:
                continue
            name = str(f.getName())
            if DEFAULTISH.match(name):
                continue
            addr = "0x%08x" % f.getEntryPoint().getOffset()
            out.append({"addr": addr, "name": name, "source": str(sym.getSource())})

    Path(args.out).write_text(json.dumps(out, indent=2))
    log(f"pulled {len(out)} named function(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
