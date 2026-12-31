#!/usr/bin/env python3
"""apply_names.py - write a triage names overlay back INTO an existing Ghidra project via PyGhidra.

triage keeps function labels in a names.json overlay, not in the .gpr. This reopens the project
that export_tree.py created (work/<proj>/tree.ghidra-<ver>/, a `p.rep`), finds the program, and in
one transaction sets each function's name to USER_DEFINED (+ an optional plate comment recording the
provenance, e.g. `[triage:label 0.85]`), then saves. Run it with the SAME Ghidra version that built
the project (the dir name carries the version) or the open will be refused.

Run (normally invoked by `triage.py apply-names`, which fills these in):
  .venv-dev/bin/python apply_names.py --project-dir <...tree.ghidra-VER> --items <items.json> \
      --ghidra-dir <ghidra install> [--program <name>] [--dry-run]

items.json: [{"addr": "0x100000660", "name": "main_entry", "comment": "..."}].  Progress on stdout as
`[apply] ...` lines so the caller can surface them, matching export_tree.py's `[export]` convention.
"""
import argparse
import json
import sys
from pathlib import Path

# Reuse the Ghidra/JDK environment selection that export_tree.py already proved out (same directory).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from export_tree import setup_env  # noqa: E402


def log(msg):
    print(f"[apply] {msg}", flush=True)


def find_program_file(project, want=None):
    """Return the DomainFile of the program to edit. With `want`, match by name; else the sole program."""
    root = project.getProjectData().getRootFolder()
    progs = []

    def walk(folder):
        for f in folder.getFiles():
            # content type is "Program" for an imported binary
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
    ap.add_argument("--project-dir", required=True, help="the .ghidra-<ver> project dir holding p.rep/p.gpr")
    ap.add_argument("--items", required=True, help="JSON list of {addr,name,comment}")
    ap.add_argument("--program", help="program node name (default: the project's only program)")
    ap.add_argument("--ghidra-dir", help="Ghidra install dir (must match the project's version)")
    ap.add_argument("--no-comments", action="store_true", help="set names only, no plate comments")
    ap.add_argument("--dry-run", action="store_true", help="open and report, but do not write/save")
    args = ap.parse_args()

    items = json.loads(Path(args.items).read_text())
    if not items:
        log("no names to apply"); return 0

    proj = Path(args.project_dir).resolve()
    if not proj.is_dir():
        sys.exit(f"[apply] project dir not found: {proj}")

    setup_env(args.ghidra_dir)
    import contextlib
    import pyghidra
    pyghidra.start()

    from ghidra.program.model.symbol import SourceType
    from ghidra.program.model.listing import CommentType

    log(f"opening project {proj.name} ({len(items)} name(s) to apply)")
    with contextlib.ExitStack() as stack:
        try:
            project = pyghidra.open_project(str(proj), "p", create=False)
        except Exception as e:
            sys.exit(f"[apply] could not open project (is it open in the Ghidra GUI? close it first): {e}")
        stack.callback(project.close)

        dfile = find_program_file(project, args.program)
        if dfile is None:
            sys.exit("[apply] no program found in project"
                     + (f" named {args.program!r}" if args.program else "; pass --program <name>"))
        prog_path = str(dfile.getPathname())
        log(f"program: {prog_path}")
        try:
            prog = stack.enter_context(pyghidra.program_context(project, prog_path))
        except Exception as e:
            sys.exit(f"[apply] could not open program for editing (locked by the GUI?): {e}")

        fm = prog.getFunctionManager()
        af = prog.getAddressFactory()
        st = prog.getSymbolTable()
        listing = prog.getListing()

        applied = labels = missed = renamed = 0
        with pyghidra.transaction(prog, "triage apply-names"):
            for it in items:
                addr, name = it.get("addr"), it.get("name")
                if not addr or not name:
                    continue
                ea = af.getAddress(addr)
                if ea is None:
                    missed += 1
                    log(f"  skip {addr}: address not in program")
                    continue
                f = fm.getFunctionAt(ea)
                if f is not None:
                    old = str(f.getName())
                    if old != name:
                        f.setName(name, SourceType.USER_DEFINED)
                        renamed += 1
                    applied += 1
                else:
                    # no function here (e.g. a data/thunk address): make a label. This Ghidra's
                    # createLabel is (Address, String, SourceType) - the 4-arg makePrimary form
                    # doesn't exist; set primary on the returned symbol instead.
                    sym = st.createLabel(ea, name, SourceType.USER_DEFINED)
                    try:
                        if sym is not None:
                            sym.setPrimary()
                    except Exception:
                        pass
                    labels += 1
                if not args.no_comments and it.get("comment"):
                    listing.setComment(ea, CommentType.PLATE, it["comment"])

        if args.dry_run:
            log(f"dry-run: {applied} function name(s), {labels} label(s), {missed} missed (NOT saved)")
            return 0
        log("saving project ...")
        dfile.save(pyghidra.task_monitor())
        log(f"done: {applied} function name(s) ({renamed} changed), {labels} label(s), {missed} missed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
