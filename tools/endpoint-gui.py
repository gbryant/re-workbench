#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""endpoint-gui.py - a Dear PyGui front-end for repointing a binary's endpoints.

A visual wrapper over the endpoint-scan -> fit -> triage.py patch -> build flow, for when
you have several URLs to swap and don't want to run a command per URL:

  1. type a project (name or work/<dir> made by `triage.py extract`) and Scan
  2. a table of endpoints appears - tick the ones to repoint
  3. set a target host (one for all, or per-row); the fit preview updates live
     (green = exact-length fit, red = too long -> use an IP or allow --http)
  4. Patch + Build - runs triage.py for real and streams its output into the log
  5. Verify re-scans the built binary to confirm the swap

Scanning + fit are done in-process (imports endpoint-scan.py); patch/build shell out to
triage.py so you see exactly what the CLI did. Dep: `pip install dearpygui` (the only one;
scanning/patching stay stdlib). Nothing runs until you click Patch + Build.

Usage:  python3 tools/endpoint-gui.py [project]      (project optional; you can type it in)
"""
import importlib.util
import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL_ROOT = HERE.parent
TRIAGE = TOOL_ROOT / "triage.py"
WORK = TOOL_ROOT / "work"

# import endpoint-scan.py (hyphenated name -> load by path) for scan() + build_fit()
_spec = importlib.util.spec_from_file_location("endpoint_scan", HERE / "endpoint-scan.py")
es = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(es)

GREEN, RED, GRAY, BLUE = (120, 220, 130), (235, 120, 120), (150, 150, 150), (130, 180, 240)
STATE = {"proj": None, "rows": [], "busy": False}
LOGQ = queue.Queue()


# --------------------------------------------------------------------------- project + scan
def resolve_project(token):
    """Return {name, dir, target, arch} for a project token, or None."""
    token = (token or "").strip()
    if not token:
        return None
    p = Path(token).expanduser()
    cand = None
    if p.is_dir() and (p / "project.json").exists():
        cand = p
    elif (WORK / token / "project.json").exists():
        cand = WORK / token
    else:
        ms = [d for d in WORK.glob(token + "-*") if (d / "project.json").exists()] if WORK.exists() else []
        if len(ms) == 1:
            cand = ms[0]
    if cand is None:
        return None
    pj = json.loads((cand / "project.json").read_text())
    tgt = pj.get("target")
    tpath = None
    if tgt:
        tp = Path(tgt)
        tpath = tp if tp.is_absolute() else (cand / tp)
    return {"name": cand.name, "dir": cand, "target": tpath, "arch": pj.get("arch")}


def do_scan(token):
    import dearpygui.dearpygui as dpg
    pr = resolve_project(token)
    if pr is None:
        log("no project '%s' under %s - run `triage.py extract <app>` first" % (token, WORK))
        return
    if not pr["target"] or not pr["target"].exists():
        log("project %s has no analyzed slice on disk (re-extract)" % pr["name"])
        return
    STATE["proj"] = pr
    try:
        _t, _data, _slices, results = es.scan(str(pr["target"]), False, None, None, None, False)
    except Exception as e:
        log("scan failed: %s" % e)
        return
    rows = [h for h in results if h["va"] is not None and (dpg.get_value("show_boiler") or not h["boiler"])]
    rows.sort(key=lambda h: (h["boiler"], h["abs_off"]))
    STATE["rows"] = rows
    rebuild_table()
    apply_host_all()
    log("scanned %s (%s, %s) - %d endpoint(s)%s"
        % (pr["name"], pr["target"].name, pr["arch"] or "?",
           sum(1 for h in rows if not h["boiler"]),
           (", %d boilerplate" % sum(1 for h in rows if h["boiler"])) if any(h["boiler"] for h in rows) else ""))


def recompute_fit(i):
    import dearpygui.dearpygui as dpg
    h = STATE["rows"][i]
    if h["boiler"]:
        dpg.set_value("fit_%d" % i, "(boilerplate - not repointed)")
        dpg.configure_item("fit_%d" % i, color=GRAY)
        h["_fit"] = None
        return
    host = (dpg.get_value("host_%d" % i) or "").strip()
    if not host:
        dpg.set_value("fit_%d" % i, "(set a host)")
        dpg.configure_item("fit_%d" % i, color=GRAY)
        h["_fit"] = None
        return
    rep, err = es.build_fit(h["url"], host, h["length"], dpg.get_value("allow_http"))
    if rep:
        dpg.set_value("fit_%d" % i, rep)
        dpg.configure_item("fit_%d" % i, color=GREEN)
        h["_fit"] = rep
    else:
        dpg.set_value("fit_%d" % i, "too long by %s" % err.split("too long by")[-1].split(",")[0].strip())
        dpg.configure_item("fit_%d" % i, color=RED)
        h["_fit"] = None


def apply_host_all(*_):
    import dearpygui.dearpygui as dpg
    g = (dpg.get_value("global_host") or "").strip()
    for i in range(len(STATE["rows"])):
        if g and not STATE["rows"][i]["boiler"]:
            dpg.set_value("host_%d" % i, g)
        recompute_fit(i)


# --------------------------------------------------------------------------- table
TABLE_COLS = ["", "URL", "section", "slot", "container", "your host", "fit (green=ok)"]


def rebuild_table():
    import dearpygui.dearpygui as dpg
    dpg.delete_item("tbl", children_only=True)
    for c in TABLE_COLS:
        dpg.add_table_column(label=c, parent="tbl")
    for i, h in enumerate(STATE["rows"]):
        with dpg.table_row(parent="tbl"):
            dpg.add_checkbox(tag="sel_%d" % i, default_value=not h["boiler"], enabled=not h["boiler"])
            dpg.add_text(h["url"] if len(h["url"]) <= 52 else h["url"][:50] + "...",
                         color=(GRAY if h["boiler"] else None))
            dpg.add_text(h["region"].split(",")[-1])
            dpg.add_text("%d+%d" % (h["length"], h["slack"]))
            dpg.add_text("CFString" if h.get("cf") else "C str",
                         color=(BLUE if h.get("cf") else None))
            dpg.add_input_text(tag="host_%d" % i, width=150, callback=_fit_cb, user_data=i,
                               enabled=not h["boiler"])
            dpg.add_text("", tag="fit_%d" % i)


def _fit_cb(sender, app_data, user_data):
    recompute_fit(user_data)


# --------------------------------------------------------------------------- apply (patch+build)
def on_apply(*_):
    import dearpygui.dearpygui as dpg
    if STATE["busy"]:
        return
    pr = STATE["proj"]
    if not pr:
        log("scan a project first")
        return
    edits, skipped = [], 0
    for i, h in enumerate(STATE["rows"]):
        if h["boiler"] or not dpg.get_value("sel_%d" % i):
            continue
        rep = h.get("_fit")
        if not rep:
            skipped += 1
            continue
        es_, _eff = es.fit_edits(h, rep)        # clean short URL + NUL fill (+ CFString length fix)
        edits.extend(es_)
    if not edits:
        log("nothing to apply - tick some rows with a valid (green) fit")
        return
    name = (dpg.get_value("patch_name") or "rehost").strip() or "rehost"
    STATE["busy"] = True
    dpg.configure_item("apply_btn", enabled=False, label="working...")
    log("--- applying %d edit(s) as patch '%s'%s ---"
        % (len(edits), name, (" (%d overflow skipped)" % skipped) if skipped else ""))
    threading.Thread(target=_worker, args=(pr["name"], name, edits), daemon=True).start()


def _run(argv, stdin=None):
    LOGQ.put(("log", "$ " + " ".join(argv[2:])))        # show the triage.py subcommand
    p = subprocess.run([sys.executable, "-I", str(TRIAGE)] + argv, input=stdin,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=str(TOOL_ROOT))
    for line in (p.stdout or "").splitlines():
        LOGQ.put(("log", "  " + line))
    return p.returncode


def _worker(proj, name, edits):
    try:
        rc = _run(["patch", proj, name, "--from", "-"], stdin=json.dumps({"edits": edits}))
        if rc == 0:
            rc = _run(["build", proj, name])
        LOGQ.put(("log", "--- done ---" if rc == 0 else "--- FAILED (rc=%d) ---" % rc))
        if rc == 0:
            LOGQ.put(("built", proj, name))
    except Exception as e:
        LOGQ.put(("log", "error: %s" % e))
    finally:
        LOGQ.put(("idle",))


def on_verify(*_):
    pr = STATE["proj"]
    if not pr:
        return
    out = pr["dir"] / "out"
    builts = list(out.rglob("*")) if out.exists() else []
    machos = [p for p in builts if p.is_file() and p.stat().st_size > 1000]
    if not machos:
        log("no built output yet - Patch + Build first")
        return
    newest = max(machos, key=lambda p: p.stat().st_mtime)
    log("--- verify: scanning built %s ---" % newest.name)
    try:
        _t, _d, _s, results = es.scan(str(newest), False, None, None, None, False)
        for h in results:
            if not h["boiler"] and h["va"] is not None:
                log("  %s" % h["url"])
    except Exception as e:
        log("verify failed: %s" % e)


# --------------------------------------------------------------------------- log + UI
def log(msg):
    LOGQ.put(("log", msg))


def _drain_log():
    import dearpygui.dearpygui as dpg
    changed = False
    while True:
        try:
            m = LOGQ.get_nowait()
        except queue.Empty:
            break
        if m[0] == "log":
            cur = dpg.get_value("log")
            dpg.set_value("log", (cur + "\n" + m[1]) if cur else m[1])
            changed = True
        elif m[0] == "idle":
            STATE["busy"] = False
            dpg.configure_item("apply_btn", enabled=True, label="Patch + Build")
        elif m[0] == "built":
            pass
    if changed:
        dpg.set_y_scroll("logwin", -1.0)                # pin to bottom


def build_ui():
    import dearpygui.dearpygui as dpg
    with dpg.window(tag="main"):
        dpg.add_text("Repoint a binary's endpoints at your server", color=(200, 200, 120))
        with dpg.group(horizontal=True):
            dpg.add_text("project:")
            dpg.add_input_text(tag="proj", width=320, hint="name or work/<dir>",
                               on_enter=True, callback=lambda *a: do_scan(dpg.get_value("proj")))
            dpg.add_button(label="Scan", callback=lambda *a: do_scan(dpg.get_value("proj")))
            dpg.add_checkbox(tag="show_boiler", label="show boilerplate",
                             callback=lambda *a: do_scan(dpg.get_value("proj")))
        with dpg.group(horizontal=True):
            dpg.add_text("target host:")
            dpg.add_input_text(tag="global_host", width=200, hint="10.0.0.5:8443",
                               callback=apply_host_all)
            dpg.add_button(label="apply to all rows", callback=apply_host_all)
            dpg.add_checkbox(tag="allow_http", label="downgrade to http", callback=apply_host_all)
            dpg.add_spacer(width=20)
            dpg.add_text("patch name:")
            dpg.add_input_text(tag="patch_name", width=120, default_value="rehost")
        dpg.add_separator()
        with dpg.table(tag="tbl", header_row=True, resizable=True, borders_innerH=True,
                       borders_outerH=True, borders_innerV=True, scrollY=True, height=260):
            for c in TABLE_COLS:
                dpg.add_table_column(label=c)
        with dpg.group(horizontal=True):
            dpg.add_button(label="Patch + Build", tag="apply_btn", callback=on_apply, width=140)
            dpg.add_button(label="Verify (rescan built)", callback=on_verify)
        dpg.add_text("log:")
        with dpg.child_window(tag="logwin", height=190, border=True):
            dpg.add_text("", tag="log", wrap=0)
    dpg.set_primary_window("main", True)


VENV_PY = TOOL_ROOT / ".venv" / "bin" / "python"


def main(argv):
    try:
        import dearpygui.dearpygui as dpg  # noqa: F401
    except ImportError:
        # Re-exec through the venv's bin/python (which activates its site-packages). The env-var
        # guards against a loop if that interpreter still can't import dearpygui. A resolved-path
        # check won't work here: venv/bin/python is a symlink to the base interpreter.
        if VENV_PY.exists() and not os.environ.get("ENDPOINT_GUI_REEXEC"):
            os.environ["ENDPOINT_GUI_REEXEC"] = "1"
            os.execv(str(VENV_PY), [str(VENV_PY), os.path.abspath(__file__), *argv[1:]])
        sys.exit("Dear PyGui not installed. Set up the workbench venv once:\n"
                 "  uv sync            (creates %s with all deps)\n"
                 "then just run this script normally - it re-execs into that venv automatically."
                 % (TOOL_ROOT / ".venv"))
    dpg.create_context()
    if "--selftest" in argv:                             # build the UI, no window; catches API errors
        build_ui()
        dpg.destroy_context()
        print("selftest OK: UI built")
        return
    build_ui()
    dpg.create_viewport(title="endpoint repoint", width=1040, height=680)
    dpg.setup_dearpygui()
    dpg.show_viewport()
    start = [a for a in argv[1:] if not a.startswith("-")]
    if start:
        dpg.set_value("proj", start[0])
        do_scan(start[0])
    while dpg.is_dearpygui_running():                    # manual loop so we can drain the log queue
        _drain_log()
        dpg.render_dearpygui_frame()
    dpg.destroy_context()


if __name__ == "__main__":
    main(sys.argv)
