#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Labeling panel - the automated function-namer + human-in-the-loop review + Ghidra sync.

Lifted verbatim (behavior-preserving) from the original single-file workbench and rebound onto
the shared AppState. The function table / code view / selection now live in the shell's CORE
windows; this panel owns the label controls, the rename field, and the Ghidra auto-sync/pull.

Window id block: 50010-50019.
"""
import time

import _gui

WIN = {"w_labeling": 50010}
WINDOWS = [("Labeling", "w_labeling")]       # (menu label, tag) for the shell's View menu
DEFAULT_GEOM = {"w_labeling": ((8, 255), 520, 240)}   # first-run tiling + Reset target

APP = None
RUNNER = _gui.Runner("log_raw")             # model-driven `label` runs -> shared Log
SYNC = _gui.Runner("log_raw")               # background Ghidra apply/pull -> shared Log
# auto-sync: after a label run or human edit, push names into the project's Ghidra db (debounced).
SYNC_STATE = {"auto": True, "dirty": False, "last_change": 0.0}
DEBOUNCE = 3.0


def log(msg):
    APP.log(msg)


# --------------------------------------------------------------------------- label
def label_budget():
    import dearpygui.dearpygui as dpg
    try:
        return max(0, int(dpg.get_value("lbl_budget")))
    except (ValueError, TypeError):
        return 60


def unnamed_only():
    import dearpygui.dearpygui as dpg
    return bool(dpg.get_value("lbl_unnamed")) if dpg.does_item_exist("lbl_unnamed") else False


def do_label(mode):
    if not APP.need_proj():
        return
    proj = APP.proj["name"]
    argv = ["label", proj]
    model = APP.selected_model()
    if mode == "anchors":
        argv.append("--anchors")
    elif mode == "from":
        if not APP.sel:
            log("select a function to use --from")
            return
        argv += ["--from", APP.sel]
    elif mode == "callees":
        if not APP.sel:
            log("select a function to name its callees")
            return
        argv += ["--callees", APP.sel]
    elif mode == "lowconf":
        argv += ["--only", "low-conf", "--min-confidence", "0.7", "--relabel"]
    if mode != "lowconf" and unnamed_only():
        argv += ["--only", "unnamed"]
    argv += ["--budget", str(label_budget())]
    if model:
        argv += ["--model", model]
    RUNNER.run(argv, on_done=lambda rc: (APP.reload_names(), mark_dirty()) if rc == 0 else None)


def do_stop(*_):
    RUNNER.stop()


def do_export(*_):
    if not APP.need_proj():
        return
    out = APP.proj["dir"] / "names.ghidra.py"
    RUNNER.run(["export-names", APP.proj["name"], "--format", "ghidra", "--out", str(out)],
               on_done=lambda rc: log("exported -> %s" % out if rc == 0 else "export failed"))


# --------------------------------------------------------------------------- Ghidra auto-sync
def project_has_ghidra():
    pr = APP.proj
    return bool(pr) and any((d / "p.rep").exists() or (d / "p.gpr").exists()
                            for d in pr["dir"].glob("tree.ghidra-*"))


def mark_dirty():
    SYNC_STATE["dirty"] = True
    SYNC_STATE["last_change"] = time.time()


def set_sync_status(txt, color=None):
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist("lbl_sync_status"):
        dpg.set_value("lbl_sync_status", txt)
        dpg.configure_item("lbl_sync_status", color=color or _gui.GREY)


def _sync_done(rc):
    if rc == 0:
        set_sync_status("synced to Ghidra OK", _gui.GREEN)
    else:
        set_sync_status("sync failed (see log)", _gui.RED)
        SYNC_STATE["dirty"] = True


def run_sync(manual=False):
    if not APP.proj:
        if manual:
            log("open a project first")
        return
    if not project_has_ghidra():
        set_sync_status("no Ghidra project (run extract)", _gui.YELLOW)
        if manual:
            log("no Ghidra project under %s" % APP.proj["name"])
        return
    if SYNC.busy:
        if manual:
            log("Ghidra sync already running")
        return
    SYNC_STATE["dirty"] = False
    set_sync_status("syncing to Ghidra...", _gui.BLUE)
    SYNC.run(["apply-names", APP.proj["name"]], on_done=_sync_done)


def maybe_sync():
    if not SYNC_STATE["auto"] or not SYNC_STATE["dirty"] or SYNC.busy:
        return
    if time.time() - SYNC_STATE["last_change"] < DEBOUNCE:
        return
    run_sync(manual=False)


def _pull_done(rc):
    APP.reload_names()
    if rc == 0:
        set_sync_status("pulled from Ghidra OK", _gui.GREEN)
    else:
        set_sync_status("pull failed (see log)", _gui.RED)


def do_pull(*_):
    if not APP.need_proj():
        return
    if not project_has_ghidra():
        set_sync_status("no Ghidra project (run extract)", _gui.YELLOW)
        log("no Ghidra project under %s" % APP.proj["name"])
        return
    if SYNC.busy:
        log("Ghidra sync busy - wait for it")
        return
    set_sync_status("pulling from Ghidra...", _gui.BLUE)
    SYNC.run(["pull-names", APP.proj["name"]], on_done=_pull_done)


# --------------------------------------------------------------------------- human rename
def do_set_name(*_):
    import dearpygui.dearpygui as dpg
    if not (APP.need_proj() and APP.sel):
        log("select a function first")
        return
    a, name = APP.sel, (dpg.get_value("lbl_rename") or "").strip()
    if not name:
        log("type a name")
        return
    tr = APP.tr
    try:
        ov, nm = tr.set_name(APP.proj["dir"], a, name, source="human", overlay=APP.overlay, force=True)
        tr.save_names(APP.proj["dir"], ov)
    except Exception as e:
        log("set name failed: %s" % e)
        return
    log("named %s -> %s [human]" % (a, nm))
    APP.reload_names()
    mark_dirty()


def do_clear_name(*_):
    if not (APP.need_proj() and APP.sel):
        return
    a, ov = APP.sel, APP.overlay
    if ov["names"].pop(a, None) is not None:
        APP.tr.save_names(APP.proj["dir"], ov)
        log("cleared name at %s" % a)
        APP.reload_names()
        mark_dirty()


def _on_select(app):
    """Mirror the current selection into the rename field."""
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist("lbl_rename"):
        dpg.set_value("lbl_rename", app.names.get(app.sel, {}).get("name", "") if app.sel else "")


# --------------------------------------------------------------------------- UI
def build(dpg, app):
    global APP
    APP = app
    pos, w, h = DEFAULT_GEOM["w_labeling"]
    with dpg.window(label="Labeling", **_gui.window_kwargs(app.restoring, WIN["w_labeling"], pos, w, h)):
        with dpg.group(horizontal=True):
            dpg.add_button(label="Label all", callback=lambda *a: do_label("full"))
            dpg.add_button(label="Anchors only", callback=lambda *a: do_label("anchors"))
            dpg.add_button(label="From selected", callback=lambda *a: do_label("from"))
            dpg.add_button(label="Callees of selected", callback=lambda *a: do_label("callees"))
            dpg.add_button(label="Redo low-conf", callback=lambda *a: do_label("lowconf"))
        with dpg.group(horizontal=True):
            dpg.add_text("budget:")
            dpg.add_input_int(tag="lbl_budget", width=110, default_value=60, min_value=0,
                              min_clamped=True, step=10)
            dpg.add_text("(model calls; 0 = unlimited)", color=_gui.GREY)
            dpg.add_checkbox(label="unnamed only", tag="lbl_unnamed", default_value=False)
            dpg.add_button(label="Stop", callback=do_stop)
            dpg.add_button(label="Export Ghidra", callback=do_export)
        dpg.add_separator()
        with dpg.group(horizontal=True):
            dpg.add_checkbox(label="Auto-sync to Ghidra", tag="lbl_auto_sync", default_value=True,
                             callback=lambda s, v: SYNC_STATE.__setitem__("auto", v))
            dpg.add_button(label="Sync now", callback=lambda *a: run_sync(manual=True))
            dpg.add_button(label="Pull Ghidra", callback=do_pull)
            dpg.add_text("idle", tag="lbl_sync_status", color=_gui.GREY)
        dpg.add_separator()
        with dpg.group(horizontal=True):
            dpg.add_text("rename:")
            dpg.add_input_text(tag="lbl_rename", width=220, on_enter=True, callback=do_set_name)
            dpg.add_button(label="Set [human]", callback=do_set_name)
            dpg.add_button(label="Clear", callback=do_clear_name)
    if not dpg.does_item_exist("w_labeling"):
        dpg.add_alias("w_labeling", WIN["w_labeling"])
    app.subscribe("selection_changed", _on_select)


def drain():
    changed = RUNNER.drain()
    changed = SYNC.drain() or changed
    maybe_sync()
    return changed
