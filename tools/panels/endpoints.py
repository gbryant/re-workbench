#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Endpoints panel - repoint a binary's hardcoded URLs/hosts at your own server, visually, over the
shell's open project. A retrofit of the standalone tools/endpoint-gui.py onto the workbench's panel
protocol (shared AppState project + shared Log + a shell Runner), so the endpoint-scan -> fit ->
patch -> build flow lives alongside labeling/ask/patches instead of in a separate window.

Flow: Scan (in-process via endpoint-scan.py) lists the endpoints with their byte slots; set a target
host (one for all, or per-row) and the fit preview shows green (exact-length fit) / red (too long ->
use an IP or tick downgrade-to-http); tick rows and Patch + Build shells out triage.py (patch --from -
then build) into the shared Log; Verify re-scans the built output.

Scanning + fit are in-process (the original is never touched); only patch/build shell out.

Window id block: 50060-50069.
"""
import importlib.util
import json

import _gui

WIN = {"w_endp": 50060}
WINDOWS = [("Endpoints", "w_endp")]
DEFAULT_GEOM = {"w_endp": ((600, 100), 640, 560)}    # first-run tiling (cascaded; dock it to taste)

# import endpoint-scan.py (hyphenated -> load by path) for scan() / build_fit() / fit_edits()
_spec = importlib.util.spec_from_file_location("endpoint_scan", _gui.TOOL_ROOT / "tools" / "endpoint-scan.py")
es = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(es)

APP = None
RUNNER = _gui.Runner("log_raw")       # patch + build shell out -> shared Log
ROWS = []                             # scanned endpoint hits (es.scan results, filtered)
COLS = ["", "URL", "section", "slot", "container", "your host", "fit (green=ok)"]


def log(msg):
    APP.log(msg)


# --------------------------------------------------------------------------- scan
def do_scan(*_):
    import dearpygui.dearpygui as dpg
    if not APP.need_proj():
        return
    pr = APP.proj
    tgt = pr.get("target")
    if not tgt or not tgt.exists():
        log("project %s has no analyzed slice on disk (re-extract)" % pr["name"])
        return
    try:
        _t, _data, _slices, results = es.scan(str(tgt), False, None, None, None, False)
    except Exception as e:
        log("scan failed: %s" % e)
        return
    show_boiler = dpg.get_value("ep_boiler") if dpg.does_item_exist("ep_boiler") else False
    rows = [h for h in results if h["va"] is not None and (show_boiler or not h["boiler"])]
    rows.sort(key=lambda h: (h["boiler"], h["abs_off"]))
    global ROWS
    ROWS = rows
    _rebuild_table()
    apply_host_all()
    log("scanned %s (%s, %s) - %d endpoint(s)%s"
        % (pr["name"], tgt.name, pr["arch"] or "?", sum(1 for h in rows if not h["boiler"]),
           (", %d boilerplate" % sum(1 for h in rows if h["boiler"])) if any(h["boiler"] for h in rows) else ""))


def _recompute_fit(i):
    import dearpygui.dearpygui as dpg
    h = ROWS[i]
    ftag = "ep_fit_%d" % i
    if h["boiler"]:
        dpg.set_value(ftag, "(boilerplate - not repointed)")
        dpg.configure_item(ftag, color=_gui.GREY)
        h["_fit"] = None
        return
    host = (dpg.get_value("ep_host_%d" % i) or "").strip()
    if not host:
        dpg.set_value(ftag, "(set a host)")
        dpg.configure_item(ftag, color=_gui.GREY)
        h["_fit"] = None
        return
    rep, err = es.build_fit(h["url"], host, h["length"], dpg.get_value("ep_allow_http"))
    if rep:
        dpg.set_value(ftag, rep)
        dpg.configure_item(ftag, color=_gui.GREEN)
        h["_fit"] = rep
    else:
        tail = err.split("too long by")[-1].split(",")[0].strip() if "too long by" in err else err
        dpg.set_value(ftag, "too long by %s" % tail)
        dpg.configure_item(ftag, color=_gui.RED)
        h["_fit"] = None


def apply_host_all(*_):
    import dearpygui.dearpygui as dpg
    g = (dpg.get_value("ep_global_host") or "").strip()
    for i in range(len(ROWS)):
        if g and not ROWS[i]["boiler"] and dpg.does_item_exist("ep_host_%d" % i):
            dpg.set_value("ep_host_%d" % i, g)
        _recompute_fit(i)


def _fit_cb(sender, app_data, i):
    _recompute_fit(i)


def _rebuild_table():
    import dearpygui.dearpygui as dpg
    dpg.delete_item("ep_tbl", children_only=True)
    for c in COLS:
        dpg.add_table_column(label=c, parent="ep_tbl")
    for i, h in enumerate(ROWS):
        with dpg.table_row(parent="ep_tbl"):
            dpg.add_checkbox(tag="ep_sel_%d" % i, default_value=not h["boiler"], enabled=not h["boiler"])
            dpg.add_text(h["url"] if len(h["url"]) <= 52 else h["url"][:50] + "...",
                         color=(_gui.GREY if h["boiler"] else None))
            dpg.add_text(h["region"].split(",")[-1])
            dpg.add_text("%d+%d" % (h["length"], h["slack"]))
            dpg.add_text("CFString" if h.get("cf") else "C str",
                         color=(_gui.BLUE if h.get("cf") else None))
            dpg.add_input_text(tag="ep_host_%d" % i, width=150, callback=_fit_cb, user_data=i,
                               enabled=not h["boiler"])
            dpg.add_text("", tag="ep_fit_%d" % i)


# --------------------------------------------------------------------------- patch + build
def on_apply(*_):
    import dearpygui.dearpygui as dpg
    if RUNNER.busy:
        log("patch/build already running")
        return
    if not APP.need_proj():
        return
    edits, skipped = [], 0
    for i, h in enumerate(ROWS):
        if h["boiler"] or not dpg.get_value("ep_sel_%d" % i):
            continue
        rep = h.get("_fit")
        if not rep:
            skipped += 1
            continue
        es_, _eff = es.fit_edits(h, rep)        # clean short URL + NUL fill (+ CFString length fix)
        edits.extend(es_)
    if not edits:
        log("nothing to apply - tick rows with a valid (green) fit")
        return
    name = (dpg.get_value("ep_patch_name") or "rehost").strip() or "rehost"
    log("--- applying %d edit(s) as patch '%s'%s ---"
        % (len(edits), name, (" (%d overflow skipped)" % skipped) if skipped else ""))
    proj = APP.proj["name"]
    RUNNER.run(["patch", proj, name, "--from", "-"], stdin=json.dumps({"edits": edits}),
               on_done=lambda rc: _after_patch(rc, proj, name))


def _after_patch(rc, proj, name):
    if rc == 0:
        RUNNER.run(["build", proj, name])
    else:
        log("patch failed (rc=%d) - not building" % rc)


def on_verify(*_):
    if not APP.need_proj():
        return
    out = APP.proj["dir"] / "out"
    machos = [p for p in (out.rglob("*") if out.exists() else []) if p.is_file() and p.stat().st_size > 1000]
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


def do_stop(*_):
    RUNNER.stop()


def _on_project(app):
    global ROWS
    ROWS = []
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist("ep_tbl"):
        _rebuild_table()


# --------------------------------------------------------------------------- UI
def build(dpg, app):
    global APP
    APP = app
    pos, w, h = DEFAULT_GEOM["w_endp"]
    with dpg.window(label="Endpoints", **_gui.window_kwargs(app.restoring, WIN["w_endp"], pos, w, h)):
        dpg.add_text("Repoint the open project's endpoints at your server", color=_gui.HEAD)
        with dpg.group(horizontal=True):
            dpg.add_button(label="Scan project", callback=do_scan)
            dpg.add_checkbox(tag="ep_boiler", label="show boilerplate", callback=do_scan)
        with dpg.group(horizontal=True):
            dpg.add_text("target host:")
            dpg.add_input_text(tag="ep_global_host", width=200, hint="10.0.0.5:8443",
                               callback=apply_host_all)
            dpg.add_button(label="apply to all", callback=apply_host_all)
            dpg.add_checkbox(tag="ep_allow_http", label="downgrade to http", callback=apply_host_all)
        with dpg.group(horizontal=True):
            dpg.add_text("patch name:")
            dpg.add_input_text(tag="ep_patch_name", width=140, default_value="rehost")
        dpg.add_separator()
        dpg.add_table(tag="ep_tbl", header_row=True, resizable=True, borders_innerH=True,
                      borders_outerH=True, borders_innerV=True, scrollY=True, height=-120)
        for c in COLS:
            dpg.add_table_column(label=c, parent="ep_tbl")
        dpg.add_separator()
        with dpg.group(horizontal=True):
            dpg.add_button(label="Patch + Build", callback=on_apply, width=140)
            dpg.add_button(label="Verify (rescan built)", callback=on_verify)
            dpg.add_button(label="Stop", callback=do_stop)
        dpg.add_text("green fit = exact-length swap; red = too long (use an IP, or tick http). "
                     "Nothing runs until Patch + Build.", color=_gui.GREY, wrap=620)
    if not dpg.does_item_exist("w_endp"):
        dpg.add_alias("w_endp", WIN["w_endp"])
    app.subscribe("project_opened", _on_project)


def drain():
    return RUNNER.drain()
