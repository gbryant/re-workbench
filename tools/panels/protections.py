#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Protections panel - scan the open project for its *defenses* (anti-debug, anti-tamper / code
integrity, code-signature checks, raw syscalls, and crypto - including hand-inlined crypto with no
imports) and lay them out grouped and address-anchored, so a human can see the threat surface at a
glance and decide where to look and what to ask. Every row whose address is a known function is
CLICKABLE and jumps the shell to it (Code + xref), the same affordance as the Find panel.

The analysis itself lives in triage.py (`scan_protections` / `triage.py scan-protections`), so the CLI,
the digest, and future agent tools all share one engine; this panel is a thin viewer that calls it
in-process (it's a fast read-only pass, ~sub-second even on a large app) and renders the result.

Surfaces common defense patterns including Mach exception-port installs, code-signature checks,
raw `svc` syscalls, and hand-inlined SHA-1/MD5 constants - none of which are obvious from the
decompiled C alone.

Window id block: 50090-50099.
"""
import json

import _gui

WIN = {"w_prot": 50090}
WINDOWS = [("Protections", "w_prot")]
DEFAULT_GEOM = {"w_prot": ((640, 140), 760, 640)}     # first-run tiling (cascaded; dock it to taste)

APP = None
SCAN = None                    # last scan_protections() result dict
SEV_COLOR = None               # filled in build() once dpg colors are known

_SEV_MARK = {"high": "!!", "med": " *", "low": "  "}


def log(msg):
    APP.log(msg)


def do_scan(*_):
    if not APP.need_proj():
        return
    global SCAN
    try:
        SCAN = APP.tr.scan_protections(APP.proj["dir"])
    except Exception as e:
        log("scan-protections failed: %s" % e)
        return
    _render()
    cats = ", ".join("%s=%d" % (c["key"], c["count"]) for c in SCAN["categories"]) or "none"
    log("protections: %d indicator(s) [%s]" % (SCAN["total"], cats))
    _set_summary()


def do_export(*_):
    """Write meta/protections.json (same file `scan-protections --json` writes) for the digest/agent."""
    if not APP.need_proj():
        return
    if SCAN is None:
        do_scan()
    if SCAN is None:
        return
    out = APP.proj["dir"] / "meta" / "protections.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(SCAN, indent=2))
    log("wrote %s" % out)


def _set_summary():
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist("prot_summary"):
        return
    if SCAN is None:
        dpg.set_value("prot_summary", "(not scanned)")
        return
    dpg.set_value("prot_summary", "%s (%s): %d indicator(s)"
                  % (SCAN["project"], SCAN.get("arch") or "?", SCAN["total"]))


def _color(sev):
    return SEV_COLOR.get(sev, _gui.GREY)


def _render():
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist("prot_body"):
        return
    dpg.delete_item("prot_body", children_only=True)
    if SCAN is None:
        dpg.add_text("Press Scan to analyze the open project's defenses.", parent="prot_body",
                     color=_gui.GREY)
        return
    known = APP.tree.idx if APP.tree else {}
    if SCAN["total"] == 0:
        dpg.add_text("No indicators found - either a benign binary, or the defenses are deeper than\n"
                     "these heuristics reach. Read the entry point and the license path by hand.",
                     parent="prot_body", color=_gui.GREY)
    for c in SCAN["categories"]:
        hdr = dpg.add_collapsing_header(label="%s  (%d)" % (c["title"], c["count"]),
                                        default_open=True, parent="prot_body")
        tbl = dpg.add_table(parent=hdr, header_row=True, borders_innerH=True, borders_outerH=True,
                            borders_innerV=True, policy=dpg.mvTable_SizingStretchProp,
                            row_background=True)
        for name, wgt in (("sev", 0.5), ("where", 1.9), ("indicator", 2.2), ("detail", 4.0)):
            dpg.add_table_column(label=name, parent=tbl, init_width_or_weight=wgt)
        for h in c["hits"]:
            with dpg.table_row(parent=tbl):
                dpg.add_text(_SEV_MARK.get(h["sev"], ""), color=_color(h["sev"]))
                nav = (h.get("nav") or "").lower()
                if nav and nav in known:
                    dpg.add_selectable(label=h["loc"], user_data=nav, callback=_on_pick)
                else:
                    dpg.add_text(h["loc"])
                dpg.add_text(h["label"], color=_color(h["sev"]))
                dpg.add_text(h["detail"], color=_gui.GREY)
    for note in SCAN.get("notes", []):
        dpg.add_text("(note) " + note, parent="prot_body", color=_gui.GREY, wrap=720)


def _on_pick(sender, app_data, addr):
    APP.select(addr)


def _on_project(app):
    global SCAN
    SCAN = None                 # the old project's indicators reference its addresses; drop them
    _render()
    _set_summary()


# --------------------------------------------------------------------------- UI
def build(dpg, app):
    global APP, SEV_COLOR
    APP = app
    SEV_COLOR = {"high": _gui.RED, "med": _gui.YELLOW, "low": _gui.GREY}
    pos, w, h = DEFAULT_GEOM["w_prot"]
    with dpg.window(label="Protections", **_gui.window_kwargs(app.restoring, WIN["w_prot"], pos, w, h)):
        with dpg.group(horizontal=True):
            dpg.add_button(label="Scan", callback=do_scan)
            dpg.add_button(label="Export JSON", callback=do_export)
            dpg.add_text("(not scanned)", tag="prot_summary", color=_gui.HEAD)
        dpg.add_text("anti-debug / anti-tamper / code-sign / raw syscalls / crypto (incl. hand-inlined); "
                     "click an address to jump to its function", color=_gui.GREY, wrap=740)
        dpg.add_separator()
        dpg.add_child_window(tag="prot_body", width=-1, height=-1, border=False)
    if not dpg.does_item_exist("w_prot"):
        dpg.add_alias("w_prot", WIN["w_prot"])
    app.subscribe("project_opened", _on_project)
    _render()


def drain():
    return False
