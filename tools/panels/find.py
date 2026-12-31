#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Find panel - search a project's names/imports, strings, summaries, and (optionally) decompiled
code from the GUI, with CLICKABLE results that jump the shell to the hit's function (Code + xref),
so you don't have to run `triage.py find` and then re-select by hand.

Mirrors cmd_find's logic in-process (reads tree/INDEX.tsv, tree/strings.tsv, summaries/*.jsonl, and
tree/fn/*.c with --code) and renders hits into a table instead of the console. Clicking a row whose
address is a known function selects it in the shell.

Window id block: 50050-50059.
"""
import re

import _gui

WIN = {"w_find": 50050}
WINDOWS = [("Find", "w_find")]
DEFAULT_GEOM = {"w_find": ((560, 90), 560, 520)}     # first-run tiling (cascaded; dock it to taste)

APP = None
HITS = []                 # [{kind, addr, text}] from the last search


def log(msg):
    APP.log(msg)


def _search(pattern, case, code, mx):
    """In-process mirror of triage.py cmd_find: returns a list of {kind, addr, text} hits (<= mx)."""
    tr = APP.tr
    wd = APP.proj["dir"]
    tree = wd / "tree"
    try:
        rx = re.compile(pattern, 0 if case else re.I)
    except re.error as e:
        log("bad regex: %s" % e)
        return []
    hits = []

    def add(kind, addr, text):
        if len(hits) < mx:
            hits.append({"kind": kind, "addr": str(addr), "text": text})

    idx = tree / "INDEX.tsv"
    if idx.exists():
        with open(idx) as fh:
            next(fh, None)
            for line in fh:
                f = line.rstrip("\n").split("\t")
                if len(f) > 7 and (rx.search(f[2]) or rx.search(f[7]) or rx.search(f[6])):
                    add("name/imp", f[0], "%s  size=%s callers=%s tags=%s imports=%s"
                        % (f[2], f[1], f[3], f[6], f[7]))
    strings = tree / "strings.tsv"
    if strings.exists():
        with open(strings) as fh:
            next(fh, None)
            for line in fh:
                f = line.rstrip("\n").split("\t")
                if len(f) > 1 and rx.search(f[1]):
                    add("string", f[0], "%s  used-in=%s" % (f[1], f[2] if len(f) > 2 else ""))
    sdir = wd / "summaries"
    if sdir.exists():
        for sf in sorted(sdir.glob("*.jsonl")):
            for r in tr.read_jsonl(sf):
                if r.get("parsed") and (rx.search(r.get("purpose", "")) or rx.search(r.get("apis", ""))):
                    add("summary", r["addr"], "%s: %s" % (r.get("name", ""), r.get("purpose", "")))
    if code:
        for p in sorted((tree / "fn").glob("*.c")) if (tree / "fn").exists() else []:
            for ln, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
                if ln > 1 and rx.search(line):
                    add("code", p.stem, "L%d: %s" % (ln, line.strip()))
                    break
    return hits


def do_find(*_):
    import dearpygui.dearpygui as dpg
    if not APP.need_proj():
        return
    pat = (dpg.get_value("find_pat") or "").strip()
    if not pat:
        log("type a search pattern (regex)")
        return
    try:
        mx = max(1, int(dpg.get_value("find_max")))
    except (ValueError, TypeError):
        mx = 200
    global HITS
    HITS = _search(pat, bool(dpg.get_value("find_case")), bool(dpg.get_value("find_code")), mx)
    _render()
    log("find '%s': %d hit(s)%s" % (pat, len(HITS), " (capped)" if len(HITS) >= mx else ""))


def _render():
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist("find_table"):
        return
    dpg.delete_item("find_table", children_only=True)
    for c, w in (("kind", 0.9), ("addr", 1.1), ("hit", 5.0)):
        dpg.add_table_column(label=c, parent="find_table", init_width_or_weight=w)
    known = APP.tree.idx if APP.tree else {}
    for i, h in enumerate(HITS):
        with dpg.table_row(parent="find_table"):
            dpg.add_text(h["kind"], color=_gui.GREY)
            # addr is clickable when it's a known function (jumps the shell's Code/xref)
            if h["addr"] in known:
                dpg.add_selectable(label=h["addr"], user_data=h["addr"], callback=_on_pick)
            else:
                dpg.add_text(h["addr"])
            t = h["text"]
            dpg.add_text(t if len(t) <= 90 else t[:88] + "...")


def _on_pick(sender, app_data, addr):
    APP.select(addr)


def do_clear(*_):
    global HITS
    HITS = []
    _render()


def _on_project(app):
    do_clear()          # the old project's hits reference its addresses; drop them on switch


# --------------------------------------------------------------------------- UI
def build(dpg, app):
    global APP
    APP = app
    pos, w, h = DEFAULT_GEOM["w_find"]
    with dpg.window(label="Find", **_gui.window_kwargs(app.restoring, WIN["w_find"], pos, w, h)):
        with dpg.group(horizontal=True):
            dpg.add_text("pattern:")
            dpg.add_input_text(tag="find_pat", width=240, hint="regex (case-insensitive)",
                               on_enter=True, callback=do_find)
            dpg.add_button(label="Find", callback=do_find)
            dpg.add_button(label="Clear", callback=do_clear)
        with dpg.group(horizontal=True):
            dpg.add_checkbox(label="case-sensitive", tag="find_case")
            dpg.add_checkbox(label="grep code (--code; slower)", tag="find_code")
            dpg.add_text("max:")
            dpg.add_input_int(tag="find_max", width=100, default_value=200, min_value=1,
                              min_clamped=True, step=50)
        dpg.add_text("searches names/imports, strings, summaries (+ code); click an addr to jump",
                     color=_gui.GREY, wrap=540)
        dpg.add_separator()
        dpg.add_table(tag="find_table", header_row=True, resizable=True, borders_innerH=True,
                      borders_outerH=True, borders_innerV=True, scrollY=True, height=-1,
                      clipper=True, policy=dpg.mvTable_SizingStretchProp)
        for c, cw in (("kind", 0.9), ("addr", 1.1), ("hit", 5.0)):
            dpg.add_table_column(label=c, parent="find_table", init_width_or_weight=cw)
    if not dpg.does_item_exist("w_find"):
        dpg.add_alias("w_find", WIN["w_find"])
    app.subscribe("project_opened", _on_project)
