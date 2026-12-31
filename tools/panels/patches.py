#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Patches panel - author named byte patches and build signed binaries from the GUI, over the
shared function selection, so the patch/asm/patches/build flag surface never has to be recalled.

Flow: select a function (its addr fills `at`) -> type the replacement (assembly like "mov w0,#1;
ret", or raw hex) -> "Show current bytes" / "Assemble" to check before/size -> "Add edit" to stage
it -> "Write patch" authors patches/<name>.json (in-process; the pristine snapshot is never touched)
-> "Build" shells out `triage.py build` to emit a signed binary/app under out/<name>/ and streams
to the shared Log (so it can't freeze the UI and gets Stop for free).

In-process (instant, read-only or project-local): t_patch_info, t_assemble, t_write_patch - the
original is never modified, so authoring needs no confirmation. Only `build` shells out.

Window id block: 50040-50049.
"""
import json

import _gui

WIN = {"w_patch": 50040}
WINDOWS = [("Patches", "w_patch")]
DEFAULT_GEOM = {"w_patch": ((700, 80), 520, 600)}    # first-run tiling (cascaded; dock it to taste)

APP = None
RUNNER = _gui.Runner("log_raw")       # `build` shells out -> shared Log (slow: codesign/bundle)
EDITS = []                            # staged edits: [{at, mode, repl, note}] before Write


def log(msg):
    APP.log(msg)


def _pdir():
    return APP.proj["dir"] / "patches" if APP.proj else None


def _patch_names():
    d = _pdir()
    return sorted(p.stem for p in d.glob("*.json")) if d and d.exists() else []


# --------------------------------------------------------------------------- listings / load
def refresh_patches():
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist("patch_pick"):
        dpg.configure_item("patch_pick", items=_patch_names())


def on_pick_patch(sender, val):
    import dearpygui.dearpygui as dpg
    if not val:
        return
    dpg.set_value("patch_name", val)
    _show_stored(val)


def _show_stored(name):
    """Render patches/<name>.json's resolved edits (what will actually be applied) read-only."""
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist("patch_view"):
        return
    p = _pdir() / (name + ".json")
    if not p.exists():
        dpg.set_value("patch_view", "(no saved patch '%s')" % name)
        return
    try:
        patch = json.loads(p.read_text())
    except (OSError, ValueError) as e:
        dpg.set_value("patch_view", "(could not read %s: %s)" % (p.name, e))
        return
    built = (APP.proj["dir"] / "out" / name).exists()
    out = ["patch '%s'  %d edit(s)  [%s]" % (patch.get("name", name), len(patch.get("edits", [])),
                                             "built" if built else "not built")]
    for e in patch.get("edits", []):
        tail = ("   (%s)" % e["asm"]) if e.get("asm") else ""
        note = ("  # %s" % e["note"]) if e.get("note") else ""
        out.append("  %s %s  %s -> %s%s%s" % (e.get("addr"), e.get("section", ""),
                                              e.get("before"), e.get("after"), tail, note))
    dpg.set_value("patch_view", "\n".join(out))


# --------------------------------------------------------------------------- authoring helpers
def _at():
    import dearpygui.dearpygui as dpg
    return (dpg.get_value("patch_at") or "").strip()


def _repl():
    import dearpygui.dearpygui as dpg
    return (dpg.get_value("patch_repl") or "").strip()


def use_selected(*_):
    import dearpygui.dearpygui as dpg
    if not APP.sel:
        log("select a function in the Functions table first")
        return
    dpg.set_value("patch_at", APP.sel)


def show_current(*_):
    """In-process: current bytes + section + file offset at `at` (read-only)."""
    if not (APP.need_proj() and APP.tree):
        return
    at = _at()
    if not at:
        log("type an address or function name in `at` first")
        return
    try:
        log(APP.tree.t_patch_info(addr=at, count=16))
    except Exception as e:
        log("patch_info failed: %s" % e)


def assemble_dry(*_):
    """In-process: assemble `repl` to bytes for the project arch (no patch written)."""
    if not (APP.need_proj() and APP.tree):
        return
    repl = _repl()
    if not repl:
        log("type the replacement assembly in `repl` first")
        return
    try:
        log(APP.tree.t_assemble(text=repl))
    except Exception as e:
        log("assemble failed: %s" % e)


def _mode():
    import dearpygui.dearpygui as dpg
    return dpg.get_value("patch_mode") if dpg.does_item_exist("patch_mode") else "auto"


def add_edit(*_):
    import dearpygui.dearpygui as dpg
    at, repl = _at(), _repl()
    if not at or not repl:
        log("need both `at` and `repl` to add an edit")
        return
    EDITS.append({"at": at, "mode": _mode(), "repl": repl,
                  "note": (dpg.get_value("patch_note") or "").strip()})
    dpg.set_value("patch_repl", "")
    dpg.set_value("patch_note", "")
    _refresh_edits_table()


def remove_edit(sender, app_data, i):
    if 0 <= i < len(EDITS):
        EDITS.pop(i)
        _refresh_edits_table()


def clear_edits(*_):
    EDITS.clear()
    _refresh_edits_table()


def _refresh_edits_table():
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist("patch_edits"):
        return
    dpg.delete_item("patch_edits", children_only=True)
    for c in ("at", "mode", "repl", "note", ""):
        dpg.add_table_column(label=c, parent="patch_edits")
    for i, e in enumerate(EDITS):
        with dpg.table_row(parent="patch_edits"):
            dpg.add_text(e["at"])
            dpg.add_text(e["mode"])
            dpg.add_text(e["repl"][:40])
            dpg.add_text((e["note"] or "")[:30], color=_gui.GREY)
            dpg.add_button(label="x", user_data=i, callback=remove_edit)


def _specs():
    """Turn the staged edits into t_write_patch's spec list ({at, asm|bytes|repl, note?})."""
    specs = []
    for e in EDITS:
        s = {"at": e["at"]}
        key = {"auto": "repl", "asm": "asm", "bytes": "bytes"}[e["mode"]]
        s[key] = e["repl"]
        if e["note"]:
            s["note"] = e["note"]
        specs.append(s)
    return specs


# --------------------------------------------------------------------------- write / build
def write_patch(*_):
    if not (APP.need_proj() and APP.tree):
        return
    import dearpygui.dearpygui as dpg
    name = (dpg.get_value("patch_name") or "").strip()
    if not name:
        log("give the patch a name first")
        return
    if not EDITS:
        log("stage at least one edit (Add edit) before writing")
        return
    try:
        res = APP.tree.t_write_patch(name=name, edits=_specs(),
                                     replace=bool(dpg.get_value("patch_replace")))
    except Exception as e:
        log("write patch failed: %s" % e)
        return
    log(res)
    refresh_patches()
    dpg.set_value("patch_pick", name)
    _show_stored(name)


def do_build(*_):
    if not APP.need_proj():
        return
    import dearpygui.dearpygui as dpg
    name = (dpg.get_value("patch_name") or "").strip()
    if not name:
        log("give the patch a name (the one you wrote/picked) first")
        return
    argv = ["build", APP.proj["name"], name]
    if dpg.get_value("patch_no_sign"):
        argv.append("--no-sign")
    if dpg.get_value("patch_no_bundle"):
        argv.append("--no-bundle")
    if dpg.get_value("patch_force"):
        argv.append("--force")
    if dpg.does_item_exist("patch_debuggable") and dpg.get_value("patch_debuggable"):
        argv.append("--debuggable")           # sign the patched build with get-task-allow (lldb/Ghidra)
    RUNNER.run(argv, on_done=lambda rc: _show_stored(name) if rc == 0 else
               log("build failed (rc=%d) - see the Log" % rc))


def do_stop(*_):
    RUNNER.stop()


# --------------------------------------------------------------------------- events
def _on_project(app):
    import dearpygui.dearpygui as dpg
    EDITS.clear()                            # old project's staged edits (old addrs) must not carry over
    for tag, val in (("patch_name", ""), ("patch_at", ""), ("patch_repl", ""), ("patch_note", ""),
                     ("patch_pick", ""), ("patch_view", "(pick a patch above, or Write one)")):
        if dpg.does_item_exist(tag):
            dpg.set_value(tag, val)
    refresh_patches()
    _refresh_edits_table()


# --------------------------------------------------------------------------- UI
def build(dpg, app):
    global APP
    APP = app
    pos, w, h = DEFAULT_GEOM["w_patch"]
    with dpg.window(label="Patches", **_gui.window_kwargs(app.restoring, WIN["w_patch"], pos, w, h)):
        with dpg.group(horizontal=True):
            dpg.add_text("patch:")
            dpg.add_combo([], tag="patch_pick", width=200, callback=on_pick_patch)
            dpg.add_text("name:")
            dpg.add_input_text(tag="patch_name", width=150, hint="<name>")
            dpg.add_button(label="Refresh", callback=lambda *a: refresh_patches())
        dpg.add_separator()
        dpg.add_text("add edit:", color=_gui.HEAD)
        with dpg.group(horizontal=True):
            dpg.add_text("at:")
            dpg.add_input_text(tag="patch_at", width=200, hint="0x... or function name")
            dpg.add_button(label="Use selected fn", callback=use_selected)
        with dpg.group(horizontal=True):
            dpg.add_text("repl:")
            dpg.add_input_text(tag="patch_repl", width=300,
                               hint='asm "mov w0,#1; ret"  or raw hex "20 00 80 d2"')
        with dpg.group(horizontal=True):
            dpg.add_text("mode:")
            dpg.add_radio_button(("auto", "asm", "bytes"), tag="patch_mode", horizontal=True,
                                 default_value="auto")
            dpg.add_text("note:")
            dpg.add_input_text(tag="patch_note", width=160, hint="optional")
        with dpg.group(horizontal=True):
            dpg.add_button(label="Show current bytes", callback=show_current)
            dpg.add_button(label="Assemble (dry-run)", callback=assemble_dry)
            dpg.add_button(label="Add edit", callback=add_edit)
        dpg.add_separator()
        dpg.add_text("staged edits:", color=_gui.HEAD)
        with dpg.child_window(tag="patch_edits_box", width=-1, height=120, border=True):
            dpg.add_table(tag="patch_edits", header_row=True, borders_innerH=True,
                          borders_outerH=True, borders_innerV=True,
                          policy=dpg.mvTable_SizingStretchProp)
            for c in ("at", "mode", "repl", "note", ""):
                dpg.add_table_column(label=c, parent="patch_edits")
        with dpg.group(horizontal=True):
            dpg.add_button(label="Clear edits", callback=clear_edits)
            dpg.add_checkbox(label="replace (don't merge)", tag="patch_replace", default_value=False)
            dpg.add_button(label="Write patch", callback=write_patch)
        dpg.add_separator()
        with dpg.group(horizontal=True):
            dpg.add_text("build:", color=_gui.HEAD)
            dpg.add_checkbox(label="no-sign", tag="patch_no_sign")
            dpg.add_checkbox(label="no-bundle", tag="patch_no_bundle")
            dpg.add_checkbox(label="force", tag="patch_force")
            dpg.add_checkbox(label="debuggable", tag="patch_debuggable")
            dpg.add_button(label="Build", callback=do_build)
            dpg.add_button(label="Stop", callback=do_stop)
        dpg.add_text("(out/<name>/; original untouched. 'debuggable' signs with get-task-allow - "
                     "ad-hoc only - so the patched build attaches in lldb/Ghidra)",
                     color=_gui.GREY, wrap=490)
        dpg.add_separator()
        dpg.add_text("stored edits (selected patch):", color=_gui.HEAD)
        dpg.add_input_text(tag="patch_view", multiline=True, readonly=True, width=-1, height=-1,
                           default_value="(pick a patch above, or Write one)")
    if not dpg.does_item_exist("w_patch"):
        dpg.add_alias("w_patch", WIN["w_patch"])
    app.subscribe("project_opened", _on_project)


def drain():
    return RUNNER.drain()
