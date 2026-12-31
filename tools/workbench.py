#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""workbench.py - a unified, dockable Dear PyGui workbench for the RE tools.

The shell owns the SHARED CORE windows (Project / Functions / Code / Log) over a shared
AppState, and registers feature PANELS (Labeling, Ask, Command Console; more later) that plug
in as peers. Docking lets the windows be arranged and the layout persists.

  python3 tools/workbench.py [project]      # project optional; type/pick it in the Project window

Core reads go in-process (imports triage.py: Tree, names overlay). Long/model-driven ops shell
out via _gui.Runner and stream into the shared Log. Panels live in tools/panels/ and act through
the AppState object (state + bound helpers app.log / app.need_proj / app.reload_names /
app.selected_model) - they never import this shell. Dep: dearpygui (in .venv; the script
re-execs into it via _gui.bootstrap).
"""
import inspect
import queue
import sys
import threading
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))      # import sibling _gui + panels
import _gui

# v3: the layout-persistence fix (don't force window geometry when an ini exists - let it govern)
# changes what a saved layout means, so a fresh filename discards inis written by the earlier buggy
# code. First launch: no ini -> RESTORING False -> default tiling; after Layout > Save the ini exists
# -> RESTORING True -> windows are built bare and the ini drives geometry + docking.
INIT = _gui.TOOL_ROOT / ".workbench_layout_v3.ini"
MODEL_DEFAULT = "(loaded default)"        # combo sentinel: pass no --model, let triage use the loaded one
MODELS_Q = queue.Queue()                  # background LM Studio model-list results, drained each frame
APP = _gui.AppState()                      # shared state for shell + panels
tr = None                                  # triage module, imported after bootstrap

COLS = ["addr", "Ghidra", "label", "conf", "src", "size", "c/e"]
COL_W = {"addr": 1.1, "Ghidra": 3.4, "label": 3.4, "conf": 0.7, "src": 0.9, "size": 0.8, "c/e": 1.0}
# core window tiling (y starts below the menu bar); panels place their own windows to the right.
# Laid out for a 1600x1000 viewport so nothing is occluded or off-screen on first launch.
DEFAULT_LAYOUT = {
    "w_project": ((8, 30), 520, 220),
    "w_fns":     ((8, 500), 520, 470),
    "w_code":    ((536, 30), 540, 560),
    "w_log":     ((536, 595), 540, 375),
}
# FIXED integer tags (=uuids) for the persisted CORE windows + menu bar (block 50000-50009).
# DPG keys the saved layout by a window's uuid, which shifts whenever the UI gains/loses items -
# fixed high ids keep the ini keys constant across edits. Each is aliased to its string tag.
WIN_ID = {"menubar": 50000, "w_project": 50001, "w_fns": 50002, "w_code": 50003, "w_log": 50004}

PANELS = []                                # registered panel modules (filled in main)
RESTORING = False                          # a saved layout ini exists -> let it govern geometry/docking
EXTRACT = _gui.Runner("log_raw")           # `extract` (create a project) shells out -> shared Log


def _add_columns(dpg):
    for c in COLS:
        dpg.add_table_column(label=c, parent="fn_table", init_width_or_weight=COL_W.get(c, 1.0))


def _anon(nm):
    return nm.startswith(("FUN_", "SUB_")) or nm == "entry"


def eff_name(a):
    e = APP.names.get(a)
    if e:
        return e["name"]
    return (APP.tree.idx.get(a, {}) or {}).get("name", a) if APP.tree else a


# --------------------------------------------------------------------------- log (shared)
# The RAW log lives in a hidden "log_raw" input_text that the panels' Runners and shell.log append
# to; the visible "log_text" shows a WRAPPED + bottom-anchored view derived from it each frame
# (see _log_update). Keeping raw separate lets Save log emit the real text and lets the view
# re-wrap/re-pad on resize without corrupting the buffer.
_LOG_KEY = {"k": None}


def log(msg):
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist("log_raw"):
        print(msg)
        return
    cur = dpg.get_value("log_raw") or ""
    newv = (cur + "\n" + msg) if cur else msg
    if len(newv) > 200000:                      # keep the log bounded (tail)
        newv = newv[-200000:]
    dpg.set_value("log_raw", newv)
    _log_update()


def need_proj():
    if not APP.proj:
        log("open a project first")
        return False
    return True


# --------------------------------------------------------------------------- data
def open_project(token):
    pr = _gui.resolve_project(token)
    if pr is None:
        log("no project '%s' under %s - `triage.py extract <app>` first" % (token, _gui.WORK))
        return
    try:
        tree = tr.Tree(pr["dir"])
        tree.edges()
    except Exception as e:
        log("open failed: %s" % e)
        return
    import dearpygui.dearpygui as dpg
    APP.proj, APP.tree = pr, tree
    APP.sel = None                           # the previous project's selected addr is meaningless here
    for t, v in (("xref_text", ""), ("sel_label", "(no selection)")):
        if dpg.does_item_exist(t):
            dpg.set_value(t, v)
    reload_names()                           # rebuilds the table; render_code() clears Code (sel is None)
    log("opened %s (%s, %d functions)" % (pr["name"], pr["arch"] or "?", len(tree.idx)))
    APP.emit("project_opened")
    APP.emit("selection_changed")            # let panels (e.g. Labeling's rename box) drop the old selection


# --------------------------------------------------------------------------- new project (extract)
def _browse_extract(is_app):
    """Open a file dialog to choose what to extract. A .app bundle is a DIRECTORY on macOS, so it
    needs the directory selector; a bare Mach-O is a file."""
    import dearpygui.dearpygui as dpg
    tag = "extract_app_dialog" if is_app else "extract_bin_dialog"
    if not dpg.does_item_exist(tag):
        with dpg.file_dialog(tag=tag, directory_selector=is_app, show=False, modal=True,
                             width=720, height=460, callback=_pick_extract):
            if not is_app:
                dpg.add_file_extension(".*")
    dpg.show_item(tag)


def _pick_extract(sender, app_data):
    import dearpygui.dearpygui as dpg
    app_data = app_data or {}
    # DearPyGui rewrites file_path_name's extension to the active filter, so with the ".*"
    # filter a chosen `dude.exe` comes back as `dude.*`. `selections` holds the real path of
    # the clicked file; fall back to file_path_name only when nothing was selected (e.g. a dir).
    sels = list((app_data.get("selections") or {}).values())
    path = sels[0] if sels else (app_data.get("file_path_name") or app_data.get("current_path"))
    if path:
        dpg.set_value("extract_path", path)


def _on_extract_mode(sender, val):
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist("extract_arch"):
        dpg.configure_item("extract_arch", show=val.startswith("specific"))


def do_extract(*_):
    import dearpygui.dearpygui as dpg
    raw = (dpg.get_value("extract_path") or "").strip()
    if not raw:
        log("choose a .app bundle or a binary to extract (New project)")
        return
    path = Path(raw).expanduser()
    if not path.exists():
        log("no such path: %s" % path)
        return
    argv = ["extract", str(path)]
    if dpg.get_value("extract_re"):
        argv.append("--reextract")
    mode = dpg.get_value("extract_mode")             # auto-thin (default) / specific arch / fat
    if mode.startswith("fat"):
        argv.append("--fat")
    elif mode.startswith("specific"):
        arch = (dpg.get_value("extract_arch") or "").strip()
        if not arch:
            log("pick an arch for 'specific arch', or switch to auto-thin")
            return
        argv += ["--arch", arch]
    g = dpg.get_value("extract_ghidra")
    if g and g != "(default)":
        argv += ["--ghidra", g]
    log("extracting %s  (snapshot + thin + Ghidra decompile-all; this can take a while)" % path.name)
    EXTRACT.run(argv, on_done=_extract_done)


def refresh_projects():
    """Re-scan work/ for projects: repopulate the known-projects combo and toggle the
    first-run empty-state hint. Safe to call before the core window is built."""
    import dearpygui.dearpygui as dpg
    projs = _gui.list_projects()
    if dpg.does_item_exist("proj_known"):
        dpg.configure_item("proj_known", items=projs)
    if dpg.does_item_exist("proj_empty_hint"):
        dpg.configure_item("proj_empty_hint", show=not projs)
    return projs


def _extract_done(rc):
    import dearpygui.dearpygui as dpg
    refresh_projects()
    if rc != 0:
        log("extract failed (rc=%d) - see the Log" % rc)
        return
    dirs = [d for d in _gui.WORK.glob("*") if (d / "project.json").exists()] if _gui.WORK.exists() else []
    if dirs:                                  # open the just-created (most recently written) project
        newest = max(dirs, key=lambda d: d.stat().st_mtime)
        dpg.set_value("proj_in", newest.name)
        if dpg.does_item_exist("proj_known"):  # and show it as the selected entry in the known list
            dpg.set_value("proj_known", newest.name)
        open_project(newest.name)


def reload_names():
    """Re-read names.json (after a label run or a rename) and rebuild the row model."""
    pr, tree = APP.proj, APP.tree
    if not pr:
        return
    overlay = tr.load_names(pr["dir"])
    names = overlay.get("names", {})
    tree._names = names                                      # keep Tree's reads in sync
    APP.overlay, APP.names = overlay, names
    rows = []
    for a, r in tree.idx.items():
        if "thunk" in (r.get("tags") or "").split(","):
            continue
        e = names.get(a)
        rows.append(dict(addr=a, ghidra=r.get("name", "?"), size=int(r.get("size") or 0),
                         callers=r.get("callers", "0"), callees=r.get("callees", "0"),
                         tags=r.get("tags", ""), anon=_anon(r.get("name", "")),
                         label=(e["name"] if e else None),
                         conf=(e.get("confidence") if e else None),
                         source=(e.get("source") if e else None)))
    rows.sort(key=lambda r: int(r["addr"], 16))
    APP.rows = rows
    refresh_table()
    update_coverage()
    render_code()               # re-render the open function so its body picks up newly-assigned names
    APP.emit("names_changed")


def update_coverage():
    import dearpygui.dearpygui as dpg
    rows = APP.rows
    anon = [r for r in rows if r["anon"]]
    named = [r for r in anon if r["label"]]
    if dpg.does_item_exist("coverage"):
        dpg.set_value("coverage", "placeholders named: %d/%d (%d%%)   total fns: %d"
                      % (len(named), len(anon), (100 * len(named) // max(1, len(anon))), len(rows)))


def filtered_rows():
    """Rows for the current CATEGORY only (all/unnamed/low-conf). Text search is applied natively
    by the table's own filter (see apply_search), so it is not a rebuild trigger."""
    import dearpygui.dearpygui as dpg
    flt = dpg.get_value("filter") if dpg.does_item_exist("filter") else "all"
    out = []
    for r in APP.rows:
        if flt == "unnamed" and not (r["anon"] and not r["label"]):
            continue
        if flt == "low-conf" and not (r["label"] and r["source"] != "human" and (r["conf"] or 0) < 0.7):
            continue
        out.append(r)
    return out


def _row_filter_key(r):
    return ("%s %s %s %s" % (r["addr"], r["ghidra"], r["label"] or "", r["source"] or "")).lower()


def apply_search(*_):
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist("fn_table"):
        dpg.set_value("fn_table", (dpg.get_value("search_in") or "").strip().lower())


# --------------------------------------------------------------------------- table
def refresh_table(*_):
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist("fn_table"):
        return
    dpg.delete_item("fn_table", children_only=True)
    _add_columns(dpg)
    rows = filtered_rows()
    tips = len(rows) <= 2000
    for r in rows:
        with dpg.table_row(parent="fn_table", filter_key=_row_filter_key(r)):
            dpg.add_selectable(label=r["addr"], callback=on_select, user_data=r["addr"],
                               default_value=(r["addr"] == APP.sel))
            _cell(dpg, r["ghidra"], color=(_gui.GREY if r["anon"] else None), tip=tips)
            _cell(dpg, r["label"] or "",
                  color=_gui.conf_color(r["conf"]) if r["label"] else None, tip=tips)
            dpg.add_text("%.2f" % r["conf"] if r["conf"] is not None else "",
                         color=_gui.conf_color(r["conf"]))
            dpg.add_text(r["source"] or "", color=(_gui.BLUE if r["source"] == "human" else None))
            dpg.add_text(str(r["size"]))
            dpg.add_text("%s/%s" % (r["callers"], r["callees"]))
    apply_search()


def _cell(dpg, text, color=None, tip=True):
    t = dpg.add_text(text, color=color)
    if tip and len(text) > 14:
        with dpg.tooltip(t):
            dpg.add_text(text)


def _codeview():
    import dearpygui.dearpygui as dpg
    return dpg.get_value("codeview") if dpg.does_item_exist("codeview") else "C (pseudo)"


def render_code(*_):
    import dearpygui.dearpygui as dpg
    addr, tree = APP.sel, APP.tree
    if not dpg.does_item_exist("code_text"):
        return
    if not addr or not tree:
        dpg.set_value("code_text", "")
        return
    try:
        if _codeview() == "Disasm":
            code = tree.t_disasm(addr=addr, full=True)
        else:
            code = tree.t_read_fn(addr=addr, full=True)
    except Exception as e:
        code = "(could not read %s: %s)" % (addr, e)
    dpg.set_value("code_text", code)


def set_codeview(sender, value):
    render_code()


def select_addr(addr):
    """Select a function by address: update Code + xref + selection label and notify panels. Bound
    onto AppState as app.select so a panel (e.g. Find) can jump the whole shell to an address."""
    import dearpygui.dearpygui as dpg
    tree = APP.tree
    if not addr or not tree:
        return
    APP.sel = addr
    render_code()
    callers = sorted(set(tree._callers.get(addr, [])))
    callees = sorted(set(tree._callees.get(addr, [])))
    xref = ("callers (%d): " % len(callers) + ", ".join("%s=%s" % (c, eff_name(c)) for c in callers[:20])
            + "\ncallees (%d): " % len(callees) + ", ".join("%s=%s" % (c, eff_name(c)) for c in callees[:30]))
    if dpg.does_item_exist("xref_text"):
        dpg.set_value("xref_text", xref)
    if dpg.does_item_exist("sel_label"):
        dpg.set_value("sel_label", "selected: %s  (%s)" % (addr, eff_name(addr)))
    APP.emit("selection_changed")


def on_select(sender, app_data, addr):
    select_addr(addr)


# --------------------------------------------------------------------------- LM Studio models
def populate_models(*_):
    """Fetch the LM Studio + Ollama model list off-thread so the UI never blocks."""
    def work():
        try:
            rows, warns = tr.all_models()
            MODELS_Q.put(("ok", rows, warns))
        except Exception as e:
            MODELS_Q.put(("err", str(e), None))
    threading.Thread(target=work, daemon=True).start()


def drain_models():
    import dearpygui.dearpygui as dpg
    try:
        kind, payload, warns = MODELS_Q.get_nowait()
    except queue.Empty:
        return
    if kind == "err":
        log("model list failed: %s" % payload)
        return
    rows = payload
    specs = [tr.spec(r) for r in rows]
    loaded = [tr.spec(r) for r in rows if r.get("loaded")]
    APP.model_specs, APP.model_loaded = specs, loaded
    items = [MODEL_DEFAULT] + specs
    if dpg.does_item_exist("model_combo"):
        cur = dpg.get_value("model_combo")
        dpg.configure_item("model_combo", items=items)
        if cur not in items:
            dpg.set_value("model_combo", loaded[0] if loaded else MODEL_DEFAULT)
    n_lms = sum(1 for r in rows if r["backend"] == "lms")
    n_oll = sum(1 for r in rows if r["backend"] == "ollama")
    log("models: %d lms + %d ollama%s" % (n_lms, n_oll, ("; loaded: " + loaded[0]) if loaded else ""))
    for w in (warns or []):
        log(w)
    APP.emit("models_loaded")


def run_callbacks_guarded(jobs):
    """Run the frame's queued DPG callbacks ourselves (manual_callback_management) so a crash in any
    panel callback is caught and its traceback goes to the Log instead of being swallowed to stderr
    (where it looks like "nothing happens" on a button click). Mirrors DPG's own run_callbacks arity
    handling: each job is (callback, sender, app_data, user_data); pass as many as the callback takes."""
    if not jobs:
        return
    for job in jobs:
        cb = job[0]
        if cb is None:
            continue
        try:
            n = len(inspect.signature(cb).parameters)
            cb(*[job[i + 1] for i in range(n)])
        except Exception:
            name = getattr(cb, "__name__", repr(cb))
            log("!! callback error in %s:\n%s" % (name, traceback.format_exc().rstrip()))


def selected_model():
    """The model spec to pass to `label`, or None to let triage use whatever's loaded."""
    import dearpygui.dearpygui as dpg
    m = (dpg.get_value("model_combo") or "").strip() if dpg.does_item_exist("model_combo") else ""
    return m if (m and m != MODEL_DEFAULT) else None


# --------------------------------------------------------------------------- layout / windows
def _all_geom():
    """Default geometry for every window: core tiling + each panel's own DEFAULT_GEOM (so Reset
    repositions panels too, not just the core windows)."""
    g = dict(DEFAULT_LAYOUT)
    for p in PANELS:
        g.update(getattr(p, "DEFAULT_GEOM", {}))
    return g


def apply_default_layout(dpg):
    docked = False
    for tag, (pos, w, h) in _all_geom().items():
        if not dpg.does_item_exist(tag):
            continue
        try:
            dpg.configure_item(tag, show=True)       # always valid; un-hides a closed window
        except Exception:
            pass
        try:                                         # width/height/pos are rejected on a DOCKED window
            dpg.configure_item(tag, pos=pos, width=w, height=h)
        except Exception:
            docked = True
    if docked:
        log("some windows are docked - undock them, or clear the saved layout and relaunch, "
            "to fully reset geometry")


def show_window(tag):
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist(tag):
        dpg.configure_item(tag, show=True)
        dpg.focus_item(tag)


def save_layout(dpg):
    try:
        dpg.save_init_file(str(INIT))
        log("layout saved -> %s" % INIT.name)
    except Exception as e:
        log("save layout failed: %s" % e)


def reset_layout(dpg):
    apply_default_layout(dpg)
    try:
        if INIT.exists():
            INIT.unlink()
    except OSError:
        pass
    log("layout reset to default (saved layout cleared; relaunch for a full reset if docked)")


# --------------------------------------------------------------------------- log widget sizing
def clear_log():
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist("log_raw"):
        dpg.set_value("log_raw", "")
        _log_update()


def _log_update(*_):
    """Render the hidden raw log into the visible widget: soft-wrap to the window width (so lines
    don't run off the right edge) and, when the content is shorter than the window, pad the TOP so
    the newest line sits at the BOTTOM (terminal-style) instead of leaving a gap below. The heavy
    part (wrap) only reruns when the raw text or the window size changes."""
    import dearpygui.dearpygui as dpg
    if not (dpg.does_item_exist("log_text") and dpg.does_item_exist("logwin")
            and dpg.does_item_exist("log_raw")):
        return
    raw = dpg.get_value("log_raw") or ""
    size = dpg.get_item_rect_size("logwin")
    w = size[0] if size and size[0] > 0 else 500
    h = size[1] if size and size[1] > 0 else 200
    try:
        cw = dpg.get_text_size("M")[0] or 8.0
        # true per-line advance: input_text spaces lines by the font line height, with NO extra gap.
        # (An earlier +3 fudge here inflated the frame ~3px/line -> ~130px of phantom space below the
        # text, which pinned-to-bottom rendered as a big gap under the last line.)
        line_h = dpg.get_text_size("Ag")[1] or 15.0
    except Exception:
        cw, line_h = 8.0, 15.0
    cols = max(20, int(w / cw) - 1)
    visible = max(1, int(h / line_h))
    key = (len(raw), raw[-80:], cols, visible)
    if key != _LOG_KEY["k"]:                     # re-wrap/re-pad only on real change (perf)
        _LOG_KEY["k"] = key
        lines = _gui.visual_wrap(raw, cols)
        pad = max(0, visible - len(lines))       # bottom-anchor short content
        # frame = exact text height + a small constant for the input's top/bottom FramePadding, so the
        # frame hugs the text (no gap below) yet never clips it (which would force an uncontrollable
        # internal scroll). The child_window then owns the scroll and we pin it to the bottom below.
        dpg.set_value("log_text", ("\n" * pad) + "\n".join(lines))
        dpg.configure_item("log_text", height=int((len(lines) + pad) * line_h) + 8)
    auto = (not dpg.does_item_exist("log_autoscroll")) or dpg.get_value("log_autoscroll")
    try:
        mx, cur = dpg.get_y_scroll_max("logwin"), dpg.get_y_scroll("logwin")
        at_bottom = mx <= 0 or (mx - cur) < 1.5 * line_h
    except Exception:
        at_bottom = True
    if auto and at_bottom:
        dpg.set_y_scroll("logwin", -1.0)


def save_log(dpg):
    if not dpg.does_item_exist("log_save_dialog"):
        with dpg.file_dialog(tag="log_save_dialog", directory_selector=False, show=False,
                             callback=_do_save_log, width=640, height=420,
                             default_filename="workbench-log.txt", modal=True):
            dpg.add_file_extension(".txt")
            dpg.add_file_extension(".log")
            dpg.add_file_extension(".*")
    dpg.show_item("log_save_dialog")


def _do_save_log(sender, app_data):
    import dearpygui.dearpygui as dpg
    path = (app_data or {}).get("file_path_name")
    if not path:
        return
    try:
        Path(path).write_text(dpg.get_value("log_raw") or "")      # save the RAW (unwrapped) log
        log("log saved -> %s" % path)
    except Exception as e:
        log("save log failed: %s" % e)


# --------------------------------------------------------------------------- UI
def build_menu(dpg):
    with dpg.viewport_menu_bar(tag=WIN_ID["menubar"]):
        with dpg.menu(label="File"):
            dpg.add_menu_item(label="Focus project box", callback=lambda *a: show_window("w_project"))
            dpg.add_menu_item(label="Reload names", callback=lambda *a: reload_names())
            dpg.add_separator()
            dpg.add_menu_item(label="Save log...", callback=lambda *a: save_log(dpg))
            dpg.add_menu_item(label="Clear log", callback=lambda *a: clear_log())
            dpg.add_separator()
            dpg.add_menu_item(label="Quit", callback=lambda *a: dpg.stop_dearpygui())
        with dpg.menu(label="View"):
            dpg.add_menu_item(label="Project", callback=lambda *a: show_window("w_project"))
            dpg.add_menu_item(label="Functions", callback=lambda *a: show_window("w_fns"))
            dpg.add_menu_item(label="Code", callback=lambda *a: show_window("w_code"))
            dpg.add_menu_item(label="Log", callback=lambda *a: show_window("w_log"))
            dpg.add_separator()
            for p in PANELS:
                for label, tag in getattr(p, "WINDOWS", []):
                    dpg.add_menu_item(label=label, callback=(lambda t: lambda *a: show_window(t))(tag))
        with dpg.menu(label="Layout"):
            dpg.add_menu_item(label="Save layout", callback=lambda *a: save_layout(dpg))
            dpg.add_menu_item(label="Reset to default", callback=lambda *a: reset_layout(dpg))


def _win(dpg, name):
    (pos, w, h) = DEFAULT_LAYOUT[name]
    return _gui.window_kwargs(RESTORING, WIN_ID[name], pos, w, h)


def build_core(dpg):
    projs = _gui.list_projects()
    with dpg.window(label="Project", **_win(dpg, "w_project")):
        with dpg.group(horizontal=True):
            dpg.add_text("project:")
            dpg.add_input_text(tag="proj_in", width=240, hint="name or work/<dir>", on_enter=True,
                               callback=lambda *a: open_project(dpg.get_value("proj_in")))
            dpg.add_button(label="Open", callback=lambda *a: open_project(dpg.get_value("proj_in")))
        with dpg.group(horizontal=True):
            dpg.add_text("known:")
            dpg.add_combo(projs, tag="proj_known", width=300, default_value="",
                          callback=lambda s, v: (dpg.set_value("proj_in", v), open_project(v)))
            dpg.add_button(label="Rescan", callback=lambda *a: refresh_projects())
        # First-run hint: no projects exist yet, so point the user straight at extraction.
        dpg.add_text("No projects yet - extract a .app or binary below to create one.",
                     tag="proj_empty_hint", color=_gui.HEAD, show=not projs)
        # Auto-expand the extract controls on a fresh install so there is something to act on.
        with dpg.collapsing_header(label="New project (extract a .app / binary)",
                                   default_open=not projs):
            with dpg.group(horizontal=True):
                dpg.add_input_text(tag="extract_path", width=240, hint=".app bundle or binary path")
                dpg.add_button(label=".app...", callback=lambda *a: _browse_extract(True))
                dpg.add_button(label="binary...", callback=lambda *a: _browse_extract(False))
            with dpg.group(horizontal=True):
                dpg.add_text("slice:")
                dpg.add_radio_button(("auto-thin", "specific arch", "fat (keep all)"),
                                     tag="extract_mode", default_value="auto-thin", horizontal=True,
                                     callback=_on_extract_mode)
                dpg.add_input_text(tag="extract_arch", width=120, show=False,
                                   hint="arm64 / arm64e / x86_64 / ...")
            with dpg.group(horizontal=True):
                dpg.add_checkbox(label="reextract", tag="extract_re")
                dpg.add_text("ghidra:")
                dpg.add_combo(["(default)", "patched", "stable"], tag="extract_ghidra",
                              default_value="(default)", width=110)
                dpg.add_button(label="Extract", callback=do_extract)
                dpg.add_button(label="Stop", callback=lambda *a: EXTRACT.stop())
            dpg.add_text("(container type - Mach-O / ELF / PE - is auto-detected)", color=_gui.GREY)
        dpg.add_text("", tag="coverage", color=_gui.HEAD)
        dpg.add_text("(no selection)", tag="sel_label")
        dpg.add_separator()
        with dpg.group(horizontal=True):
            dpg.add_text("model:")
            dpg.add_combo([MODEL_DEFAULT], tag="model_combo", default_value=MODEL_DEFAULT, width=300)
            dpg.add_button(label="Refresh", callback=populate_models)
        dpg.add_text("(shared model picker - used by Label; the Ask panel has its own multi-select)",
                     color=_gui.GREY, wrap=520)

    with dpg.window(label="Functions", **_win(dpg, "w_fns")):
        with dpg.group(horizontal=True):
            dpg.add_combo(["all", "unnamed", "low-conf"], tag="filter", default_value="all",
                          width=120, callback=refresh_table)
            dpg.add_input_text(tag="search_in", width=200, hint="search addr/name", callback=apply_search)
        dpg.add_table(tag="fn_table", header_row=True, resizable=True, borders_innerH=True,
                      borders_outerH=True, borders_innerV=True, scrollY=True, height=-1,
                      clipper=True, policy=dpg.mvTable_SizingStretchProp)
        _add_columns(dpg)

    with dpg.window(label="Code", **_win(dpg, "w_code")):
        dpg.add_radio_button(("C (pseudo)", "Disasm"), tag="codeview", horizontal=True,
                             default_value="C (pseudo)", callback=set_codeview)
        dpg.add_input_text(tag="xref_text", multiline=True, readonly=True, width=-1, height=90)
        dpg.add_input_text(tag="code_text", multiline=True, readonly=True, width=-1, height=-1)

    with dpg.window(label="Log", **_win(dpg, "w_log")):
        with dpg.group(horizontal=True):
            dpg.add_button(label="Clear", callback=lambda *a: clear_log())
            dpg.add_button(label="Save log...", callback=lambda *a: save_log(dpg))
            dpg.add_checkbox(label="Auto-scroll", tag="log_autoscroll", default_value=True)
        dpg.add_input_text(tag="log_raw", multiline=True, show=False)   # hidden raw buffer (Runners append here)
        with dpg.child_window(tag="logwin", width=-1, height=-1, border=False):
            dpg.add_input_text(tag="log_text", multiline=True, readonly=True, width=-1, height=40)

    # alias the fixed-id core windows back to their string tags
    for name, wid in WIN_ID.items():
        if name != "menubar" and dpg.does_item_exist(wid) and not dpg.does_item_exist(name):
            dpg.add_alias(name, wid)


def bind_app():
    """Attach the shell's shared helpers onto AppState so panels can call them through `app`."""
    APP.tr = tr
    APP.log = log
    APP.need_proj = need_proj
    APP.reload_names = reload_names
    APP.selected_model = selected_model
    APP.select = select_addr
    APP.restoring = RESTORING


def main(argv):
    global tr, PANELS, RESTORING
    dpg = _gui.bootstrap(__file__, argv)
    sys.path.insert(0, str(_gui.TOOL_ROOT))                   # triage.py lives in the project root
    import triage as _triage
    tr = _triage
    import panels
    PANELS = panels.registered()
    RESTORING = INIT.exists()                                 # saved layout present -> let it govern geometry
    bind_app()
    dpg.create_context()
    _gui.theme_dark()
    if "--selftest" in argv:
        build_menu(dpg)
        build_core(dpg)
        for p in PANELS:
            p.build(dpg, APP)
        dpg.destroy_context()
        print("selftest OK: workbench UI built (core + %d panels)" % len(PANELS))
        return
    dpg.configure_app(docking=True, docking_space=True, init_file=str(INIT), load_init_file=INIT.exists(),
                      manual_callback_management=True)   # we run callbacks ourselves -> guard + log crashes
    _gui.load_font()                          # broad-glyph monospace so non-ASCII model output isn't boxes
    build_menu(dpg)
    build_core(dpg)
    for p in PANELS:
        p.build(dpg, APP)
    dpg.create_viewport(title="RE workbench", width=1600, height=1000)
    dpg.setup_dearpygui()
    dpg.show_viewport()
    drainers = [p.drain for p in PANELS if hasattr(p, "drain")]
    start = [a for a in argv[1:] if not a.startswith("-")]
    if start:
        dpg.set_value("proj_in", start[0])
        open_project(start[0])
    populate_models()                        # fetch the LM Studio model list in the background
    while dpg.is_dearpygui_running():
        run_callbacks_guarded(dpg.get_callback_queue())   # run queued callbacks ourselves, traceback -> Log
        for d in drainers:
            d()
        EXTRACT.drain()                      # stream `extract` output into the shared Log
        drain_models()
        _log_update()                        # every frame: keep the log sized to its content so a
        # window resize (or a stale height left by an interrupted frame) can't leave a gap
        dpg.render_dearpygui_frame()
    # NB: layout is saved only via Layout > Save (so a messy drag never gets auto-persisted).
    dpg.destroy_context()


if __name__ == "__main__":
    main(sys.argv)
