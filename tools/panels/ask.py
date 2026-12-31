#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ask panel - drive `triage.py ask` (the model research loop) from the GUI, and read back the
saved answer + transcript so you never have to remember the flag surface or re-run from the CLI.

Flow: pick/author a question (saved to questions/<name>.txt), tick one or more models, set
options, Run -> the agent's turns stream into the shared Log; on success answers/<name>.md loads
into the Answer viewer, and the Transcript toggle renders the per-turn say/reasoning/tool rows
captured in <name>.transcript.jsonl.

Window id block: 50020-50029.
"""
import json
import shlex

import _gui

WIN = {"w_ask": 50020}
WINDOWS = [("Ask", "w_ask")]
DEFAULT_GEOM = {"w_ask": ((1085, 30), 505, 690)}      # first-run tiling + Reset target

APP = None
RUNNER = _gui.Runner("log_raw")
MODEL_CHECKS = []        # [(spec, checkbox_tag)]
WITH_CHECKS = []         # [(answer_name, checkbox_tag)]
NONE = "(none)"
ANSWER_RAW = ""          # raw answer/transcript text; the widget shows a soft-wrapped view of it
_ANSWER_KEY = {"k": None}
HISTORY = []             # parsed answers/history.jsonl rows (newest first) for the History view
CMP = {"A": None, "B": None}       # the history row assigned to each compare slot
CMP_RAW = {"A": "", "B": ""}       # that row's answer text (soft-wrapped into cmp_a / cmp_b each frame)
_CMP_KEY = {"A": {"k": None}, "B": {"k": None}}


def _wrap_into(tag, raw, keystore):
    _gui.wrap_into(tag, raw, keystore)      # shared helper (moved to _gui for the Matrix panel too)


def _set_answer(text):
    global ANSWER_RAW
    ANSWER_RAW = text or ""
    _render_answer()


def _render_answer():
    _wrap_into("ask_answer", ANSWER_RAW, _ANSWER_KEY)


def log(msg):
    APP.log(msg)


def _qdir():
    return APP.proj["dir"] / "questions" if APP.proj else None


def _adir():
    return APP.proj["dir"] / "answers" if APP.proj else None


# --------------------------------------------------------------------------- listings
def _question_names():
    d = _qdir()
    return sorted(p.stem for p in d.glob("*.txt")) if d and d.exists() else []


def _answer_names():
    d = _adir()
    return sorted(p.stem for p in d.glob("*.md")) if d and d.exists() else []


def refresh_questions():
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist("ask_qpick"):
        dpg.configure_item("ask_qpick", items=["(inline)"] + _question_names())


def refresh_answers():
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist("ask_apick"):
        dpg.configure_item("ask_apick", items=_answer_names())
    _rebuild_withs()


def refresh_models(app=None):
    import dearpygui.dearpygui as dpg
    specs = APP.model_specs if APP else []
    ign = APP.tr.ignored_models() if (APP and APP.tr) else set()
    specs = [s for s in specs if s not in ign]      # ignored (dud) models don't appear as run options
    MODEL_CHECKS.clear()
    if dpg.does_item_exist("ask_model_box"):
        dpg.delete_item("ask_model_box", children_only=True)
        for i, spec in enumerate(specs):
            tag = "askm_%d" % i
            loaded = spec in (APP.model_loaded or [])
            dpg.add_checkbox(label=spec + ("  [loaded]" if loaded else ""), tag=tag,
                             default_value=loaded and len(specs) <= 2, parent="ask_model_box")
            MODEL_CHECKS.append((spec, tag))
    for combo in ("ask_planner", "ask_scout"):
        if dpg.does_item_exist(combo):
            dpg.configure_item(combo, items=[NONE] + specs)


def _rebuild_withs():
    import dearpygui.dearpygui as dpg
    WITH_CHECKS.clear()
    if dpg.does_item_exist("ask_with_box"):
        dpg.delete_item("ask_with_box", children_only=True)
        for i, name in enumerate(_answer_names()):
            tag = "askw_%d" % i
            dpg.add_checkbox(label=name, tag=tag, parent="ask_with_box")
            WITH_CHECKS.append((name, tag))


# --------------------------------------------------------------------------- selections
def _checked(pairs):
    import dearpygui.dearpygui as dpg
    return [v for v, tag in pairs if dpg.does_item_exist(tag) and dpg.get_value(tag)]


def _combo(tag):
    import dearpygui.dearpygui as dpg
    v = dpg.get_value(tag) if dpg.does_item_exist(tag) else NONE
    return v if v and v != NONE else None


def _int(tag, default):
    import dearpygui.dearpygui as dpg
    try:
        return max(1, int(dpg.get_value(tag)))
    except (ValueError, TypeError):
        return default


# --------------------------------------------------------------------------- question load/save
def on_pick_question(sender, val):
    import dearpygui.dearpygui as dpg
    if val == "(inline)":
        return
    p = _qdir() / (val + ".txt")
    try:
        dpg.set_value("ask_text", p.read_text())
        dpg.set_value("ask_name", val)
    except Exception as e:
        log("could not load question %s: %s" % (val, e))


def save_question(*_):
    import dearpygui.dearpygui as dpg
    if not APP.need_proj():
        return
    name = (dpg.get_value("ask_name") or "").strip()
    if not name:
        log("give the question a name first")
        return
    _qdir().mkdir(exist_ok=True)
    (_qdir() / (name + ".txt")).write_text(dpg.get_value("ask_text") or "")
    log("saved question -> questions/%s.txt" % name)
    refresh_questions()


def use_selected(*_):
    import dearpygui.dearpygui as dpg
    if not APP.sel:
        log("select a function in the Functions table first")
        return
    nm = APP.names.get(APP.sel, {}).get("name") or (APP.tree.idx.get(APP.sel, {}) or {}).get("name", APP.sel)
    dpg.set_value("ask_text", "Explain function %s (%s): what does it do, and how?"
                  % (APP.sel, nm))


# --------------------------------------------------------------------------- run
def do_run(*_):
    import dearpygui.dearpygui as dpg
    if not APP.need_proj():
        return
    name = (dpg.get_value("ask_name") or "").strip()
    if not name:
        log("give the question a name (it saves questions/<name>.txt + answers/<name>.md)")
        return
    models = _checked(MODEL_CHECKS)
    if not models:
        log("tick at least one model")
        return
    # persist exactly what's in the editor, then run by name so answers/<name>.md auto-saves.
    _qdir().mkdir(exist_ok=True)
    (_qdir() / (name + ".txt")).write_text(dpg.get_value("ask_text") or "")
    refresh_questions()
    argv = ["ask", APP.proj["name"], name, "--models", ",".join(models),
            "--turns", str(_int("ask_turns", 15))]
    planner, scout = _combo("ask_planner"), _combo("ask_scout")
    if planner:
        argv += ["--planner", planner, "--planner-turns", str(_int("ask_planner_turns", 12))]
        if dpg.get_value("ask_planner_tools"):
            argv.append("--planner-tools")
    if scout:
        argv += ["--scout", scout, "--scout-turns", str(_int("ask_scout_turns", 20))]
    for w in _checked(WITH_CHECKS):
        argv += ["--with", w]
    data = (dpg.get_value("ask_data") or "").strip()
    if data:
        argv += ["--data", data]
    RUNNER.run(argv, on_done=lambda rc: _run_done(rc, name))


def _run_done(rc, name):
    import dearpygui.dearpygui as dpg
    refresh_answers()
    refresh_history()                 # the new run is now archived -> show it in History
    if APP:
        APP.emit("ask_done")          # let the Matrix panel auto-refresh with the new run
    if rc == 0:
        dpg.set_value("ask_apick", name)
        show_answer(None, name)
    else:
        log("ask failed (rc=%d) - see the Log" % rc)


def do_stop(*_):
    RUNNER.stop()


# --------------------------------------------------------------------------- answer / transcript viewer
def show_answer(sender, name):
    import dearpygui.dearpygui as dpg
    if not name:
        return
    if dpg.does_item_exist("ask_tx") and dpg.get_value("ask_tx"):
        _show_transcript(name)
        return
    p = _adir() / (name + ".md")
    try:
        _set_answer(p.read_text())
    except Exception as e:
        _set_answer("(could not read answers/%s.md: %s)" % (name, e))


def _toggle_tx(sender, value):
    import dearpygui.dearpygui as dpg
    name = dpg.get_value("ask_apick")
    if name:
        show_answer(None, name)


def _fmt_transcript(path):
    """Render a .transcript.jsonl file to readable text (say/reasoning/tool/obs per turn)."""
    if not path.exists():
        return "(no transcript at %s)" % path.name
    out = []
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if "question" in r and "models" in r:        # header record
            out.append("QUESTION:\n%s\nmodels: %s\n%s" % (r["question"], r.get("models"), "=" * 60))
            continue
        kind = r.get("kind", "?")
        out.append("[turn %s | %s | %ss]" % (r.get("turn"), kind, r.get("secs")))
        if r.get("reasoning"):
            out.append("  reasoning: " + r["reasoning"].replace("\n", "\n  "))
        if kind == "action":
            if r.get("say"):
                out.append("  say: " + r["say"].replace("\n", "\n  "))
            out.append("  %s %s" % (r.get("tool"), json.dumps(r.get("args"))))
            out.append("  obs(%s): %s" % (r.get("obs_len"), (r.get("obs") or "").replace("\n", "\n  ")))
        else:
            out.append("  " + (r.get("text") or "").replace("\n", "\n  "))
        out.append("-" * 60)
    return "\n".join(out)


def _show_transcript(name):
    _set_answer(_fmt_transcript(_adir() / (name + ".transcript.jsonl")))


# --------------------------------------------------------------------------- history + compare
def _history():
    """Parse answers/history.jsonl into rows, newest first."""
    d = _adir()
    p = d / "history.jsonl" if d else None
    if not p or not p.exists():
        return []
    rows = []
    for line in p.read_text().splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    rows.reverse()                                   # newest first
    return rows


def _fmt_ts(ts):
    return ("%s-%s %s:%s:%s" % (ts[4:6], ts[6:8], ts[9:11], ts[11:13], ts[13:15])) if len(ts) >= 15 else ts


def _turns_str(h):
    """Turns taken, per model in models order (e.g. '15' or '15/12'); '' for pre-feature runs."""
    t = h.get("turns") or {}
    if not t:
        return ""
    models = h.get("models", []) or list(t)
    return "/".join(str(t.get(m, "?")) for m in models)


def _secs_str(h):
    """Wall-clock seconds, per model in models order (e.g. '34s' or '34/28s'); '' for pre-feature runs."""
    s = h.get("secs") or {}
    if not s:
        return ""
    models = h.get("models", []) or list(s)
    return "/".join(str(round(s.get(m)) if isinstance(s.get(m), (int, float)) else "?") for m in models) + "s"


def refresh_history(*_):
    import dearpygui.dearpygui as dpg
    global HISTORY
    HISTORY = _history()
    if dpg.does_item_exist("ask_hist_name"):
        names = sorted({h.get("name", "?") for h in HISTORY})
        cur = dpg.get_value("ask_hist_name")
        dpg.configure_item("ask_hist_name", items=["(all)"] + names)
        if cur not in (["(all)"] + names):
            dpg.set_value("ask_hist_name", "(all)")
    _render_history()


def _render_history():
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist("ask_hist_tbl"):
        return
    dpg.delete_item("ask_hist_tbl", children_only=True)
    for c, wt in (("time", 1.4), ("name", 1.1), ("model(s)", 1.6), ("turns", 0.6), ("secs", 0.7),
                  ("question", 2.8), ("A", 0.4), ("B", 0.4)):
        dpg.add_table_column(label=c, parent="ask_hist_tbl", init_width_or_weight=wt)
    flt = dpg.get_value("ask_hist_name") if dpg.does_item_exist("ask_hist_name") else "(all)"
    for i, h in enumerate(HISTORY):
        if flt and flt != "(all)" and h.get("name") != flt:
            continue
        with dpg.table_row(parent="ask_hist_tbl"):
            dpg.add_selectable(label=_fmt_ts(h.get("ts", "")), user_data=i, callback=_hist_pick)
            dpg.add_text(h.get("name", "?"))
            dpg.add_text(", ".join(h.get("models", []))[:26])
            dpg.add_text(_turns_str(h))
            dpg.add_text(_secs_str(h))
            q = (h.get("question", "") or "").replace("\n", " ")
            dpg.add_text(q[:70] + ("..." if len(q) > 70 else ""))
            dpg.add_button(label="A", user_data=i, callback=lambda s, a, u: _assign("A", u))
            dpg.add_button(label="B", user_data=i, callback=lambda s, a, u: _assign("B", u))


def _hist_md(h):
    try:
        return (_adir() / h["md"]).read_text()
    except Exception as e:
        return "(could not read %s: %s)" % (h.get("md"), e)


def _hist_pick(sender, app_data, idx):
    import dearpygui.dearpygui as dpg
    if not (0 <= idx < len(HISTORY)):
        return
    h = HISTORY[idx]
    if dpg.does_item_exist("ask_tx") and dpg.get_value("ask_tx"):
        _set_answer(_fmt_transcript(_adir() / h["transcript"]))
    else:
        _set_answer(_hist_md(h))


def _assign(slot, idx):
    import dearpygui.dearpygui as dpg
    if not (0 <= idx < len(HISTORY)):
        return
    h = HISTORY[idx]
    CMP[slot] = h
    CMP_RAW[slot] = _hist_md(h)
    _CMP_KEY[slot]["k"] = None                        # force re-wrap
    hdr = "ask_cmp_%s_hdr" % slot.lower()
    if dpg.does_item_exist(hdr):
        dpg.set_value(hdr, "%s: %s  [%s]  turns=%s  %s" % (slot, _fmt_ts(h.get("ts", "")),
                      ", ".join(h.get("models", [])), _turns_str(h) or "?", h.get("name", "")))


def clear_compare(*_):
    import dearpygui.dearpygui as dpg
    for slot in ("A", "B"):
        CMP[slot] = None
        CMP_RAW[slot] = ""
        _CMP_KEY[slot]["k"] = None
        hdr = "ask_cmp_%s_hdr" % slot.lower()
        if dpg.does_item_exist(hdr):
            dpg.set_value(hdr, "%s: (pick a row's %s button)" % (slot, slot))


# --------------------------------------------------------------------------- file dialog (--data)
def _browse_data(*_):
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist("ask_data_dialog"):
        with dpg.file_dialog(tag="ask_data_dialog", directory_selector=False, show=False,
                             callback=_pick_data, width=640, height=420, modal=True):
            dpg.add_file_extension(".*")
    dpg.show_item("ask_data_dialog")


def _pick_data(sender, app_data):
    import dearpygui.dearpygui as dpg
    app_data = app_data or {}
    # DearPyGui rewrites file_path_name's extension to the active filter (the ".*" above),
    # so a chosen `dude.exe` comes back as `dude.*`. `selections` holds the real clicked path.
    sels = list((app_data.get("selections") or {}).values())
    path = sels[0] if sels else app_data.get("file_path_name")
    if path:
        dpg.set_value("ask_data", path)


# --------------------------------------------------------------------------- events
def _on_project(app):
    import dearpygui.dearpygui as dpg
    # drop the previous project's loaded question + answer (they belong to the old project)
    for tag, val in (("ask_text", ""), ("ask_name", ""), ("ask_qpick", "(inline)"), ("ask_apick", "")):
        if dpg.does_item_exist(tag):
            dpg.set_value(tag, val)
    _set_answer("")
    clear_compare()
    refresh_questions()
    refresh_answers()
    refresh_history()


# --------------------------------------------------------------------------- UI
def build(dpg, app):
    global APP
    APP = app
    pos, w, h = DEFAULT_GEOM["w_ask"]
    with dpg.window(label="Ask", **_gui.window_kwargs(app.restoring, WIN["w_ask"], pos, w, h)):
        with dpg.group(horizontal=True):
            dpg.add_text("question:")
            dpg.add_combo(["(inline)"], tag="ask_qpick", width=220, callback=on_pick_question)
            dpg.add_text("name:")
            dpg.add_input_text(tag="ask_name", width=150, hint="<name>")
        dpg.add_input_text(tag="ask_text", multiline=True, width=-1, height=120,
                           hint="type the question, or pick one above; {{answer:other}} includes work")
        with dpg.group(horizontal=True):
            dpg.add_button(label="Save question", callback=save_question)
            dpg.add_button(label="Use selected fn", callback=use_selected)
            dpg.add_button(label="Run", callback=do_run)
            dpg.add_button(label="Stop", callback=do_stop)
        dpg.add_separator()
        dpg.add_text("models (tick one or more):", color=_gui.HEAD)
        with dpg.child_window(tag="ask_model_box", width=-1, height=96, border=True):
            dpg.add_text("(refresh models in the Project window)", color=_gui.GREY)
        with dpg.collapsing_header(label="Options (planner / scout / with / data / turns)"):
            with dpg.group(horizontal=True):
                dpg.add_text("turns:")
                dpg.add_input_int(tag="ask_turns", width=90, default_value=15, min_value=1,
                                  min_clamped=True, step=1)
            with dpg.group(horizontal=True):
                dpg.add_text("planner:")
                dpg.add_combo([NONE], tag="ask_planner", default_value=NONE, width=240)
                dpg.add_checkbox(label="planner-tools", tag="ask_planner_tools")
                dpg.add_input_int(tag="ask_planner_turns", width=80, default_value=12, min_value=1,
                                  min_clamped=True)
            with dpg.group(horizontal=True):
                dpg.add_text("scout:  ")
                dpg.add_combo([NONE], tag="ask_scout", default_value=NONE, width=240)
                dpg.add_input_int(tag="ask_scout_turns", width=80, default_value=20, min_value=1,
                                  min_clamped=True)
            dpg.add_text("--with (prepend prior answers):")
            with dpg.child_window(tag="ask_with_box", width=-1, height=70, border=True):
                pass
            with dpg.group(horizontal=True):
                dpg.add_text("--data:")
                dpg.add_input_text(tag="ask_data", width=360, hint="optional raw file for run_python")
                dpg.add_button(label="Browse", callback=_browse_data)
        dpg.add_separator()
        with dpg.group(horizontal=True):
            dpg.add_text("answer:")
            dpg.add_combo([], tag="ask_apick", width=200, callback=show_answer)
            dpg.add_checkbox(label="Transcript", tag="ask_tx", callback=_toggle_tx)
            dpg.add_button(label="Reload", callback=lambda *a: (refresh_answers(), refresh_history()))
        dpg.add_input_text(tag="ask_answer", multiline=True, readonly=True, width=-1, height=200)
        dpg.add_separator()
        with dpg.collapsing_header(label="History / Compare (every run is archived)"):
            with dpg.group(horizontal=True):
                dpg.add_button(label="Reload history", callback=refresh_history)
                dpg.add_text("filter name:")
                dpg.add_combo(["(all)"], tag="ask_hist_name", width=150, default_value="(all)",
                              callback=lambda *a: _render_history())
                dpg.add_button(label="Clear A|B", callback=clear_compare)
            dpg.add_text("click a time to view it above; A/B assign it to the compare panes",
                         color=_gui.GREY, wrap=480)
            with dpg.child_window(tag="ask_hist_box", width=-1, height=150, border=True):
                dpg.add_table(tag="ask_hist_tbl", header_row=True, resizable=True, borders_innerH=True,
                              borders_outerH=True, borders_innerV=True, scrollY=True, height=-1,
                              policy=dpg.mvTable_SizingStretchProp)
                for c, wt in (("time", 1.4), ("name", 1.2), ("model(s)", 1.8), ("question", 3.2),
                              ("A", 0.4), ("B", 0.4)):
                    dpg.add_table_column(label=c, parent="ask_hist_tbl", init_width_or_weight=wt)
            dpg.add_text("compare:", color=_gui.HEAD)
            # a 2-column equal-stretch table splits the width 50/50 and tracks window resizing
            # (fixed-px child windows don't rebalance, which made A ~1/4 and B ~3/4 when widened).
            with dpg.table(header_row=False, policy=dpg.mvTable_SizingStretchSame, resizable=False,
                           borders_innerV=False):
                dpg.add_table_column()
                dpg.add_table_column()
                with dpg.table_row():
                    with dpg.child_window(tag="ask_cmp_a_box", width=-1, height=240, border=True):
                        dpg.add_text("A: (pick a row's A button)", tag="ask_cmp_a_hdr", color=_gui.BLUE, wrap=0)
                        dpg.add_input_text(tag="cmp_a", multiline=True, readonly=True, width=-1, height=-1)
                    with dpg.child_window(tag="ask_cmp_b_box", width=-1, height=240, border=True):
                        dpg.add_text("B: (pick a row's B button)", tag="ask_cmp_b_hdr", color=_gui.BLUE, wrap=0)
                        dpg.add_input_text(tag="cmp_b", multiline=True, readonly=True, width=-1, height=-1)
    if not dpg.does_item_exist("w_ask"):
        dpg.add_alias("w_ask", WIN["w_ask"])
    app.subscribe("project_opened", _on_project)
    app.subscribe("models_loaded", refresh_models)


def drain():
    changed = RUNNER.drain()
    _render_answer()                 # re-wrap the answer view on resize (cached; cheap when unchanged)
    _wrap_into("cmp_a", CMP_RAW["A"], _CMP_KEY["A"])   # compare panes re-wrap to their width (cached)
    _wrap_into("cmp_b", CMP_RAW["B"], _CMP_KEY["B"])
    return changed
