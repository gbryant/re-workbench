#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Matrix panel - an evaluation grid over the ask-run history: rows = questions, columns = models,
cells = every run of that (question, model). Built for comparing a broad sampling of questions and
models at a glance and grading the answers.

Reads answers/history.jsonl (written by triage.py save_answer; see the Ask panel). Each cell lists
its runs newest-first (time + turns + grade token); click a run to read its full answer in the
detail pane and grade it correct / partial / wrong. Grades persist to answers/grades.jsonl
(append-only, last-wins) and roll up into per-model tallies in the column headers.

Window id block: 50080-50089.
"""
import json
from datetime import datetime

import _gui

WIN = {"w_matrix": 50080}
WINDOWS = [("Matrix", "w_matrix")]
DEFAULT_GEOM = {"w_matrix": ((620, 120), 780, 660)}   # first-run tiling (cascaded; dock it to taste)

APP = None
MODEL_COLS = set()        # models currently shown as columns (checkbox-controlled)
_SEEN_MODELS = set()      # models ever seen -> a new one defaults ON once; manual unchecks then persist
_MODEL_CHECKS = []        # [(model, checkbox_tag)]
SEL = {"name": None, "model": None, "ts": None}       # the run shown in the detail pane
DETAIL_RAW = ""
_DKEY = {"k": None}
LAYOUT = {"grid_h": 220}   # grid table height in px; user-draggable via the splitter below it
_SPLIT = {"y": None}       # last mouse-y while dragging the splitter
_MD_CACHE = {}            # md path -> {model: final} (fallback parse for rows lacking "answers")
GRADE_TOKEN = {"correct": "[OK]", "partial": "[~]", "wrong": "[X]", "": "[ ]"}


def log(msg):
    APP.log(msg)


def _adir():
    return APP.proj["dir"] / "answers" if APP.proj else None


def _fmt_ts(ts):
    return ("%s-%s %s:%s" % (ts[4:6], ts[6:8], ts[9:11], ts[11:13])) if len(ts) >= 13 else ts


# --------------------------------------------------------------------------- data
def _runs():
    d = _adir()
    p = (d / "history.jsonl") if d else None
    if not p or not p.exists():
        return []
    out = []
    for line in p.read_text().splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def _parse_md(run):
    """Fallback for history rows written before per-model `answers` existed: split the archived md
    on the '## Answer - <model> (<how>)' headers we control in save_answer."""
    key = run.get("md")
    if key in _MD_CACHE:
        return _MD_CACHE[key]
    res = {}
    try:
        text = (_adir() / key).read_text()
    except Exception:
        _MD_CACHE[key] = res
        return res
    cur, buf = None, []
    for line in text.splitlines():
        if line.startswith("## Answer - "):
            if cur is not None:
                res[cur] = "\n".join(buf).strip()
            rest = line[len("## Answer - "):]
            cur = rest.rsplit(" (", 1)[0].strip()      # drop the trailing "(how)"
            buf = []
        elif cur is not None:
            buf.append(line)
    if cur is not None:
        res[cur] = "\n".join(buf).strip()
    _MD_CACHE[key] = res
    return res


def _run_answer(run, model):
    a = run.get("answers")
    if isinstance(a, dict) and model in a:
        return a[model]
    return _parse_md(run).get(model, "(answer not found)")


def _grades():
    d = _adir()
    p = (d / "grades.jsonl") if d else None
    g = {}
    if p and p.exists():
        for line in p.read_text().splitlines():
            if line.strip():
                try:
                    r = json.loads(line)
                    g[(r["name"], r["ts"], r["model"])] = r["grade"]   # later lines win
                except (ValueError, KeyError):
                    pass
    return g


def _set_grade(name, ts, model, grade):
    d = _adir()
    if not d:
        return
    d.mkdir(exist_ok=True)
    with open(d / "grades.jsonl", "a") as fh:
        fh.write(json.dumps({"name": name, "ts": ts, "model": model, "grade": grade,
                             "at": datetime.now().isoformat(timespec="seconds")}) + "\n")


def _avg_secs(cells, grades, model):
    """Average wall-clock seconds for a model across its runs -- over CORRECT-graded runs if any exist
    (speed among right answers is the tiebreaker), else over all runs. None if no timing recorded."""
    correct, allv = [], []
    for (nm, mm), runs in cells.items():
        if mm != model:
            continue
        for run in runs:
            s = (run.get("secs") or {}).get(model)
            if s is None:
                continue
            allv.append(s)
            if grades.get((nm, run.get("ts"), model)) == "correct":
                correct.append(s)
    vals = correct or allv
    return (sum(vals) / len(vals)) if vals else None


def _leaderboard():
    """Per-model roll-up across all questions. For each model: questions attempted vs solved (>=1
    correct run), run-level accuracy (correct/graded), and avg turns/speed over the FASTEST correct
    run per solved question (so correctness comes first, speed/turns are the tiebreaker)."""
    runs, grades = _runs(), _grades()
    bycell, models = {}, set()
    for run in runs:
        for m in run.get("models", []):
            models.add(m)
            bycell.setdefault((run.get("name"), m), []).append(run)
    out = []
    for m in sorted(models):
        attempted, solved, graded, c, p, w, secs, turns = set(), set(), 0, 0, 0, 0, [], []
        for (name, mm), rs in bycell.items():
            if mm != m:
                continue
            attempted.add(name)
            correct = []
            for run in rs:
                g = grades.get((name, run.get("ts"), m))
                if g in ("correct", "partial", "wrong"):
                    graded += 1
                if g == "correct":
                    c += 1
                    correct.append(run)
                elif g == "partial":
                    p += 1
                elif g == "wrong":
                    w += 1
            if correct:
                solved.add(name)
                best = min(correct, key=lambda r: (r.get("secs") or {}).get(m, 1e9))
                s = (best.get("secs") or {}).get(m)
                t = (best.get("turns") or {}).get(m)
                if s is not None:
                    secs.append(s)
                if t is not None:
                    turns.append(t)
        out.append(dict(model=m, attempted=len(attempted), solved=len(solved), graded=graded,
                        correct=c, partial=p, wrong=w,
                        acc=(c / graded) if graded else None,
                        avg_s=(sum(secs) / len(secs)) if secs else None,
                        avg_t=(sum(turns) / len(turns)) if turns else None))
    return out


def _sorted_lb(rows, key):
    big = float("inf")
    if key == "accuracy":
        return sorted(rows, key=lambda r: (-(r["acc"] if r["acc"] is not None else -1),
                                           r["avg_s"] if r["avg_s"] is not None else big))
    if key == "speed":
        return sorted(rows, key=lambda r: (r["avg_s"] if r["avg_s"] is not None else big, -r["solved"]))
    if key == "turns":
        return sorted(rows, key=lambda r: (r["avg_t"] if r["avg_t"] is not None else big, -r["solved"]))
    # default: most solved, then fastest
    return sorted(rows, key=lambda r: (-r["solved"], r["avg_s"] if r["avg_s"] is not None else big))


def _toggle_ignore(sender, value, spec):
    """Persist an ignore toggle, then refresh so the grid drops/restores the model's column and the
    Ask panel's run picker follows (ignored = excluded from @all runs and the active grid)."""
    if APP and APP.tr:
        APP.tr.set_model_ignored(spec, bool(value))
    refresh()


def _render_leaderboard(*_):
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist("mx_lb"):
        return
    dpg.delete_item("mx_lb", children_only=True)
    for c, wt in (("#", 0.3), ("model", 2.4), ("solved", 0.9), ("acc", 0.7), ("avg turns", 0.9),
                  ("avg speed", 0.9), ("graded", 0.7), ("c/p/w", 1.0), ("ignore", 0.7)):
        dpg.add_table_column(label=c, parent="mx_lb", init_width_or_weight=wt)
    key = dpg.get_value("mx_sort") if dpg.does_item_exist("mx_sort") else "solved"
    ign = APP.tr.ignored_models() if (APP and APP.tr) else set()
    # the leaderboard reads _runs() directly (not the ignore-filtered grid), so ignored models stay
    # listed here - dimmed, with their box ticked - so you can always un-ignore one.
    for i, r in enumerate(_sorted_lb(_leaderboard(), key), 1):
        dim = r["model"] in ign
        with dpg.table_row(parent="mx_lb"):
            dpg.add_text(str(i), color=_gui.GREY if dim else None)
            dpg.add_text(r["model"].split("/")[-1], color=_gui.GREY if dim else None)
            dpg.add_text("%d/%d" % (r["solved"], r["attempted"]),
                         color=(_gui.GREY if dim else
                                _gui.GREEN if r["solved"] == r["attempted"] and r["attempted"] else None))
            dpg.add_text(("%d%%" % round(r["acc"] * 100)) if r["acc"] is not None else "-",
                         color=(_gui.GREY if dim else
                                _gui.conf_color(r["acc"]) if r["acc"] is not None else _gui.GREY))
            dpg.add_text(("%.1f" % r["avg_t"]) if r["avg_t"] is not None else "-",
                         color=_gui.GREY if dim else None)
            dpg.add_text(_secs(r["avg_s"]), color=_gui.GREY if dim else None)
            dpg.add_text(str(r["graded"]), color=_gui.GREY if dim else None)
            dpg.add_text("%d/%d/%d" % (r["correct"], r["partial"], r["wrong"]),
                         color=_gui.GREY if dim else None)
            dpg.add_checkbox(default_value=dim, user_data=r["model"], callback=_toggle_ignore)


def _secs(v):
    if v is None:
        return "-"
    return "%ss" % (round(v) if v >= 10 else round(v, 1))


def _build():
    """-> (names sorted, models sorted, cells{(name,model):[run,...] newest-first}). Ignored (dud)
    models are dropped from the active grid; the leaderboard still lists them so they can be un-ignored."""
    runs = _runs()
    ign = APP.tr.ignored_models() if (APP and APP.tr) else set()
    names, models, cells = set(), set(), {}
    for run in runs:
        nm = run.get("name", "?")
        names.add(nm)
        for m in run.get("models", []):
            if m in ign:
                continue
            models.add(m)
            cells.setdefault((nm, m), []).append(run)
    for k in cells:
        cells[k].sort(key=lambda r: r.get("ts", ""), reverse=True)
    return sorted(names), sorted(models), cells


# --------------------------------------------------------------------------- model column filter
def _rebuild_model_filter(models):
    import dearpygui.dearpygui as dpg
    _MODEL_CHECKS.clear()
    if not dpg.does_item_exist("mx_models"):
        return
    dpg.delete_item("mx_models", children_only=True)
    for i, m in enumerate(models):
        tag = "mxcol_%d" % i
        if m not in _SEEN_MODELS:              # first time we see this model: default its column ON
            _SEEN_MODELS.add(m)
            MODEL_COLS.add(m)
        dpg.add_checkbox(label=m, tag=tag, default_value=(m in MODEL_COLS),
                         parent="mx_models", callback=_on_col_toggle, user_data=m)
        _MODEL_CHECKS.append((m, tag))


def _on_col_toggle(sender, value, model):
    (MODEL_COLS.add if value else MODEL_COLS.discard)(model)
    _render()


# --------------------------------------------------------------------------- grid
def refresh(*_):
    names, models, cells = _build()
    _rebuild_model_filter(models)
    _render(names, models, cells)
    _render_leaderboard()


def _render(names=None, models=None, cells=None):
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist("mx_tbl"):
        return
    if names is None:
        names, models, cells = _build()
    grades = _grades()
    cols = [m for m in models if m in MODEL_COLS]
    dpg.delete_item("mx_tbl", children_only=True)
    dpg.add_table_column(label="question", parent="mx_tbl", width_fixed=True, init_width_or_weight=170)
    for m in cols:
        c = sum(1 for (n, t, mm), g in grades.items() if mm == m and g == "correct")
        p = sum(1 for (n, t, mm), g in grades.items() if mm == m and g == "partial")
        w = sum(1 for (n, t, mm), g in grades.items() if mm == m and g == "wrong")
        head = m.split("/")[-1]
        if c or p or w:
            head += "  (%d/%d/%d)" % (c, p, w)
        avg = _avg_secs(cells, grades, m)          # avg wall-clock, correct runs if any
        if avg is not None:
            head += "  ~%ss" % (round(avg) if avg >= 10 else round(avg, 1))
        dpg.add_table_column(label=head, parent="mx_tbl", width_fixed=True, init_width_or_weight=215)
    for nm in names:
        with dpg.table_row(parent="mx_tbl"):
            dpg.add_text(nm)
            for m in cols:
                runs = cells.get((nm, m), [])
                if not runs:
                    dpg.add_text("-", color=_gui.GREY)
                    continue
                with dpg.group():
                    for run in runs:
                        ts = run.get("ts", "")
                        tn = (run.get("turns") or {}).get(m, "?")
                        sc = (run.get("secs") or {}).get(m)
                        scs = ("%ss" % (round(sc) if sc >= 10 else sc)) if sc is not None else "?s"
                        tok = GRADE_TOKEN.get(grades.get((nm, ts, m), ""), "[ ]")
                        sel = (SEL["name"] == nm and SEL["model"] == m and SEL["ts"] == ts)
                        dpg.add_selectable(label="%s  t%s  %s  %s" % (_fmt_ts(ts), tn, scs, tok),
                                           default_value=sel, user_data=(nm, m, ts), callback=_pick)


def _find_run(name, model, ts):
    for run in _runs():
        if run.get("name") == name and run.get("ts") == ts and model in run.get("models", []):
            return run
    return None


def _pick(sender, app_data, ud):
    name, model, ts = ud
    SEL.update(name=name, model=model, ts=ts)
    _load_detail()
    _render()                      # reflect selection highlight + keep grid


# --------------------------------------------------------------------------- detail + grading
def _set_detail(text):
    global DETAIL_RAW
    DETAIL_RAW = text or ""
    _DKEY["k"] = None


def _fmt_transcript_model(path, model):
    if not path.exists():
        return "(no transcript)"
    out = []
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if "question" in r and "models" in r:
            out.append("QUESTION:\n%s\n%s" % (r["question"], "=" * 50))
            continue
        if r.get("model") != model:
            continue
        out.append("[turn %s | %s | %ss]" % (r.get("turn"), r.get("kind"), r.get("secs")))
        if r.get("reasoning"):
            out.append("  reasoning: " + r["reasoning"].replace("\n", "\n  "))
        if r.get("kind") == "action":
            if r.get("say"):
                out.append("  say: " + r["say"].replace("\n", "\n  "))
            out.append("  %s %s" % (r.get("tool"), json.dumps(r.get("args"))))
            out.append("  obs(%s): %s" % (r.get("obs_len"), (r.get("obs") or "").replace("\n", "\n  ")))
        else:
            out.append("  " + (r.get("text") or "").replace("\n", "\n  "))
        out.append("-" * 50)
    return "\n".join(out)


def _load_detail():
    import dearpygui.dearpygui as dpg
    run = _find_run(SEL["name"], SEL["model"], SEL["ts"])
    if not run:
        _set_detail("(run not found)")
        return
    tn = (run.get("turns") or {}).get(SEL["model"], "?")
    sc = (run.get("secs") or {}).get(SEL["model"])
    g = _grades().get((SEL["name"], SEL["ts"], SEL["model"]), "")
    if dpg.does_item_exist("mx_dhdr"):
        dpg.set_value("mx_dhdr", "%s  |  %s  |  %s  |  turns=%s  |  %ss  |  grade=%s"
                      % (SEL["name"], SEL["model"], _fmt_ts(SEL["ts"]), tn,
                         ("?" if sc is None else sc), g or "ungraded"))
    tx = dpg.does_item_exist("mx_tx") and dpg.get_value("mx_tx")
    if tx:
        _set_detail(_fmt_transcript_model(_adir() / run["transcript"], SEL["model"]))
    else:
        q = run.get("question", "")
        _set_detail("QUESTION:\n%s\n%s\n%s" % (q, "=" * 50, _run_answer(run, SEL["model"])))


def _toggle_tx(*_):
    if SEL["ts"]:
        _load_detail()


def grade(g):
    if not SEL["ts"]:
        log("pick a cell (a run) first")
        return
    _set_grade(SEL["name"], SEL["ts"], SEL["model"], g)
    _load_detail()
    _render()
    _render_leaderboard()


# --------------------------------------------------------------------------- events
def _on_project(app):
    SEL.update(name=None, model=None, ts=None)
    MODEL_COLS.clear()
    _SEEN_MODELS.clear()
    _MD_CACHE.clear()
    _set_detail("")
    refresh()


# --------------------------------------------------------------------------- UI
def build(dpg, app):
    global APP
    APP = app
    pos, w, h = DEFAULT_GEOM["w_matrix"]
    with dpg.window(label="Matrix", **_gui.window_kwargs(app.restoring, WIN["w_matrix"], pos, w, h)):
        with dpg.group(horizontal=True):
            dpg.add_text("eval matrix: question x model  (click a run to read + grade)", color=_gui.HEAD)
            dpg.add_button(label="Reload", callback=refresh)
        with dpg.collapsing_header(label="Summary - model leaderboard", default_open=True):
            with dpg.group(horizontal=True):
                dpg.add_text("rank by:")
                dpg.add_combo(["solved", "accuracy", "speed", "turns"], tag="mx_sort",
                              default_value="solved", width=130, callback=_render_leaderboard)
                dpg.add_text("solved = questions with >=1 correct run; speed/turns = fastest correct run",
                             color=_gui.GREY)
            dpg.add_table(tag="mx_lb", header_row=True, resizable=True, borders_innerH=True,
                          borders_outerH=True, borders_innerV=True, policy=dpg.mvTable_SizingStretchProp)
            dpg.add_table_column(label="#", parent="mx_lb")
        dpg.add_text("columns:", color=_gui.GREY)
        with dpg.child_window(tag="mx_models", width=-1, height=60, border=True):
            dpg.add_text("(run some questions first)", color=_gui.GREY)
        dpg.add_table(tag="mx_tbl", header_row=True, resizable=True, borders_innerH=True,
                      borders_outerH=True, borders_innerV=True, borders_outerV=True,
                      scrollY=True, scrollX=True, height=LAYOUT["grid_h"],
                      policy=dpg.mvTable_SizingFixedFit)
        dpg.add_table_column(label="question", parent="mx_tbl")
        # draggable splitter: hold + drag to trade height between the grid and the detail pane
        dpg.add_button(label="----------  drag to resize grid / detail  ----------",
                       width=-1, height=9, tag="mx_split")
        with dpg.group(horizontal=True):
            dpg.add_text("detail:", color=_gui.HEAD)
            dpg.add_checkbox(label="Transcript", tag="mx_tx", callback=_toggle_tx)
            dpg.add_text("grade:")
            dpg.add_button(label="Correct", callback=lambda *a: grade("correct"))
            dpg.add_button(label="Partial", callback=lambda *a: grade("partial"))
            dpg.add_button(label="Wrong", callback=lambda *a: grade("wrong"))
            dpg.add_button(label="Clear", callback=lambda *a: grade(""))
        dpg.add_text("(pick a cell)", tag="mx_dhdr", color=_gui.BLUE, wrap=0)
        dpg.add_input_text(tag="mx_detail", multiline=True, readonly=True, width=-1, height=-1)
    if not dpg.does_item_exist("w_matrix"):
        dpg.add_alias("w_matrix", WIN["w_matrix"])
    app.subscribe("project_opened", _on_project)
    app.subscribe("ask_done", refresh)       # auto-refresh when an Ask run completes


def drain():
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist("mx_split") and dpg.is_item_active("mx_split"):
        y = dpg.get_mouse_pos(local=False)[1]
        if _SPLIT["y"] is not None:
            LAYOUT["grid_h"] = max(80, min(1200, LAYOUT["grid_h"] + (y - _SPLIT["y"])))
            if dpg.does_item_exist("mx_tbl"):
                dpg.configure_item("mx_tbl", height=int(LAYOUT["grid_h"]))
        _SPLIT["y"] = y
    else:
        _SPLIT["y"] = None
    _gui.wrap_into("mx_detail", DETAIL_RAW, _DKEY)
    return False
