#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""_gui.py - shared Dear PyGui toolkit for the RE workbench and its panels.

Provides the bits every panel needs so each one stays thin:
  - bootstrap(): re-exec into the project venv (dearpygui lives there; Homebrew Python is
    externally-managed) so `python3 tools/<gui>.py` just works.
  - paths: TOOL_ROOT / TRIAGE / WORK / VENV_PY
  - resolve_project(): a project token (name or work/<dir>) -> {name, dir, arch, target}
  - Runner: run a triage.py subcommand on a worker thread, stream its stdout into a log widget
    (call .drain() each frame from the render loop); for the model-driven, long-running ops.
  - theme_dark() and small helpers.

Stdlib only here; dearpygui is imported lazily inside functions so this module can load before
the venv re-exec happens.
"""
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path

TOOL_ROOT = Path(__file__).resolve().parent.parent
TRIAGE = TOOL_ROOT / "triage.py"
WORK = TOOL_ROOT / "work"
VENV_PY = TOOL_ROOT / ".venv" / "bin" / "python"


def bootstrap(entry_file, argv):
    """Ensure dearpygui is importable; if not, re-exec `entry_file` under the venv. Returns the
    dearpygui.dearpygui module. Call this first thing in a GUI's main()."""
    try:
        import dearpygui.dearpygui as dpg
        return dpg
    except ImportError:
        if VENV_PY.exists() and not os.environ.get("WORKBENCH_REEXEC"):
            os.environ["WORKBENCH_REEXEC"] = "1"
            os.execv(str(VENV_PY), [str(VENV_PY), os.path.abspath(entry_file), *argv[1:]])
        sys.exit("Dear PyGui not installed. Set up the workbench venv once:\n"
                 "  uv sync            (creates %s with all deps)\n"
                 "then run normally (the script re-execs into it)." % (TOOL_ROOT / ".venv"))


def resolve_project(token):
    """A project token (name, name-prefix, or work/<dir>) -> {name, dir, arch, target} or None."""
    import json
    token = (token or "").strip()
    if not token:
        return None
    p = Path(token).expanduser()
    cand = None
    if p.is_dir() and (p / "project.json").exists():
        cand = p
    elif (WORK / token / "project.json").exists():
        cand = WORK / token
    elif WORK.exists():
        ms = [d for d in WORK.glob(token + "-*") if (d / "project.json").exists()]
        if len(ms) == 1:
            cand = ms[0]
    if cand is None:
        return None
    pj = json.loads((cand / "project.json").read_text())
    tgt = pj.get("target")
    tpath = (cand / tgt) if (tgt and not Path(tgt).is_absolute()) else (Path(tgt) if tgt else None)
    return {"name": cand.name, "dir": cand.resolve(), "arch": pj.get("arch"), "target": tpath}


def list_projects():
    return sorted(d.name for d in WORK.glob("*") if (d / "project.json").exists()) if WORK.exists() else []


class AppState:
    """Shared state for the workbench shell and its panels (replaces the old module-global
    STATE dict). Holds the open project + analysis, the current selection, and a tiny pub/sub
    so panels react to each other without importing each other. The shell also attaches a few
    bound helpers (log, need_proj, reload_names, selected_model) after the UI is built - panels
    call those through `app` instead of reaching into the shell module.

    Events (subscribe/emit): "project_opened", "selection_changed", "names_changed",
    "models_loaded". Handlers are called as fn(app)."""
    def __init__(self):
        self.proj = None            # resolve_project() dict: {name, dir, arch, target}
        self.tree = None            # triage Tree
        self.overlay = None         # names overlay dict
        self.names = {}             # overlay["names"]
        self.rows = []              # the function row model (built by the shell)
        self.sel = None             # selected function address (hex str)
        self.tr = None              # the imported triage module
        self.restoring = False      # True when a saved layout ini exists -> don't force window geometry
        self.model_specs = []       # available model specs (lms:/ollama:), filled on models_loaded
        self.model_loaded = []      # the subset currently loaded in LM Studio
        self._subs = {}             # event -> [fn]
        # bound by the shell in main() so panels can call shared behavior through app:
        self.log = lambda msg: None
        self.need_proj = lambda: self.proj is not None
        self.reload_names = lambda: None
        self.selected_model = lambda: None
        self.select = lambda addr: None       # bound by the shell: jump the shell to an address

    def subscribe(self, event, fn):
        self._subs.setdefault(event, []).append(fn)

    def emit(self, event):
        for fn in self._subs.get(event, []):
            try:
                fn(self)
            except Exception as e:                       # a broken subscriber must not kill the loop
                self.log("subscriber error on %s: %s" % (event, e))


# colors shared across panels
GREEN, YELLOW, RED, GREY, BLUE, HEAD = (120, 220, 130), (230, 205, 120), (235, 120, 120), \
    (150, 150, 150), (130, 180, 240), (200, 200, 120)


def window_kwargs(restoring, tag, pos, w, h):
    """Geometry kwargs for a dockable window. On RESTORE (a saved layout ini exists) we must NOT
    force pos/width/height - doing so overrides the ini that configure_app just loaded, which makes
    windows jump or re-dock into an arrangement that isn't the user's. So return only tag+show and
    let the ini govern geometry and docking. Only on a fresh first run do we seed the default tiling."""
    if restoring:
        return dict(tag=tag, show=True)
    return dict(tag=tag, pos=pos, width=w, height=h, show=True)


def visual_wrap(text, cols):
    """Soft-wrap `text` to `cols` columns, returning a list of visual lines. Used to give the
    readonly input_text viewers (log, answer) word-wrap - DPG's multiline input_text has no wrap
    option, so we insert the breaks ourselves (the widget stays selectable/copyable). Preserves
    blank lines and leading indentation; breaks over-long tokens (paths, hex) so nothing overflows."""
    import textwrap
    cols = max(8, int(cols))
    out = []
    for line in text.split("\n"):
        if len(line) <= cols:
            out.append(line)
        else:
            out.extend(textwrap.wrap(line, cols, break_long_words=True, break_on_hyphens=False,
                                     drop_whitespace=False) or [""])
    return out


def wrap_into(tag, raw, keystore):
    """Soft-wrap `raw` to the widget's current width and set it (DPG input_text has no wrap). Cached
    via `keystore` (a {"k": ...} dict) so the wrap only reruns when the text or box width changes.
    Call each frame from a panel's drain(). Shared by the Ask answer/compare viewers and the Matrix
    detail pane."""
    import dearpygui.dearpygui as dpg
    if not dpg.does_item_exist(tag):
        return
    size = dpg.get_item_rect_size(tag)
    w = size[0] if size and size[0] > 0 else 480
    try:
        cw = dpg.get_text_size("M")[0] or 8.0
    except Exception:
        cw = 8.0
    cols = max(20, int(w / cw) - 1)
    key = (len(raw), raw[-80:], cols)
    if key == keystore.get("k"):
        return
    keystore["k"] = key
    dpg.set_value(tag, "\n".join(visual_wrap(raw, cols)))


def conf_color(c):
    if c is None:
        return GREY
    return GREEN if c >= 0.8 else YELLOW if c >= 0.5 else RED


# Monospace TTFs with broad glyph coverage, in preference order (macOS system fonts; no download).
# SF Mono covers Latin-1, punctuation, arrows, math, Greek and Cyrillic in one file.
FONT_CANDIDATES = [
    "/System/Library/Fonts/SFNSMono.ttf",
    "/System/Library/Fonts/Monaco.ttf",
    "/System/Library/Fonts/Supplemental/Andale Mono.ttf",
]


def load_font(size=14):
    """Bind a monospace TTF with broad glyph coverage so model output with non-ASCII renders instead of
    missing-glyph boxes (em/en dash, ellipsis, smart quotes, bullet, arrows, math ops, Greek, Cyrillic,
    and anything else the font contains). DPG 2.x builds the glyph atlas automatically on demand, so we
    just load + bind the font — no range enumeration needed; the only limit is what the TTF itself has
    (SF Mono covers all of the above; it has no CJK/emoji). No-op (keeps the default ASCII bitmap font)
    if no TTF is found or it fails. Call after create_context() and before setup_dearpygui()."""
    import dearpygui.dearpygui as dpg
    path = next((p for p in FONT_CANDIDATES if Path(p).exists()), None)
    if not path:
        return None
    try:
        with dpg.font_registry():
            f = dpg.add_font(path, size)
        dpg.bind_font(f)
        return f
    except Exception:
        return None


def theme_dark():
    import dearpygui.dearpygui as dpg
    with dpg.theme() as t:
        with dpg.theme_component(dpg.mvAll):
            dpg.add_theme_color(dpg.mvThemeCol_WindowBg, (24, 26, 30))
            dpg.add_theme_color(dpg.mvThemeCol_ChildBg, (20, 22, 26))
            dpg.add_theme_color(dpg.mvThemeCol_Header, (45, 55, 70))
            dpg.add_theme_style(dpg.mvStyleVar_FrameRounding, 3)
            dpg.add_theme_style(dpg.mvStyleVar_WindowPadding, 8, 8)
    dpg.bind_theme(t)


class Runner:
    """Runs triage.py subcommands on a worker thread and streams stdout into a log widget.
    One Runner per log pane. Call .drain() every frame; call .run(...) to launch."""
    def __init__(self, log_tag):
        self.log_tag = log_tag
        self.q = queue.Queue()
        self.busy = False
        self.proc = None            # the live subprocess, so stop() can signal it

    def log(self, line):
        self.q.put(("log", line))

    def run(self, argv, stdin=None, on_done=None, prog=None):
        """argv: triage.py args (e.g. ['label','proj','--anchors']). on_done(rc) runs on the UI thread.
        prog: optional full command prefix to run INSTEAD of triage.py (e.g.
        [sys.executable, '-u', '-I', '<script>.py']), so a panel can drive a sibling tool through the
        same streaming/stop machinery. Defaults to the triage.py runner."""
        if self.busy:
            self.log("busy - wait for the current task")
            return
        self.busy = True
        pre = prog if prog is not None else [sys.executable, "-u", "-I", str(TRIAGE)]
        banner = Path(pre[-1]).name if prog is not None else "triage.py"

        def work():
            try:
                self.q.put(("log", "$ " + banner + " " + " ".join(argv)))
                # -u: unbuffered child stdout so progress (e.g. label's per-batch lines, which use plain
                # print) streams into the log live instead of block-buffering (~8KB) until it exits.
                p = subprocess.Popen(pre + argv,
                                     stdin=subprocess.PIPE if stdin is not None else None,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, bufsize=1, cwd=str(TOOL_ROOT))
                self.proc = p
                if stdin is not None:
                    p.stdin.write(stdin)
                    p.stdin.close()
                for line in p.stdout:
                    self.q.put(("log", line.rstrip("\n")))
                rc = p.wait()
                self.q.put(("log", "--- done (rc=%d) ---" % rc))
                self.q.put(("done", on_done, rc))
            except Exception as e:
                self.q.put(("log", "error: %s" % e))
                self.q.put(("done", on_done, 1))
            finally:
                self.proc = None
        threading.Thread(target=work, daemon=True).start()

    def stop(self):
        """Ask the running subprocess to stop gracefully (SIGTERM). Commands that handle it (e.g. `label`)
        finish the in-flight unit of work, save, and exit; the worker thread then fires on_done normally.
        A second call escalates to SIGKILL. No-op when nothing is running."""
        p = self.proc
        if not self.busy or p is None or p.poll() is not None:
            self.log("nothing running to stop")
            return
        if getattr(p, "_stop_asked", False):
            self.log("force-killing the task")
            p.kill()
            return
        p._stop_asked = True
        self.log("stopping - the task will finish its current batch and save, then exit")
        p.terminate()

    def drain(self):
        import dearpygui.dearpygui as dpg
        changed = False
        while True:
            try:
                m = self.q.get_nowait()
            except queue.Empty:
                break
            if m[0] == "log":
                cur = dpg.get_value(self.log_tag) or ""
                newv = (cur + "\n" + m[1]) if cur else m[1]
                if len(newv) > 200000:                      # keep the log bounded (tail)
                    newv = newv[-200000:]
                dpg.set_value(self.log_tag, newv)
                changed = True
            elif m[0] == "done":
                self.busy = False
                _cb, rc = m[1], m[2]
                if _cb:
                    _cb(rc)
        return changed
