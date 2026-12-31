#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Command Console panel - run ANY triage.py subcommand from the GUI with its --help shown
inline, so rarely-used commands (entitle, thin, digest, data, bench...) stay discoverable
without memorizing them. Output streams into the shared Log.

Window id block: 50030-50039.
"""
import queue
import subprocess
import sys
import threading

import _gui

WIN = {"w_console": 50030}
WINDOWS = [("Console", "w_console")]
DEFAULT_GEOM = {"w_console": ((1085, 730), 505, 255)}   # first-run tiling + Reset target

# mirrors triage.py's argparse subcommands.
COMMANDS = ["ask", "patch", "patches", "build", "find", "scan-protections", "disasm", "data", "asm",
            "name", "names", "export-names", "apply-names", "pull-names", "label", "digest",
            "summarize", "extract", "entitle", "thin", "run", "bench", "models"]
# commands that do NOT take a project name as the first positional (so don't auto-prefix it).
NO_PROJECT = {"extract", "models", "run", "thin", "bench"}

APP = None
RUNNER = _gui.Runner("log_raw")
HELP_Q = queue.Queue()


def log(msg):
    APP.log(msg)


def _fetch_help(cmd):
    def work():
        try:
            p = subprocess.run([sys.executable, "-I", str(_gui.TRIAGE), cmd, "--help"],
                               capture_output=True, text=True, cwd=str(_gui.TOOL_ROOT), timeout=20)
            HELP_Q.put((p.stdout or "") + (p.stderr or ""))
        except Exception as e:
            HELP_Q.put("(could not get help for %s: %s)" % (cmd, e))
    threading.Thread(target=work, daemon=True).start()


def on_pick_cmd(sender, val):
    import dearpygui.dearpygui as dpg
    if dpg.does_item_exist("con_prefix"):
        dpg.set_value("con_prefix", val not in NO_PROJECT)
    _fetch_help(val)


def do_run(*_):
    import dearpygui.dearpygui as dpg
    import shlex
    cmd = dpg.get_value("con_cmd")
    if not cmd:
        log("pick a command")
        return
    argv = [cmd]
    if dpg.get_value("con_prefix") and APP.proj and cmd not in NO_PROJECT:
        argv.append(APP.proj["name"])
    try:
        argv += shlex.split(dpg.get_value("con_args") or "")
    except ValueError as e:
        log("bad args: %s" % e)
        return
    RUNNER.run(argv)


def do_stop(*_):
    RUNNER.stop()


def build(dpg, app):
    global APP
    APP = app
    pos, w, h = DEFAULT_GEOM["w_console"]
    with dpg.window(label="Console", **_gui.window_kwargs(app.restoring, WIN["w_console"], pos, w, h)):
        with dpg.group(horizontal=True):
            dpg.add_text("command:")
            dpg.add_combo(COMMANDS, tag="con_cmd", width=160, callback=on_pick_cmd)
            dpg.add_checkbox(label="prepend project", tag="con_prefix", default_value=True)
            dpg.add_button(label="Run", callback=do_run)
            dpg.add_button(label="Stop", callback=do_stop)
        with dpg.group(horizontal=True):
            dpg.add_text("args:")
            dpg.add_input_text(tag="con_args", width=-1, hint="extra args (shell-split); e.g. bypass 0x100 \"mov w0,#1; ret\"",
                               on_enter=True, callback=do_run)
        dpg.add_separator()
        dpg.add_text("--help:", color=_gui.HEAD)
        dpg.add_input_text(tag="con_help", multiline=True, readonly=True, width=-1, height=-1,
                           default_value="pick a command to see its options")
    if not dpg.does_item_exist("w_console"):
        dpg.add_alias("w_console", WIN["w_console"])


def drain():
    import dearpygui.dearpygui as dpg
    changed = RUNNER.drain()
    try:
        while True:
            txt = HELP_Q.get_nowait()
            if dpg.does_item_exist("con_help"):
                dpg.set_value("con_help", txt)
    except queue.Empty:
        pass
    return changed
