#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Utilities panel - a launcher for the standalone helper scripts under tools/, so the key-swap /
license-forging / network-observation workflow is reachable (with its flags) from the workbench
instead of a remembered command line. Each tool runs via the shared Runner (prog= the sibling
script) and streams into the shared Log; Stop signals the running one.

Tools:
  pubkey-scan  find embedded public keys (modulus/raw/PEM/DER) in a binary or .app
  keyforge     forge a real keypair whose public key is an exact byte length (same-size swap)
  keysign      sign/verify a message with a forged key (mint a license a patched binary accepts)
  zap-exfil    spin up ZAP, intercept an app's traffic, report (run) / undo proxy+CA (restore)
  net-report   watch what an app talks to (DNS + outbound) - needs sudo + a TTY, so it is shown as
               a command to paste into a terminal rather than run here.

These operate on files/binaries (not the triage project model), but prefill paths from the open
project where it helps. keyforge/keysign shell out to the `openssl` binary on PATH (Homebrew
OpenSSL recommended - it ships Ed25519 + PSS); no extra Python packages are needed.

Window id block: 50070-50079.
"""
import shlex
import sys

import _gui

WIN = {"w_util": 50070}
WINDOWS = [("Utilities", "w_util")]
DEFAULT_GEOM = {"w_util": ((640, 110), 620, 620)}   # first-run tiling (cascaded; dock it to taste)

APP = None
RUNNER = _gui.Runner("log_raw")
_AUTOFILLED = {}          # tag -> the path we auto-filled, so a project switch can refresh it but not clobber a typed one
TOOLS = "tools"
SCRIPTS = {n: _gui.TOOL_ROOT / TOOLS / (n + ".py")
           for n in ("pubkey-scan", "keyforge", "keysign", "zap-exfil")}
NONE = "(auto)"


def log(msg):
    APP.log(msg)


def _run(script, argv):
    prog = [sys.executable, "-u", "-I", str(SCRIPTS[script])]
    RUNNER.run(argv, prog=prog)


def _v(tag, default=""):
    import dearpygui.dearpygui as dpg
    return (dpg.get_value(tag) if dpg.does_item_exist(tag) else default)


def _s(tag):
    v = _v(tag)                       # may be int (input_int) / None / str — coerce before strip
    return ("" if v is None else str(v)).strip()


def do_stop(*_):
    RUNNER.stop()


# --------------------------------------------------------------------------- pubkey-scan
def run_pubkey(*_):
    path = _s("pk_path")
    if not path:
        log("pubkey-scan: give a binary / .app path")
        return
    argv = [path]
    if _v("pk_raw"):
        argv.append("--raw")
    if _s("pk_arch"):
        argv += ["--arch", _s("pk_arch")]
    ctx = _s("pk_context")
    if ctx:
        argv += ["--context", ctx]
    if _v("pk_json"):
        argv.append("--json")
    if _v("pk_sig"):
        argv.append("--include-signature")
    _run("pubkey-scan", argv)


# --------------------------------------------------------------------------- keyforge
def run_keyforge(*_):
    import dearpygui.dearpygui as dpg
    argv = []
    like = _s("kf_like")
    if like:
        argv += ["--like", like]
        if _s("kf_at"):
            argv += ["--at", _s("kf_at")]
    else:
        algo = _v("kf_algo", "rsa")
        argv.append(algo)
        form = _v("kf_form", NONE)
        if form and form != NONE:
            argv += ["--form", form]
        if _s("kf_length"):
            argv += ["--length", _s("kf_length")]
    if _s("kf_bits"):
        argv += ["--bits", _s("kf_bits")]
    if _s("kf_attempts"):
        argv += ["--attempts", _s("kf_attempts")]
    if _s("kf_out"):
        argv += ["--out", _s("kf_out")]
    _run("keyforge", argv)


# --------------------------------------------------------------------------- keysign
def run_keysign(*_):
    cmd = _v("ks_cmd", "sign")
    argv = [cmd]
    algo = _v("ks_algo", NONE)
    if algo and algo != NONE:
        argv += ["--algo", algo]
    if _s("ks_hash"):
        argv += ["--hash", _s("ks_hash")]
    if _v("ks_pss"):
        argv.append("--pss")
    enc = _v("ks_enc", "der")
    if enc:
        argv += ["--sig-encoding", enc]
    # message source
    src = _v("ks_msgsrc", "--message")
    mval = _s("ks_msg")
    if mval:
        argv += [src, mval]
    if _s("ks_key"):
        argv += ["--key", _s("ks_key")]
    if cmd == "sign":
        if _s("ks_out"):
            argv += ["--out", _s("ks_out")]
    else:  # verify
        if _s("ks_pubkey"):
            argv += ["--pubkey", _s("ks_pubkey")]
        if _s("ks_sig"):
            argv += ["--sig", _s("ks_sig")]
        else:
            log("keysign verify: --sig (signature file) is required")
            return
    _run("keysign", argv)


# --------------------------------------------------------------------------- zap-exfil
def run_zap(*_):
    cmd = _v("zap_cmd", "run")
    if cmd == "restore":
        sess = _s("zap_session")
        if not sess:
            log("zap-exfil restore: give the session dir")
            return
        _run("zap-exfil", ["restore", sess])
        return
    argv = ["run"]
    if _s("zap_app"):
        argv += ["--app", _s("zap_app")]
    if _s("zap_port"):
        argv += ["--port", _s("zap_port")]
    if _v("zap_notrust"):
        argv.append("--no-trust")
    if _s("zap_path"):
        argv += ["--zap", _s("zap_path")]
    if _s("zap_out"):
        argv += ["--out", _s("zap_out")]
    _run("zap-exfil", argv)


# --------------------------------------------------------------------------- net-report (show only)
def show_netreport(*_):
    app = _s("nr_app")
    script = _gui.TOOL_ROOT / TOOLS / "net-report.sh"
    cmd = "sudo %s%s" % (shlex.quote(str(script)), (" " + shlex.quote(app)) if app else "")
    log("net-report needs sudo + an interactive terminal; paste this into a shell:\n  " + cmd)


# --------------------------------------------------------------------------- events
def _on_project(app):
    import dearpygui.dearpygui as dpg
    pr = app.proj
    tgt = str(pr["target"]) if (pr and pr.get("target")) else ""
    if not tgt:
        return
    for tag in ("pk_path", "kf_like"):
        if not dpg.does_item_exist(tag):
            continue
        cur = (_v(tag) or "").strip()
        if not cur or cur == _AUTOFILLED.get(tag):   # empty, or still our auto-fill -> update to new target
            dpg.set_value(tag, tgt)
            _AUTOFILLED[tag] = tgt


# --------------------------------------------------------------------------- UI
def build(dpg, app):
    global APP
    APP = app
    pos, w, h = DEFAULT_GEOM["w_util"]
    with dpg.window(label="Utilities", **_gui.window_kwargs(app.restoring, WIN["w_util"], pos, w, h)):
        dpg.add_text("standalone tools (run via the shared Log; Stop halts the current one)",
                     color=_gui.HEAD, wrap=600)
        dpg.add_button(label="Stop running tool", callback=do_stop)
        dpg.add_separator()

        with dpg.collapsing_header(label="pubkey-scan - find embedded public keys", default_open=True):
            with dpg.group(horizontal=True):
                dpg.add_text("path:")
                dpg.add_input_text(tag="pk_path", width=380, hint="binary or .app (prefilled from project)")
            with dpg.group(horizontal=True):
                dpg.add_checkbox(label="--raw (scan whole file)", tag="pk_raw")
                dpg.add_checkbox(label="--json", tag="pk_json")
                dpg.add_checkbox(label="--include-signature", tag="pk_sig")
            with dpg.group(horizontal=True):
                dpg.add_text("--arch:")
                dpg.add_input_text(tag="pk_arch", width=110, hint="optional")
                dpg.add_text("--context:")
                dpg.add_input_int(tag="pk_context", width=100, default_value=16, min_value=0, min_clamped=True)
                dpg.add_button(label="Run pubkey-scan", callback=run_pubkey)

        with dpg.collapsing_header(label="keyforge - forge an exact-length keypair"):
            with dpg.group(horizontal=True):
                dpg.add_text("algo:")
                dpg.add_combo(["rsa", "ed25519"], tag="kf_algo", default_value="rsa", width=110)
                dpg.add_text("form:")
                dpg.add_combo([NONE, "pem", "raw-modulus", "raw", "der"], tag="kf_form",
                              default_value=NONE, width=130)
                dpg.add_text("--length:")
                dpg.add_input_text(tag="kf_length", width=90, hint="bytes")
            with dpg.group(horizontal=True):
                dpg.add_text("--bits:")
                dpg.add_input_text(tag="kf_bits", width=80, default_value="2048")
                dpg.add_text("--attempts:")
                dpg.add_input_text(tag="kf_attempts", width=80, default_value="500")
                dpg.add_text("--out:")
                dpg.add_input_text(tag="kf_out", width=130, default_value="forged-key")
            with dpg.group(horizontal=True):
                dpg.add_text("--like:")
                dpg.add_input_text(tag="kf_like", width=330,
                                   hint="binary/.app to copy form+length from (overrides algo/form)")
                dpg.add_text("--at:")
                dpg.add_input_text(tag="kf_at", width=120, hint="0xVA")
            dpg.add_button(label="Run keyforge", callback=run_keyforge)

        with dpg.collapsing_header(label="keysign - sign / verify with a forged key"):
            with dpg.group(horizontal=True):
                dpg.add_combo(["sign", "verify"], tag="ks_cmd", default_value="sign", width=100)
                dpg.add_text("--algo:")
                dpg.add_combo([NONE, "rsa", "ed25519", "ed448", "ec"], tag="ks_algo",
                              default_value=NONE, width=110)
                dpg.add_text("--hash:")
                dpg.add_input_text(tag="ks_hash", width=90, default_value="sha256")
                dpg.add_checkbox(label="--pss", tag="ks_pss")
            with dpg.group(horizontal=True):
                dpg.add_text("sig-encoding:")
                dpg.add_combo(["der", "raw"], tag="ks_enc", default_value="der", width=80)
                dpg.add_text("message via:")
                dpg.add_combo(["--message", "--in", "--in-hex"], tag="ks_msgsrc",
                              default_value="--message", width=120)
                dpg.add_input_text(tag="ks_msg", width=230, hint="text / file / hex")
            with dpg.group(horizontal=True):
                dpg.add_text("--key:")
                dpg.add_input_text(tag="ks_key", width=260, hint="forged-key/private.pem")
                dpg.add_text("--out:")
                dpg.add_input_text(tag="ks_out", width=150, default_value="license.sig")
            with dpg.group(horizontal=True):
                dpg.add_text("verify: --pubkey:")
                dpg.add_input_text(tag="ks_pubkey", width=220, hint="public key PEM")
                dpg.add_text("--sig:")
                dpg.add_input_text(tag="ks_sig", width=150, hint="signature file (required for verify)")
            dpg.add_button(label="Run keysign", callback=run_keysign)

        with dpg.collapsing_header(label="zap-exfil - intercept an app's traffic via ZAP"):
            with dpg.group(horizontal=True):
                dpg.add_combo(["run", "restore"], tag="zap_cmd", default_value="run", width=100)
                dpg.add_text("--app:")
                dpg.add_input_text(tag="zap_app", width=200, hint='"Some App" (run)')
                dpg.add_text("--port:")
                dpg.add_input_text(tag="zap_port", width=70, default_value="8080")
            with dpg.group(horizontal=True):
                dpg.add_checkbox(label="--no-trust", tag="zap_notrust")
                dpg.add_text("--zap:")
                dpg.add_input_text(tag="zap_path", width=200, hint="path to zap.sh (auto if blank)")
                dpg.add_text("--out:")
                dpg.add_input_text(tag="zap_out", width=140, hint="session dir")
            with dpg.group(horizontal=True):
                dpg.add_text("restore session:")
                dpg.add_input_text(tag="zap_session", width=300, hint="session dir with state.json")
            dpg.add_button(label="Run zap-exfil", callback=run_zap)
            dpg.add_text("(needs the OWASP ZAP app installed; run launches it and tears down on exit)",
                         color=_gui.GREY, wrap=600)

        with dpg.collapsing_header(label="net-report - watch an app's network (sudo; terminal only)"):
            with dpg.group(horizontal=True):
                dpg.add_text("app:")
                dpg.add_input_text(tag="nr_app", width=250, hint='optional "App Name" to launch')
                dpg.add_button(label="Show command", callback=show_netreport)
            dpg.add_text("packet capture needs root + an interactive terminal, so it can't stream here "
                         "- click Show command and paste it into a shell.", color=_gui.GREY, wrap=600)
    if not dpg.does_item_exist("w_util"):
        dpg.add_alias("w_util", WIN["w_util"])
    app.subscribe("project_opened", _on_project)


def drain():
    return RUNNER.drain()
