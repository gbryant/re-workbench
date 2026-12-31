#!/usr/bin/env python3
"""zap-exfil.py - spin up OWASP ZAP as an intercepting proxy and report what leaves this machine.

Unlike a passive packet capture (tools/net-report.sh), ZAP is a man-in-the-middle proxy, so it
can decrypt HTTPS and show the actual REQUEST BODIES being sent out - i.e. the data a process is
exfiltrating, not just the endpoints.

Flow (`run`):
  1. launch ZAP in daemon mode with a random API key (127.0.0.1 only)
  2. export ZAP's root CA and (unless --no-trust) trust it in the System keychain  [sudo]
  3. point the macOS system proxy at ZAP (web + secure-web)                         [saved + restored]
  4. (optional) launch an app; you drive it, then quit it / press Enter
  5. pull every HTTP(S) message ZAP saw and write a report focused on OUTBOUND data
  6. ALWAYS tear down: restore the proxy, remove the trusted CA, shut ZAP down

Safety: steps 2 and 3 change system state. They are saved to <session>/state.json and undone in a
finally block, so a crash or Ctrl-C still restores them. If something slips through, re-run:
    zap-exfil.py restore <session-dir>

Scope today: the system-proxy path - captures processes that honor the macOS proxy. A process that
ignores the proxy (the hardest "rogue" case) needs the transparent pf-redirect mode (planned next).
Cert-pinned targets won't decrypt regardless; you'll still see the attempted connection.

Stdlib only. macOS. Python 3.9+.
"""
import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

SYSTEM_KEYCHAIN = "/Library/Keychains/System.keychain"


def die(msg):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def run(cmd, **kw):
    """Run a command, return CompletedProcess (never raises on nonzero)."""
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


# --------------------------------------------------------------------------- locating ZAP + Java
def locate_zap(override=None):
    if override:
        p = Path(override).expanduser()
        return p if p.exists() else die(f"--zap: not found: {p}")
    cands = []
    for app in sorted(Path("/Applications").glob("*ZAP*.app")) + sorted(Path("/Applications").glob("*zap*.app")):
        cands += list(app.glob("Contents/Java/zap.sh"))
    cands += [Path(p) for p in (run(["which", "zap.sh"]).stdout.strip().splitlines())]
    for c in cands:
        if c and Path(c).exists():
            return Path(c)
    die("ZAP not found. Install it:  brew install --cask zap")


def locate_java(zap_sh):
    """Prefer a JRE bundled in the ZAP .app (the cask ships one); fall back to PATH."""
    app = zap_sh
    while app.parent != app and not app.name.endswith(".app"):
        app = app.parent
    if app.name.endswith(".app"):
        for pat in ("Contents/PlugIns/*/Contents/Home/bin/java",
                    "Contents/runtime/Contents/Home/bin/java",
                    "Contents/Home/bin/java", "**/bin/java"):
            for j in app.glob(pat):
                if j.exists():
                    return j
    w = run(["/usr/bin/which", "java"]).stdout.strip()
    return Path(w) if w else None


# --------------------------------------------------------------------------- ZAP API client
class Zap:
    def __init__(self, port, key):
        self.base = f"http://127.0.0.1:{port}"
        self.key = key

    def _get(self, path, **params):
        params["apikey"] = self.key
        url = f"{self.base}{path}?{urllib.parse.urlencode(params)}"
        with urllib.request.urlopen(url, timeout=30) as r:
            return r.read()

    def json(self, path, **params):
        return json.loads(self._get("/JSON" + path, **params).decode())

    def other(self, path, **params):
        return self._get("/OTHER" + path, **params)

    def wait_ready(self, timeout=90):
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                v = self.json("/core/view/version/")
                return v.get("version", "?")
            except (urllib.error.URLError, ConnectionError, OSError):
                time.sleep(1)
        return None

    def root_cert(self):
        return self.other("/core/other/rootcert/").decode()

    def messages(self):
        out, start = [], 0
        while True:
            batch = self.json("/core/view/messages/", start=str(start), count="500").get("messages", [])
            if not batch:
                break
            out += batch
            start += len(batch)
            if len(batch) < 500:
                break
        return out

    def shutdown(self):
        try:
            self.json("/core/action/shutdown/")
        except Exception:
            pass


# --------------------------------------------------------------------------- macOS system proxy
def active_service():
    """Network service name (e.g. 'Wi-Fi') for the default-route interface."""
    dev = ""
    for line in run(["route", "-n", "get", "default"]).stdout.splitlines():
        if "interface:" in line:
            dev = line.split(":", 1)[1].strip()
    order = run(["networksetup", "-listnetworkserviceorder"]).stdout
    # blocks like: "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)"
    svc = None
    for m in re.finditer(r"\(\d+\)\s+(.+?)\n\(Hardware Port: .*?, Device: (\S+?)\)", order):
        if m.group(2) == dev:
            svc = m.group(1).strip()
            break
    return svc or "Wi-Fi"


def _parse_proxy(text):
    d = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            d[k.strip()] = v.strip()
    return {"enabled": d.get("Enabled", "No") == "Yes", "server": d.get("Server", ""), "port": d.get("Port", "0")}


def get_proxy_state(svc):
    return {"web": _parse_proxy(run(["networksetup", "-getwebproxy", svc]).stdout),
            "secure": _parse_proxy(run(["networksetup", "-getsecurewebproxy", svc]).stdout)}


def set_proxy(svc, host, port):
    r1 = run(["networksetup", "-setwebproxy", svc, host, str(port)])
    r2 = run(["networksetup", "-setsecurewebproxy", svc, host, str(port)])
    if r1.returncode or r2.returncode:
        return (r1.stderr + r2.stderr).strip() or "networksetup failed (admin required?)"
    return None


def restore_proxy(svc, state):
    for kind, getset in (("web", "-setwebproxy"), ("secure", "-setsecurewebproxy")):
        s = state[kind]
        if s["enabled"] and s["server"]:
            run(["networksetup", getset, svc, s["server"], s["port"]])
        else:
            run(["networksetup", f"-set{'secure' if kind == 'secure' else ''}webproxystate", svc, "off"])


# --------------------------------------------------------------------------- CA trust
def trust_cert(pem_path):
    r = run(["sudo", "security", "add-trusted-cert", "-d", "-r", "trustRoot",
             "-k", SYSTEM_KEYCHAIN, str(pem_path)])
    return None if r.returncode == 0 else (r.stderr.strip() or "add-trusted-cert failed")


def untrust_cert(pem_path):
    run(["sudo", "security", "remove-trusted-cert", "-d", str(pem_path)])


# --------------------------------------------------------------------------- report
def parse_message(m):
    head = m.get("requestHeader", "") or ""
    first = head.split("\r\n", 1)[0]
    parts = first.split(" ")
    method = parts[0] if parts else "?"
    url = parts[1] if len(parts) > 1 else ""
    host = ""
    ctype = ""
    for line in head.split("\r\n")[1:]:
        low = line.lower()
        if low.startswith("host:"):
            host = line.split(":", 1)[1].strip()
        elif low.startswith("content-type:"):
            ctype = line.split(":", 1)[1].strip()
    if not host and "://" in url:
        host = urllib.parse.urlparse(url).netloc
    body = m.get("requestBody", "") or ""
    path = urllib.parse.urlparse(url).path or url
    status = ""
    rh = m.get("responseHeader", "") or ""
    if rh:
        rs = rh.split("\r\n", 1)[0].split(" ")
        status = rs[1] if len(rs) > 1 else ""
    return {"method": method, "url": url, "host": host, "path": path,
            "ctype": ctype, "body": body, "body_len": len(body.encode("utf-8", "replace")),
            "status": status}


def preview(body, n=240):
    s = body[:n].replace("\r", " ").replace("\n", " ")
    s = "".join(c if 32 <= ord(c) < 127 else "." for c in s)
    return s + ("..." if len(body) > n else "")


def build_report(msgs, svc, zap_ver):
    rows = [parse_message(m) for m in msgs]
    hosts = {}
    for r in rows:
        h = hosts.setdefault(r["host"] or "(none)", {"n": 0, "methods": set(), "sent": 0})
        h["n"] += 1
        h["methods"].add(r["method"])
        h["sent"] += r["body_len"]
    out = []
    out.append(f"# ZAP exfiltration report - {datetime.now():%Y-%m-%d %H:%M:%S}")
    out.append(f"\nZAP {zap_ver} | system proxy on **{svc}** | {len(rows)} HTTP(S) messages | "
               f"{len(hosts)} distinct hosts | {sum(r['body_len'] for r in rows):,} bytes sent in request bodies\n")

    out.append("## Destinations (bytes sent = sum of request-body sizes)\n")
    out.append("| host | requests | methods | bytes sent |")
    out.append("|---|---|---|---|")
    for h, v in sorted(hosts.items(), key=lambda kv: -kv[1]["sent"]):
        out.append(f"| `{h}` | {v['n']} | {' '.join(sorted(v['methods']))} | {v['sent']:,} |")

    uploads = sorted([r for r in rows if r["body_len"] > 0], key=lambda r: -r["body_len"])
    out.append("\n## Likely exfiltration - requests carrying an outbound body\n")
    if not uploads:
        out.append("_No request bodies observed (no POST/PUT/PATCH payloads captured)._")
    else:
        out.append("Sorted by payload size. Inspect the preview; full bytes are in `messages.json`.\n")
        for r in uploads:
            out.append(f"- **{r['method']} {r['host']}{r['path']}** - {r['body_len']:,} B"
                       f"{(' | ' + r['ctype']) if r['ctype'] else ''}"
                       f"{(' | HTTP ' + r['status']) if r['status'] else ''}")
            out.append(f"    `{preview(r['body'])}`")

    out.append("\n## All destination hosts\n")
    for h in sorted(hosts):
        out.append(f"- {h}")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- commands
def cmd_restore(args):
    sdir = Path(args.session).expanduser()
    state = json.loads((sdir / "state.json").read_text())
    if state.get("service"):
        restore_proxy(state["service"], state["proxy"])
        print(f"restored proxy on {state['service']}")
    pem = sdir / "rootcert.pem"
    if state.get("trusted") and pem.exists():
        untrust_cert(pem)
        print("removed trusted ZAP CA")
    print("restore complete.")


def cmd_run(args):
    if sys.platform != "darwin":
        die("macOS only (uses networksetup / security / route).")
    zap_sh = locate_zap(args.zap)
    java = locate_java(zap_sh)
    key = secrets.token_hex(16)
    sdir = Path(args.out).expanduser() if args.out else \
        Path(__file__).resolve().parent / "zap-sessions" / datetime.now().strftime("%Y%m%d-%H%M%S")
    sdir.mkdir(parents=True, exist_ok=True)
    svc = active_service()
    state = {"service": svc, "proxy": get_proxy_state(svc), "trusted": False}
    (sdir / "state.json").write_text(json.dumps(state, indent=2))
    print(f"session -> {sdir}\nZAP: {zap_sh}\njava: {java or '(from PATH)'}\nnetwork service: {svc}")

    env = dict(os.environ)
    if java:
        env["JAVA_HOME"] = str(java.parents[1])
        env["PATH"] = f"{java.parent}:{env.get('PATH', '')}"
    proc = None
    zap = Zap(args.port, key)
    trusted_pem = None
    try:
        print(f"\nstarting ZAP daemon on 127.0.0.1:{args.port} ...")
        logf = open(sdir / "zap.log", "w")
        proc = subprocess.Popen(
            [str(zap_sh), "-daemon", "-host", "127.0.0.1", "-port", str(args.port),
             "-config", f"api.key={key}", "-dir", str(sdir / "zaphome")],
            stdout=logf, stderr=subprocess.STDOUT, env=env)
        ver = zap.wait_ready()
        if not ver:
            die(f"ZAP did not become ready (see {sdir / 'zap.log'})")
        print(f"ZAP {ver} ready.")

        pem = sdir / "rootcert.pem"
        pem.write_text(zap.root_cert())
        print(f"root CA -> {pem}")
        if not args.no_trust:
            print("trusting ZAP CA in the System keychain (sudo; removed at teardown)...")
            err = trust_cert(pem)
            if err:
                print(f"  WARNING: could not trust CA: {err}\n  HTTPS bodies will not decrypt. Continuing.")
            else:
                state["trusted"] = True
                trusted_pem = pem
                (sdir / "state.json").write_text(json.dumps(state, indent=2))

        err = set_proxy(svc, "127.0.0.1", args.port)
        if err:
            die(f"could not set system proxy: {err}")
        print(f"system proxy -> 127.0.0.1:{args.port} (saved; restored at teardown)")

        if args.app:
            print(f"launching '{args.app}' ...")
            run(["open", "-a", args.app])
        print("\n>>> Drive the app / let the process run. Press Enter here when done to get the report. <<<")
        try:
            input()
        except (EOFError, KeyboardInterrupt):
            print("\n(interrupted)")

        print("\ncollecting messages ...")
        msgs = zap.messages()
        (sdir / "messages.json").write_text(json.dumps(msgs, indent=2))
        report = build_report(msgs, svc, ver)
        (sdir / "report.md").write_text(report)
        print("\n" + report)
        print(f"\nreport -> {sdir / 'report.md'}\nraw messages -> {sdir / 'messages.json'}")
    finally:
        print("\ntearing down ...")
        try:
            restore_proxy(svc, state["proxy"])
            print("  proxy restored")
        except Exception as e:
            print(f"  proxy restore failed: {e} - run: zap-exfil.py restore {sdir}")
        if trusted_pem:
            untrust_cert(trusted_pem)
            print("  ZAP CA untrusted")
        zap.shutdown()
        if proc:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.terminate()
        print("  ZAP stopped")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("run", help="spin up ZAP, intercept, report (full flow with teardown)")
    r.add_argument("--app", help="app to launch (e.g. \"Some App\"); omit to just intercept system-wide")
    r.add_argument("--port", type=int, default=8080, help="ZAP proxy + API port (default 8080)")
    r.add_argument("--no-trust", action="store_true", help="do NOT trust ZAP's CA (HTTPS stays opaque)")
    r.add_argument("--keep", action="store_true", help="(reserved) leave ZAP running after the report")
    r.add_argument("--zap", help="path to zap.sh (else auto-detected under /Applications)")
    r.add_argument("--out", help="session output dir (default tools/zap-sessions/<ts>)")
    r.set_defaults(func=cmd_run)
    rs = sp.add_parser("restore", help="undo a session's proxy + CA changes (if a run didn't clean up)")
    rs.add_argument("session", help="the session dir containing state.json")
    rs.set_defaults(func=cmd_restore)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
