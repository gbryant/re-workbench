#!/usr/bin/env python3
"""Catch-all HTTP(S) sink: logs every request an app sends, answers 200.

  python3 sink.py                       # http://0.0.0.0:8080
  python3 sink.py --port 443 --cert c.pem --key k.pem   # HTTPS (443 needs sudo)
  python3 sink.py --reply '{"ok":true}' --status 200

Every request is printed and appended to sink.jsonl (method, path, headers, body).
Bodies are gunzipped / pretty-printed as JSON when possible. Stdlib only.
"""
import argparse, base64, gzip, json, ssl, sys, time, zlib
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs


def decode_body(raw, headers):
    enc = (headers.get("Content-Encoding") or "").lower()
    try:
        if enc == "gzip" or raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        elif enc == "deflate":
            raw = zlib.decompress(raw)
    except Exception:
        pass
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(raw).decode()}, f"<{len(raw)} binary bytes>"
    try:
        obj = json.loads(text)
        return {"json": obj}, json.dumps(obj, indent=2)[:4000]
    except ValueError:
        return {"text": text}, text[:4000]


class Sink(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        body, shown = decode_body(raw, self.headers) if raw else ({}, "")
        u = urlsplit(self.path)
        rec = dict(time=datetime.now().isoformat(timespec="seconds"), client=self.client_address[0],
                   method=self.command, host=self.headers.get("Host"), path=u.path,
                   query=parse_qs(u.query), headers=dict(self.headers), **body)
        with open(ARGS.log, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        # Console mirror of the logged record (summary + headers + body), unless --brief.
        print(f"\n== {rec['time']} {self.command} {rec['host'] or ''}{self.path}  ({len(raw)} bytes)",
              flush=True)
        if not ARGS.brief:
            for k, v in self.headers.items():
                print(f"   {k}: {v}")
            if shown:
                print("   " + shown.replace("\n", "\n   "))
            sys.stdout.flush()
        out = ARGS.reply.encode()
        self.send_response(ARGS.status)
        self.send_header("Content-Type", "application/json" if out[:1] in (b"{", b"[") else "text/plain")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = handle_any

    def log_message(self, *a):          # silence default access log; we print our own
        pass


def main():
    global ARGS
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--status", type=int, default=200)
    ap.add_argument("--reply", default="{}", help="response body (default {})")
    ap.add_argument("--log", default="sink.jsonl")
    ap.add_argument("--brief", action="store_true", help="console: print only the request summary line (no headers/body)")
    ap.add_argument("--headers", action="store_true", help="deprecated (headers/body print by default now; use --brief to quiet)")
    ap.add_argument("--cert", help="PEM cert for HTTPS")
    ap.add_argument("--key", help="PEM key for HTTPS")
    ARGS = ap.parse_args()
    srv = ThreadingHTTPServer((ARGS.host, ARGS.port), Sink)
    scheme = "http"
    if ARGS.cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(ARGS.cert, ARGS.key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        scheme = "https"
    print(f"sink listening on {scheme}://{ARGS.host}:{ARGS.port}  -> console + {ARGS.log}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
