#!/bin/sh
# Start sink.py over HTTPS with the local cert/key in this directory.
#   ./start_sink.sh            # port 443 (asks for sudo)
#   ./start_sink.sh 8443       # any other port; no sudo needed above 1023
# Extra arguments go to sink.py, e.g.  ./start_sink.sh 443 --headers
cd "$(dirname "$0")" || exit 1
PORT="${1:-443}"
[ $# -gt 0 ] && shift

for f in sink-cert.pem sink-key.pem; do
  [ -f "$f" ] || { echo "missing $f in $(pwd)"; exit 1; }
done

if [ "$PORT" -lt 1024 ]; then
  exec sudo python3 sink.py --port "$PORT" --cert sink-cert.pem --key sink-key.pem "$@"
else
  exec python3 sink.py --port "$PORT" --cert sink-cert.pem --key sink-key.pem "$@"
fi
