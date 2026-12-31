#!/usr/bin/env bash
# net-report.sh - watch what an app talks to on the network, print a report when you're done.
#
# Usage:   ./net-report.sh ["App Name"]      ("App Name" optional: given, it's launched for you)
# Flow:    starts a packet capture, you use the app (incl. "check for update"), then you quit
#          the app or press Enter -> it prints the hostnames looked up and the outbound
#          connections made during the session.
#
# Why capture (not lsof): on macOS the connection for things like update checks is often made
# by a SYSTEM daemon (nsurlsessiond) or a separate updater helper, NOT the app's own process,
# so per-process polling misses it. A packet capture sees the traffic whoever owns the socket.
#
# Needs sudo (packet capture requires root). It records only DNS queries + outbound connection
# attempts (TLS contents are never visible - only endpoints and the hostnames resolved).
set -uo pipefail

APP="${1:-}"
IFACE="${IFACE:-$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')}"
IFACE="${IFACE:-en0}"
PCAP="$(mktemp -t netreport).pcap"
FILTER='udp port 53 or (tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn)'   # DNS queries + outbound SYNs

cleanup() { [ -n "${TPID:-}" ] && sudo kill -INT "$TPID" 2>/dev/null; wait "${TPID:-}" 2>/dev/null; }
report() {
  cleanup
  echo
  echo "=== hostnames looked up (DNS) ==="
  tcpdump -nr "$PCAP" 'udp port 53' 2>/dev/null \
    | grep -oE '(A|AAAA)\? [^ ]+' | awk '{print $2}' | sed 's/\.$//' | sort -u \
    | sed 's/^/  /' || true
  echo
  echo "=== outbound connections (dst ip:port) ==="
  tcpdump -nr "$PCAP" 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' 2>/dev/null \
    | awk '{print $5}' | sed 's/:$//' | sort -u | while IFS= read -r dst; do
        [ -z "$dst" ] && continue
        ip="${dst%.*}"; port="${dst##*.}"
        host=$(dig +short -x "$ip" 2>/dev/null | head -1)
        printf "  %-22s :%-5s %s\n" "$ip" "$port" "${host:-}"
      done
  echo
  echo "(full capture: $PCAP  - read with: tcpdump -n -r '$PCAP')"
}
trap report EXIT

echo "Priming sudo for packet capture..."
sudo -v || { echo "sudo required"; exit 1; }

echo "Capturing on $IFACE ..."
sudo tcpdump -n -U -i "$IFACE" -w "$PCAP" "$FILTER" >/dev/null 2>&1 &
TPID=$!
sleep 1                                    # let the capture come up before the app starts

[ -n "$APP" ] && { echo "Launching '$APP'..."; open -a "$APP"; }

if [ -n "$APP" ]; then
  echo "Use the app, then QUIT it (or press Enter here) to get the report."
  # finish when the app's processes are gone, or when you press Enter
  while kill -0 "$TPID" 2>/dev/null; do
    if pgrep -f "$APP" >/dev/null 2>&1; then
      read -r -t 1 _ && break || true
    else
      sleep 1; pgrep -f "$APP" >/dev/null 2>&1 || break
    fi
  done
else
  read -r -p "Capturing - press Enter when you're done... " _
fi
# report() runs on EXIT
