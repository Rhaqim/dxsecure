#!/usr/bin/env bash
# docker/monitor.sh — Runs inside the monitor sidecar container
#
# Shares the app container's network namespace (network_mode: service:app)
# so it sees every packet the app sends/receives.
#
# Outputs structured log lines to /logs/network.log:
#   CONN|<timestamp>|<proto>|<dst_ip>|<dst_port>
#   DNS|<timestamp>|<queried_name>
#
# Also saves a raw pcap file for offline analysis.

set -euo pipefail

LOG_FILE="/logs/network.log"
PCAP_FILE="/logs/capture.pcap"

mkdir -p /logs
: > "$LOG_FILE"

echo "[monitor] Starting network capture on all interfaces..."

# ── Background: raw tcpdump pcap ─────────────────────────────────────────────
tcpdump -i any -nn -s 0 -w "$PCAP_FILE" 2>/dev/null &
TCPDUMP_PID=$!

# ── Background: parse live connections every 2 seconds ───────────────────────
(
    while true; do
        ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        # ss -tunp: TCP+UDP, numeric, with process name
        ss -tunp 2>/dev/null | awk 'NR>1 && $5 != "" {
            split($5, a, ":");
            dst_ip = a[1];
            dst_port = a[length(a)];
            proto = $1;
            if (dst_ip != "" && dst_ip != "0.0.0.0" && dst_ip != "*") {
                print "CONN|'"$ts"'|" proto "|" dst_ip "|" dst_port
            }
        }' >> "$LOG_FILE" 2>/dev/null || true
        sleep 2
    done
) &
POLLER_PID=$!

# ── Background: extract DNS queries from live tcpdump text output ─────────────
(
    tcpdump -i any -nn -l 'udp port 53 or tcp port 53' 2>/dev/null | \
    while IFS= read -r line; do
        ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        # tcpdump DNS output: "A? example.com."
        if echo "$line" | grep -qE '\? [A-Za-z0-9._-]+\.'; then
            qname="$(echo "$line" | grep -oE '\? [A-Za-z0-9._-]+\.' | head -1 | sed 's/? //; s/\.$//')"
            echo "DNS|${ts}|${qname}" >> "$LOG_FILE"
        fi
    done
) &
DNS_PID=$!

# ── Background: extract TLS SNI from tcpdump (visible in ClientHello) ─────────
# Even for HTTPS, the server name is sent in plaintext in the TLS handshake.
(
    tcpdump -i any -nn -l 'tcp port 443' 2>/dev/null | \
    while IFS= read -r line; do
        ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        # tshark can extract SNI, but we do it inline if tshark is available
        if command -v tshark &>/dev/null && [[ "$line" =~ "443" ]]; then
            : # tshark processes the pcap at the end for SNI extraction
        fi
    done
) &

echo "[monitor] Capture running. Waiting for app to finish..."

# Wait — the compose orchestrator has --abort-on-container-exit
# so when app exits, compose brings this down too. We just wait.
wait $POLLER_PID 2>/dev/null || true

# ── Post-process pcap with tshark for TLS SNI ─────────────────────────────────
if command -v tshark &>/dev/null && [[ -f "$PCAP_FILE" ]]; then
    echo "[monitor] Extracting TLS SNI from pcap..."
    tshark -r "$PCAP_FILE" \
        -T fields \
        -e frame.time_epoch \
        -e tls.handshake.extensions_server_name \
        -Y 'tls.handshake.extensions_server_name' \
        2>/dev/null | \
    while IFS=$'\t' read -r epoch sni; do
        ts="$(date -u -d "@${epoch%.*}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "$epoch")"
        [[ -n "$sni" ]] && echo "DNS|${ts}|${sni} [TLS-SNI]" >> "$LOG_FILE"
    done || true
fi

kill $TCPDUMP_PID 2>/dev/null || true

echo "[monitor] Capture complete. Log: $LOG_FILE | Pcap: $PCAP_FILE"
