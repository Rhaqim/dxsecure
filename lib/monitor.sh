#!/usr/bin/env bash
# lib/monitor.sh — Runtime analysis orchestrator (Docker-only path)
#
# Used when no VM is available. Runs docker compose directly on the host
# and collects logs from the monitor and proxy containers.

run_monitor() {
    local report_dir="$1"
    REPORT_DIR="$report_dir"

    mkdir -p "${REPORT_DIR}/logs"

    info "Building sandbox containers..."
    docker compose \
        -f "${REPORT_DIR}/docker-compose.monitor.yml" \
        build --quiet 2>&1 | tee -a "${REPORT_DIR}/runtime.log"

    info "Starting isolated runtime (max 90 seconds)..."
    info "All network traffic is captured. The app has no direct internet access."

    # Run; abort if all containers exit naturally or after 90 s
    timeout 120 docker compose \
        -f "${REPORT_DIR}/docker-compose.monitor.yml" \
        up --abort-on-container-exit \
        2>&1 | tee -a "${REPORT_DIR}/runtime.log" || true

    info "Stopping containers..."
    docker compose \
        -f "${REPORT_DIR}/docker-compose.monitor.yml" \
        down --volumes --remove-orphans 2>/dev/null || true

    # Parse the captured traffic into structured JSON
    _parse_network_logs "$report_dir"

    success "Runtime analysis complete → ${REPORT_DIR}/logs/"
}

# ── Parse monitor logs into structured JSON ───────────────────────────────────

_parse_network_logs() {
    local report_dir="$1"
    local net_log="${report_dir}/logs/network.log"
    local net_json="${report_dir}/logs/network.json"

    if [[ ! -f "$net_log" ]]; then
        echo "[]" > "$net_json"
        return
    fi

    # Extract unique IPs/domains from the raw network log
    # Format emitted by monitor.sh: CONN|<timestamp>|<proto>|<dst_ip>|<dst_port>
    local entries=()
    while IFS='|' read -r type ts proto dst_ip dst_port; do
        [[ "$type" == "CONN" ]] || continue
        entries+=("{\"timestamp\":\"$ts\",\"proto\":\"$proto\",\"dst_ip\":\"$dst_ip\",\"dst_port\":\"$dst_port\"}")
    done < "$net_log"

    printf '[%s]' "$(IFS=,; echo "${entries[*]}")" > "$net_json" 2>/dev/null || echo "[]" > "$net_json"

    # Also parse DNS queries emitted by monitor.sh
    # Format: DNS|<timestamp>|<query_name>
    local dns_entries=()
    while IFS='|' read -r type ts qname; do
        [[ "$type" == "DNS" ]] || continue
        dns_entries+=("{\"timestamp\":\"$ts\",\"query\":\"$qname\"}")
    done < "$net_log"

    printf '[%s]' "$(IFS=,; echo "${dns_entries[*]}")" \
        > "${report_dir}/logs/dns.json" 2>/dev/null || echo "[]" > "${report_dir}/logs/dns.json"

    local conn_count="${#entries[@]}"
    local dns_count="${#dns_entries[@]}"
    success "Network: ${conn_count} connection(s), ${dns_count} DNS query/ies recorded"
}
