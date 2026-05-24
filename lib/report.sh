#!/usr/bin/env bash
# lib/report.sh — JSON + HTML report generator
#
# Aggregates all scanner findings and runtime logs into:
#   report.json  — machine-readable, sanitised summary
#   report.html  — human-readable, styled report

# ── Risk scoring ──────────────────────────────────────────────────────────────

_risk_score() {
    # Returns a 0-100 integer score based on finding counts
    local findings_dir="$1"
    local score=0

    # Each CRITICAL custom pattern hit: +25
    local critical_count
    critical_count=$(jq '[.[]? | select(.severity == "CRITICAL")] | length' \
        "${findings_dir}/custom_patterns.json" 2>/dev/null || echo 0)
    score=$(( score + critical_count * 25 ))

    # Each HIGH: +10
    local high_count
    high_count=$(jq '[.[]? | select(.severity == "HIGH")] | length' \
        "${findings_dir}/custom_patterns.json" 2>/dev/null || echo 0)
    score=$(( score + high_count * 10 ))

    # Each MEDIUM: +5
    local medium_count
    medium_count=$(jq '[.[]? | select(.severity == "MEDIUM")] | length' \
        "${findings_dir}/custom_patterns.json" 2>/dev/null || echo 0)
    score=$(( score + medium_count * 5 ))

    # Gitleaks secrets: +20 each (capped at 3)
    local secrets
    secrets=$(jq 'length' "${findings_dir}/gitleaks.json" 2>/dev/null || echo 0)
    score=$(( score + (secrets > 3 ? 3 : secrets) * 20 ))

    # Trufflehog: +15 each (capped at 3)
    local th
    th=$(jq 'length' "${findings_dir}/trufflehog.json" 2>/dev/null || echo 0)
    score=$(( score + (th > 3 ? 3 : th) * 15 ))

    # Cap at 100
    echo $(( score > 100 ? 100 : score ))
}

_risk_label() {
    local score="$1"
    if   (( score >= 75 )); then echo "CRITICAL"
    elif (( score >= 50 )); then echo "HIGH"
    elif (( score >= 25 )); then echo "MEDIUM"
    elif (( score >= 5  )); then echo "LOW"
    else echo "CLEAN"
    fi
}

_risk_colour() {
    case "$1" in
        CRITICAL) echo "#dc2626" ;;
        HIGH)     echo "#ea580c" ;;
        MEDIUM)   echo "#d97706" ;;
        LOW)      echo "#16a34a" ;;
        *)        echo "#15803d" ;;
    esac
}

# ── JSON report ───────────────────────────────────────────────────────────────

_build_json() {
    local findings_dir="$1/findings"
    local logs_dir="$1/logs"
    local repo_url="$2"
    local project_type="$3"
    local used_vm="$4"
    local score="$5"
    local label="$6"

    jq -n \
        --arg version "$DXSECURE_VERSION" \
        --arg ts "$TIMESTAMP" \
        --arg repo "$repo_url" \
        --arg ptype "$project_type" \
        --argjson vm "$( [[ $used_vm == true ]] && echo true || echo false )" \
        --argjson score "$score" \
        --arg label "$label" \
        --argjson gitleaks "$(cat "${findings_dir}/gitleaks.json" 2>/dev/null || echo '[]')" \
        --argjson trufflehog "$(cat "${findings_dir}/trufflehog.json" 2>/dev/null || echo '[]')" \
        --argjson semgrep "$(jq '.results // []' "${findings_dir}/semgrep.json" 2>/dev/null || echo '[]')" \
        --argjson trivy "$(jq '[.Results[]? | .Vulnerabilities[]?] // []' "${findings_dir}/trivy.json" 2>/dev/null || echo '[]')" \
        --argjson custom "$(cat "${findings_dir}/custom_patterns.json" 2>/dev/null || echo '[]')" \
        --argjson network "$(cat "${logs_dir}/network.json" 2>/dev/null || echo '[]')" \
        --argjson dns "$(cat "${logs_dir}/dns.json" 2>/dev/null || echo '[]')" \
        '{
            dxsecure_version: $version,
            analysed_at: $ts,
            repository: $repo,
            project_type: $ptype,
            vm_isolation_used: $vm,
            risk: { score: $score, label: $label },
            static: {
                secrets_gitleaks:   $gitleaks,
                secrets_trufflehog: $trufflehog,
                semgrep:            $semgrep,
                trivy_cves:         $trivy,
                custom_patterns:    $custom
            },
            runtime: {
                network_connections: $network,
                dns_queries:         $dns
            }
        }'
}

# ── HTML report ───────────────────────────────────────────────────────────────

_build_html() {
    local report_json="$1"
    local score="$2"
    local label="$3"
    local colour
    colour="$(_risk_colour "$label")"

    local repo_url project_type ts
    repo_url="$(jq -r '.repository'    "$report_json")"
    project_type="$(jq -r '.project_type' "$report_json")"
    ts="$(jq -r '.analysed_at'         "$report_json")"

    local gl_count sg_count th_count tv_count cp_count net_count dns_count
    gl_count="$(jq '.static.secrets_gitleaks | length'    "$report_json")"
    th_count="$(jq '.static.secrets_trufflehog | length'  "$report_json")"
    sg_count="$(jq '.static.semgrep | length'             "$report_json")"
    tv_count="$(jq '.static.trivy_cves | length'          "$report_json")"
    cp_count="$(jq '.static.custom_patterns | length'     "$report_json")"
    net_count="$(jq '.runtime.network_connections | length' "$report_json")"
    dns_count="$(jq '.runtime.dns_queries | length'        "$report_json")"

    cat <<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DXSecure Report — ${repo_url}</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body   { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; line-height: 1.6; padding: 2rem; }
  h1     { font-size: 1.75rem; font-weight: 700; }
  h2     { font-size: 1.1rem; font-weight: 600; margin: 1.5rem 0 .5rem; color: #94a3b8; text-transform: uppercase; letter-spacing: .05em; }
  a      { color: #60a5fa; }
  .card  { background: #1e293b; border-radius: .75rem; padding: 1.5rem; margin: 1rem 0; border: 1px solid #334155; }
  .risk  { display: inline-block; padding: .3rem 1rem; border-radius: 999px; font-weight: 700; font-size: 1.1rem; color: #fff; background: ${colour}; }
  .score { font-size: 3rem; font-weight: 900; color: ${colour}; }
  .grid  { display: grid; grid-template-columns: repeat(auto-fill, minmax(160px, 1fr)); gap: 1rem; margin-top: 1rem; }
  .stat  { background: #0f172a; border-radius: .5rem; padding: 1rem; text-align: center; }
  .stat-n{ font-size: 2rem; font-weight: 800; }
  .stat-l{ font-size: .75rem; color: #64748b; margin-top: .25rem; }
  .zero  { color: #22c55e; }
  .hit   { color: #f97316; }
  .crit  { color: #ef4444; }
  pre    { background: #0f172a; border-radius: .5rem; padding: 1rem; overflow-x: auto; font-size: .8rem; color: #a3e635; white-space: pre-wrap; word-break: break-all; }
  .badge { display: inline-block; font-size: .7rem; padding: .1rem .5rem; border-radius: .25rem; font-weight: 600; }
  .b-crit{ background: #7f1d1d; color: #fca5a5; }
  .b-high{ background: #7c2d12; color: #fdba74; }
  .b-med { background: #78350f; color: #fcd34d; }
  .b-low { background: #14532d; color: #86efac; }
  footer { margin-top: 2rem; color: #475569; font-size: .8rem; text-align: center; }
</style>
</head>
<body>

<div class="card">
  <h1>🛡️ DXSecure Analysis Report</h1>
  <p style="margin-top:.5rem; color:#64748b">Analysed: ${ts} &nbsp;|&nbsp; Project: <strong>${project_type}</strong></p>
  <p style="margin-top:.25rem"><a href="${repo_url}" target="_blank">${repo_url}</a></p>
</div>

<div class="card" style="border-color:${colour}40">
  <h2>Risk Assessment</h2>
  <div style="display:flex;align-items:center;gap:2rem;margin-top:.75rem">
    <div>
      <div class="score">${score}</div>
      <div style="color:#64748b;font-size:.8rem">/ 100</div>
    </div>
    <div>
      <span class="risk">${label}</span>
      <p style="margin-top:.75rem;color:#94a3b8;font-size:.9rem">
        Score is based on severity and count of static findings.
        A score ≥ 75 indicates likely malicious activity.
      </p>
    </div>
  </div>
</div>

<div class="card">
  <h2>Finding Summary</h2>
  <div class="grid">
    <div class="stat">
      <div class="stat-n $([ "$gl_count" -gt 0 ] && echo hit || echo zero)">${gl_count}</div>
      <div class="stat-l">Secrets (gitleaks)</div>
    </div>
    <div class="stat">
      <div class="stat-n $([ "$th_count" -gt 0 ] && echo hit || echo zero)">${th_count}</div>
      <div class="stat-l">Secrets (trufflehog)</div>
    </div>
    <div class="stat">
      <div class="stat-n $([ "$sg_count" -gt 0 ] && echo hit || echo zero)">${sg_count}</div>
      <div class="stat-l">Semgrep rules</div>
    </div>
    <div class="stat">
      <div class="stat-n $([ "$tv_count" -gt 0 ] && echo hit || echo zero)">${tv_count}</div>
      <div class="stat-l">CVEs (trivy)</div>
    </div>
    <div class="stat">
      <div class="stat-n $([ "$cp_count" -gt 0 ] && echo crit || echo zero)">${cp_count}</div>
      <div class="stat-l">Obfuscation / backdoor patterns</div>
    </div>
    <div class="stat">
      <div class="stat-n $([ "$net_count" -gt 0 ] && echo hit || echo zero)">${net_count}</div>
      <div class="stat-l">Network connections</div>
    </div>
    <div class="stat">
      <div class="stat-n $([ "$dns_count" -gt 0 ] && echo hit || echo zero)">${dns_count}</div>
      <div class="stat-l">DNS queries</div>
    </div>
  </div>
</div>

<div class="card">
  <h2>Custom Pattern Findings</h2>
  <pre>$(jq '.' "$report_json" | jq '.static.custom_patterns' | jq -r '.[] | "[\(.severity)] \(.label)\n\(.matches // "")"'  2>/dev/null || echo "None")</pre>
</div>

<div class="card">
  <h2>Runtime — Network Connections</h2>
  <pre>$(jq -r '.runtime.network_connections[] | "\(.timestamp)  \(.proto)  \(.dst_ip):\(.dst_port)"' "$report_json" 2>/dev/null || echo "No runtime data (static-only run or no connections observed)")</pre>
</div>

<div class="card">
  <h2>Runtime — DNS Queries</h2>
  <pre>$(jq -r '.runtime.dns_queries[] | "\(.timestamp)  \(.query)"' "$report_json" 2>/dev/null || echo "No DNS data")</pre>
</div>

<div class="card">
  <h2>Raw JSON Report</h2>
  <pre>$(jq '.' "$report_json" | head -200)</pre>
</div>

<footer>
  Generated by DXSecure v${DXSECURE_VERSION} — github.com/dxsecure/git-docker-defense
</footer>
</body>
</html>
HTML
}

# ── Orchestrator ──────────────────────────────────────────────────────────────

generate_report() {
    local report_dir="$1"
    local repo_url="$2"
    local project_type="$3"
    local used_vm="$4"

    local findings_dir="${report_dir}/findings"
    local score
    score="$(_risk_score "$findings_dir")"
    local label
    label="$(_risk_label "$score")"

    info "Risk score: ${score}/100 → ${label}"

    # JSON
    local json_out="${report_dir}/report.json"
    _build_json "$report_dir" "$repo_url" "$project_type" "$used_vm" "$score" "$label" \
        > "$json_out"

    # HTML
    local html_out="${report_dir}/report.html"
    _build_html "$json_out" "$score" "$label" > "$html_out"

    success "report.json  → ${json_out}"
    success "report.html  → ${html_out}"
}
