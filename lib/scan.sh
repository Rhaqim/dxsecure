#!/usr/bin/env bash
# lib/scan.sh — Static analysis engine
#
# Runs every available scanner and also applies custom grep patterns for
# obfuscation, reverse shells, crypto-miners, and supply-chain attack IOCs.
# Results are written to ${REPORT_DIR}/findings/ as individual JSON files.

# ── Helpers ───────────────────────────────────────────────────────────────────

_scan_header() { info "  ┌─ $*"; }
_scan_ok()     { success "  └─ $*"; }
_scan_skip()   { warn "  └─ $* (not installed — skipping)"; }

findings_dir() { echo "${REPORT_DIR}/findings"; }

# ── Tool wrappers ─────────────────────────────────────────────────────────────

scan_gitleaks() {
    _scan_header "gitleaks — credential & secret detection"
    if ! command -v gitleaks &>/dev/null; then _scan_skip "gitleaks"; return; fi

    gitleaks detect \
        --source "$REPO_DIR" \
        --report-format json \
        --report-path "$(findings_dir)/gitleaks.json" \
        --no-git \
        --exit-code 0 \
        2>/dev/null || true

    local count
    count=$(jq 'length' "$(findings_dir)/gitleaks.json" 2>/dev/null || echo 0)
    _scan_ok "gitleaks: ${count} finding(s)"
}

scan_trufflehog() {
    _scan_header "trufflehog — entropy-based secret detection"
    if ! command -v trufflehog &>/dev/null; then _scan_skip "trufflehog"; return; fi

    trufflehog filesystem "$REPO_DIR" \
        --json \
        --no-update \
        2>/dev/null \
        | jq -s '.' > "$(findings_dir)/trufflehog.json" || echo "[]" > "$(findings_dir)/trufflehog.json"

    local count
    count=$(jq 'length' "$(findings_dir)/trufflehog.json" 2>/dev/null || echo 0)
    _scan_ok "trufflehog: ${count} secret(s)"
}

scan_semgrep() {
    _scan_header "semgrep — pattern-based static analysis (security rulesets)"
    if ! command -v semgrep &>/dev/null; then _scan_skip "semgrep"; return; fi

    semgrep \
        --config "p/security-audit" \
        --config "p/owasp-top-ten" \
        --config "p/secrets" \
        --json \
        --quiet \
        --no-git-ignore \
        "$REPO_DIR" \
        > "$(findings_dir)/semgrep.json" 2>/dev/null || true

    local count
    count=$(jq '.results | length' "$(findings_dir)/semgrep.json" 2>/dev/null || echo 0)
    _scan_ok "semgrep: ${count} finding(s)"
}

scan_trivy() {
    _scan_header "trivy — dependency vulnerability scanning"
    if ! command -v trivy &>/dev/null; then _scan_skip "trivy"; return; fi

    trivy fs \
        --format json \
        --output "$(findings_dir)/trivy.json" \
        --quiet \
        "$REPO_DIR" \
        2>/dev/null || true

    local count
    count=$(jq '[.Results[]? | .Vulnerabilities[]?] | length' \
        "$(findings_dir)/trivy.json" 2>/dev/null || echo 0)
    _scan_ok "trivy: ${count} vulnerability/ies"
}

# ── Custom obfuscation & attack pattern scanner ───────────────────────────────
# This runs on the host using only grep — no code is executed.

scan_custom_patterns() {
    _scan_header "Custom pattern scan — obfuscation, backdoors, miners"

    local out_file="$(findings_dir)/custom_patterns.json"
    local findings=()

    # Helper: search and emit a JSON finding
    _pattern_check() {
        local label="$1"; local severity="$2"; local pattern="$3"
        local extra_args=("${@:4}")

        local matches
        matches=$(grep -rn --include="*" \
            "${extra_args[@]}" \
            -E "$pattern" "$REPO_DIR" \
            2>/dev/null | head -40 || true)

        if [[ -n "$matches" ]]; then
            local escaped
            escaped=$(echo "$matches" | jq -Rs '.')
            findings+=("{\"label\":$(echo "$label" | jq -Rs '.'),\"severity\":\"$severity\",\"matches\":$escaped}")
        fi
    }

    # ── Obfuscation ────────────────────────────────────────────────────────
    _pattern_check "eval(base64_decode)" "HIGH" \
        'eval\s*\(\s*(base64_decode|atob|Buffer\.from)\s*\('

    _pattern_check "exec(base64.b64decode)" "HIGH" \
        'exec\s*\(\s*base64\.b64decode\s*\('

    _pattern_check "JS: eval(atob/unescape)" "HIGH" \
        'eval\s*\(\s*(atob|unescape)\s*\('

    _pattern_check "JS: String.fromCharCode chain" "MEDIUM" \
        'String\.fromCharCode\s*\([0-9,\s]{40,}\)'

    _pattern_check "JS: packed/obfuscated (p,a,c,k,e,d)" "HIGH" \
        "eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*d\s*\)"

    _pattern_check "Python: exec compile" "HIGH" \
        'exec\s*\(\s*compile\s*\('

    _pattern_check "Python: chr() chain (obfuscation)" "MEDIUM" \
        '(chr\s*\(\d+\)\s*\+\s*){5,}'

    _pattern_check "Long base64 string (>200 chars)" "MEDIUM" \
        '[A-Za-z0-9+/]{200,}={0,2}'

    _pattern_check "Hex escape obfuscation" "MEDIUM" \
        '(\\x[0-9a-fA-F]{2}){20,}'

    # ── Reverse shells ─────────────────────────────────────────────────────
    _pattern_check "Bash /dev/tcp reverse shell" "CRITICAL" \
        '/dev/tcp/[0-9a-zA-Z._-]+/[0-9]+'

    _pattern_check "netcat reverse shell (-e flag)" "CRITICAL" \
        'nc\s+(-[a-z]*e[a-z]*|-e)\s.*(sh|bash|zsh|cmd)'

    _pattern_check "Python reverse shell socket" "CRITICAL" \
        'socket\s*\.\s*connect.*import\s+os.*dup2|dup2.*socket\s*\.\s*connect'

    _pattern_check "Reverse shell: mkfifo pipe" "CRITICAL" \
        'mkfifo.*<.*bash.*>&'

    _pattern_check "curl/wget pipe to shell" "CRITICAL" \
        '(curl|wget)\s+[^|]+\|\s*(bash|sh|python|ruby|perl)'

    # ── Crypto miners ──────────────────────────────────────────────────────
    _pattern_check "Stratum mining protocol" "CRITICAL" \
        'stratum(\+tcp)?://'

    _pattern_check "Known miner binary names" "HIGH" \
        '(xmrig|minerd|cpuminer|cgminer|bfgminer|ethminer)\b'

    _pattern_check "Coinhive / CryptoNight references" "HIGH" \
        '(coinhive|cryptonight|monero|xmr.*wallet)'

    # ── Data exfiltration / C2 ─────────────────────────────────────────────
    _pattern_check "Hardcoded raw IP address connections" "HIGH" \
        '(connect|fetch|request|http)\([^)]*[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}'

    _pattern_check "Discord/Telegram webhook exfil" "MEDIUM" \
        '(discord\.com/api/webhooks|api\.telegram\.org/bot[A-Za-z0-9_-]+/send)'

    _pattern_check "Environment variable exfiltration" "HIGH" \
        '(process\.env|os\.environ|ENV\[)[^)]*\|.*(curl|wget|fetch|http)'

    _pattern_check "SSH key / .ssh directory access" "MEDIUM" \
        '\.ssh/(id_rsa|id_ed25519|authorized_keys|known_hosts)'

    _pattern_check "AWS credential file access" "HIGH" \
        '\.(aws|config)/credentials'

    _pattern_check "Keylogging pattern" "HIGH" \
        '(keylogger|keystroke|GetAsyncKeyState|SetWindowsHookEx|AddGlobalMonitor)'

    # ── Supply chain / dependency confusion ────────────────────────────────
    _pattern_check "preinstall/postinstall hook scripts" "MEDIUM" \
        '"(preinstall|postinstall|install|prepare)"\s*:\s*"[^"]*"' \
        --include="package.json"

    _pattern_check "setup.py install_requires exec" "HIGH" \
        'os\.(system|popen|execv|execvp)\|subprocess' \
        --include="setup.py"

    # ── Write findings JSON ────────────────────────────────────────────────
    printf '[%s]' "$(IFS=,; echo "${findings[*]}")" > "$out_file" 2>/dev/null || echo "[]" > "$out_file"

    local count="${#findings[@]}"
    _scan_ok "Custom patterns: ${count} category/ies flagged"
}

# ── Orchestrator ──────────────────────────────────────────────────────────────

run_static_analysis() {
    REPO_DIR="$1"
    REPORT_DIR="$2"

    mkdir -p "$(findings_dir)"

    scan_gitleaks
    scan_trufflehog
    scan_semgrep
    scan_trivy
    scan_custom_patterns

    success "Static analysis complete → $(findings_dir)/"
}
