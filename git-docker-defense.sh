#!/usr/bin/env bash
# =============================================================================
# DXSecure — Malicious Repository Analysis Tool
# Protects developers from supply-chain and interview-based code attacks
#
# Usage:  ./git-docker-defense.sh <repo-url> [flags]
# =============================================================================
set -euo pipefail

DXSECURE_VERSION="1.0.0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
WORK_DIR="${HOME}/.dxsecure"
REPOS_DIR="${WORK_DIR}/repos"
REPORTS_DIR="${WORK_DIR}/reports"
VM_NAME="dxsecure-vm"

# ── OS detection ─────────────────────────────────────────────────────────────
OS_TYPE="$(uname -s)"
IS_MACOS=false; IS_LINUX=false
case "$OS_TYPE" in
    Darwin) IS_MACOS=true ;;
    Linux)  IS_LINUX=true  ;;
esac

# Runtime state
REPO_URL=""
LOCAL_PATH=""   # set when user passes an already-cloned directory
REPO_NAME=""
REPO_DIR=""
REPORT_DIR=""
USE_VM=true
STATIC_ONLY=false
KEEP=false
TEARDOWN=false

# On Linux, Docker isolation is native (kernel namespaces, no VM middleman).
# The VM layer is still available but not forced by default.
$IS_LINUX && USE_VM=false

# ── Colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

info()    { echo -e "${BLUE}[•]${NC} $*"; }
success() { echo -e "${GREEN}[✓]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
error()   { echo -e "${RED}[✗]${NC} $*" >&2; }
header()  { echo -e "\n${BOLD}${CYAN}$*${NC}"; echo -e "${CYAN}$(printf '═%.0s' $(seq 1 60))${NC}"; }
ask()     { echo -e "${YELLOW}[?]${NC} $*"; }

# ── Source library modules ────────────────────────────────────────────────────
for lib in detect vm scan docker monitor report; do
    lib_path="${SCRIPT_DIR}/lib/${lib}.sh"
    if [[ -f "$lib_path" ]]; then
        # shellcheck disable=SC1090
        source "$lib_path"
    else
        error "Missing library: lib/${lib}.sh"
        exit 1
    fi
done

# ── Usage ─────────────────────────────────────────────────────────────────────
usage() {
    cat <<EOF
${BOLD}DXSecure v${DXSECURE_VERSION}${NC} — Safe Repository Analysis Tool

Isolates and analyses potentially malicious git repositories so attackers
cannot tamper with your host machine (interview attacks, supply-chain traps).

${BOLD}USAGE${NC}
    $(basename "$0") <repo-url>  [flags]   # clone & analyse
    $(basename "$0") <local-dir> [flags]   # analyse already-cloned repo
    $(basename "$0") --teardown

${BOLD}FLAGS${NC}
    --no-vm           Docker-only isolation (skip Lima/QEMU VM layer)
    --static-only     Static analysis only; do not run the code
    --keep            Preserve cloned repo and containers after analysis
    --teardown        Destroy the sandbox VM and remove all DXSecure data
    -h, --help        Show this help

${BOLD}EXAMPLES${NC}
    ./$(basename "$0") https://github.com/user/suspicious-repo
    ./$(basename "$0") https://github.com/user/repo --static-only
    ./$(basename "$0") https://github.com/user/repo --no-vm
    ./$(basename "$0") ~/Downloads/interview-project   # already cloned
    ./$(basename "$0") ./some-local-repo --static-only
    ./$(basename "$0") --teardown

${BOLD}ISOLATION LAYERS${NC}
    [Lima/QEMU VM] → [Docker container: --cap-drop ALL] → [Monitored network]

${BOLD}WHAT IT ANALYSES${NC}
    Static  — secrets/credentials, known CVEs, obfuscation patterns,
              reverse shells, crypto-miners, suspicious evals/execs
    Dynamic — outbound network connections (DNS + IP + SNI from TLS),
              file system access, process spawning, HTTP requests

${BOLD}TOOLS USED (auto-installed if missing)${NC}
    gitleaks   Credential / secret scanning
    semgrep    Static code pattern analysis (OWASP, security rulesets)
    trivy      Dependency vulnerability scanning
    trufflehog Deep entropy-based secret detection
    lima       macOS QEMU VM manager (VM isolation layer)
    docker     Container runtime

${BOLD}REPORT${NC}
    A sanitised JSON + HTML report is saved to ~/.dxsecure/reports/<timestamp>/

EOF
    exit 0
}

# ── Argument parsing ───────────────────────────────────────────────────────────
parse_args() {
    if [[ $# -eq 0 ]]; then usage; fi

    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)        usage ;;
            --no-vm)          USE_VM=false;      shift ;;
            --static-only)    STATIC_ONLY=true;  shift ;;
            --keep)           KEEP=true;         shift ;;
            --teardown)       TEARDOWN=true;     shift ;;
            http*|git@*)      REPO_URL="$1";     shift ;;
            *)
                # Check if it looks like a local directory path
                local expanded
                expanded="$(eval echo "$1" 2>/dev/null || echo "$1")"
                if [[ -d "$expanded" ]]; then
                    LOCAL_PATH="$(cd "$expanded" && pwd)"  # resolve to absolute
                    shift
                else
                    error "Unknown argument '$1' (not a URL and not an existing directory)."
                    usage
                fi
            ;;
        esac
    done

    if [[ "$TEARDOWN" == false && -z "$REPO_URL" && -z "$LOCAL_PATH" ]]; then
        error "Provide a repository URL or the path to an already-cloned directory."
        usage
    fi
}

# ── Dependency checker ─────────────────────────────────────────────────────────
check_core_deps() {
    header "Checking dependencies"
    local missing=()

    for cmd in git docker jq curl; do
        if command -v "$cmd" &>/dev/null; then
            success "$cmd found"
        else
            missing+=("$cmd")
            warn "$cmd not found"
        fi
    done

    if ! docker info &>/dev/null 2>&1; then
        error "Docker daemon is not running. Please start Docker."
        exit 1
    fi

    if [[ ${#missing[@]} -gt 0 ]]; then
        error "Missing required tools: ${missing[*]}"
        error "Install them and retry."
        exit 1
    fi
}

# ── Cross-platform package installer ─────────────────────────────────────────
# Tries brew first (works on macOS and Linux), then falls back to
# system package managers. Callers pass the brew name; linux_apt/linux_dnf/
# linux_pacman are optional overrides for different names on those systems.
pkg_install() {
    local brew_name="$1"
    local linux_apt="${2:-$1}"
    local linux_dnf="${3:-$1}"

    if command -v brew &>/dev/null; then
        brew install "$brew_name"
    elif $IS_LINUX; then
        if command -v apt-get &>/dev/null; then
            sudo apt-get install -y "$linux_apt"
        elif command -v dnf &>/dev/null; then
            sudo dnf install -y "$linux_dnf"
        elif command -v pacman &>/dev/null; then
            sudo pacman -S --noconfirm "$linux_apt"
        else
            warn "No known package manager found. Install '$brew_name' manually."
            return 1
        fi
    else
        warn "Cannot install '$brew_name' automatically on this OS."
        return 1
    fi
}

offer_scanner_install() {
    local scanners=("gitleaks" "semgrep" "trufflehog" "trivy")
    local to_install=()

    for s in "${scanners[@]}"; do
        command -v "$s" &>/dev/null || to_install+=("$s")
    done

    if [[ ${#to_install[@]} -eq 0 ]]; then
        success "All scanners present"
        return
    fi

    warn "Optional scanners not found: ${to_install[*]}"
    if $IS_LINUX && ! command -v brew &>/dev/null; then
        info "On Linux you can also install via: pip install semgrep | apt install gitleaks"
    fi
    ask "Attempt automatic install? [Y/n]"
    read -r answer
    if [[ "$answer" =~ ^[Yy]$|^$ ]]; then
        for s in "${to_install[@]}"; do
            info "Installing $s..."
            case "$s" in
                gitleaks)
                    pkg_install gitleaks gitleaks gitleaks || \
                    _install_gitleaks_binary ;;
                semgrep)
                    # semgrep is always installable via pip
                    pkg_install semgrep semgrep semgrep || \
                    { command -v pip3 &>/dev/null && pip3 install semgrep; } ;;
                trufflehog)
                    pkg_install trufflesecurity/trufflehog/trufflehog trufflehog trufflehog || \
                    _install_trufflehog_binary ;;
                trivy)
                    pkg_install aquasecurity/trivy/trivy trivy trivy || \
                    _install_trivy_binary ;;
            esac
        done
        success "Scanners installed"
    else
        warn "Skipping scanner installation — analysis will be limited"
    fi
}

# Binary fallbacks for Linux without brew ────────────────────────────────────
_install_gitleaks_binary() {
    local ver; ver=$(curl -fsSL https://api.github.com/repos/gitleaks/gitleaks/releases/latest | jq -r .tag_name 2>/dev/null) || return 1
    local arch; arch=$(uname -m); [[ $arch == x86_64 ]] && arch=x64 || arch=arm64
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/${ver}/gitleaks_${ver#v}_linux_${arch}.tar.gz" \
        | sudo tar xz -C /usr/local/bin gitleaks && success "gitleaks installed via binary"
}

_install_trufflehog_binary() {
    local ver; ver=$(curl -fsSL https://api.github.com/repos/trufflesecurity/trufflehog/releases/latest | jq -r .tag_name 2>/dev/null) || return 1
    curl -fsSL "https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh" | sudo bash
}

_install_trivy_binary() {
    curl -fsSL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sudo sh -s -- -b /usr/local/bin
}

# ── Use an already-cloned local repo ─────────────────────────────────────────
safe_use_local() {
    header "Local repository mode"
    REPO_NAME="$(basename "$LOCAL_PATH")"
    REPO_DIR="${REPOS_DIR}/${REPO_NAME}_${TIMESTAMP}"
    REPORT_DIR="${REPORTS_DIR}/${REPO_NAME}_${TIMESTAMP}"

    mkdir -p "$REPO_DIR" "$REPORT_DIR"

    info "Copying ${LOCAL_PATH} → ${REPO_DIR}"
    info "(A sandboxed copy is made — your original directory is untouched)"
    # rsync preserves structure; --no-perms lets us reset permissions cleanly
    if command -v rsync &>/dev/null; then
        rsync -a --no-perms "${LOCAL_PATH}/" "${REPO_DIR}/"
    else
        cp -r "${LOCAL_PATH}/" "${REPO_DIR}/"
    fi

    # Disable git hooks in the copy
    if [[ -d "${REPO_DIR}/.git/hooks" ]]; then
        find "${REPO_DIR}/.git/hooks" -type f ! -name "*.sample" -delete 2>/dev/null || true
        git -C "$REPO_DIR" config core.hooksPath /dev/null 2>/dev/null || true
    fi

    # Strip execute bits from all non-.git files
    find "$REPO_DIR" -not -path '*/.git/*' -type f -exec chmod a-x {} \;

    success "Sandboxed copy ready (execute bits stripped, git hooks disabled)"
}

# ── Safe clone ─────────────────────────────────────────────────────────────────
safe_clone() {
    header "Safe clone"
    REPO_NAME="$(basename "$REPO_URL" .git)"
    REPO_DIR="${REPOS_DIR}/${REPO_NAME}_${TIMESTAMP}"
    REPORT_DIR="${REPORTS_DIR}/${REPO_NAME}_${TIMESTAMP}"

    mkdir -p "$REPO_DIR" "$REPORT_DIR"

    info "Cloning $REPO_URL"
    info "Git hooks are DISABLED — no code runs on clone"

    # Clone without executing any hooks or LFS smudge filters
    GIT_TERMINAL_PROMPT=0 \
    GIT_CONFIG_NOSYSTEM=1 \
    GIT_ASKPASS=/bin/false \
        git clone \
            --no-local \
            --config core.hooksPath=/dev/null \
            --config filter.lfs.clean=cat \
            --config filter.lfs.smudge=cat \
            --config filter.lfs.process=cat \
            "$REPO_URL" "$REPO_DIR" 2>&1 | tee -a "${REPORT_DIR}/clone.log"

    # Remove all git hooks from the clone
    find "${REPO_DIR}/.git/hooks" -type f ! -name "*.sample" -delete 2>/dev/null || true

    # Remove execute bits from all files in the repo (except .git internals)
    find "$REPO_DIR" -not -path '*/.git/*' -type f -exec chmod a-x {} \;

    success "Cloned to $REPO_DIR (execute bits stripped)"
}

# ── Teardown ───────────────────────────────────────────────────────────────────
do_teardown() {
    header "Teardown"
    warn "This will destroy the DXSecure VM and delete all cached repos/reports."
    ask "Are you sure? [y/N]"
    read -r answer
    if [[ ! "$answer" =~ ^[Yy]$ ]]; then
        info "Teardown cancelled."; exit 0
    fi
    vm_teardown
    info "Removing ${WORK_DIR}..."
    rm -rf "${WORK_DIR}"
    success "DXSecure fully removed."
    exit 0
}

# ── Cleanup ────────────────────────────────────────────────────────────────────
cleanup() {
    if [[ "$KEEP" == false && -n "$REPO_DIR" && -d "$REPO_DIR" ]]; then
        info "Cleaning up cloned repo..."
        rm -rf "$REPO_DIR"
    fi
    # Stop any leftover monitor containers
    docker compose -f "${REPORT_DIR}/docker-compose.monitor.yml" down \
        --volumes --remove-orphans 2>/dev/null || true
}

# ── Main ───────────────────────────────────────────────────────────────────────
main() {
    parse_args "$@"

    echo -e "\n${BOLD}${CYAN}DXSecure v${DXSECURE_VERSION}${NC} — Repository Isolation & Analysis"
    echo -e "${CYAN}$(printf '═%.0s' $(seq 1 60))${NC}\n"

    [[ "$TEARDOWN" == true ]] && do_teardown

    trap cleanup EXIT

    mkdir -p "$REPOS_DIR" "$REPORTS_DIR"

    check_core_deps
    offer_scanner_install

    # ── VM layer ──────────────────────────────────────────────────────────────
    local run_in_vm=false
    if [[ "$USE_VM" == true ]]; then
        if vm_check_available; then
            vm_start
            run_in_vm=true
        else
            warn "No VM found. Offering installation..."
            vm_offer_install && run_in_vm=true || warn "Proceeding with Docker-only isolation"
        fi
    else
        if $IS_LINUX; then
            info "Linux: Docker uses native kernel namespaces — strong isolation without a VM."
        else
            warn "VM layer skipped (--no-vm). Docker provides isolation only."
        fi
    fi

    # ── Clone or use local ────────────────────────────────────────────────────
    if [[ -n "$LOCAL_PATH" ]]; then
        safe_use_local
    else
        safe_clone
    fi

    # ── Detect project type ───────────────────────────────────────────────────
    header "Project detection"
    PROJECT_TYPE="$(detect_project "$REPO_DIR")"
    success "Detected: ${BOLD}${PROJECT_TYPE}${NC}"

    # ── Static analysis ───────────────────────────────────────────────────────
    header "Static analysis"
    run_static_analysis "$REPO_DIR" "$REPORT_DIR"

    if [[ "$STATIC_ONLY" == true ]]; then
        generate_report "$REPORT_DIR" "$REPO_URL" "$PROJECT_TYPE" "$run_in_vm"
        header "Done (static only)"
        success "Report saved to: ${BOLD}${REPORT_DIR}${NC}"
        exit 0
    fi

    # ── Dynamic analysis ──────────────────────────────────────────────────────
    header "Dynamic analysis (runtime)"
    warn "The repository will now be run inside an isolated container."
    warn "No host ports are exposed. Network traffic is captured."
    ask "Continue with runtime analysis? [Y/n]"
    read -r answer
    if [[ "$answer" =~ ^[Nn]$ ]]; then
        warn "Skipping runtime analysis."
    else
        generate_docker_compose "$REPO_DIR" "$REPORT_DIR" "$PROJECT_TYPE"
        if [[ "$run_in_vm" == true ]]; then
            run_in_vm_monitor "$REPORT_DIR" "$REPO_DIR"
        else
            run_monitor "$REPORT_DIR"
        fi
    fi

    # ── Report ────────────────────────────────────────────────────────────────
    header "Generating report"
    generate_report "$REPORT_DIR" "$REPO_URL" "$PROJECT_TYPE" "$run_in_vm"

    header "Analysis complete"
    success "Report: ${BOLD}${REPORT_DIR}/report.html${NC}"
    success "Raw data: ${BOLD}${REPORT_DIR}/report.json${NC}"
    echo ""
    info "Tip: Open the HTML report in a browser for the full summary."
}

main "$@"
