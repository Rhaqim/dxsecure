#!/usr/bin/env bash
# lib/vm.sh -- Lima/QEMU VM lifecycle management
#
# Lima (https://lima-vm.io) is a lightweight QEMU-based VM manager.
# macOS: first-class support.  Linux: supported via binary install.
#
# On Linux, Docker already uses kernel namespaces directly (no hypervisor
# middleman) so isolation is strong even without a VM. The VM layer here
# adds an extra kernel boundary useful against advanced container escapes.
#
# Why Lima over raw QEMU?
#   - Single binary / brew install lima
#   - Home dir auto-mounted (same paths inside and outside)
#   - Docker template pre-configured
#   - limactl shell <vm> -- <cmd> cleanly executes inside

VM_LIMA_TEMPLATE="docker"

# -- Availability checks ------------------------------------------------------

vm_check_available() {
    if ! command -v limactl &>/dev/null; then return 1; fi
    limactl list --format '{{.Name}}' 2>/dev/null | grep -qx "$VM_NAME"
}

vm_lima_installed() {
    command -v limactl &>/dev/null
}

# -- Install Lima (platform-aware) --------------------------------------------

_install_lima_macos() {
    if ! command -v brew &>/dev/null; then
        error "Homebrew is required on macOS. Install from https://brew.sh"
        return 1
    fi
    brew install lima
}

_install_lima_linux() {
    # Try Homebrew for Linux first (cleanest, no sudo needed)
    if command -v brew &>/dev/null; then
        brew install lima
        return $?
    fi

    # Fall back to downloading the official binary from GitHub releases
    info "Downloading Lima binary from GitHub releases..."
    local ver arch
    ver=$(curl -fsSL https://api.github.com/repos/lima-vm/lima/releases/latest \
          | jq -r .tag_name 2>/dev/null) || { error "Could not fetch Lima version."; return 1; }
    case "$(uname -m)" in
        x86_64)        arch="x86_64" ;;
        aarch64|arm64) arch="aarch64" ;;
        *) error "Unsupported CPU architecture: $(uname -m)"; return 1 ;;
    esac
    local url="https://github.com/lima-vm/lima/releases/download/${ver}/lima-${ver#v}-Linux-${arch}.tar.gz"
    curl -fsSL "$url" | sudo tar xz -C /usr/local
    info "Lima ${ver} installed to /usr/local/bin/limactl"
}

# -- Install offer ------------------------------------------------------------

vm_offer_install() {
    if ! vm_lima_installed; then
        echo ""
        warn "Lima (QEMU VM manager) is not installed."
        info "Lima adds a second OS-level isolation boundary: VM -> Docker -> your code"
        if $IS_LINUX; then
            info "Note: on Linux, Docker already uses native kernel namespaces."
            info "A VM adds extra protection against advanced container escapes."
        fi
        info "Docs: https://lima-vm.io"
        ask "Install Lima now? [Y/n]"
        read -r answer
        if [[ "$answer" =~ ^[Nn]$ ]]; then
            warn "Skipping VM installation."
            return 1
        fi
        if $IS_MACOS; then
            _install_lima_macos || return 1
        elif $IS_LINUX; then
            _install_lima_linux || return 1
        else
            error "Unsupported OS for automatic Lima install. See https://lima-vm.io"
            return 1
        fi
        success "Lima installed"
    fi

    info "Creating sandbox VM '${VM_NAME}' (first run downloads ~500 MB)..."
    limactl start \
        --name="$VM_NAME" \
        --tty=false \
        "template://${VM_LIMA_TEMPLATE}" \
        2>&1 | while IFS= read -r line; do info "  $line"; done

    success "VM '${VM_NAME}' ready"
    return 0
}

# -- Start existing VM --------------------------------------------------------

vm_start() {
    local vm_status
    vm_status="$(limactl list --format '{{.Status}}' 2>/dev/null \
                 | grep -A1 "^${VM_NAME}$" | tail -1 || echo "unknown")"
    # Simpler: just try to start; Lima is idempotent if already running
    info "Ensuring VM '${VM_NAME}' is running..."
    limactl start "$VM_NAME" 2>&1 | while IFS= read -r line; do info "  $line"; done || true
    success "VM '${VM_NAME}' ready"
}

# -- Run a command inside the VM ----------------------------------------------

vm_exec() {
    limactl shell "$VM_NAME" -- "$@"
}

# -- Run docker compose inside the VM ----------------------------------------

run_in_vm_monitor() {
    local report_dir="$1"
    local repo_dir="$2"

    info "Building app image inside VM..."
    vm_exec docker build \
        --no-cache \
        --network none \
        -t "dxsecure-app-${TIMESTAMP}" \
        "$repo_dir"

    info "Starting monitored run inside VM..."
    vm_exec docker compose \
        -f "${report_dir}/docker-compose.monitor.yml" \
        up --abort-on-container-exit \
        2>&1 | tee -a "${report_dir}/runtime.log"

    vm_exec docker compose \
        -f "${report_dir}/docker-compose.monitor.yml" \
        down --volumes --remove-orphans 2>/dev/null || true

    success "Runtime analysis complete. Logs in ${report_dir}/"
}

# -- Teardown -----------------------------------------------------------------

vm_teardown() {
    if vm_lima_installed; then
        if limactl list --format '{{.Name}}' 2>/dev/null | grep -qx "$VM_NAME"; then
            info "Stopping VM '${VM_NAME}'..."
            limactl stop "$VM_NAME" 2>/dev/null || true
            info "Deleting VM '${VM_NAME}'..."
            limactl delete "$VM_NAME" 2>/dev/null || true
            success "VM removed"
        else
            info "No VM named '${VM_NAME}' found."
        fi
    else
        info "Lima not installed -- nothing to remove."
    fi
}
