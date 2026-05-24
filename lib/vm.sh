#!/usr/bin/env bash
# lib/vm.sh — Lima/QEMU VM lifecycle management
#
# Lima (https://lima-vm.io) is a lightweight QEMU-based VM manager for macOS.
# It mounts the user home directory into the VM, so files in ~/.dxsecure
# are accessible inside the VM at the same path without copying.
#
# Why Lima over raw QEMU?
#   • brew install lima — single command
#   • Home dir auto-mounted (writable in Lima ≥ 0.18)
#   • Comes with Docker template pre-configured
#   • limactl shell <vm> -- <cmd> runs commands inside cleanly

VM_LIMA_TEMPLATE="docker"   # Lima ships a Docker-ready template

# ── Availability checks ───────────────────────────────────────────────────────

vm_check_available() {
    # Returns 0 if Lima is installed and our VM already exists
    if ! command -v limactl &>/dev/null; then
        return 1
    fi
    if limactl list --format '{{.Name}}' 2>/dev/null | grep -qx "$VM_NAME"; then
        return 0
    fi
    return 1
}

vm_lima_installed() {
    command -v limactl &>/dev/null
}

# ── Install offer ─────────────────────────────────────────────────────────────

vm_offer_install() {
    if ! vm_lima_installed; then
        echo ""
        warn "Lima (lightweight QEMU VM) is not installed."
        info "Lima gives you a second isolation layer: VM → Docker → your analysis"
        info "Install docs: https://lima-vm.io"
        ask "Install Lima via Homebrew now? [Y/n]"
        read -r answer
        if [[ "$answer" =~ ^[Nn]$ ]]; then
            warn "Skipping VM installation."
            return 1
        fi
        if ! command -v brew &>/dev/null; then
            error "Homebrew is required. Install from https://brew.sh then rerun."
            return 1
        fi
        info "Installing Lima..."
        brew install lima
        success "Lima installed"
    fi

    # Create our named VM from the Docker template
    info "Creating sandbox VM '${VM_NAME}' (first run takes ~2 min to download)..."
    limactl start \
        --name="$VM_NAME" \
        --tty=false \
        "template://${VM_LIMA_TEMPLATE}" \
        2>&1 | while IFS= read -r line; do info "  $line"; done

    success "VM '${VM_NAME}' ready"
    return 0
}

# ── Start existing VM ─────────────────────────────────────────────────────────

vm_start() {
    local vm_status
    vm_status="$(limactl list --format '{{.Status}}' --filter "name=${VM_NAME}" 2>/dev/null || echo "unknown")"

    case "$vm_status" in
        Running)
            success "VM '${VM_NAME}' already running"
            ;;
        Stopped|*)
            info "Starting VM '${VM_NAME}'..."
            limactl start "$VM_NAME" 2>&1 | while IFS= read -r line; do info "  $line"; done
            success "VM '${VM_NAME}' started"
            ;;
    esac
}

# ── Run a command inside the VM ───────────────────────────────────────────────

vm_exec() {
    # Usage: vm_exec [command and args...]
    limactl shell "$VM_NAME" -- "$@"
}

# ── Run docker compose inside the VM ─────────────────────────────────────────

run_in_vm_monitor() {
    local report_dir="$1"
    local repo_dir="$2"

    info "Transferring compose file into VM context..."
    # Lima mounts ~ into the VM, so the paths are the same — no copy needed.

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

# ── Teardown ──────────────────────────────────────────────────────────────────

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
        info "Lima not installed — nothing to remove."
    fi
}
