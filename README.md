# DXSecure — Git Repository Isolation & Analysis

Protects developers from **interview-based and supply-chain code attacks**.  
Clone an unknown repo into a locked-down sandbox, scan it statically, run it
under network surveillance, and get a risk-scored report — without ever
exposing your host machine.

---

## The threat this solves

Attackers send developers "take-home tests" or "open-source projects" that
contain hidden malware: reverse shells, crypto-miners, credential stealers, or
code that exfiltrates your SSH keys and cloud credentials the moment you run
`npm install` or `pip install -e .`.

DXSecure gives you a **three-layer isolation fence**:

```
Your Mac
  └── Lima/QEMU virtual machine   ← isolates at OS level
        └── Docker container      ← caps capabilities, read-only FS
              └── Monitored network bridge  ← all traffic captured
```

---

## Quick start

```bash
# Clone this tool
git clone https://github.com/you/dxsecure
cd dxsecure
chmod +x git-docker-defense.sh

# Analyse a suspicious repo
./git-docker-defense.sh https://github.com/suspicious/repo

# Static analysis only (safer, never runs the code)
./git-docker-defense.sh https://github.com/suspicious/repo --static-only

# Docker-only mode (no VM, still isolated)
./git-docker-defense.sh https://github.com/suspicious/repo --no-vm

# Remove the VM and all cached data when done
./git-docker-defense.sh --teardown
```

---

## Requirements

| Tool | Purpose | Install |
|------|---------|---------|
| `git` | Cloning | pre-installed on macOS |
| `docker` | Container runtime | [docker.com](https://docker.com) |
| `jq` | JSON parsing | `brew install jq` |
| `lima` | QEMU VM (optional but recommended) | `brew install lima` |
| `gitleaks` | Secret scanning | `brew install gitleaks` |
| `semgrep` | Code pattern analysis | `brew install semgrep` |
| `trufflehog` | Entropy-based secret detection | `brew install trufflesecurity/trufflehog/trufflehog` |
| `trivy` | Dependency CVE scanning | `brew install aquasecurity/trivy/trivy` |

DXSecure will **offer to install** all optional tools via Homebrew on first run.

---

## What it does — step by step

### 1. VM check
Looks for a [Lima](https://lima-vm.io) VM named `dxsecure-vm`.  
Lima runs a lightweight QEMU-based Linux VM on macOS with Docker pre-installed.  
If not found → offers to create one (first run ~2 minutes to download).

### 2. Safe clone
```bash
git clone \
  --config core.hooksPath=/dev/null \   # disables ALL git hooks
  --config filter.lfs.smudge=cat \      # prevents LFS filter execution
  <repo-url>
```
Execute bits are stripped from every file after cloning.

### 3. Project detection
Identifies: Node.js, TypeScript, Python, Go, Rust, Java (Maven/Gradle), Ruby, PHP, .NET, Shell.

### 4. Static analysis

| Scanner | Detects |
|---------|---------|
| **gitleaks** | Hardcoded API keys, tokens, passwords |
| **trufflehog** | High-entropy strings that look like secrets |
| **semgrep** | OWASP Top 10 patterns, security anti-patterns |
| **trivy** | Known CVEs in declared dependencies |
| **Custom patterns** | See below |

**Custom pattern checks (grep-based, no code executed):**
- `eval(base64_decode(...))`  / `exec(base64.b64decode(...))`
- JS: `String.fromCharCode` chains, packed/obfuscated code, `eval(atob(...))`
- Bash: `/dev/tcp/` reverse shells, `nc -e /bin/sh`, `curl | bash`
- Crypto miners: `stratum://`, `xmrig`, coinhive references
- Data exfil: Discord/Telegram webhooks, AWS credential file access, `.ssh/id_rsa`
- `preinstall`/`postinstall` hooks in `package.json` (common attack vector)

### 5. Docker Compose generation
Generates `~/.dxsecure/reports/<timestamp>/docker-compose.monitor.yml` with:

- **App container**: `--cap-drop ALL`, `--security-opt no-new-privileges`, read-only
  filesystem, `pids_limit 128`, `mem_limit 512m`, no direct internet
- **mitmproxy sidecar**: Intercepts all HTTP + HTTPS traffic; logs full
  request/response to `http_traffic.json` (secrets redacted)
- **Monitor sidecar**: `tcpdump` pcap capture + live connection polling +
  DNS query extraction + TLS SNI extraction (HTTPS domain names visible without
  decryption)

### 6. Runtime analysis (optional)
Runs the app inside the VM → Docker environment for up to 90 seconds, then:
- Parses connections: IP, port, protocol
- Parses DNS queries: every domain the app looked up
- Extracts TLS SNI: the hostname from every HTTPS connection (plaintext in the
  TLS ClientHello even without decrypting the session)
- Logs all HTTP requests through mitmproxy

### 7. Report
Saves to `~/.dxsecure/reports/<repo>_<timestamp>/`:

```
report.json            — machine-readable summary (risk score, all findings)
report.html            — styled human-readable report, open in browser
findings/
  gitleaks.json
  trufflehog.json
  semgrep.json
  trivy.json
  custom_patterns.json
logs/
  network.json         — structured connection log
  dns.json             — DNS queries
  http_traffic.json    — mitmproxy: every HTTP/S request
  capture.pcap         — raw pcap for Wireshark
  runtime.log          — container stdout/stderr
```

---

## What's NOT possible (honest limitations)

| Limitation | Why |
|-----------|-----|
| Kernel-level syscall tracing | `strace` needs `SYS_PTRACE` capability; granting it to an untrusted container defeats isolation. Available inside the Lima VM with root. |
| HTTPS body decryption without proxy co-operation | The app must trust the mitmproxy CA. Many apps pin certificates or ignore `HTTPS_PROXY`. You'll still see the SNI hostname and timing. |
| Detecting purely memory-resident attacks | Code that never touches disk and runs only in RAM is hard to capture without kernel introspection. |
| Binary/compiled malware | Static pattern scanning only works on source code. Scan binaries separately with `strings` + `binwalk`. |

---

## Isolation deep-dive

### Why Lima over raw Docker?
Docker on macOS already runs inside a lightweight Linux VM (Docker Desktop's
LinuxKit VM), but that VM is shared with all your other containers. Lima gives
you a **dedicated, nameable VM** that you can destroy entirely after analysis —
and Lima's home-directory mount means no file copying is needed.

### Container security flags explained
```yaml
cap_drop: [ALL]                    # Drop every Linux capability
security_opt: [no-new-privileges]  # setuid/setgid binaries can't escalate
read_only: true                    # Container FS is read-only
tmpfs: /tmp:noexec,nosuid,nodev    # /tmp exists but can't exec files from it
pids_limit: 128                    # Cannot fork-bomb the host
mem_limit: 512m                    # Cannot exhaust host RAM
networks: internal: true           # No route to the internet
```

### mitmproxy CA trust
The mitmproxy container generates a CA certificate and stores it in a named
volume (`mitmcerts`). The app container mounts this volume and environment
variables (`REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`) point
runtimes to it. Languages that hard-code system CAs (some Java apps) won't
trust it — in that case you see only the TLS SNI from tcpdump.

---

## File layout

```
git-docker-defense.sh       Main entry point
lib/
  detect.sh                 Project type detection
  vm.sh                     Lima/QEMU VM lifecycle
  scan.sh                   Static analysis (all scanners + custom patterns)
  docker.sh                 Docker Compose generation
  monitor.sh                Runtime log parsing
  report.sh                 JSON + HTML report generation
docker/
  Dockerfile.monitor        tcpdump/tshark monitor container
  monitor.sh                Monitor container entrypoint
  mitmproxy/
    addon.py                mitmproxy addon (HTTP logger + secret redactor)
```

---

## Contributing

Pattern improvements and new scanner integrations welcome. Please do not add
features that require running untrusted code on the host.
