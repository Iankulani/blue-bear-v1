#!/usr/bin/env bash
# ============================================
# BLUE-BEAR-V1 - Linux/macOS Installer
# ============================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"
PYTHON="${PYTHON:-python3}"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; RESET='\033[0m'

log()  { echo -e "${GREEN}[+]${RESET} $*"; }
warn() { echo -e "${YELLOW}[!]${RESET} $*"; }
err()  { echo -e "${RED}[x]${RESET} $*" >&2; }
info() { echo -e "${BLUE}[i]${RESET} $*"; }

banner() {
cat <<'EOF'
╔══════════════════════════════════════════════════════════════╗
║        BLUE-BEAR-V1 - Installation Script                    ║
║        Threat Detection Platform                             ║
╚══════════════════════════════════════════════════════════════╝
EOF
}

detect_os() {
    if [[ "$OSTYPE" == "linux-gnu"* ]]; then
        if command -v apt-get &>/dev/null; then echo "debian"
        elif command -v dnf &>/dev/null; then echo "fedora"
        elif command -v yum &>/dev/null; then echo "rhel"
        elif command -v pacman &>/dev/null; then echo "arch"
        elif command -v apk &>/dev/null; then echo "alpine"
        else echo "linux-unknown"; fi
    elif [[ "$OSTYPE" == "darwin"* ]]; then echo "macos"
    else echo "unknown"; fi
}

install_system_deps() {
    local os="$1"
    info "Installing system dependencies for: $os"
    
    local pkgs=("curl" "wget" "nmap" "netcat" "traceroute" "whois" "dnsutils")
    case "$os" in
        debian)
            sudo apt-get update -qq
            sudo apt-get install -y -qq curl wget nmap netcat-openbsd \
                traceroute whois dnsutils tcpdump python3 python3-pip python3-venv \
                gcc libpcap-dev libssl-dev libffi-dev || warn "Some packages failed"
            ;;
        fedora)
            sudo dnf install -y curl wget nmap nmap-ncat traceroute whois \
                bind-utils tcpdump python3 python3-pip gcc libpcap-devel \
                openssl-devel libffi-devel || warn "Some packages failed"
            ;;
        rhel)
            sudo yum install -y curl wget nmap nmap-ncat traceroute whois \
                bind-utils tcpdump python3 python3-pip gcc libpcap-devel \
                openssl-devel libffi-devel || warn "Some packages failed"
            ;;
        arch)
            sudo pacman -Sy --noconfirm curl wget nmap gnu-netcat traceroute \
                whois bind tcpdump python python-pip gcc libpcap openssl libffi || warn "Some packages failed"
            ;;
        alpine)
            sudo apk add --no-cache curl wget nmap netcat-openbsd traceroute \
                whois bind-tools tcpdump python3 py3-pip gcc musl-dev \
                libpcap-dev openssl-dev libffi-dev bash || warn "Some packages failed"
            ;;
        macos)
            if ! command -v brew &>/dev/null; then
                warn "Homebrew not found. Install from https://brew.sh"
            else
                brew install curl wget nmap netcat traceroute whois \
                    bind tcpdump python3 || warn "Some brew packages failed"
            fi
            ;;
        *)
            warn "Unknown OS, skipping system dependencies"
            ;;
    esac
}

create_venv() {
    info "Creating Python virtual environment..."
    if [[ ! -d "$VENV_DIR" ]]; then
        "$PYTHON" -m venv "$VENV_DIR"
        log "Virtual environment created at $VENV_DIR"
    else
        log "Virtual environment already exists"
    fi
    
    # shellcheck disable=SC1091
    source "$VENV_DIR/bin/activate"
    
    info "Upgrading pip..."
    pip install --quiet --upgrade pip setuptools wheel
    
    info "Installing Python requirements..."
    pip install --quiet -r "$SCRIPT_DIR/requirements.txt"
    log "Python dependencies installed"
}

post_install() {
    info "Running requirements check..."
    # shellcheck disable=SC1091
    source "$VENV_DIR/bin/activate"
    python "$SCRIPT_DIR/requirements-check.py" || warn "Requirements check reported issues"
    
    chmod +x "$SCRIPT_DIR/blue_bear_v1.py" 2>/dev/null || true
    
    cat <<EOF

${GREEN}✅ Installation complete!${RESET}

To run Blue-Bear-V1:

  ${CYAN}cd $SCRIPT_DIR${RESET}
  ${CYAN}source .venv/bin/activate${RESET}
  ${CYAN}sudo python3 blue_bear_v1.py${RESET}

Note: Run with sudo for packet-sniffing / DoS detection features.

Quick commands:
  make run        - Run application
  make check      - Verify dependencies
  make test       - Run requirements check

${YELLOW}⚠️  Use only on systems you own or have permission to test.${RESET}
EOF
}

main() {
    banner
    local os
    os="$(detect_os)"
    log "Detected OS: $os"
    
    if [[ "$(id -u)" -ne 0 ]]; then
        warn "Not running as root. Some operations may need sudo."
    fi
    
    install_system_deps "$os"
    create_venv
    post_install
}

main "$@"
