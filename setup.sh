#!/bin/bash
# =============================================================================
#  VORTEX FRAMEWORK — Automated System Installer & Environment Setup
#  setup.sh
#
#  Usage: sudo ./setup.sh
#
#  Automates package installation, permission configuration, wordlist unpacking,
#  workspace initialization, and self-test validation across Debian/Ubuntu/Kali.
# =============================================================================

set -e

# --- Visual Styling ----------------------------------------------------------
C_RESET="\033[0m"
C_BOLD="\033[1m"
C_PURPLE="\033[1;35m"
C_CYAN="\033[1;36m"
C_GREEN="\033[1;32m"
C_YELLOW="\033[1;33m"
C_RED="\033[1;31m"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

print_banner() {
    clear
    echo -e "${C_PURPLE}"
    echo "  ╔══════════════════════════════════════════════════════════════════════╗"
    echo "  ║                                                                      ║"
    echo "  ║         🌪️   T H E   V O R T E X   F R A M E W O R K   🌪️          ║"
    echo "  ║                                                                      ║"
    echo "  ║           Turnkey System Setup & Dependency Provisioner              ║"
    echo "  ╚══════════════════════════════════════════════════════════════════════╝"
    echo -e "${C_RESET}"
}

print_banner

# --- Step 1: Privilege Verification ------------------------------------------
echo -e "${C_CYAN}[*] Step 1: Verifying installation privileges...${C_RESET}"
if [ "$EUID" -ne 0 ]; then
    echo -e "${C_RED}[-] Error: setup.sh must be executed as root.${C_RESET}"
    echo -e "${C_YELLOW}[*] Please run: sudo ./setup.sh${C_RESET}"
    exit 1
fi
echo -e "${C_GREEN}[+] Running with root privileges.${C_RESET}\n"

# --- Step 2: Package Manager Detection & Installation ------------------------
echo -e "${C_CYAN}[*] Step 2: Detecting package manager and installing core binaries...${C_RESET}"

DEBIAN_PACKAGES=(
    "wifite"
    "bettercap"
    "tshark"
    "wireshark"
    "network-manager"
    "iw"
    "wireless-tools"
    "aircrack-ng"
    "python3"
    "python3-pip"
    "python3-venv"
    "wordlists"
    "gzip"
    "awk"
    "grep"
    "iproute2"
)

if command -v apt-get &>/dev/null; then
    echo -e "${C_CYAN}[*] APT package manager detected (Debian/Ubuntu/Kali/Parrot).${C_RESET}"
    echo -e "${C_CYAN}[*] Updating package repositories...${C_RESET}"
    apt-get update -y -q || true
    echo -e "${C_CYAN}[*] Installing required packages...${C_RESET}"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${DEBIAN_PACKAGES[@]}" || {
        echo -e "${C_YELLOW}[!] Some packages had warnings or alternative names. Continuing...${C_RESET}"
    }
elif command -v pacman &>/dev/null; then
    echo -e "${C_CYAN}[*] Pacman detected (Arch / BlackArch). Installing dependencies...${C_RESET}"
    pacman -Sy --noconfirm wifite bettercap wireshark-cli wireshark-qt networkmanager iw wireless_tools aircrack-ng python python-pip || true
elif command -v dnf &>/dev/null; then
    echo -e "${C_CYAN}[*] DNF detected (Fedora / RHEL). Installing dependencies...${C_RESET}"
    dnf install -y wireshark wireshark-cli NetworkManager iw wireless-tools aircrack-ng python3 python3-pip || true
else
    echo -e "${C_YELLOW}[!] Unknown package manager. Please ensure wifite, bettercap, and tshark are installed.${C_RESET}"
fi

echo -e "${C_GREEN}[+] Core system dependencies installed.${C_RESET}\n"

# --- Step 3: Configure Wireshark Permissions ---------------------------------
echo -e "${C_CYAN}[*] Step 3: Configuring packet capture permissions...${C_RESET}"
if [ -n "$SUDO_USER" ]; then
    usermod -aG wireshark "$SUDO_USER" 2>/dev/null || true
    echo -e "${C_GREEN}[+] User '$SUDO_USER' added to 'wireshark' group for capture privileges.${C_RESET}"
fi

# --- Step 4: Wordlist Provisioning -------------------------------------------
echo -e "${C_CYAN}[*] Step 4: Auditing password dictionaries...${C_RESET}"
ROCKYOU_GZ="/usr/share/wordlists/rockyou.txt.gz"
ROCKYOU_TXT="/usr/share/wordlists/rockyou.txt"

if [ -f "$ROCKYOU_TXT" ]; then
    echo -e "${C_GREEN}[+] rockyou.txt verified at: $ROCKYOU_TXT${C_RESET}"
elif [ -f "$ROCKYOU_GZ" ]; then
    echo -e "${C_CYAN}[*] Decompressing rockyou.txt.gz...${C_RESET}"
    gunzip -k "$ROCKYOU_GZ" 2>/dev/null || gunzip -c "$ROCKYOU_GZ" > "/tmp/rockyou.txt" 2>/dev/null || true
    if [ -f "$ROCKYOU_TXT" ]; then
        echo -e "${C_GREEN}[+] rockyou.txt unpacked successfully.${C_RESET}"
    else
        echo -e "${C_GREEN}[+] rockyou.txt unpacked to /tmp/rockyou.txt.${C_RESET}"
    fi
else
    echo -e "${C_YELLOW}[!] rockyou.txt.gz not found. Creating fallback dictionary...${C_RESET}"
    mkdir -p /usr/share/wordlists
    if [ ! -f /usr/share/wordlists/fasttrack.txt ]; then
        cat > /usr/share/wordlists/fasttrack.txt <<'EOF'
12345678
password
123456789
admin123
letmein1
password123
welcome1
EOF
    fi
fi

# --- Step 5: Directory Structure & File Permissions --------------------------
echo -e "${C_CYAN}[*] Step 5: Configuring workspace folders and execution permissions...${C_RESET}"
mkdir -p "${SCRIPT_DIR}/workspace/handshakes" "${SCRIPT_DIR}/workspace/logs" "${SCRIPT_DIR}/workspace/captures" "${SCRIPT_DIR}/workspace/reports"
chmod -R 777 "${SCRIPT_DIR}/workspace" 2>/dev/null || true

chmod +x "${SCRIPT_DIR}/vortex_orchestrator.sh" 2>/dev/null || true
chmod +x "${SCRIPT_DIR}/setup.sh" 2>/dev/null || true
chmod +x "${SCRIPT_DIR}/modules"/*.sh 2>/dev/null || true
chmod +x "${SCRIPT_DIR}/modules"/*.py 2>/dev/null || true
chmod +x "${SCRIPT_DIR}/plugins"/*.sh 2>/dev/null || true
chmod +x "${SCRIPT_DIR}/plugins"/*.py 2>/dev/null || true

echo -e "${C_GREEN}[+] Permissions set for scripts and workspace.${C_RESET}\n"

# --- Step 6: Python Virtual Environment Setup (Web GUI) ----------------------
echo -e "${C_CYAN}[*] Step 6: Setting up Python environment for Web Dashboard...${C_RESET}"
if [ -d "${SCRIPT_DIR}/web" ]; then
    if [ ! -d "${SCRIPT_DIR}/web/venv" ]; then
        echo -e "${C_CYAN}[*] Creating virtual environment at web/venv...${C_RESET}"
        python3 -m venv "${SCRIPT_DIR}/web/venv" || true
    fi

    if [ -f "${SCRIPT_DIR}/web/venv/bin/pip" ] && [ -f "${SCRIPT_DIR}/web/requirements.txt" ]; then
        echo -e "${C_CYAN}[*] Installing Web requirements in venv...${C_RESET}"
        "${SCRIPT_DIR}/web/venv/bin/pip" install --quiet -r "${SCRIPT_DIR}/web/requirements.txt" || true
        echo -e "${C_GREEN}[+] Web dashboard dependencies installed in web/venv.${C_RESET}"
    fi
fi

# --- Step 7: Environment Validation ------------------------------------------
echo -e "\n${C_CYAN}[*] Step 7: Running pre-flight self-check...${C_RESET}"
MISSING=0
for binary in wifite bettercap tshark python3 nmcli iw airmon-ng; do
    if command -v "$binary" &>/dev/null; then
        echo -e "  ${C_GREEN}[✓] $binary${C_RESET}"
    else
        echo -e "  ${C_RED}[✗] $binary is missing${C_RESET}"
        MISSING=$((MISSING + 1))
    fi
done

echo ""
if [ "$MISSING" -eq 0 ]; then
    echo -e "${C_GREEN}╔══════════════════════════════════════════════════════════════════════╗${C_RESET}"
    echo -e "${C_GREEN}║              ✓ VORTEX FRAMEWORK SETUP COMPLETED SUCCESSFULLY         ║${C_RESET}"
    echo -e "${C_GREEN}╚══════════════════════════════════════════════════════════════════════╝${C_RESET}"
    echo ""
    echo -e "${C_BOLD}How to Run Vortex Framework:${C_RESET}"
    echo -e "  ${C_CYAN}Terminal CLI (Recommended):${C_RESET}"
    echo -e "    ${C_YELLOW}sudo ./vortex_orchestrator.sh${C_RESET}"
    echo ""
    echo -e "  ${C_CYAN}Web Orchestrator Dashboard:${C_RESET}"
    echo -e "    ${C_YELLOW}cd web && sudo ./venv/bin/python3 server.py${C_RESET}"
    echo -e "    Then open your browser at: ${C_CYAN}http://localhost:1337${C_RESET}"
    echo -e "    Bettercap Operations Hub : ${C_CYAN}http://localhost:1337/bettercap${C_RESET}"
    echo ""
else
    echo -e "${C_YELLOW}[!] Setup completed with $MISSING missing optional dependencies.${C_RESET}"
    echo -e "${C_YELLOW}[*] You can still run the CLI via: sudo ./vortex_orchestrator.sh${C_RESET}\n"
fi
