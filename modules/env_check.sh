#!/bin/bash
# =============================================================================
#  VORTEX FRAMEWORK — Module 1: Environment & Hardware Auditor
#  Stage 1: Privilege verification, dependency scanning, hardware profiling.
#  Exported globals: WIRELESS_IFS, ALL_IFS, ACTIVE_IFS, WIRELESS_AVAILABLE
# =============================================================================

WIRELESS_IFS=""
ALL_IFS=""
ACTIVE_IFS=""
WIRELESS_AVAILABLE=false

# -----------------------------------------------------------------------------
# check_privileges
# Verifies the script is running as root (EUID=0).
# Exits with code 1 on failure.
# -----------------------------------------------------------------------------
check_privileges() {
    if [ "$EUID" -ne 0 ]; then
        echo -e "\e[31m[-] CRITICAL: Root privileges are required to manage interfaces and packets.\e[0m"
        echo -e "\e[33m[*] Please re-run with: sudo $0\e[0m"
        exit 1
    fi
    echo -e "\e[32m[+] Privilege check passed (running as root / EUID 0).\e[0m"
}

# -----------------------------------------------------------------------------
# check_dependencies
# Audits required and optional runtime binaries.
# -----------------------------------------------------------------------------
check_dependencies() {
    local required_tools=("wifite" "bettercap" "nmcli" "iw" "airmon-ng" "systemctl" "awk" "grep" "python3")
    local optional_tools=("tshark" "wireshark" "tcpdump")
    local missing=()

    echo -e "\e[34m[*] Auditing runtime dependencies...\e[0m"
    for tool in "${required_tools[@]}"; do
        if ! command -v "$tool" &>/dev/null; then
            missing+=("$tool")
            echo -e "\e[31m  [-] MISSING REQUIRED : $tool\e[0m"
        else
            echo -e "\e[32m  [+] OK (Core)        : $tool\e[0m"
        fi
    done

    # Check optional enhancement tools
    for tool in "${optional_tools[@]}"; do
        if command -v "$tool" &>/dev/null; then
            echo -e "\e[36m  [+] OK (Enhancement) : $tool\e[0m"
        else
            echo -e "\e[33m  [!] OPTIONAL         : $tool (not found — some visual features may use fallbacks)\e[0m"
        fi
    done

    if [ "${#missing[@]}" -ne 0 ]; then
        echo -e "\n\e[31m[-] CRITICAL: Missing essential binaries: ${missing[*]}\e[0m"
        echo -e "\e[33m[*] Remedy:\e[0m"
        echo -e "\e[33m    sudo apt update && sudo apt install -y \\\e[0m"
        echo -e "\e[33m      wifite bettercap network-manager iw wireless-tools aircrack-ng python3 tshark wireshark\e[0m"
        exit 1
    fi

    echo -e "\e[32m[+] All core dependencies satisfied.\e[0m"
}

# -----------------------------------------------------------------------------
# check_wordlist
# Validates the wordlist path; handles compressed rockyou.txt.gz automatically.
# -----------------------------------------------------------------------------
check_wordlist() {
    echo -e "\e[34m[*] Auditing password cracking dictionary...\e[0m"

    # Check if primary exists uncompressed
    if [ -f "$WORDLIST" ]; then
        echo -e "\e[32m[+] Wordlist verified: $WORDLIST\e[0m"
        return 0
    fi

    # Check if compressed rockyou.txt.gz exists
    if [ -f "${WORDLIST}.gz" ]; then
        echo -e "\e[33m[!] Found compressed dictionary: ${WORDLIST}.gz\e[0m"
        echo -e "\e[34m[*] Automatically decompressing to ${WORDLIST}...\e[0m"
        if gunzip -k "${WORDLIST}.gz" 2>/dev/null; then
            echo -e "\e[32m[+] Successfully unpacked wordlist: $WORDLIST\e[0m"
            return 0
        elif gunzip -c "${WORDLIST}.gz" > "/tmp/rockyou.txt" 2>/dev/null; then
            WORDLIST="/tmp/rockyou.txt"
            echo -e "\e[32m[+] Successfully unpacked wordlist to: $WORDLIST\e[0m"
            return 0
        else
            echo -e "\e[33m[!] Could not decompress rockyou.txt.gz; checking fallbacks...\e[0m"
        fi
    fi

    # Check fallback wordlist
    if [ -n "$FALLBACK_WORDLIST" ] && [ -f "$FALLBACK_WORDLIST" ]; then
        echo -e "\e[33m[*] Falling back to: $FALLBACK_WORDLIST\e[0m"
        WORDLIST="$FALLBACK_WORDLIST"
        return 0
    fi

    # Check common alternative locations
    local alternatives=(
        "/usr/share/wordlists/fasttrack.txt"
        "/usr/share/wordlists/wifite.txt"
        "/usr/share/dict/wordlist-probable.txt"
        "/usr/share/john/password.lst"
    )

    for alt in "${alternatives[@]}"; do
        if [ -f "$alt" ]; then
            echo -e "\e[33m[*] Found alternative dictionary: $alt\e[0m"
            WORDLIST="$alt"
            return 0
        fi
    done

    echo -e "\e[33m[!] No wordlists found in /usr/share/wordlists.\e[0m"
    echo -e "\e[33m[*] WPA cracking will be skipped unless a dictionary is provided.\e[0m"
}

# -----------------------------------------------------------------------------
# audit_hardware
# Scans system for wireless interfaces and active IP connections.
# Resilient: does NOT crash if only Ethernet/VM adapters are present!
# -----------------------------------------------------------------------------
audit_hardware() {
    echo -e "\e[34m[*] Profiling system network hardware & adapters...\e[0m"

    # Capture all active IPv4 interfaces
    ACTIVE_IFS=$(ip -o -4 addr show 2>/dev/null | awk '{print $2}' | grep -v '^lo$' | sort -u)

    # Capture all link interfaces (with /sys/class/net fallback)
    ALL_IFS=$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep -v '^lo$' | sort -u)
    if [ -z "$ALL_IFS" ] && [ -d /sys/class/net ]; then
        ALL_IFS=$(ls -1 /sys/class/net 2>/dev/null | grep -v '^lo$' | sort -u)
    fi

    # Check for wireless cards via `iw dev`, with /sys/class/net/*/wireless fallback
    local iw_output
    iw_output=$(iw dev 2>/dev/null)

    if [ -n "$iw_output" ]; then
        WIRELESS_IFS=$(echo "$iw_output" | awk '$1=="Interface" {print $2}')
    fi
    if [ -z "$WIRELESS_IFS" ] && [ -d /sys/class/net ]; then
        WIRELESS_IFS=$(for d in /sys/class/net/*/wireless /sys/class/net/*/phy80211; do
            [ -e "$d" ] && basename "$(dirname "$d")"
        done | sort -u)
    fi

    if [ -n "$WIRELESS_IFS" ]; then
        WIRELESS_AVAILABLE=true
        echo -e "\e[32m[+] Wireless hardware detected:\e[0m"
        while IFS= read -r iface; do
            [ -z "$iface" ] && continue
            local mode
            mode=$(iw dev "$iface" info 2>/dev/null | awk '/type/{print $2}')
            local ip_addr
            ip_addr=$(ip -4 addr show dev "$iface" 2>/dev/null | awk '/inet /{print $2}' | head -n 1)
            echo -e "\e[36m    • $iface\e[0m  [mode: ${mode:-managed}]  [IP: ${ip_addr:-none}]"
        done <<< "$WIRELESS_IFS"
    else
        WIRELESS_AVAILABLE=false
        echo -e "\e[33m[!] Note: No wireless interfaces detected (iw dev).\e[0m"
        echo -e "\e[33m[*] Layer 2 wireless attacks (Wifite) require a wireless card.\e[0m"
        echo -e "\e[32m[+] Standard network interfaces available for Traffic Analysis & MITM:\e[0m"
        for iface in $ACTIVE_IFS; do
            local ip_addr
            ip_addr=$(ip -4 addr show dev "$iface" 2>/dev/null | awk '/inet /{print $2}' | head -n 1)
            echo -e "\e[36m    • $iface\e[0m  [IP: ${ip_addr:-none}]"
        done
    fi

    if [ -z "$WIRELESS_IFS" ] && [ -z "$ACTIVE_IFS" ]; then
        echo -e "\e[31m[-] CRITICAL: No network interfaces (wireless or wired) detected.\e[0m"
        exit 1
    fi
}

# -----------------------------------------------------------------------------
# validate_iface_selection <iface>
# Returns 0 if <iface> is valid in either WIRELESS_IFS or ALL_IFS.
# -----------------------------------------------------------------------------
validate_iface_selection() {
    local selected="$1"
    [ -z "$selected" ] && return 1

    for iface in $WIRELESS_IFS $ALL_IFS; do
        if [ "$iface" = "$selected" ]; then
            return 0
        fi
    done
    return 1
}
