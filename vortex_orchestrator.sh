#!/bin/bash
# =============================================================================
#  VORTEX FRAMEWORK — Master Terminal Orchestrator
#  vortex_orchestrator.sh
#
#  Automated Wireless Audit, Network Analysis & MITM Orchestrator
#  Designed for Cyber Security Students, Educators, and Security Researchers.
#
#  Usage: ./vortex_orchestrator.sh  (prompts once for sudo if not root)
# =============================================================================

# Ensure sbin directories are in PATH (Debian/Kali/Ubuntu non-root users omit /usr/sbin)
export PATH="/usr/local/sbin:/usr/sbin:/sbin:${PATH}"

# --- Resolve workspace directory and modules ---------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_PATH="${SCRIPT_DIR}/modules"
CONFIG_FILE="${SCRIPT_DIR}/config.conf"

# --- Source global configuration ---------------------------------------------
if [ -f "$CONFIG_FILE" ]; then
    # shellcheck source=config.conf
    source "$CONFIG_FILE"
else
    echo -e "\e[33m[!] config.conf not found at $CONFIG_FILE — using built-in defaults.\e[0m"
    WORKSPACE_DIR="${SCRIPT_DIR}/workspace"
    HS_DIR="${WORKSPACE_DIR}/handshakes"
    CAPTURES_DIR="${WORKSPACE_DIR}/captures"
    LOG_DIR="${WORKSPACE_DIR}/logs"
    REPORTS_DIR="${WORKSPACE_DIR}/reports"
    PLUGINS_DIR="${SCRIPT_DIR}/plugins"
    TRANS_LOG="${WORKSPACE_DIR}/wifite_stream.log"
    ENABLE_PLUGINS="true"
    WORDLIST="/usr/share/wordlists/rockyou.txt"
    FALLBACK_WORDLIST="/usr/share/wordlists/fasttrack.txt"
    NM_RESTART_DELAY=5
    RESCAN_DELAY=3
    DHCP_TIMEOUT=30
    WIFITE_TIMEOUT=0
    CAPLET_PATH="/tmp/vortex_runtime.cap"
    ARP_FULLDUPLEX="true"
    ENABLE_PCAP_DUMP="true"
    ENABLE_CREDENTIAL_LOG="true"
    ENABLE_WIRESHARK_STREAM="true"
    ENABLE_WIRESHARK_GUI="true"
    DEFAULT_POST_PROFILE="1"
fi

# Resolve relative workspace/plugin paths against SCRIPT_DIR
[[ "$WORKSPACE_DIR" == ./* ]] && WORKSPACE_DIR="${SCRIPT_DIR}/${WORKSPACE_DIR#./}"
[[ "$HS_DIR" == ./* ]] && HS_DIR="${SCRIPT_DIR}/${HS_DIR#./}"
[[ "$LOG_DIR" == ./* ]] && LOG_DIR="${SCRIPT_DIR}/${LOG_DIR#./}"
[[ "$TRANS_LOG" == ./* ]] && TRANS_LOG="${SCRIPT_DIR}/${TRANS_LOG#./}"
CAPTURES_DIR="${CAPTURES_DIR:-${WORKSPACE_DIR}/captures}"
REPORTS_DIR="${REPORTS_DIR:-${WORKSPACE_DIR}/reports}"
PLUGINS_DIR="${PLUGINS_DIR:-${SCRIPT_DIR}/plugins}"
[[ "$CAPTURES_DIR" == ./* ]] && CAPTURES_DIR="${SCRIPT_DIR}/${CAPTURES_DIR#./}"
[[ "$REPORTS_DIR" == ./* ]] && REPORTS_DIR="${SCRIPT_DIR}/${REPORTS_DIR#./}"
[[ "$PLUGINS_DIR" == ./* ]] && PLUGINS_DIR="${SCRIPT_DIR}/${PLUGINS_DIR#./}"

# --- Workspace Directories ---------------------------------------------------
mkdir -p "$WORKSPACE_DIR" "$HS_DIR" "$CAPTURES_DIR" "$LOG_DIR" "$REPORTS_DIR"

# Ensure all scripts have execute permissions (critical when copied to another PC)
chmod +x "${SCRIPT_DIR}/vortex_orchestrator.sh" "${MODULE_PATH}"/*.sh "${MODULE_PATH}"/*.py "${PLUGINS_DIR}"/*.sh "${PLUGINS_DIR}"/*.py 2>/dev/null || true

# --- Source all stage modules ------------------------------------------------
for module in env_check wifite_mgr network_mgr bettercap_mgr plugin_mgr; do
    module_file="${MODULE_PATH}/${module}.sh"
    if [ ! -f "$module_file" ]; then
        echo -e "\e[31m[-] CRITICAL: Module not found: $module_file\e[0m"
        exit 1
    fi
    # shellcheck source=/dev/null
    source "$module_file"
done

# =============================================================================
# SIGNAL & INTERRUPT HANDLING
# =============================================================================

CLEANUP_ACTIVE=false
BC_BG_PID=""
ORIG_IP_FORWARD=""

emergency_cleanup() {
    if [ "$CLEANUP_ACTIVE" = true ]; then
        return
    fi
    CLEANUP_ACTIVE=true

    echo -e "\n\n\e[31m[!] INTERRUPT DETECTED — Restoring network state and cleaning up...\e[0m"
    if [ -n "${BC_BG_PID:-}" ] && kill -0 "$BC_BG_PID" 2>/dev/null; then
        echo -e "\e[33m[*] Halting Bettercap (PID: $BC_BG_PID) to restore ARP caches...\e[0m"
        kill -INT "$BC_BG_PID" 2>/dev/null || kill -TERM "$BC_BG_PID" 2>/dev/null || true
        wait "$BC_BG_PID" 2>/dev/null || true
    fi
    if [ -n "${ORIG_IP_FORWARD:-}" ]; then
        sysctl -w "net.ipv4.ip_forward=${ORIG_IP_FORWARD}" >/dev/null 2>&1 || true
    fi
    if [ -n "${MONITOR_IFACE:-}" ] || [ -n "${ORIGINAL_IFACE:-}" ]; then
        teardown_monitor_mode 2>/dev/null || true
    fi
    echo -e "\e[32m[+] Interfaces restored. Vortex session ended safely.\e[0m"
    exit 0
}

# Trap signals for robust graceful cleanup
trap emergency_cleanup SIGINT SIGTERM

# =============================================================================
# UI BANNERS & HELPERS
# =============================================================================

print_banner() {
    clear
    echo -e "\e[35m"
    echo "  ╔══════════════════════════════════════════════════════════════════════╗"
    echo "  ║                                                                      ║"
    echo "  ║         🌪️   T H E   V O R T E X   F R A M E W O R K   🌪️          ║"
    echo "  ║                                                                      ║"
    echo "  ║    Automated Wireless Audit Orchestrator  •  Modular Shell Engine    ║"
    echo "  ║    Wi-Fi Recon  •  Wireshark Traffic Stream  •  Bettercap MITM       ║"
    echo "  ╚══════════════════════════════════════════════════════════════════════╝"
    echo -e "\e[0m"
}

print_stage_banner() {
    local stage="$1"
    local title="$2"
    echo ""
    echo -e "\e[35m  ╔══════════════════════════════════════════════════════════════════════╗\e[0m"
    printf "\e[35m  ║  STAGE %-2s : %-58s  ║\e[0m\n" "$stage" "$title"
    echo -e "\e[35m  ╚══════════════════════════════════════════════════════════════════════╝\e[0m"
    echo ""
}

# =============================================================================
# CLI ARGUMENTS (OPTIONAL NON-INTERACTIVE HELPERS)
# =============================================================================
CLI_WORKFLOW=""
CLI_IFACE=""
CLI_PROFILE=""
CLI_PLUGIN=""
CLI_CLEANUP=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        -w|--workflow)
            CLI_WORKFLOW="$2"
            shift 2
            ;;
        -i|--iface)
            CLI_IFACE="$2"
            shift 2
            ;;
        -p|--profile)
            CLI_PROFILE="$2"
            shift 2
            ;;
        --plugin)
            CLI_PLUGIN="$2"
            CLI_WORKFLOW="5"
            shift 2
            ;;
        --cleanup|--stop)
            CLI_CLEANUP=true
            shift
            ;;
        --list-plugins)
            discover_plugins "$PLUGINS_DIR"
            for ((i = 0; i < ${#PLUGIN_IDS[@]}; i++)); do
                printf "%-24s | %-12s | %s\n" "${PLUGIN_IDS[$i]}" "${PLUGIN_STAGES[$i]}" "${PLUGIN_NAMES[$i]}"
            done
            exit 0
            ;;
        -h|--help)
            cat <<EOF
Usage: sudo $0 [OPTIONS]

Options:
  -w, --workflow <1-5>   Run a specific workflow directly:
                           1 = Full Automated Pipeline
                           2 = Direct Network Traffic Analysis
                           3 = Wi-Fi Reconnaissance & Capture Only
                           4 = Instant Wireshark Live Dissector
                           5 = Extension Plugins & Audit Reporting
  -i, --iface <iface>    Pre-select network interface (e.g. wlan0, eth0)
  -p, --profile <1-5>    Pre-select Stage 4 profile (1=Stream, 2=MITM, 3=Passive, 4=REPL, 5=GUI)
      --plugin <id>      Execute a specific plugin from plugins/ directly
      --list-plugins     List all registered plugins and exit
      --cleanup, --stop  Halt lingering processes, tear down monitor mode, and restore NetworkManager
  -h, --help             Show this help message
EOF
            exit 0
            ;;
        *)
            shift
            ;;
    esac
done

if [ "$CLI_CLEANUP" = true ]; then
    check_privileges
    echo -e "\e[33m[*] Running Vortex emergency stop & interface recovery...\e[0m"
    for proc in bettercap wifite airodump-ng aireplay-ng; do
        pkill -INT -x "$proc" 2>/dev/null || true
    done
    sleep 1
    for proc in bettercap wifite airodump-ng aireplay-ng; do
        pkill -TERM -x "$proc" 2>/dev/null || true
    done
    if command -v iw &>/dev/null; then
        for wifi_if in $(iw dev 2>/dev/null | awk '$1=="Interface"{print $2}'); do
            if [[ "$wifi_if" != *mon* ]]; then
                export ORIGINAL_IFACE="$wifi_if"
                break
            fi
        done
    fi
    teardown_monitor_mode
    echo -e "\e[32m[+] Cleanup complete. Network state restored.\e[0m"
    exit 0
fi

# =============================================================================
# ONE-TIME PRIVILEGE ELEVATION
# If launched without root, request a single sudo/pkexec grant up front so all
# stages and workflows run seamlessly without repeated password prompts.
# =============================================================================
if [ "$EUID" -ne 0 ] && [ "${VORTEX_NO_ELEVATE:-0}" != "1" ]; then
    if [ -t 0 ] && command -v sudo &>/dev/null; then
        echo -e "\e[33m[*] Requesting one-time root access for Vortex Framework...\e[0m"
        exec sudo -E "$0" "$@"
    elif { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; } && command -v pkexec &>/dev/null; then
        exec pkexec env PATH="$PATH" "$0" "$@"
    fi
fi

# =============================================================================
# STAGE 1: ENVIRONMENT & HARDWARE AUDIT
# =============================================================================

print_banner
print_stage_banner "1" "ENVIRONMENT VALIDATION & HARDWARE PROFILING"

check_privileges
echo ""
check_dependencies
echo ""
check_wordlist
echo ""
audit_hardware

# =============================================================================
# WORKFLOW SELECTION MENU
# =============================================================================

echo -e "\n\e[35m  ╔══════════════════════════════════════════════════════════════════════╗\e[0m"
echo -e "\e[35m  ║                    SELECT AUDIT & LAB WORKFLOW                       ║\e[0m"
echo -e "\e[35m  ╚══════════════════════════════════════════════════════════════════════╝\e[0m"
echo -e "  \e[36m[1]\e[0m \e[1mFull Automated Pipeline\e[0m           — L2 Wi-Fi Crack → L3 Reconnect → L4 Traffic Audit"
echo -e "  \e[36m[2]\e[0m \e[1mDirect Network Traffic Analysis\e[0m   — Use active connection (Wi-Fi/Ethernet) for Traffic & MITM"
echo -e "  \e[36m[3]\e[0m \e[1mWi-Fi Reconnaissance & Capture\e[0m    — Wifite Only (PMKID & WPA2 Handshake capture)"
echo -e "  \e[36m[4]\e[0m \e[1mWireshark Live Packet Dissector\e[0m   — Instant real-time colorized terminal packet stream"
echo -e "  \e[36m[5]\e[0m \e[1mExtension Plugins & Reporting\e[0m     — Rogue AP, Captive Portal, BLE Recon & Audit Reports"
echo ""

if [ -n "$CLI_WORKFLOW" ]; then
    WORKFLOW_CHOICE="$CLI_WORKFLOW"
    echo -e "  \e[32m[+] Workflow selected via CLI flag: [$WORKFLOW_CHOICE]\e[0m"
else
    read -rp "  [?] Select execution workflow [1-5, default: 2]: " WORKFLOW_CHOICE
    WORKFLOW_CHOICE="${WORKFLOW_CHOICE:-2}"
fi

# =============================================================================
# WORKFLOW EXECUTION
# =============================================================================

case "$WORKFLOW_CHOICE" in
    # -------------------------------------------------------------------------
    # WORKFLOW 1: FULL AUTOMATED ATTACK PIPELINE
    # -------------------------------------------------------------------------
    1)
        if [ "$WIRELESS_AVAILABLE" != "true" ]; then
            echo -e "\n\e[31m[-] Error: Workflow 1 requires a wireless interface capable of monitor mode.\e[0m"
            echo -e "\e[33m[*] No wireless card detected. Please select Workflow [2] or [4] instead.\e[0m"
            exit 1
        fi

        echo -e "\n\e[35m[*] Target Wireless Interface Selection:\e[0m"
        while IFS= read -r iface; do
            [ -n "$iface" ] && echo -e "    \e[36m•\e[0m $iface"
        done <<< "$WIRELESS_IFS"

        if [ -n "${CLI_IFACE:-}" ]; then
            SELECTED_IFACE="$CLI_IFACE"
            echo -e "\e[32m[+] Using interface from CLI flag: $SELECTED_IFACE\e[0m"
        elif [ -n "${DEFAULT_IFACE:-}" ]; then
            SELECTED_IFACE="$DEFAULT_IFACE"
            echo -e "\e[32m[+] Using default interface from config: $SELECTED_IFACE\e[0m"
        else
            FIRST_WIFI=$(echo "$WIRELESS_IFS" | head -n 1)
            read -rp "  [?] Choose wireless interface [default: $FIRST_WIFI]: " SELECTED_IFACE
            SELECTED_IFACE="${SELECTED_IFACE:-$FIRST_WIFI}"
        fi

        if ! validate_iface_selection "$SELECTED_IFACE"; then
            echo -e "\e[31m[-] Error: '$SELECTED_IFACE' is not a recognized interface.\e[0m"
            exit 1
        fi

        export ORIGINAL_IFACE="$SELECTED_IFACE"
        echo -e "\e[32m[+] Interface locked: $SELECTED_IFACE\e[0m"

        # STAGE 2: WIRELESS TARGET ACQUISITION
        print_stage_banner "2" "AUTOMATED WIRELESS TARGET ACQUISITION (LAYER 2)"
        execute_wifite_phase "$SELECTED_IFACE" "$HS_DIR" "$TRANS_LOG"
        WIFITE_RESULT=$?

        # STAGE 3A: CREDENTIAL EXTRACTION
        print_stage_banner "3" "STREAM PARSING & DHCP LEASE ACQUISITION"
        parse_crack_logs "$TRANS_LOG"

        # Resilient recovery if credentials were not cracked
        if [ -z "$PARSED_SSID" ] || [ -z "$PARSED_PASS" ]; then
            echo -e "\n\e[33m[!] Automated cracking did not extract credentials from this run.\e[0m"
            echo -e "  \e[36m1)\e[0m Enter target SSID and passphrase manually to continue"
            echo -e "  \e[36m2)\e[0m Use current active network connection directly (Skip to Stage 4)"
            echo -e "  \e[36m3)\e[0m Exit cleanly\e[0m"
            read -rp "  [?] Choose recovery option [1-3, default: 2]: " RECOV_CHOICE
            RECOV_CHOICE="${RECOV_CHOICE:-2}"

            case "$RECOV_CHOICE" in
                1)
                    read -rp "  [?] Enter target network SSID: " PARSED_SSID
                    read -rp "  [?] Enter network passphrase : " PARSED_PASS
                    ;;
                2)
                    teardown_monitor_mode
                    print_stage_banner "4" "POST-EXPLOITATION & TRAFFIC ANALYSIS (LAYER 3)"
                    display_strategy_menu
                    if [ -n "${CLI_PROFILE:-}" ]; then
                        POST_PROFILE="$CLI_PROFILE"
                    else
                        read -rp "  [#] Select operations profile [1-5, default: ${DEFAULT_POST_PROFILE:-1}]: " POST_PROFILE
                        POST_PROFILE="${POST_PROFILE:-${DEFAULT_POST_PROFILE:-1}}"
                    fi
                    deploy_bettercap_phase "$SELECTED_IFACE" "$POST_PROFILE" "$LOG_DIR"
                    exit 0
                    ;;
                *)
                    teardown_monitor_mode
                    echo -e "\e[32m[+] Exiting cleanly.\e[0m"
                    exit 0
                    ;;
            esac
        fi

        # STAGE 3B: STATE RESTORATION
        teardown_monitor_mode

        # STAGE 3C: AUTHENTICATE TO AP
        authenticate_to_node "$SELECTED_IFACE" "$PARSED_SSID" "$PARSED_PASS"
        AUTH_RESULT=$?
        if [ "$AUTH_RESULT" -ne 0 ]; then
            echo -e "\e[31m[-] Authentication failed. Proceeding to post-exploitation on current state.\e[0m"
        fi

        display_network_status "$SELECTED_IFACE"

        # STAGE 4: POST-EXPLOITATION
        print_stage_banner "4" "POST-EXPLOITATION DIRECTIVES & TRAFFIC ANALYSIS"
        display_strategy_menu
        if [ -n "${CLI_PROFILE:-}" ]; then
            POST_PROFILE="$CLI_PROFILE"
        else
            read -rp "  [#] Select operations profile [1-5, default: ${DEFAULT_POST_PROFILE:-1}]: " POST_PROFILE
            POST_PROFILE="${POST_PROFILE:-${DEFAULT_POST_PROFILE:-1}}"
        fi
        deploy_bettercap_phase "$SELECTED_IFACE" "$POST_PROFILE" "$LOG_DIR"
        ;;

    # -------------------------------------------------------------------------
    # WORKFLOW 2: DIRECT NETWORK TRAFFIC ANALYSIS & MITM AUDIT
    # -------------------------------------------------------------------------
    2)
        print_stage_banner "DIRECT" "NETWORK TRAFFIC ANALYSIS & POST-EXPLOITATION"

        # Detect best candidate interface (one with an active IP)
        DEFAULT_ACTIVE=""
        echo -e "\e[34m[*] Available network interfaces:\e[0m"
        UNIQUE_IFS=$(echo "$ACTIVE_IFS $WIRELESS_IFS" | tr ' ' '\n' | grep -v '^$' | sort -u)
        for iface in $UNIQUE_IFS; do
            ip_val=$(ip -4 addr show dev "$iface" 2>/dev/null | awk '/inet /{print $2}' | head -n 1)
            if [ -n "$ip_val" ] && [ -z "$DEFAULT_ACTIVE" ]; then
                DEFAULT_ACTIVE="$iface"
            fi
            echo -e "    \e[36m• $iface\e[0m  [IP: ${ip_val:-none}]"
        done

        DEFAULT_ACTIVE="${CLI_IFACE:-${DEFAULT_ACTIVE:-$(echo "$ALL_IFS" | head -n 1)}}"

        if [ -n "${CLI_IFACE:-}" ]; then
            SELECTED_IFACE="$CLI_IFACE"
        else
            read -rp "  [?] Select network interface [default: $DEFAULT_ACTIVE]: " SELECTED_IFACE
            SELECTED_IFACE="${SELECTED_IFACE:-$DEFAULT_ACTIVE}"
        fi

        if ! validate_iface_selection "$SELECTED_IFACE"; then
            echo -e "\e[31m[-] Error: Interface '$SELECTED_IFACE' not found.\e[0m"
            exit 1
        fi

        display_network_status "$SELECTED_IFACE"

        display_strategy_menu
        if [ -n "${CLI_PROFILE:-}" ]; then
            POST_PROFILE="$CLI_PROFILE"
        else
            read -rp "  [#] Select operations profile [1-5, default: ${DEFAULT_POST_PROFILE:-1}]: " POST_PROFILE
            POST_PROFILE="${POST_PROFILE:-${DEFAULT_POST_PROFILE:-1}}"
        fi
        deploy_bettercap_phase "$SELECTED_IFACE" "$POST_PROFILE" "$LOG_DIR"
        ;;

    # -------------------------------------------------------------------------
    # WORKFLOW 3: WI-FI RECONNAISSANCE & CAPTURE ONLY
    # -------------------------------------------------------------------------
    3)
        if [ "$WIRELESS_AVAILABLE" != "true" ]; then
            echo -e "\n\e[31m[-] Error: Workflow 3 requires a wireless interface in monitor mode.\e[0m"
            exit 1
        fi

        FIRST_WIFI=$(echo "$WIRELESS_IFS" | head -n 1)
        if [ -n "${CLI_IFACE:-}" ]; then
            SELECTED_IFACE="$CLI_IFACE"
        else
            read -rp "  [?] Choose wireless interface [default: $FIRST_WIFI]: " SELECTED_IFACE
            SELECTED_IFACE="${SELECTED_IFACE:-$FIRST_WIFI}"
        fi

        if ! validate_iface_selection "$SELECTED_IFACE"; then
            echo -e "\e[31m[-] Error: '$SELECTED_IFACE' is not a recognized interface.\e[0m"
            exit 1
        fi

        export ORIGINAL_IFACE="$SELECTED_IFACE"
        print_stage_banner "2" "STANDALONE WIRELESS RECONNAISSANCE & CAPTURE"
        execute_wifite_phase "$SELECTED_IFACE" "$HS_DIR" "$TRANS_LOG"

        teardown_monitor_mode

        echo -e "\n\e[32m[+] Handshake capture files saved in:\e[0m \e[36m$HS_DIR\e[0m"
        ls -la "$HS_DIR" 2>/dev/null | head -n 10
        ;;

    # -------------------------------------------------------------------------
    # WORKFLOW 4: INSTANT WIRESHARK-STYLE LIVE TRAFFIC DISSECTOR
    # -------------------------------------------------------------------------
    4)
        DEFAULT_ACTIVE=""
        UNIQUE_IFS=$(echo "$ACTIVE_IFS $WIRELESS_IFS" | tr ' ' '\n' | grep -v '^$' | sort -u)
        for iface in $UNIQUE_IFS; do
            ip_val=$(ip -4 addr show dev "$iface" 2>/dev/null | awk '/inet /{print $2}' | head -n 1)
            if [ -n "$ip_val" ] && [ -z "$DEFAULT_ACTIVE" ]; then
                DEFAULT_ACTIVE="$iface"
            fi
        done
        DEFAULT_ACTIVE="${DEFAULT_ACTIVE:-$(echo "$ALL_IFS" | head -n 1)}"

        if [ -n "${CLI_IFACE:-}" ]; then
            SELECTED_IFACE="$CLI_IFACE"
        else
            read -rp "  [?] Select interface to sniff [default: $DEFAULT_ACTIVE]: " SELECTED_IFACE
            SELECTED_IFACE="${SELECTED_IFACE:-$DEFAULT_ACTIVE}"
        fi

        if ! validate_iface_selection "$SELECTED_IFACE"; then
            echo -e "\e[31m[-] Error: Interface '$SELECTED_IFACE' not found.\e[0m"
            exit 1
        fi

        echo -e "\e[32m[+] Launching live Wireshark-fidelity stream on $SELECTED_IFACE...\e[0m\n"
        deploy_bettercap_phase "$SELECTED_IFACE" "1" "$LOG_DIR"
        ;;

    # -------------------------------------------------------------------------
    # WORKFLOW 5: EXTENSION PLUGINS & AUDIT REPORT GENERATOR
    # -------------------------------------------------------------------------
    5)
        print_stage_banner "EXT" "MODULAR EXTENSION PLUGINS & AUDIT REPORTING"
        DEFAULT_ACTIVE="${CLI_IFACE:-$(echo "$ACTIVE_IFS $WIRELESS_IFS $ALL_IFS" | tr ' ' '\n' | grep -v '^$' | head -n 1)}"
        if [ -n "${CLI_PLUGIN:-}" ]; then
            discover_plugins "$PLUGINS_DIR"
            FOUND_PATH=""
            for ((i = 0; i < ${#PLUGIN_IDS[@]}; i++)); do
                if [ "${PLUGIN_IDS[$i]}" = "$CLI_PLUGIN" ]; then
                    FOUND_PATH="${PLUGIN_PATHS[$i]}"
                    break
                fi
            done
            if [ -n "$FOUND_PATH" ]; then
                execute_plugin_file "$FOUND_PATH" "$DEFAULT_ACTIVE" "$WORKSPACE_DIR" "$LOG_DIR"
            else
                echo -e "\e[31m[-] Plugin '$CLI_PLUGIN' not found.\e[0m"
                exit 1
            fi
        else
            display_plugin_menu "$DEFAULT_ACTIVE" "$WORKSPACE_DIR" "$LOG_DIR"
        fi
        ;;

    *)
        echo -e "\e[31m[-] Invalid workflow selection. Exiting.\e[0m"
        exit 1
        ;;
esac

# =============================================================================
# SESSION SUMMARY & CLEAN EXIT
# =============================================================================

echo -e "\n\e[35m  ╔══════════════════════════════════════════════════════════════════════╗\e[0m"
echo -e "\e[35m  ║                     VORTEX FRAMEWORK — SESSION END                  ║\e[0m"
echo -e "\e[35m  ╚══════════════════════════════════════════════════════════════════════╝\e[0m"
echo -e "  Logs Directory : \e[36m$LOG_DIR\e[0m"
echo -e "  PCAP Dump      : \e[36m${LOG_DIR}/vortex_capture.pcap\e[0m"
echo -e "  Handshakes     : \e[36m$HS_DIR\e[0m"
echo ""

exit 0
