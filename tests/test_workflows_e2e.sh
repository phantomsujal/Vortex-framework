#!/bin/bash
# =============================================================================
#  VORTEX FRAMEWORK — End-to-End Workflow Verification Harness
#  Exercises Stage 1–4 modules, all 5 workflows, Bettercap strategies 1–4,
#  monitor-mode setup/teardown, credential extraction, and signal cleanup
#  using isolated mock hardware shims in a temp directory.
# =============================================================================

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

SHIM_BIN="${TMP_DIR}/bin"
WS_DIR="${TMP_DIR}/workspace"
HS_DIR="${WS_DIR}/handshakes"
LOG_DIR="${WS_DIR}/logs"
TRANS_LOG="${WS_DIR}/wifite_stream.log"
CAPLET_PATH="${TMP_DIR}/vortex_runtime.cap"
STATE_LOG="${TMP_DIR}/calls.log"
WORDLIST_FILE="${TMP_DIR}/mock_rockyou.txt"

mkdir -p "$SHIM_BIN" "$HS_DIR" "$LOG_DIR"
printf "password123\nSummer2026!\n" > "$WORDLIST_FILE"
touch "$STATE_LOG"

# --- Mock System Binaries ----------------------------------------------------
cat > "${SHIM_BIN}/iw" <<'EOF'
#!/bin/bash
echo "iw $*" >> "$VORTEX_TEST_LOG"
if [ "${1:-}" = "dev" ] && [ -z "${2:-}" ]; then
    echo "phy#0"
    echo -e "\tInterface wlan0"
    echo -e "\t\tifindex 3"
    echo -e "\t\ttype managed"
    if [ -f "${VORTEX_TEST_TMP}/mon_active" ]; then
        echo -e "\tInterface wlan0mon"
        echo -e "\t\ttype monitor"
    fi
elif [ "${1:-}" = "dev" ] && [ "${3:-}" = "info" ]; then
    if [ "${2:-}" = "wlan0mon" ]; then
        echo -e "\tInterface wlan0mon\n\ttype monitor"
    else
        echo -e "\tInterface wlan0\n\ttype managed"
    fi
elif [ "${1:-}" = "dev" ] && [ "${3:-}" = "del" ]; then
    rm -f "${VORTEX_TEST_TMP}/mon_active"
fi
EOF

cat > "${SHIM_BIN}/ip" <<'EOF'
#!/bin/bash
echo "ip $*" >> "$VORTEX_TEST_LOG"
if [[ "$*" == *"link show"* ]]; then
    echo "1: lo: <LOOPBACK,UP> mtu 65536"
    echo "2: eth0: <BROADCAST,UP> mtu 1500"
    echo "3: wlan0: <BROADCAST,UP> mtu 1500"
elif [[ "$*" == *"-o -4 addr show"* ]]; then
    echo "2: eth0    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0"
elif [[ "$*" == *"-4 addr show dev"* ]]; then
    echo "    inet 192.168.50.42/24 brd 192.168.50.255 scope global wlan0"
elif [[ "$*" == *"route show dev"* ]]; then
    echo "default via 192.168.50.1 dev wlan0"
elif [[ "$*" == *"neigh show"* ]]; then
    echo "192.168.50.1 dev wlan0 lladdr 00:11:22:33:44:55 REACHABLE"
fi
EOF

cat > "${SHIM_BIN}/airmon-ng" <<'EOF'
#!/bin/bash
echo "airmon-ng $*" >> "$VORTEX_TEST_LOG"
case "${1:-}" in
    check) echo "Killing interfering processes..." ;;
    start)
        touch "${VORTEX_TEST_TMP}/mon_active"
        echo "(mac80211 monitor mode vif enabled for [phy0]${2:-wlan0} on [phy0]${2:-wlan0}mon)"
        ;;
    stop)
        rm -f "${VORTEX_TEST_TMP}/mon_active"
        echo "(mac80211 monitor mode disabled)"
        ;;
esac
EOF

cat > "${SHIM_BIN}/wifite" <<'EOF'
#!/bin/bash
echo "wifite $*" >> "$VORTEX_TEST_LOG"
cat > "${PWD}/cracked.txt" <<CSV
Date,Target BSSID,Target ESSID,Encrypted?,Key
2026-12-16,00:11:22:33:44:55,Lab_Guest_AP,WPA2,Summer2026!
CSV
touch "${VORTEX_TEST_TMP}/workspace/handshakes/handshake_Lab_Guest_AP.cap"
EOF

cat > "${SHIM_BIN}/nmcli" <<'EOF'
#!/bin/bash
echo "nmcli $*" >> "$VORTEX_TEST_LOG"
if [ "${1:-}" = "-t" ]; then
    echo "OtherProfile"
elif [[ "$*" == *"dev wifi connect"* ]]; then
    echo "Device 'wlan0' successfully activated."
fi
EOF

cat > "${SHIM_BIN}/systemctl" <<'EOF'
#!/bin/bash
echo "systemctl $*" >> "$VORTEX_TEST_LOG"
EOF

cat > "${SHIM_BIN}/bettercap" <<'EOF'
#!/bin/bash
echo "bettercap $*" >> "$VORTEX_TEST_LOG"
if [[ "$*" == *"-silent"* ]]; then
    trap 'exit 0' INT TERM
    sleep 4 &
    wait $! || true
fi
EOF

cat > "${SHIM_BIN}/tshark" <<'EOF'
#!/bin/bash
echo "tshark $*" >> "$VORTEX_TEST_LOG"
if [ "${1:-}" = "--version" ]; then
    echo "TShark (Wireshark) 4.6.6."
    exit 0
fi
echo -e "1\t0.000100\t192.168.50.42\t192.168.50.1\tDNS\t74\tStandard query A example.com"
EOF

cat > "${SHIM_BIN}/sysctl" <<'EOF'
#!/bin/bash
echo "sysctl $*" >> "$VORTEX_TEST_LOG"
EOF

chmod +x "${SHIM_BIN}"/*

export PATH="${SHIM_BIN}:${PATH}"
export VORTEX_TEST_LOG="$STATE_LOG"
export VORTEX_TEST_TMP="$TMP_DIR"
export WORKSPACE_DIR="$WS_DIR"
export HS_DIR="$HS_DIR"
export LOG_DIR="$LOG_DIR"
export TRANS_LOG="$TRANS_LOG"
export CAPLET_PATH="$CAPLET_PATH"
export PLUGINS_DIR="${ROOT_DIR}/plugins"
export WORDLIST="$WORDLIST_FILE"
export NM_RESTART_DELAY=0
export RESCAN_DELAY=0
export DHCP_TIMEOUT=4
export ENABLE_WIRESHARK_STREAM="false"
export ENABLE_WIRESHARK_GUI="false"
export ENABLE_PCAP_DUMP="true"
export ENABLE_CREDENTIAL_LOG="true"
export ARP_FULLDUPLEX="true"

# Source all modules
source "${ROOT_DIR}/modules/env_check.sh"
source "${ROOT_DIR}/modules/wifite_mgr.sh"
source "${ROOT_DIR}/modules/network_mgr.sh"
source "${ROOT_DIR}/modules/bettercap_mgr.sh"
source "${ROOT_DIR}/modules/plugin_mgr.sh"

echo "=== [1] Stage 1: Dependencies, Wordlist & Hardware Audit ==="
check_dependencies >/dev/null
check_wordlist >/dev/null
audit_hardware >/dev/null
[ "$WIRELESS_AVAILABLE" = "true" ]
validate_iface_selection "wlan0"
validate_iface_selection "eth0"

echo "=== [2] Workflow 1 & 3: Wifite Recon -> Crack Parse -> Teardown -> DHCP Connect ==="
export ORIGINAL_IFACE="wlan0"
execute_wifite_phase "wlan0" "$HS_DIR" "$TRANS_LOG" >/dev/null
[ "$MONITOR_IFACE" = "wlan0mon" ]
parse_crack_logs "$TRANS_LOG" >/dev/null
[ "$PARSED_SSID" = "Lab_Guest_AP" ]
[ "$PARSED_PASS" = "Summer2026!" ]
teardown_monitor_mode >/dev/null
authenticate_to_node "wlan0" "$PARSED_SSID" "$PARSED_PASS" >/dev/null
[ "$ASSIGNED_IP" = "192.168.50.42" ]
display_network_status "wlan0" >/dev/null

echo "=== [3] Workflow 2 & 4: Stage 4 Profiles 1 (Stream), 2 (MITM), 3 (Passive), 4 (REPL) ==="
deploy_bettercap_phase "wlan0" "1" "$LOG_DIR" >/dev/null
deploy_bettercap_phase "wlan0" "2" "$LOG_DIR" >/dev/null
grep -q "arp.spoof on" "$CAPLET_PATH"
grep -q "http.proxy.sslstrip true" "$CAPLET_PATH"
grep -q "sysctl -w net.ipv4.ip_forward=1" "$STATE_LOG"
deploy_bettercap_phase "wlan0" "3" "$LOG_DIR" >/dev/null
deploy_bettercap_phase "wlan0" "4" "$LOG_DIR" >/dev/null

echo "=== [4] Workflow 5: Plugin Discovery & Hook Execution ==="
discover_plugins "$PLUGINS_DIR"
[ "${#PLUGIN_IDS[@]}" -eq 4 ]
run_plugin_hooks "post_session" "wlan0" "$WS_DIR" "$LOG_DIR" >/dev/null
ls "${WS_DIR}/reports/"*.json >/dev/null

echo "=== [5] Verify Web Lifecycle Manager (vortex_web.sh start/status/stop) ==="
# Run in subshell so we test real Flask server bind, healthcheck, and clean stop
"${ROOT_DIR}/vortex_web.sh" start >/dev/null
"${ROOT_DIR}/vortex_web.sh" status >/dev/null
curl -fsS "http://127.0.0.1:1337/api/health" | grep -q '"status":"ok"'
curl -fsS "http://127.0.0.1:1337/" | grep -q "VORTEX"
curl -fsS "http://127.0.0.1:1337/bettercap" | grep -q "BETTERCAP"
"${ROOT_DIR}/vortex_web.sh" stop >/dev/null
if "${ROOT_DIR}/vortex_web.sh" status >/dev/null 2>&1; then
    echo "ERROR: Server still running after stop"
    exit 1
fi

echo "=== [6] Verify CLI Flags (--help, --list-plugins, non-root guard) ==="
bash "${ROOT_DIR}/vortex_orchestrator.sh" --help | grep -q "\-\-cleanup"
bash "${ROOT_DIR}/vortex_orchestrator.sh" --list-plugins | grep -q "report_generator"
if bash "${ROOT_DIR}/vortex_orchestrator.sh" >/dev/null 2>&1; then
    echo "ERROR: Expected non-root invocation to exit non-zero"
    exit 1
fi

echo "[+] ALL 5 WORKFLOWS, STAGE 4 PROFILES, PLUGINS & WEB LIFECYCLE VERIFIED!"
