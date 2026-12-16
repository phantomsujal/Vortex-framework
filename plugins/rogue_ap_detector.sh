#!/bin/bash
# VORTEX_PLUGIN_ID: rogue_ap_detector
# VORTEX_PLUGIN_NAME: Rogue AP & Evil Twin Detector
# VORTEX_PLUGIN_DESC: Scans nearby 802.11 beacons for duplicate SSIDs, multi-BSSID anomalies, and encryption downgrades.
# VORTEX_PLUGIN_STAGE: recon
# VORTEX_PLUGIN_VERSION: 1.0.0

set -u

IFACE="${VORTEX_IFACE:-}"
WORKSPACE="${VORTEX_WORKSPACE:-./workspace}"
LOG_DIR="${VORTEX_LOG_DIR:-}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface) IFACE="$2"; shift 2 ;;
        --workspace) WORKSPACE="$2"; shift 2 ;;
        --log-dir) LOG_DIR="$2"; shift 2 ;;
        *) shift ;;
    esac
done

LOG_DIR="${LOG_DIR:-${WORKSPACE}/logs}"

mkdir -p "$LOG_DIR"
REPORT_FILE="${LOG_DIR}/rogue_ap_report.json"

echo -e "\e[34m[*] [Rogue AP Detector] Initializing 802.11 Evil Twin audit...\e[0m"

# Auto-detect wireless interface if not provided
if [ -z "$IFACE" ] && command -v iw &>/dev/null; then
    IFACE=$(iw dev 2>/dev/null | awk '$1=="Interface"{print $2}' | head -n 1)
fi

if [ -z "$IFACE" ]; then
    echo -e "\e[33m[!] No wireless interface available for Rogue AP scan.\e[0m"
    python3 - "$REPORT_FILE" <<'PYEOF'
import json, sys
from datetime import datetime, timezone
with open(sys.argv[1], "w") as f:
    json.dump({
        "plugin": "rogue_ap_detector",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "skipped",
        "reason": "No wireless interface detected",
        "access_points": [],
        "alerts": []
    }, f, indent=2)
PYEOF
    exit 0
fi

echo -e "\e[34m[*] Scanning RF spectrum on interface: \e[36m$IFACE\e[0m"

RAW_SCAN=""
if command -v nmcli &>/dev/null; then
    nmcli dev wifi rescan ifname "$IFACE" 2>/dev/null || true
    sleep 2
    RAW_SCAN=$(nmcli -t -f SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi list ifname "$IFACE" 2>/dev/null || true)
fi

python3 - "$IFACE" "$REPORT_FILE" "$RAW_SCAN" <<'PYEOF'
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone

iface = sys.argv[1]
report_file = sys.argv[2]
raw_scan = sys.argv[3]

aps = []
for line in raw_scan.splitlines():
    line = line.strip()
    if not line:
        continue
    mac_match = re.search(r'([0-9A-Fa-f]{2}\\?:){5}[0-9A-Fa-f]{2}', line)
    if mac_match:
        raw_bssid = mac_match.group(0)
        bssid = raw_bssid.replace("\\", "").upper()
        idx = line.index(raw_bssid)
        ssid = line[:idx].rstrip(":").replace("\\:", ":") or "<hidden>"
        rest = line[idx + len(raw_bssid):].lstrip(":").split(":")
        aps.append({
            "ssid": ssid,
            "bssid": bssid,
            "oui": bssid[:8],
            "channel": rest[0] if len(rest) > 0 else "?",
            "signal": rest[1] if len(rest) > 1 else "?",
            "security": ":".join(rest[2:]) if len(rest) > 2 else "OPEN",
        })

by_ssid = defaultdict(list)
for ap in aps:
    if ap["ssid"] != "<hidden>":
        by_ssid[ap["ssid"]].append(ap)

alerts = []
for ssid, group in by_ssid.items():
    securities = {a["security"] or "OPEN" for a in group}
    ouis = {a["oui"] for a in group}
    if len(group) > 1 and len(securities) > 1:
        alerts.append({
            "severity": "HIGH",
            "type": "ENCRYPTION_DOWNGRADE_EVIL_TWIN",
            "ssid": ssid,
            "detail": f"SSID '{ssid}' broadcasts mixed security modes: {sorted(securities)}",
            "bssids": [a["bssid"] for a in group],
        })
    elif len(group) > 1 and len(ouis) > 1:
        alerts.append({
            "severity": "MEDIUM",
            "type": "MULTI_VENDOR_DUPLICATE_SSID",
            "ssid": ssid,
            "detail": f"SSID '{ssid}' detected from multiple hardware OUIs: {sorted(ouis)}",
            "bssids": [a["bssid"] for a in group],
        })

report = {
    "plugin": "rogue_ap_detector",
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "interface": iface,
    "status": "completed",
    "ap_count": len(aps),
    "alert_count": len(alerts),
    "access_points": aps,
    "alerts": alerts,
}

with open(report_file, "w") as f:
    json.dump(report, f, indent=2)

print(f"[+] Scanned {len(aps)} AP(s) on {iface}. Alerts raised: {len(alerts)}")
for a in alerts:
    print(f"  [!] [{a['severity']}] {a['type']}: {a['detail']}")
print(f"[+] Report written to: {report_file}")
PYEOF
