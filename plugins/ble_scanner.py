#!/usr/bin/env python3
# VORTEX_PLUGIN_ID: ble_scanner
# VORTEX_PLUGIN_NAME: Bluetooth Low Energy (BLE) Reconnaissance
# VORTEX_PLUGIN_DESC: Discovers nearby BLE peripherals, MAC addresses, RSSI, and adapter capabilities.
# VORTEX_PLUGIN_STAGE: recon
# VORTEX_PLUGIN_VERSION: 1.0.0

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

PLUGIN_META = {
    "id": "ble_scanner",
    "name": "Bluetooth Low Energy (BLE) Reconnaissance",
    "desc": "Discovers nearby BLE peripherals, MAC addresses, RSSI, and adapter capabilities.",
    "stage": "recon",
    "version": "1.0.0",
}


def detect_hci_adapters():
    adapters = []
    bt_sys = "/sys/class/bluetooth"
    if os.path.isdir(bt_sys):
        for entry in sorted(os.listdir(bt_sys)):
            if entry.startswith("hci"):
                addr_path = os.path.join(bt_sys, entry, "address")
                addr = "unknown"
                if os.path.exists(addr_path):
                    try:
                        with open(addr_path) as f:
                            addr = f.read().strip()
                    except OSError:
                        pass
                adapters.append({"adapter": entry, "mac": addr})
    return adapters


def scan_ble_devices(duration=5):
    devices = {}
    btctl = shutil.which("bluetoothctl")
    if not btctl:
        return [], "bluetoothctl not installed"

    try:
        proc = subprocess.run(
            [btctl, "--timeout", str(duration), "scan", "on"],
            capture_output=True,
            text=True,
            timeout=duration + 4,
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        for line in combined.splitlines():
            m = re.search(r'Device\s+([0-9A-Fa-f:]{17})\s+(.*)', line)
            if m:
                mac = m.group(1).upper()
                name = m.group(2).strip()
                devices[mac] = {"mac": mac, "name": name or "<unknown>"}

        listed = subprocess.run(
            [btctl, "devices"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        for line in (listed.stdout or "").splitlines():
            m = re.search(r'Device\s+([0-9A-Fa-f:]{17})\s+(.*)', line)
            if m:
                mac = m.group(1).upper()
                name = m.group(2).strip()
                if mac not in devices:
                    devices[mac] = {"mac": mac, "name": name or "<unknown>"}
    except Exception as e:
        return list(devices.values()), str(e)

    return list(devices.values()), None


def main():
    parser = argparse.ArgumentParser(description=PLUGIN_META["name"])
    parser.add_argument("--iface", default="", help="Optional interface context")
    parser.add_argument("--workspace", default="./workspace")
    parser.add_argument("--log-dir", default="")
    parser.add_argument("--duration", type=int, default=4, help="Scan duration in seconds")
    parser.add_argument("--meta", action="store_true", help="Print plugin metadata as JSON")
    args = parser.parse_args()

    if args.meta:
        print(json.dumps(PLUGIN_META))
        return 0

    log_dir = args.log_dir or os.path.join(args.workspace, "logs")
    os.makedirs(log_dir, exist_ok=True)
    report_path = os.path.join(log_dir, "ble_scan.json")

    print("[*] [BLE Scanner] Auditing local Bluetooth HCI adapters...")
    adapters = detect_hci_adapters()

    if not adapters:
        print("[!] No Bluetooth HCI adapter detected on host (/sys/class/bluetooth empty).")
        report = {
            "plugin": PLUGIN_META["id"],
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": "skipped",
            "reason": "No Bluetooth HCI adapter detected",
            "adapters": [],
            "devices": [],
        }
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[+] Report written to: {report_path}")
        return 0

    print(f"[+] Found {len(adapters)} Bluetooth adapter(s): {', '.join(a['adapter'] for a in adapters)}")
    print(f"[*] Scanning for nearby BLE peripherals ({args.duration}s)...")
    devices, err = scan_ble_devices(duration=args.duration)

    report = {
        "plugin": PLUGIN_META["id"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "completed" if not err else "partial",
        "error": err,
        "adapters": adapters,
        "device_count": len(devices),
        "devices": devices,
    }
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"[+] Discovered {len(devices)} BLE peripheral(s).")
    for d in devices[:15]:
        print(f"    • {d['mac']}  {d['name']}")
    print(f"[+] Report written to: {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
