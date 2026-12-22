# 🌪️ THE VORTEX FRAMEWORK
### Automated Wireless Audit, Wireshark-Fidelity Traffic Dissector & Post-Exploitation Orchestrator

[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali%20%7C%20Debian%20%7C%20Ubuntu-blue?style=for-the-badge&logo=linux)](https://github.com/)
[![Bash](https://img.shields.io/badge/Shell-Bash%205.0%2B-green?style=for-the-badge&logo=gnu-bash)](https://www.gnu.org/software/bash/)
[![Python](https://img.shields.io/badge/Python-3.8%2B-yellow?style=for-the-badge&logo=python)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-purple?style=for-the-badge)](LICENSE)

---

## 📌 Overview

**The Vortex Framework** is a modular cybersecurity orchestration suite built for **educators, students, and authorized penetration testers**. It unifies Layer 2 IEEE 802.11 wireless auditing, fail-safe interface recovery, Wireshark-fidelity terminal packet dissection, Bettercap MITM orchestration, an extensible plugin engine, and a real-time Flask + Socket.IO Web Operations Console (**Vortex Studio v2**).

---

## 🖥️ Interface Preview & Modules

### Vortex Studio — Overview & 4-Stage Pipeline
![Vortex Studio Overview & Pipeline](documentation/screenshots/01_vortex_ui_overview.png)
*Unified command center featuring live posture scoring, hardware adapter locking, toolchain verification (`8/8 Ready`), and the guided 4-stage auditing pipeline (`/v2`).*

| WPA Capture & Key Recovery Module | MITM & ARP Spoofing Module |
| :---: | :---: |
| ![RF & Cracking — WPA Capture and Key Recovery](documentation/screenshots/02_module_wpa_capture_crack.png) | ![MITM & Live Packet Dissector — ARP Spoofing](documentation/screenshots/03_module_mitm_arp_spoof.png) |
| **RF & Cracking:** Access point discovery, EAPOL 4-way handshake / PMKID capture, capture vault management, and Aircrack-ng / Hashcat 22000 cracking. | **MITM & Sniffer:** Full-duplex ARP cache poisoning, optional SSL strip proxy, host discovery, protocol counters, and live TShark packet dissection. |

### Executive Report Studio
![Executive Report Studio](documentation/screenshots/04_executive_report_studio.png)
*Evidence-backed security posture grading, 5×5 risk heatmap, domain health scoring, traffic protocol breakdown, and one-click JSON / PDF / CSV / MD / HTML export packages.*

---

```
       ┌─────────────────────────────────────────────────────────────┐
       │                 THE VORTEX AUDIT ENGINE                     │
       └─────────────────────────────────────────────────────────────┘
                                      │
          ┌───────────────────────────┴───────────────────────────┐
          ▼                                                       ▼
  ┌───────────────┐                                       ┌───────────────┐
  │   STAGE 1     │ Environment & Hardware Audit          │   STAGE 2     │ Layer 2 Wireless Recon
  │  [env_check]  │ • Privilege & tool verification       │ [wifite_mgr]  │ • Process preflight kill
  │               │ • Wi-Fi / Ethernet profiling          │               │ • PMKID & Handshake cap
  └───────────────┘                                       └───────────────┘
          │                                                       │
          └───────────────────────────┬───────────────────────────┘
                                      ▼
  ┌───────────────┐         ┌───────────────┐         ┌───────────────────────┐
  │   STAGE 3     │ ──────▶ │   STAGE 4     │ ──────▶ │  EXTENSIONS & WEB UI  │
  │ [network_mgr] │         │[bettercap_mgr]│         │ [plugin_mgr / web]    │
  │ • Managed rec │         │ • TShark live │         │ • Rogue AP / Portal   │
  │ • DHCP lease  │         │ • Full MITM   │         │ • BLE / PDF Reports   │
  └───────────────┘         └───────────────┘         └───────────────────────┘
```

---

## 🚀 Quick Start: Install, Start, Use & Stop

### 1. Install Dependencies
```bash
sudo ./setup.sh
```

### 2. Start Vortex (One-Time Root Grant)
Launch with `./vortex.sh` (automatically requests root access once so every stage, workflow, and Web module runs seamlessly):
```bash
./vortex.sh                 # Interactive launcher (CLI, Web, or Both)
./vortex.sh cli             # Launch CLI Orchestrator (Workflows 1–5)
./vortex.sh web             # Start Web Operations Dashboard (port 1337)
./vortex.sh stop            # Stop Web Dashboard & recover network state
```

Or invoke components directly:
```bash
./vortex_orchestrator.sh    # Requests one-time sudo automatically
./vortex_web.sh start       # Requests one-time sudo and starts port 1337
./vortex_web.sh status      # Check PID and /api/health
./vortex_web.sh stop        # Stop Web Dashboard gracefully
```
- **Vortex Studio (New v2 UI):** `http://localhost:1337/v2`
- **Main Dashboard & Plugin Console (Classic v1):** `http://localhost:1337`
- **Bettercap Operations Hub (Classic v1):** `http://localhost:1337/bettercap`

### 3. Stop & Recover Network State (CLI)
- Press **`q`** in the Wireshark live stream or **`Ctrl+C`** anywhere — Vortex's signal trap automatically un-poisons ARP tables (`SIGINT` to Bettercap), restores `net.ipv4.ip_forward`, tears down `*mon` monitor interfaces, and restarts `NetworkManager`.
- To force recovery after an unexpected crash:
  ```bash
  sudo ./vortex_orchestrator.sh --cleanup
  ```

📖 **Full Instructions:** See [documentation/USER_MANUAL.md](file:///home/phantom/PRojects/vortex-framework/documentation/USER_MANUAL.md) and [WORKFLOW_EXECUTION_GUIDE.md](file:///home/phantom/PRojects/vortex-framework/WORKFLOW_EXECUTION_GUIDE.md).

---

## 🎯 The Five Execution Workflows

| Option | Workflow Name | Best For | Description |
| :---: | :--- | :--- | :--- |
| **`[1]`** | **Full Automated Pipeline** | Penetration testing labs | End-to-end audit: Wifite L2 handshake capture → Passphrase crack → Managed mode recovery → DHCP connect → Stage 4 Bettercap / Wireshark analysis. |
| **`[2]`** | **Direct Network Traffic Analysis** | Classroom lectures & demos | Attaches directly to an active interface (`wlan0` or `eth0`) for instant packet dissection and full-duplex MITM auditing. |
| **`[3]`** | **Wi-Fi Reconnaissance & Capture** | Wireless attack practice | Standalone Layer 2 Wifite acquisition saving PMKID and 4-way WPA handshakes into `workspace/handshakes/`. |
| **`[4]`** | **Instant Wireshark Live Dissector** | Protocol troubleshooting | One-click colorized real-time TShark terminal packet table with live filtering and PCAP capture. |
| **`[5]`** | **Extension Plugins & Reporting** | Extended recon & reports | Runs modular plugins (Rogue AP Detector, Captive Portal Audit, BLE Scanner, JSON/HTML/PDF Report Generator). |

---

## ⌨️ Live Wireshark Stream Hotkeys

| Hotkey | Action | Description |
| :---: | :---: | :--- |
| **`p`** / **`Space`** | **Pause / Resume** | Freezes scrolling output while keeping capture active. |
| **`f`** | **Filter** | Prompts for a live filter (e.g., `dns`, `http`, `tls`, `arp`, `tcp`). |
| **`c`** | **Clear** | Clears terminal screen and redraws the packet table header. |
| **`w`** | **Launch GUI** | Opens the desktop Wireshark GUI in the background. |
| **`q`** | **Quit** | Cleanly halts capture, restores ARP tables, and displays summary stats. |

---

## 📁 Structured Repository Layout

```
vortex-framework/
├── LICENSE                              # MIT Open-Source License
├── README.md                            # Project overview & quick start
├── WORKFLOW_EXECUTION_GUIDE.md          # End-to-end operator walkthroughs
├── config.conf                          # Global runtime settings & timeouts
├── setup.sh                             # Turnkey multi-distro installer
├── vortex.sh                            # Unified launcher (one-time root grant)
├── vortex_orchestrator.sh               # Master CLI orchestrator (Workflows 1–5)
├── vortex_web.sh                        # Web Dashboard start/stop/status manager
├── modules/                             # Core modular pipeline stages
│   ├── env_check.sh                     # Stage 1: Privileges, tools, hardware audit
│   ├── wifite_mgr.sh                    # Stage 2: Monitor mode & Wifite driver
│   ├── network_mgr.sh                   # Stage 3: Recovery, crack parsing & DHCP
│   ├── bettercap_mgr.sh                 # Stage 4: Caplet factory & MITM supervisor
│   ├── plugin_mgr.sh                    # Stage 5: Dynamic plugin discovery & hooks
│   └── wireshark_stream.py              # Standalone TShark terminal packet dissector
├── plugins/                             # Extensible security & reporting plugins
│   ├── rogue_ap_detector.sh             # Rogue AP & Evil Twin detection
│   ├── captive_portal_audit.sh          # Captive portal redirect & form harvester
│   ├── ble_scanner.py                   # Bluetooth Low Energy peripheral scanner
│   └── report_generator.py              # Automated JSON / HTML / PDF audit reporter
├── web/                                 # Web Operations Console (port 1337)
│   ├── requirements.txt                 # Flask & Socket.IO dependencies
│   ├── server.py                        # Main dashboard backend + Plugin/Report APIs
│   ├── bettercap_api.py                 # Independent WiFi & ARP/Sniffer backend
│   └── public/                          # Defense-Tech SOC HTML/CSS/JS frontend
├── workspace/                           # Runtime data stores
│   ├── captures/                        # Raw .cap / .pcap capture files
│   ├── handshakes/                      # Captured WPA handshakes & PMKIDs
│   ├── logs/                            # PCAP dumps, credentials, web PID/logs
│   └── reports/                         # Generated executive audit reports
├── documentation/                       # Manuals, academic synopsis & labs
│   ├── USER_MANUAL.md                   # Complete install/start/use/stop manual
│   ├── convert_docs.py                  # Markdown -> PDF & DOCX converter
│   ├── screenshots/                     # Vortex Studio UI & module screenshots
│   ├── labs/                            # 3 guided academic laboratory worksheets
│   └── synopsis_and_artifacts/          # Pre-project synopsis, PDF/DOCX, diagrams
└── tests/                               # Automated verification suite
    ├── test_vortex.py                   # Unit & Socket.IO/HTTP integration tests
    └── test_workflows_e2e.sh            # End-to-end 5-workflow & web lifecycle test
```

---

## 🧪 Verification & Testing

Run the automated test suites anytime:
```bash
./web/venv/bin/python3 tests/test_vortex.py
bash tests/test_workflows_e2e.sh
```

---

## 🔒 Ethical & Educational Disclaimer

> [!IMPORTANT]
> **For Authorized Educational and Laboratory Testing Only:**
> The Vortex Framework is engineered strictly for authorized security assessments, defensive network analysis, and academic research. Performing packet capture, ARP cache poisoning, or unauthorized wireless penetration testing against networks without explicit written permission from the network owner is illegal. Always test in a dedicated, isolated lab environment.
