# 🌪️ THE VORTEX FRAMEWORK
### Automated Wireless Audit, Interactive Wifite PTY, Color-Coded MITM Dissector & Executive Reporting Suite

[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali%20%7C%20Debian%20%7C%20Ubuntu-blue?style=for-the-badge&logo=linux)](https://github.com/)
[![Bash](https://img.shields.io/badge/Shell-Bash%205.0%2B-green?style=for-the-badge&logo=gnu-bash)](https://www.gnu.org/software/bash/)
[![Python](https://img.shields.io/badge/Python-3.8%2B-yellow?style=for-the-badge&logo=python)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-purple?style=for-the-badge)](LICENSE)

---

## 📌 Overview

**The Vortex Framework** is a modular cybersecurity orchestration suite built for **educators, students, and authorized penetration testers**. It unifies Layer 2 IEEE 802.11 wireless auditing, a **real interactive PTY `sudo wifite` console** (powered by `xterm.js`), automatic Wi-Fi card recovery (`airmon-ng stop` + `NetworkManager` restart), a **4-mode color-coded MITM & Live Packet Dissector** with 5-layer HTTPS hostname correlation, a Wireshark-fidelity **Deep Packet Content Inspector** (PDML tree + synchronized Hex/ASCII), an extensible plugin engine, and an **Executive Report Studio** inside **Vortex Studio v2** (`/v2`).

```
       ┌─────────────────────────────────────────────────────────────┐
       │                 THE VORTEX AUDIT ENGINE                     │
       └─────────────────────────────────────────────────────────────┘
                                      │
          ┌───────────────────────────┴───────────────────────────┐
          ▼                                                       ▼
  ┌───────────────┐                                       ┌───────────────┐
  │   STAGE 1     │ Environment & Hardware Audit          │   STAGE 2     │ Layer 2 Wireless Recon
  │  [env_check]  │ • Privilege & tool verification       │ [wifite_mgr]  │ • Real PTY xterm.js Wifite
  │               │ • Wi-Fi / Ethernet profiling          │               │ • PMKID & Handshake cap
  └───────────────┘                                       └───────────────┘
          │                                                       │
          └───────────────────────────┬───────────────────────────┘
                                      ▼
  ┌───────────────┐         ┌───────────────┐         ┌───────────────────────┐
  │   STAGE 3     │ ──────▶ │   STAGE 4     │ ──────▶ │  EXTENSIONS & WEB UI  │
  │ [network_mgr] │         │[bettercap_mgr]│         │ [plugin_mgr / web]    │
  │ • Auto airmon │         │ • Full MITM   │         │ • Deep Hex Inspector  │
  │ • DHCP lease  │         │ • Web Tracker │         │ • BLE / PDF Reports   │
  └───────────────┘         └───────────────┘         └───────────────────────┘
```

---

## 🖥️ Interface Preview & Modules (Vortex Studio v2)

### Overview & 4-Stage Guided Pipeline
![Vortex Studio Overview & Pipeline](documentation/screenshots/01_vortex_ui_overview.png)
*Unified command center featuring live security posture scoring, hardware adapter locking, toolchain verification (`8/8 Ready`), and the guided 4-stage auditing pipeline (`/v2`).*

| RF & Cracking (WPA Capture & Recovery) | Interactive Wifite Terminal (Real PTY) |
| :---: | :---: |
| ![RF & Cracking Module](documentation/screenshots/02_module_wpa_capture_crack.png) | ![Interactive Wifite PTY Terminal](documentation/screenshots/03_wifite_pty_terminal.png) |
| **RF & Cracking:** Access point discovery, handshake/PMKID capture, Capture Vault with **Peek / Crack / Replay**, and Aircrack-ng / Hashcat 22000 cracking. | **Native `sudo wifite` PTY (`xterm.js`):** Real controlling TTY with full ANSI colors, direct keyboard input, **Send Ctrl+C** target selection, **Kill**, and automatic `airmon-ng stop` + `NetworkManager` recovery. |

| Color-Coded Live Web Traffic Monitor | Live Talker Topology (Flow Map) |
| :---: | :---: |
| ![Color-Coded Web Traffic Mode](documentation/screenshots/04_mitm_web_traffic_live.png) | ![MITM Flow Map Topology](documentation/screenshots/05_mitm_flow_map.png) |
| **Browser-Only Web Traffic:** Isolates HTTP, HTTPS/TLS (`SNI`/`CERT`), QUIC, DNS, and **Login/Auth alerts** with Visited Websites chips, full URLs + **Copy URL**, browser detection, and provenance badges. | **Flow Map:** Interactive SVG topology of top talkers with volume-weighted curved edges, **Top Conversations** bars, and Capture Digest Ribbon. Click any node or link to filter the stream. |

### Deep Packet Content Inspector (Dissection Tree + Synchronized Hex/ASCII)
![Deep Packet Content Inspector](documentation/screenshots/06_deep_packet_inspector.png)
*Click any protocol layer or field (e.g. `Tag: SSID parameter set: "JioFiber-4g"`) to highlight its exact matching bytes in both Hex and ASCII. Includes **Readable Strings**, **Conversation** transcript bubbles, **Raw UTF-8**, **Copy Hex**, **Copy cURL**, and **Flag in Report**.*

### Executive Report Studio
![Executive Report Studio](documentation/screenshots/07_executive_report_studio.png)
*Evidence-backed posture grading, 5×5 risk heatmap, security domain health bars, traffic protocol mix, remediation tracking, and one-click JSON / PDF / CSV / MD / HTML export packages.*

---

## ✨ Key Features & Capabilities

### Wireless Auditing & Interactive Wifite PTY
- **Real Linux PTY (`xterm.js` + `pty.openpty()`):** Runs native `sudo wifite` with zero buffering, `TERM=xterm-256color`, dynamic `TIOCSWINSZ` resize, direct keyboard forwarding, and native `Ctrl+C` (stops scanning and jumps straight to target selection).
- **Automatic Wi-Fi Card Recovery:** Whenever Wifite or Wi-Fi capture stops/exits, Vortex automatically runs `airmon-ng stop` on **both** `<iface>` (e.g. `wlan0`) and `<iface>mon` (plus any `*mon*` or `type monitor` interface), restores `managed` mode, brings the link `up`, and restarts `NetworkManager`.
- **Unrestricted Root Operation:** No hardcoded `airodump-ng` / `aireplay-ng` timeouts when running as root; extended capture vault includes `workspace/handshakes/`, `workspace/captures/`, and `workspace/logs/` (`*.cap`, `*.pcap`, `*.pcapng`, `*.hc22000`).
- **Capture Vault Quick Peek:** Instant protocol breakdown, duration, frame count, and observed Wi-Fi SSIDs before cracking or replaying.

### Color-Coded MITM, Web Traffic & Deep Packet Inspector
- **4 View Modes:** `Feed` (plain-English story cards with smart noise grouping), `Web Traffic` (browser-only monitor), `Flow Map` (interactive SVG talker graph), and `Table` (Wireshark-style grid).
- **Color Coding:** **Crimson** (Login/Auth/Credentials), **Emerald** (HTTP), **Electric Blue** (HTTPS/TLS/QUIC), **Cyan** (DNS), **Amber** (ARP), **Purple** (802.11), **Mint** (EAPOL handshakes).
- **5-Layer HTTPS/Website Hostname Correlation:** Resolves domain names across `HTTP` (`Host`/`full_uri`/`Location`), `SNI` (`TLS` & `QUIC`), `CERT` (TLS 1.2 `x509ce.dNSName`), `DNS` (`dns.resp.name` + `dns.a`), and non-blocking background reverse DNS (`PTR`).
- **Live Display & BPF Filtering:** Works seamlessly on live captures (automatically skips `-w` when a TShark `-Y` display filter is active so `Browser / Web`, `http`, `HTTP POST`, `dns`, and `tls` presets never error). Includes `Reset filter`, `Pause/Resume`, and `Auto-scroll`.
- **Live Capture Recording (with `dumpcap` fix):** Pre-creates and `chmod 0666`s `workspace/logs/vortex_live_session.pcap` before invoking `tshark` (with `/tmp` and no-disk fallbacks), bypassing Debian/Kali's `dumpcap` `CAP_DAC_OVERRIDE` restriction.
- **Deep Packet Content Inspector Modal:** `tshark -T pdml` + `-x` powered inspection with **Dissection & Hex** (byte-range sync highlighting), **Readable Strings**, **Conversation** transcript, **Raw UTF-8**, frame stepping (`←`/`→`), **Copy Hex**, **Copy cURL**, and **Flag in Report**.

### Executive Reporting & Plugins
- **Report Studio:** Automated posture score (`0–100`, Grade `A–F`), 5×5 risk matrix, domain health bars, remediation status tracking, evidence locker, and multi-format export (`JSON`, `PDF`, `CSV`, `MD`, `HTML`).
- **Dynamic Plugin Engine:** Auto-discovers and executes `rogue_ap_detector.sh`, `captive_portal_audit.sh`, `ble_scanner.py`, and `report_generator.py`.

---

## 🚀 Quick Start: Install, Start, Use & Stop

### 1. Install Dependencies
```bash
sudo ./setup.sh
```
*(Installs system tools, creates `web/venv/`, and installs Python packages from `web/requirements.txt` / root `requirements.txt`.)*

### 2. Start Vortex (One-Time Root Grant)
```bash
./vortex.sh                 # Interactive launcher (CLI, Web, or Both)
./vortex.sh web             # Start Web Operations Console (port 1337)
./vortex.sh cli             # Start CLI Orchestrator (Workflows 1–5)
./vortex.sh stop            # Stop Web Console & recover network state
```

Or invoke components directly:
```bash
sudo ./vortex_web.sh start    # Start port 1337 in background
./vortex_web.sh status        # Check PID and /api/health
sudo ./vortex_web.sh restart  # Restart after updates
sudo ./vortex_web.sh stop     # Stop Web Console gracefully
./vortex_web.sh logs          # Tail server logs
```

- **Vortex Studio (Recommended v2 UI):** `http://localhost:1337/v2`
- **Main Dashboard & Plugin Console (Classic v1):** `http://localhost:1337`
- **Bettercap Operations Hub (Classic v1):** `http://localhost:1337/bettercap`

### 3. Stop & Recover Network State
- **Web UI:** Stopping Wifite or Wi-Fi capture automatically runs `airmon-ng stop` on both `<iface>` and `<iface>mon` and restarts `NetworkManager`. Use **Restore Wi-Fi** inside the Wifite terminal or **Halt** in the topbar anytime.
- **CLI:** Press **`q`** in the Wireshark stream or **`Ctrl+C`** anywhere. For crash recovery:
  ```bash
  sudo ./vortex_orchestrator.sh --cleanup
  ```

📖 **Full Manuals:** [documentation/USER_MANUAL.md](documentation/USER_MANUAL.md) · [WORKFLOW_EXECUTION_GUIDE.md](WORKFLOW_EXECUTION_GUIDE.md) · [documentation/README.md](documentation/README.md)

---

## 🎯 The Five Execution Workflows (CLI)

| Option | Workflow Name | Best For | Description |
| :---: | :--- | :--- | :--- |
| **`[1]`** | **Full Automated Pipeline** | Penetration testing labs | End-to-end audit: Wifite L2 handshake capture → Passphrase crack → Managed mode recovery → DHCP connect → Stage 4 Bettercap / Wireshark analysis. |
| **`[2]`** | **Direct Network Traffic Analysis** | Classroom lectures & demos | Attaches directly to an active interface (`wlan0` or `eth0`) for instant packet dissection and full-duplex MITM auditing. |
| **`[3]`** | **Wi-Fi Reconnaissance & Capture** | Wireless attack practice | Standalone Layer 2 Wifite acquisition saving PMKID and 4-way WPA handshakes into `workspace/handshakes/`. |
| **`[4]`** | **Instant Wireshark Live Dissector** | Protocol troubleshooting | One-click colorized real-time TShark terminal packet table with live filtering and PCAP capture. |
| **`[5]`** | **Extension Plugins & Reporting** | Extended recon & reports | Runs modular plugins (Rogue AP Detector, Captive Portal Audit, BLE Scanner, JSON/HTML/PDF Report Generator). |

---

## ⌨️ Hotkeys

| Context | Hotkey | Action |
| :--- | :---: | :--- |
| **Vortex Studio v2** | **`1`–`6`** | Switch views (`Pipeline`, `RF`, `MITM`, `Reports`, `Extensions`, `Diagnostics`) |
| **Vortex Studio v2** | **`Ctrl+K` / `Cmd+K`** | Open Command Palette (quick actions, themes, Wifite PTY) |
| **Vortex Studio v2** | **`` ` ``** | Toggle bottom telemetry log drawer |
| **Deep Packet Inspector** | **`←` / `→`** or **`[` / `]`** | Step previous / next packet frame (`Esc` closes modal) |
| **Wifite PTY Terminal** | **`Ctrl+C`** | Copy selection, or send `SIGINT` (`\x03`) to advance scan → target select |
| **CLI Wireshark Stream** | **`p`** / **`f`** / **`c`** / **`w`** / **`q`** | Pause, Filter, Clear, Launch GUI, Quit & recover |

---

## 🔌 Web API & Socket.IO Overview

| REST Endpoint | Purpose |
| :--- | :--- |
| `GET /api/health` | Server health, active stage, root status, port |
| `GET /api/v2/workspace` | Captures, handshakes, credentials log, plugins, reports |
| `GET /api/v2/packets/inspect?frame=N&source=...` | Deep PDML dissection tree, raw hex, strings, UTF-8 preview |
| `GET /api/v2/captures/peek?source=...` | Fast capture metadata (frames, duration, protocols, SSIDs) |
| `GET /api/v2/reports/latest` | Comprehensive assessment report & posture scoring |
| `POST /api/v2/reports/generate` | Export JSON / HTML / MD / CSV / PDF report package |
| `POST /api/v2/reports/finding-status` | Update remediation status & analyst notes |
| `POST /api/v2/reports/flag-credential` | Flag an inspected packet into Report Studio |

Key Socket.IO channels include: `wifite_pty_{start,input,resize,signal,stop,status,output,exit}`, `wifite_restore_wifi`, `bc_wifi_{scan,capture,stop_capture,crack,stop_crack,list_handshakes}`, `bc_arp_{start,stop}`, `bc_discover_hosts`, `bc_sniffer_{start,stop,get_stats}`, `bc_packet`, `bc_host_resolved`, and `bc_credential_detected`.

---

## 📁 Structured Repository Layout

```
vortex-framework/
├── LICENSE                              # MIT Open-Source License
├── README.md                            # Project landing page & visual tour
├── requirements.txt                     # Root Python requirements pointer (-r web/requirements.txt)
├── WORKFLOW_EXECUTION_GUIDE.md          # End-to-end operator walkthroughs
├── config.conf                          # Global runtime settings & timeouts
├── setup.sh                             # Turnkey multi-distro installer
├── vortex.sh                            # Unified launcher (one-time root grant)
├── vortex_orchestrator.sh               # Master CLI orchestrator (Workflows 1–5)
├── vortex_web.sh                        # Web Dashboard start/stop/restart/status manager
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
│   ├── server.py                        # Main backend, PTY engine, Deep Inspect & Report APIs
│   ├── bettercap_api.py                 # WiFi, ARP/MITM, hostname resolver & TShark stream
│   ├── report_v2.py                     # Executive Report Studio scoring & bundle exporter
│   └── public/
│       ├── index.html                   # Classic v1 dashboard
│       ├── bettercap.html               # Classic v1 Bettercap hub
│       └── v2/                          # Vortex Studio v2 (xterm.js + 4-theme SOC UI)
│           ├── index.html
│           ├── css/v2.css
│           ├── js/v2.js
│           └── vendor/                  # Local socket.io, xterm.js, xterm.css, addon-fit.js
├── workspace/                           # Runtime data stores
│   ├── captures/                        # Raw .cap / .pcap capture files
│   ├── handshakes/                      # Captured WPA handshakes & PMKIDs
│   ├── logs/                            # PCAP dumps, credentials, web PID/logs
│   └── reports/                         # Generated executive audit reports
├── documentation/                       # Manuals, screenshots, synopsis & labs
│   ├── README.md                        # Documentation index & visual gallery
│   ├── USER_MANUAL.md                   # Complete install/start/use/stop manual
│   ├── convert_docs.py                  # Markdown -> PDF & DOCX converter
│   ├── screenshots/                     # Updated Vortex Studio v2 screenshots (7 PNGs)
│   ├── labs/                            # 3 guided academic laboratory worksheets
│   └── synopsis_and_artifacts/          # Pre-project synopsis, PDF/DOCX, diagrams
└── tests/                               # Automated verification suite
    ├── test_vortex.py                   # Unit, Socket.IO & HTTP integration tests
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
