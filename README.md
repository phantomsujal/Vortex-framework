# 🌪️ THE VORTEX FRAMEWORK
### Automated Wireless Audit, Interactive Wifite PTY, Color-Coded MITM Dissector, Executive Reporting & Classroom Teaching Suite

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Demonstration%20Only-10b981?style=for-the-badge&logo=vercel)](https://vortex-framework.vercel.app)
[![GitHub](https://img.shields.io/badge/Source%20%26%20Download-GitHub-181717?style=for-the-badge&logo=github)](https://github.com/phantomsujal/vortex-framework)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali%20%7C%20Debian%20%7C%20Ubuntu-blue?style=for-the-badge&logo=linux)](https://github.com/phantomsujal/vortex-framework)
[![Python](https://img.shields.io/badge/Python-3.8%2B-yellow?style=for-the-badge&logo=python)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-purple?style=for-the-badge)](LICENSE)

---

## 🌐 Try Online Demo vs. Download Real Tool

| Edition | Link | Who It Is For | What It Runs |
| :--- | :--- | :--- | :--- |
| **Live Demonstration-Only Website** | **[vortex-framework.vercel.app](https://vortex-framework.vercel.app)** | Teachers, students, non-technical audiences & quick previews | **100% safe browser simulation** — zero real Wi-Fi/network activity. Includes **Simple Guide** (visual analogies + quiz), **Full Lab** simulation, 14-act keynote, walkthrough video, [Slide Deck](https://vortex-framework.vercel.app/deck), and [PDF Handout](https://vortex-framework.vercel.app/handout.pdf). |
| **Full Local Tool (Actual Usage)** | **[github.com/phantomsujal/vortex-framework](https://github.com/phantomsujal/vortex-framework)** | Authorized penetration testers, educators & hands-on Linux labs | Real Layer 2 802.11 recon, native `sudo wifite` PTY, automatic `airmon-ng stop` recovery, full-duplex ARP/MITM, live TShark packet dissection & PDF/HTML/JSON report generation. |

> [!TIP]
> **Teaching a class?** Use **[TEACHING_GUIDE.md](documentation/TEACHING_GUIDE.md)** to pick between the **10-min Simple Guide** (young students & non-technical audiences), **25-min Full Lab Lecture** (`Lecture` theme + `A+ Projector`), or **45-min Real Hardware Lab** (downloaded from GitHub).

---

## 📌 Overview

**The Vortex Framework** is a modular cybersecurity orchestration and education suite built for **educators, students, and authorized penetration testers**. It unifies:
- **Layer 2 IEEE 802.11 wireless auditing** with a **real interactive PTY `sudo wifite` console** (`xterm.js` + `pty.openpty()`).
- **Automatic Wi-Fi card recovery** (`airmon-ng stop` + `managed` mode + `NetworkManager` restart).
- **4-mode color-coded MITM & Live Packet Dissector** (`Feed`, `Web Traffic`, `Flow Map`, `Table`) with **5-layer HTTPS hostname correlation** (`HTTP`, `SNI`, `CERT`, `DNS`, `PTR`).
- **Deep Packet Content Inspector** (TShark PDML dissection tree + byte-synchronized Hex/ASCII + Readable Strings + Conversation bubbles + Copy cURL + Flag in Report).
- **Dynamic Plugin Engine** (Rogue AP Detector, Captive Portal Audit, BLE Scanner, Report Generator).
- **Executive Report Studio** (`0–100` Grade `A–F` posture score, 5×5 risk matrix, domain health bars, remediation tracking, and `PDF`/`HTML`/`JSON`/`CSV`/`MD` exports).
- **Spatial Presentation UI (`/betaUI`)** — 14-act Story + Execution Keynote, **8 themes** (`Abyss`, `OLED`, `Signal`, `Vapor`, `Flight`, `Prism`, `Lecture`, `Paper`), **4 optical room lighting presets** (`Standard`, `Projector`, `Low-Light`, `Bright`), `A+ Projector` text scale, and offline deck/PDF exports.
- **Standalone Demonstration-Only Site (`vercel-site/`)** — zero-backend interactive simulator deployed to Vercel with **Simple Guide** mode, **Teaching Guide**, and GitHub download/setup modal.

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
  │   STAGE 3     │ ──────▶ │   STAGE 4     │ ──────▶ │  EXTENSIONS & UIs     │
  │ [network_mgr] │         │[bettercap_mgr]│         │ • Studio v2 & /betaUI │
  │ • Auto airmon │         │ • Full MITM   │         │ • Deep Hex Inspector  │
  │ • DHCP lease  │         │ • Web Tracker │         │ • Plugins & PDF/Deck  │
  └───────────────┘         └───────────────┘         └───────────────────────┘
```

---

## 🖥️ Interface Preview & Modules (15 Views in `documentation/screenshots/`)

### Overview & 4-Stage Guided Pipeline
![Vortex Studio Overview & Pipeline](documentation/screenshots/01_vortex_ui_overview.png)
*Unified command center with live security posture scoring, adapter locking, toolchain checks, and the guided 4-stage pipeline.*

| RF & Cracking (WPA Capture & Recovery) | Interactive Wifite Terminal (Real PTY) |
| :---: | :---: |
| ![RF & Cracking Module](documentation/screenshots/02_module_wpa_capture_crack.png) | ![Interactive Wifite PTY Terminal](documentation/screenshots/03_wifite_pty_terminal.png) |
| **RF & Cracking:** Spectrum scan, handshake/PMKID capture, Vault **Peek / Crack / Replay**, and Aircrack-ng / Hashcat 22000 cracking. | **Native `sudo wifite` PTY (`xterm.js`):** Full ANSI colors, direct keyboard input, **Send Ctrl+C**, **Kill**, and auto Wi-Fi recovery. |

| Color-Coded Live Web Traffic Monitor | Live Talker Topology (Flow Map) |
| :---: | :---: |
| ![Color-Coded Web Traffic Mode](documentation/screenshots/04_mitm_web_traffic_live.png) | ![MITM Flow Map Topology](documentation/screenshots/05_mitm_flow_map.png) |
| **Browser-Only Web Traffic:** Isolates HTTP, HTTPS/TLS (`SNI`/`CERT`), QUIC, DNS, and **Login/Auth alerts** with Visited Websites chips & **Copy URL**. | **Flow Map:** Interactive SVG topology of top talkers with volume-weighted links and **Top Conversations** bars. |

| Deep Packet Content Inspector | Executive Report Studio |
| :---: | :---: |
| ![Deep Packet Content Inspector](documentation/screenshots/06_deep_packet_inspector.png) | ![Executive Report Studio](documentation/screenshots/07_executive_report_studio.png) |
| **PDML Dissection + Synced Hex/ASCII:** Click any layer/field to highlight exact matching bytes in Hex & ASCII, inspect strings, copy cURL, or flag to report. | **Report Studio:** Posture score, 5×5 risk heatmap, domain health bars, remediation tracking & `PDF`/`HTML`/`JSON`/`CSV`/`MD` exports. |

| Generated Executive PDF Report | Diagnostics & 8 Optical Themes |
| :---: | :---: |
| ![Generated PDF Report](documentation/screenshots/12_generated_pdf_report.png) | ![Diagnostics & Themes](documentation/screenshots/11_diagnostics_themes.png) |
| **Printable Audit PDF:** Branded compliance output generated from live evidence with `mask_keys` protection enabled. | **8 Themes + 4 Room Lighting Presets:** Tuned for OLED dark stages, bright daylight rooms, and low-quality classroom projectors. |

*(Additional captures `08_mitm_table_view.png`, `09_mitm_feed_view.png`, `10_extensions_plugins.png`, `13_pipeline_stage2_rf.png`, `14_pipeline_stage3_connect.png`, and `15_pipeline_stage4_mitm.png` live in [`documentation/screenshots/`](documentation/screenshots/).)*

---

## ⚙️ System Requirements (For Actual Local Usage)

- **Operating System:** Kali Linux / Parrot OS (recommended), Ubuntu, or Debian (Arch / BlackArch / Fedora supported).
- **Privileges:** Root (`sudo`) required for monitor mode, `wifite`, ARP spoofing, and live TShark sniffing.
- **Hardware:** USB Wi-Fi adapter supporting **monitor mode & packet injection** for Layer 2 wireless labs (Ethernet or VM works for traffic analysis & replay labs).
- **Runtime Dependencies:** Python `3.8+`, Bash `5.0+`, Flask + Flask-SocketIO (`web/requirements.txt`), plus system tools installed automatically by `setup.sh`: `wifite`, `bettercap`, `tshark`, `wireshark`, `aircrack-ng`, `network-manager`, `iw`, `python3-venv`.

---

## 🚀 Quick Start: Download, Install, Start & Stop

### 1. Clone & Install Dependencies
```bash
git clone https://github.com/phantomsujal/vortex-framework.git
cd vortex-framework
sudo ./setup.sh
```

### 2. Start Vortex (One-Time Root Grant)
```bash
sudo ./vortex.sh web        # Start Web Operations Console (port 1337)
sudo ./vortex.sh cli        # Start 5-Workflow CLI Orchestrator
./vortex.sh                 # Interactive launcher (CLI, Web, or Both)
./vortex.sh stop            # Stop Web Console & restore network state
```

Or manage the Web Console directly:
```bash
sudo ./vortex_web.sh start    # Start port 1337 in background
./vortex_web.sh status        # Check PID and /api/health
sudo ./vortex_web.sh restart  # Restart after updates
sudo ./vortex_web.sh logs     # Tail server logs
```

**Local Web Interfaces:**
- **Spatial Presentation & Keynote UI (`/betaUI`):** `http://localhost:1337/betaUI` *(also `/beta`)*
- **Vortex Studio v2 (Stable Operations Console):** `http://localhost:1337/v2`
- **Classic Dashboard & Bettercap v1:** `http://localhost:1337` · `http://localhost:1337/bettercap`

### 3. Rebuild & Redeploy the Vercel Demo-Only Site
```bash
python3 vercel-site/build_vercel_site.py
npx vercel deploy vercel-site --prod --yes --scope phantom-8b0a --project vortex-framework
```
*(Builds `vercel-site/public/` — excludes `workspace/` and raw `documentation/videos/demostration.mp4` automatically.)*

### 4. Stop & Safely Recover Network State
- **Web UI:** Stopping Wifite or Wi-Fi capture automatically runs `airmon-ng stop` on `<iface>` + `<iface>mon` and restarts `NetworkManager`. Use **Restore Wi-Fi** or **Halt** anytime.
- **CLI / Crash Recovery:**
  ```bash
  sudo ./vortex_orchestrator.sh --cleanup
  ```

📖 **Documentation:** [TEACHING_GUIDE.md](documentation/TEACHING_GUIDE.md) · [USER_MANUAL.md](documentation/USER_MANUAL.md) · [WORKFLOW_EXECUTION_GUIDE.md](WORKFLOW_EXECUTION_GUIDE.md) · [documentation/README.md](documentation/README.md)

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
| **Studio v2 / `/betaUI`** | **`1`–`6`** | Switch views (`Pipeline`, `RF`, `MITM`, `Reports`, `Extensions`, `Diagnostics`) |
| **Studio v2 / `/betaUI`** | **`Ctrl+K` / `Cmd+K`** | Open Command Palette (quick actions, themes, Wifite PTY) |
| **`/betaUI` Keynote** | **`P` / `N`** | Toggle Presentation Tour Mode / Speaker Notes |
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
| `GET /docs-assets/*`, `/docs-videos/*`, `/docs-handouts/*` | Hardened static serving for keynote screenshots, walkthrough video & exports |

Key Socket.IO channels: `wifite_pty_{start,input,resize,signal,stop,status,output,exit}`, `wifite_restore_wifi`, `bc_wifi_{scan,capture,stop_capture,crack,stop_crack,list_handshakes}`, `bc_arp_{start,stop}`, `bc_discover_hosts`, `bc_sniffer_{start,stop,get_stats}`, `bc_packet`, `bc_host_resolved`, and `bc_credential_detected`.

---

## 📁 Complete Repository Structure

```
vortex-framework/
├── LICENSE                                  # MIT Open-Source License
├── README.md                                # Project landing page (Demo vs Real Tool)
├── requirements.txt                         # Root Python requirements pointer (-r web/requirements.txt)
├── WORKFLOW_EXECUTION_GUIDE.md              # End-to-end operator walkthroughs
├── config.conf                              # Global runtime settings & timeouts
├── setup.sh                                 # Turnkey multi-distro installer
├── vortex.sh                                # Unified launcher (one-time root grant)
├── vortex_orchestrator.sh                   # Master CLI orchestrator (Workflows 1–5)
├── vortex_web.sh                            # Web Console start/stop/restart/status manager
├── modules/                                 # Core modular pipeline stages
│   ├── env_check.sh                         # Stage 1: Privileges, tools, hardware audit
│   ├── wifite_mgr.sh                        # Stage 2: Monitor mode & Wifite driver
│   ├── network_mgr.sh                       # Stage 3: Recovery, crack parsing & DHCP
│   ├── bettercap_mgr.sh                     # Stage 4: Caplet factory & MITM supervisor
│   ├── plugin_mgr.sh                        # Stage 5: Dynamic plugin discovery & hooks
│   └── wireshark_stream.py                  # Standalone TShark terminal packet dissector
├── plugins/                                 # Extensible security & reporting plugins
│   ├── rogue_ap_detector.sh                 # Rogue AP & Evil Twin detection
│   ├── captive_portal_audit.sh              # Captive portal redirect & form harvester
│   ├── ble_scanner.py                       # Bluetooth Low Energy peripheral scanner
│   └── report_generator.py                  # Automated JSON / HTML / PDF audit reporter
├── web/                                     # Local Web Operations Console (port 1337)
│   ├── requirements.txt                     # Flask & Socket.IO dependencies
│   ├── server.py                            # Backend, PTY engine, Deep Inspect, Report & safe asset APIs
│   ├── bettercap_api.py                     # Wi-Fi, ARP/MITM, hostname resolver & TShark stream
│   ├── report_v2.py                         # Executive Report Studio scoring & bundle exporter
│   └── public/
│       ├── index.html & bettercap.html      # Classic v1 dashboards
│       ├── css/ & js/                       # Classic v1 assets
│       ├── v2/                              # Stable Vortex Studio v2 + vendor libs (xterm.js, socket.io)
│       └── betaUI/                          # Spatial Presentation UI (14-act keynote, 8 themes, 4 room modes)
│           ├── index.html
│           ├── css/                         # beta.css, beta-overhaul.css, beta-present.css, beta-story.css, beta-theater.css, beta-env.css
│           └── js/                          # beta.js, beta-fx.js, beta-story.js, beta-theater.js
├── vercel-site/                             # Standalone Demonstration-Only Edition (Vercel)
│   ├── build_vercel_site.py                 # Builds vercel-site/public/ (excludes workspace/ & raw video)
│   ├── vercel-demo-shim.js                  # Client-side lab simulator, byte-synced inspect & blob exports
│   ├── vercel-demo-extras.js                # Simple Guide (beginners), Teaching Guide & GitHub Download modal
│   ├── vercel-demo-ui.css                   # Demo ribbon, Simple Guide & modal styling across 8 themes
│   ├── vercel.json                          # Static redirects (/deck, /handout.pdf, /betaUI) & headers
│   └── .vercelignore                        # Excludes __pycache__, build script & .pyc
├── documentation/                           # Manuals, teaching guide, screenshots, video & exports
│   ├── README.md                            # Documentation index & complete 15-shot gallery
│   ├── TEACHING_GUIDE.md                    # 3-track educator guide (Kids / College / Hands-On Lab)
│   ├── USER_MANUAL.md                       # Complete install / start / use / stop operator manual
│   ├── Vortex_Framework_Keynote_Handout.pdf # Printable 16-page A4 landscape keynote handout
│   ├── Vortex_Framework_Keynote_Deck.html   # Standalone single-file offline slide deck
│   ├── build_keynote_exports.py             # Generates keynote PDF & offline HTML deck
│   ├── convert_docs.py                      # Markdown → PDF & DOCX converter
│   ├── screenshots/                         # 15 UI & workflow screenshots (01–15 PNG)
│   ├── videos/                              # vortex_full_demo.webm (clean) + demostration.mp4 (local only)
│   ├── labs/                                # 3 guided academic laboratory worksheets
│   └── synopsis_and_artifacts/              # Pre-project synopsis, PDF/DOCX, diagrams
├── workspace/                               # Runtime data stores (git-ignored ephemerals)
│   ├── captures/                            # Raw .cap / .pcap capture files
│   ├── handshakes/                          # Captured WPA handshakes & PMKIDs
│   ├── logs/                                # PCAP dumps, credentials, web PID/logs
│   └── reports/                             # Generated executive audit reports
└── tests/                                   # Automated verification suite
    ├── test_vortex.py                       # Unit, Socket.IO, /betaUI, asset & traversal tests
    └── test_workflows_e2e.sh                # End-to-end 5-workflow & web lifecycle test
```

---

## 🧪 Verification & Testing

Run the automated test suites anytime:
```bash
./web/venv/bin/python3 tests/test_vortex.py
sudo bash tests/test_workflows_e2e.sh
```

*(Note: stage `[5]` of `test_workflows_e2e.sh` manages `workspace/logs/vortex_web.{pid,log}`, so run it with `sudo` if the web console was previously started as root.)*

---

## 🔒 Ethical & Educational Disclaimer

> [!IMPORTANT]
> **For Authorized Educational and Laboratory Testing Only:**
> The **online Vercel site** is a 100% safe, browser-only simulation for classroom awareness and demonstrations. The **local GitHub release** performs real wireless and network security auditing and must **only** be run on owned, isolated lab equipment or networks with explicit written authorization from the owner. Unauthorized packet interception, ARP spoofing, or wireless auditing is illegal.
