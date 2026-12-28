# Vortex Framework — Documentation & Project Synopsis

This directory centralizes all official project documentation, operator manuals, **Vortex Studio v2** UI screenshots, academic synopsis files, architecture diagrams, laboratory worksheets, and document conversion utilities.

---

## Directory Structure

```
documentation/
├── convert_docs.py                    # Automated Markdown to PDF & DOCX conversion tool
├── README.md                          # Documentation index and visual gallery
├── USER_MANUAL.md                     # Complete install / start / use / stop operator manual
├── screenshots/                       # Updated Vortex Studio (v2) UI & module screenshots
│   ├── 01_vortex_ui_overview.png      # Overview & 4-stage pipeline console
│   ├── 02_module_wpa_capture_crack.png# RF & Cracking (Vault Peek/Crack/Replay & engines)
│   ├── 03_wifite_pty_terminal.png     # Real interactive xterm.js Wifite PTY (sudo wifite)
│   ├── 04_mitm_web_traffic_live.png   # Color-coded Web Traffic (URLs, SNI, DNS, Logins)
│   ├── 05_mitm_flow_map.png           # Interactive SVG Live Talker Topology & Conversations
│   ├── 06_deep_packet_inspector.png   # PDML Dissection Tree + synced Hex/ASCII byte dump
│   └── 07_executive_report_studio.png # Executive Report Studio, heatmap & exports
├── labs/                              # 3 guided academic laboratory worksheets
│   ├── Lab_01_80211_Handshake_Acquisition.md
│   ├── Lab_02_ARP_MITM_and_Wireshark_Dissection.md
│   └── Lab_03_Rogue_AP_and_BLE_Reconnaissance.md
└── synopsis_and_artifacts/            # Central repository of synopsis and media artifacts
    ├── Vortex_Framework_Synopsis.md   # Complete Academic Pre-Project Synopsis
    ├── Vortex_Framework_Synopsis.pdf  # Publication-grade PDF (A4, academic styling)
    ├── Vortex_Framework_Synopsis.docx # Formatted Microsoft Word document (.docx)
    ├── bettercap_integration.md       # Bettercap Operations Center architecture spec
    ├── bettercap_integration.pdf      # Converted PDF of Bettercap spec
    ├── bettercap_integration.docx     # Converted DOCX of Bettercap spec
    ├── system_architecture_*.jpg      # [Figure 1] Core Pipeline Architecture diagram
    ├── vortex_plugin_architecture_*.png# [Figure 2] Extensible Plugin & Hook Architecture
    ├── workflow_flowchart_*.jpg       # [Figure 3] Operational Workflow Flowchart
    ├── data_flow_diagram_*.jpg        # [Figure 4] Level 1 Data Flow Diagram (DFD)
    ├── vortex_gantt_chart_hq.png      # [Figure 5] 13-Week Detailed Gantt Chart Roadmap
    ├── project_timeline_gantt_*.jpg   # Timeline overview diagram
    └── project_gantt_chart_render.png # Alternative Gantt rendering
```

---

## UI & Module Screenshots (Vortex Studio v2)

### 1. Overview & 4-Stage Pipeline
![Vortex Studio Overview & Pipeline](screenshots/01_vortex_ui_overview.png)
*Posture snapshot, toolchain verification (`8/8 Ready`), hardware adapter locking, and guided 4-stage workflow navigation.*

### 2. RF & Cracking (WPA Capture & Key Recovery)
![RF & Cracking Module](screenshots/02_module_wpa_capture_crack.png)
*Wireless spectrum discovery, `Wifite Terminal` launcher, Capture Vault (`Peek`, `Crack`, `Replay`), and Aircrack-ng / Hashcat 22000 cracking engine.*

### 3. Interactive Wifite Terminal (Real PTY)
![Interactive Wifite PTY Terminal](screenshots/03_wifite_pty_terminal.png)
*Native `sudo wifite` running inside a real Linux pseudo-terminal rendered by `xterm.js` with full ANSI colors, direct keyboard input, `Send Ctrl+C`, `Kill`, and automatic `airmon-ng stop` Wi-Fi recovery.*

### 4. Color-Coded Web Traffic Monitor (Browser-Only)
![Color-Coded Web Traffic Mode](screenshots/04_mitm_web_traffic_live.png)
*Visited Websites strip, crimson login/auth alerts, emerald HTTP URLs (`Copy URL`), electric blue HTTPS/TLS/QUIC hostnames (`SNI`/`CERT`), cyan DNS lookups, and live color legend.*

### 5. Live Talker Topology (Flow Map)
![MITM Flow Map Topology](screenshots/05_mitm_flow_map.png)
*Interactive SVG communication graph with volume-weighted curved links, Top Conversations breakdown, and Capture Digest Ribbon.*

### 6. Deep Packet Content Inspector
![Deep Packet Content Inspector](screenshots/06_deep_packet_inspector.png)
*Searchable TShark PDML dissection tree paired with a synchronized Hex + ASCII byte dump, Readable Strings, Conversation transcript bubbles, Raw UTF-8 preview, and Copy Hex/cURL tools.*

### 7. Executive Report Studio
![Executive Report Studio](screenshots/07_executive_report_studio.png)
*Overall security grading, executive takeaways, 5×5 risk heatmap, domain health bars, traffic protocol mix, and multi-format exports (JSON, PDF, CSV, MD, HTML).*

---

## Converting Markdown to PDF & DOCX

The included converter script [`convert_docs.py`](./convert_docs.py) uses **WeasyPrint** for PDF generation and **python-docx** for Word documents.

Optional converter dependencies (not needed to run Vortex itself):
```bash
pip install markdown weasyprint python-docx
```

Quick usage:
```bash
python3 convert_docs.py                                                  # Convert all .md in synopsis_and_artifacts/
python3 convert_docs.py synopsis_and_artifacts/Vortex_Framework_Synopsis.md
python3 convert_docs.py synopsis_and_artifacts/Vortex_Framework_Synopsis.md --format pdf
python3 convert_docs.py synopsis_and_artifacts/Vortex_Framework_Synopsis.md --format docx
```
