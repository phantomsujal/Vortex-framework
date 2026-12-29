# Vortex Framework — Documentation & Teaching Hub

This directory centralizes all official project documentation, **classroom teaching guides**, operator manuals, all **15 UI & module screenshots**, the **clean walkthrough video**, **keynote PDF/HTML exports**, **3 academic laboratory worksheets**, and synopsis artifacts.

- **Try Online (Demonstration-Only Edition):** https://vortex-framework.vercel.app
- **Download Real Tool (GitHub):** https://github.com/phantomsujal/vortex-framework

---

## Directory Structure

```
documentation/
├── README.md                                  # Documentation index and visual gallery
├── TEACHING_GUIDE.md                          # 3-track educator guide (Kids / College / Real Lab)
├── USER_MANUAL.md                             # Complete install / start / use / stop operator manual
├── Vortex_Framework_Keynote_Handout.pdf       # Printable 16-page A4 landscape keynote handout
├── Vortex_Framework_Keynote_Deck.html         # Standalone single-file offline slide deck
├── build_keynote_exports.py                   # Rebuilds keynote PDF & single-file HTML deck
├── convert_docs.py                            # Markdown → PDF & DOCX conversion utility
├── screenshots/                               # 15 UI & workflow screenshots
│   ├── 01_vortex_ui_overview.png              # Overview & 4-stage pipeline console
│   ├── 02_module_wpa_capture_crack.png        # RF & Cracking (Vault Peek/Crack/Replay & engines)
│   ├── 03_wifite_pty_terminal.png             # Real interactive xterm.js Wifite PTY (sudo wifite)
│   ├── 04_mitm_web_traffic_live.png           # Color-coded Web Traffic (URLs, SNI, DNS, Logins)
│   ├── 05_mitm_flow_map.png                   # Interactive SVG Live Talker Topology & Conversations
│   ├── 06_deep_packet_inspector.png           # PDML Dissection Tree + synced Hex/ASCII byte dump
│   ├── 07_executive_report_studio.png         # Executive Report Studio, heatmap & exports
│   ├── 08_mitm_table_view.png                 # Wireshark-style packet table view
│   ├── 09_mitm_feed_view.png                  # Plain-English story cards with noise grouping
│   ├── 10_extensions_plugins.png              # Dynamic plugins & extension runner
│   ├── 11_diagnostics_themes.png              # System diagnostics, 8 themes & lighting optimizer
│   ├── 12_generated_pdf_report.png            # Sample exported executive PDF report spread
│   ├── 13_pipeline_stage2_rf.png              # Pipeline Stage 2 (RF recon)
│   ├── 14_pipeline_stage3_connect.png         # Pipeline Stage 3 (managed recovery & DHCP)
│   └── 15_pipeline_stage4_mitm.png            # Pipeline Stage 4 (Bettercap & MITM interception)
├── videos/
│   ├── vortex_full_demo.webm                  # Clean, privacy-sanitized 15-part walkthrough (7.7 MB)
│   └── demostration.mp4                       # Original local recording (excluded from Vercel)
├── labs/                                      # 3 guided academic laboratory worksheets
│   ├── Lab_01_80211_Handshake_Acquisition.md
│   ├── Lab_02_ARP_MITM_and_Wireshark_Dissection.md
│   └── Lab_03_Rogue_AP_and_BLE_Reconnaissance.md
└── synopsis_and_artifacts/                    # Academic synopsis, specs & diagrams
    ├── Vortex_Framework_Synopsis.{md,pdf,docx}
    ├── bettercap_integration.{md,pdf,docx}
    ├── system_architecture_*.jpg
    ├── vortex_plugin_architecture_*.png
    ├── workflow_flowchart_*.jpg
    ├── data_flow_diagram_*.jpg
    └── vortex_gantt_chart_hq.png
```

---

## Core Visual Gallery

| Overview & 4-Stage Pipeline | RF & Cracking Studio |
| :---: | :---: |
| ![Overview](screenshots/01_vortex_ui_overview.png) | ![RF & Cracking](screenshots/02_module_wpa_capture_crack.png) |

| Interactive Wifite PTY | Live Web Traffic Monitor |
| :---: | :---: |
| ![Wifite PTY](screenshots/03_wifite_pty_terminal.png) | ![Web Traffic](screenshots/04_mitm_web_traffic_live.png) |

| Flow Map Topology | Deep Packet Inspector (Synced Hex/ASCII) |
| :---: | :---: |
| ![Flow Map](screenshots/05_mitm_flow_map.png) | ![Deep Packet Inspector](screenshots/06_deep_packet_inspector.png) |

| Executive Report Studio | Generated PDF Report Spread |
| :---: | :---: |
| ![Report Studio](screenshots/07_executive_report_studio.png) | ![PDF Report](screenshots/12_generated_pdf_report.png) |

| Extensions & Plugins | Diagnostics, 8 Themes & Lighting Modes |
| :---: | :---: |
| ![Plugins](screenshots/10_extensions_plugins.png) | ![Diagnostics & Themes](screenshots/11_diagnostics_themes.png) |

---

## Rebuilding Keynote Exports & Docs

```bash
# Rebuild standalone keynote PDF handout + single-file HTML slide deck
python3 documentation/build_keynote_exports.py

# Convert academic synopsis markdown to PDF & DOCX (optional deps: markdown, weasyprint, python-docx)
python3 documentation/convert_docs.py
```
