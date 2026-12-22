# Vortex Framework — Documentation & Project Synopsis

This directory centralizes all official project documentation, academic synopsis files, architecture diagrams, and conversion utilities.

---

## Directory Structure

```
documentation/
├── convert_docs.py                    # Automated Markdown to PDF & DOCX conversion tool
├── README.md                          # Documentation index and usage instructions
├── screenshots/                       # Vortex Studio (v2) UI & module screenshots
│   ├── 01_vortex_ui_overview.png      # Overview & 4-stage pipeline console
│   ├── 02_module_wpa_capture_crack.png# RF & Cracking (WPA handshake capture & crack)
│   ├── 03_module_mitm_arp_spoof.png   # MITM & Sniffer (ARP spoofing & packet dissector)
│   └── 04_executive_report_studio.png # Executive Report Studio & exports
└── synopsis_and_artifacts/            # Central repository of synopsis and media artifacts
    ├── Vortex_Framework_Synopsis.md   # Complete Academic Pre-Project Synopsis
    ├── Vortex_Framework_Synopsis.pdf  # Publication-grade PDF (A4, academic styling, diagrams)
    ├── Vortex_Framework_Synopsis.docx # Formatted Microsoft Word document (.docx)
    ├── bettercap_integration.md       # Bettercap Operations Center architecture spec
    ├── bettercap_integration.pdf      # Converted PDF of Bettercap spec
    ├── bettercap_integration.docx     # Converted DOCX of Bettercap spec
    │
    ├── system_architecture_*.jpg      # [Figure 1] Core Pipeline Architecture diagram
    ├── vortex_plugin_architecture_*.png# [Figure 2] Extensible Plugin & Hook Architecture diagram
    ├── workflow_flowchart_*.jpg       # [Figure 3] Operational Workflow Flowchart
    ├── data_flow_diagram_*.jpg        # [Figure 4] Level 1 Data Flow Diagram (DFD)
    ├── vortex_gantt_chart_hq.png      # [Figure 5] 13-Week Detailed Gantt Chart Roadmap
    ├── project_timeline_gantt_*.jpg   # Timeline overview diagram
    └── project_gantt_chart_render.png # Alternative Gantt rendering
```

---

## UI & Module Screenshots

Visual captures of the **Vortex Studio (v2)** web interface (`http://localhost:1337/v2`):

### 1. Overview & 4-Stage Pipeline
![Vortex Studio Overview & Pipeline](screenshots/01_vortex_ui_overview.png)
*Posture snapshot, toolchain verification, hardware adapter locking, and guided 4-stage workflow navigation.*

### 2. WPA Handshake Capture & Key Recovery Module
![RF & Cracking Module](screenshots/02_module_wpa_capture_crack.png)
*Wireless spectrum discovery, EAPOL handshake/PMKID capture vault, and Aircrack-ng / Hashcat 22000 cracking engine.*

### 3. MITM & ARP Spoofing Module
![MITM & ARP Spoofing Module](screenshots/03_module_mitm_arp_spoof.png)
*Full-duplex ARP cache poisoning, SSL strip toggle, host discovery, protocol counters, and live TShark packet stream.*

### 4. Executive Report Studio
![Executive Report Studio](screenshots/04_executive_report_studio.png)
*Overall security grading, executive takeaways, 5×5 risk heatmap, domain health bars, traffic mix, and multi-format exports (JSON, PDF, CSV, MD, HTML).*

---

## Converting Markdown to PDF & DOCX

The included converter script [`convert_docs.py`](./convert_docs.py) uses **WeasyPrint** for publication-quality PDF generation and **python-docx** for Word documents.

### Quick Usage

Convert all markdown files in `synopsis_and_artifacts/`:
```bash
python3 convert_docs.py
```

Convert a specific markdown file to both PDF and DOCX:
```bash
python3 convert_docs.py synopsis_and_artifacts/Vortex_Framework_Synopsis.md
```

Convert only to PDF:
```bash
python3 convert_docs.py synopsis_and_artifacts/Vortex_Framework_Synopsis.md --format pdf
```

Convert only to DOCX:
```bash
python3 convert_docs.py synopsis_and_artifacts/Vortex_Framework_Synopsis.md --format docx
```

---

## Styling & Formatting Features

- **Academic PDF Styling (WeasyPrint):**
  - Standard A4 page layout with 20mm margins.
  - Running headers on subsequent pages and running footer with `"Page X of Y"` page numbers.
  - Title page header suppression (`@page:first`).
  - Styled academic tables with `#1E293B` slate headers and alternating zebra row shading.
  - Embedded high-resolution diagrams with automated width constraints and centered captions.
  - GitHub-style alert callouts (`[!NOTE]`, `[!CAUTION]`, `[!WARNING]`, `[!TIP]`) formatted with colored accent borders.
  - Page-break prevention (`page-break-after: avoid;` on headings; `page-break-inside: avoid;` on figures, code, and tables).

- **Microsoft Word Document (.docx):**
  - Standard A4 Word document template with 0.85" margins.
  - Proper heading hierarchies (Heading 1, Heading 2, Heading 3, Heading 4) mapped to Word styles.
  - Native Word tables with custom XML cell shading (`#1E293B`), light grid borders, and vertical alignment.
  - Native embedded inline pictures (`doc.add_picture`) with italic figure captions.
  - Bulleted and numbered lists preserved as native Word list styles.
  - Code blocks styled with shaded monospace text.
