# Lab 03: Extensible Security Plugins — Rogue AP Detection, BLE Recon & Audit Reporting

**Course:** Network & Wireless Security Laboratory  
**Estimated Duration:** 40 Minutes  
**Prerequisites:** Vortex Framework installed, Python 3.8+, optional Bluetooth HCI adapter for live BLE scan.

---

## 1. Learning Objectives

By the end of this laboratory exercise, students will be able to:
1. List and invoke modular extension plugins through Vortex's standardized plugin hook interface (`plugins/`).
2. Detect Evil Twin / Rogue Access Point anomalies (duplicate SSIDs across disparate OUIs or security downgrades).
3. Probe active connections for captive portal HTTP redirects and authentication form fields.
4. Generate compliance-ready JSON, HTML, and PDF executive audit reports from session artifacts.

---

## 2. Lab Procedure

### Part A: CLI Plugin Discovery & Execution (Workflow 5)
1. List all registered plugins from the command line:
   ```bash
   sudo ./vortex_orchestrator.sh --list-plugins
   ```
2. Launch Workflow 5 (`Extension Plugins & Reporting`):
   ```bash
   sudo ./vortex_orchestrator.sh --workflow 5
   ```
3. Run each plugin sequentially (`A`) or individually:
   - **`rogue_ap_detector.sh`**: Inspects 802.11 scan results and outputs `workspace/logs/rogue_ap_report.json`.
   - **`captive_portal_audit.sh`**: Checks HTTP 204 connectivity probe and outputs `workspace/logs/captive_portal_report.json`.
   - **`ble_scanner.py`**: Audits `/sys/class/bluetooth` HCI adapters and scans BLE peripherals into `workspace/logs/ble_scan.json`.
   - **`report_generator.py`**: Aggregates PCAPs, handshakes, credentials, and plugin JSONs into `workspace/reports/vortex_audit_report_<ts>.{json,html,pdf}`.

### Part B: Web UI Plugin Execution & Report Download
1. Open the main dashboard at `http://localhost:1337`.
2. Scroll to **Extensible Plugin Engine & Audit Reporting**.
3. Click `[RUN]` on any plugin, observe real-time telemetry in **Plugin Execution Telemetry**, and click `[GENERATE_REPORT]` to compile and open the generated HTML/PDF/JSON report directly in your browser.

### Part C: Authoring a Custom Plugin
Create a simple custom plugin `plugins/dns_health_check.sh` following the Vortex plugin metadata header contract:
```bash
#!/bin/bash
# VORTEX_PLUGIN_ID: dns_health_check
# VORTEX_PLUGIN_NAME: DNS Resolver Audit
# VORTEX_PLUGIN_DESC: Verifies configured DNS servers and latency.
# VORTEX_PLUGIN_STAGE: post_connect
# VORTEX_PLUGIN_VERSION: 1.0.0
```
Re-run `--list-plugins` or click `[REFRESH]` in the Web Dashboard to confirm zero-code dynamic discovery.

---

## 3. Lab Questions & Deliverables
1. Explain how Vortex discovers plugin metadata without executing untrusted plugin code during listing.
2. Why does an Evil Twin attack frequently downgrade security from WPA2-PSK to OPEN or Captive Portal?
3. Submit the generated `vortex_audit_report_*.json` (or PDF) from `workspace/reports/`.
