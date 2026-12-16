# Lab 02: Full-Duplex ARP Spoofing & Wireshark-Fidelity Traffic Dissection

**Course:** Network & Wireless Security Laboratory  
**Estimated Duration:** 45 Minutes  
**Prerequisites:** Isolated lab subnet (2+ VMs or lab hosts), Vortex Framework installed (`sudo ./setup.sh`).

---

## 1. Learning Objectives

By the end of this laboratory exercise, students will be able to:
1. Attach directly to an active wired or wireless network interface for traffic analysis (Workflow 2 / Workflow 4).
2. Configure and execute bidirectional (full-duplex) ARP cache poisoning in a controlled lab.
3. Dissect live DNS, HTTP, TLS, ARP, and TCP flows using `wireshark_stream.py` without raw sniffer terminal flood.
4. Identify unencrypted authentication tokens and evaluate mitigations (HTTPS/HSTS, Dynamic ARP Inspection).

---

## 2. Lab Procedure

### Part A: Instant Wireshark-Fidelity Dissection (Workflow 4)
1. Launch Vortex:
   ```bash
   sudo ./vortex_orchestrator.sh --workflow 4
   ```
2. Select your active lab interface (`eth0` or `wlan0`).
3. Generate test traffic from a terminal (e.g., `nslookup example.com`, `curl -I http://example.com`).
4. Practice interactive stream hotkeys:
   - Press `p` to pause scrolling and inspect frame columns (`NO.`, `TIME`, `SOURCE`, `DESTINATION`, `PROTO`, `LEN`, `INFO`).
   - Press `f` and enter `dns` to isolate DNS queries and responses.
   - Press `f` and enter blank (Enter) to restore all traffic, then `q` to quit and view the extraction summary.

### Part B: Direct MITM & Web Telemetry (Bettercap Operations Hub)
1. Start the Web Dashboard:
   ```bash
   cd web && sudo ./venv/bin/python3 server.py
   ```
2. Open `http://localhost:1337/bettercap` in a browser and select **Module B (`ARP_FULL_DUPLEX_SNIFFER`)**.
3. Click `[DETECT_INTERFACES]`, `[RESOLVE_GATEWAY]`, and `[DISCOVER_HOSTS]`.
4. Add your designated lab victim IP to **Target Subnet IPs**, ensure **Full-Duplex Poisoning** is enabled, and click `[START_ARP_SPOOF]` followed by `[START_STREAM]`.
5. Filter live packets using the protocol pills (`DNS`, `HTTP`, `TLS`, `ARP`, `CREDENTIALS`), click a packet row to open the **Packet Inspector Drawer**, and export a snapshot via `[EXPORT_JSON]`.
6. Click `[TERMINATE_SPOOF]` and `[EMERGENCY_KILLSWITCH]` to verify ARP tables restore cleanly.

---

## 3. Lab Questions & Deliverables
1. Explain why `net.ipv4.ip_forward=1` is mandatory during ARP spoofing. What happens to victim connectivity if forwarding is `0`?
2. Inspect `workspace/logs/vortex_capture.pcap` or `vortex_arp_capture.pcap` and explain how full-duplex ARP poisoning differs from half-duplex poisoning.
3. List two Layer 2 defenses that prevent ARP cache poisoning on enterprise switches.
