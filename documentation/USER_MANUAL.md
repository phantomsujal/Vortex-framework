# 🌪️ THE VORTEX FRAMEWORK — OPERATOR & USER MANUAL
### Complete Guide to Installing, Starting, Using, and Stopping the Framework

---

## 1. System Prerequisites & Installation

### Supported Platforms
- **Kali Linux / Parrot OS** (recommended — wireless/MITM tools pre-packaged)
- **Debian / Ubuntu** (`apt-get`)
- **Arch / BlackArch** (`pacman`), **Fedora / RHEL** (`dnf`)

### Step-by-Step Setup
```bash
git clone https://github.com/your-repo/vortex-framework.git
cd vortex-framework
sudo ./setup.sh
```
What `setup.sh` configures automatically:
1. Installs core packages (`wifite`, `bettercap`, `tshark`, `wireshark`, `network-manager`, `iw`, `aircrack-ng`, `python3`, `python3-venv`).
2. Adds `$SUDO_USER` to the `wireshark` capture group.
3. Decompresses `/usr/share/wordlists/rockyou.txt.gz` (or generates `/usr/share/wordlists/fasttrack.txt` fallback).
4. Creates `workspace/{captures,handshakes,logs,reports}` and sets executable permissions on all CLI and plugin scripts.
5. Creates `web/venv/` and installs Flask + Socket.IO dependencies from `web/requirements.txt`.

---

## 2. How to Start Vortex (One-Time Root Grant)

Vortex offers a unified launcher (`vortex.sh`) plus direct CLI and Web entrypoints. When started as a normal user, Vortex requests **one-time root access** (`sudo`/`pkexec`) up front so every workflow, tool (`wifite`, `bettercap`, `airmon-ng`, `tshark`, `nmcli`, `arp-scan`), and Web module runs seamlessly with zero repeated password prompts.

### Recommended: Unified Launcher
```bash
./vortex.sh             # Choose CLI, Web Dashboard, Both, or Stop
./vortex.sh web         # Start Web Dashboard with one-time root grant
./vortex.sh cli         # Start CLI Orchestrator with one-time root grant
./vortex.sh stop        # Stop Web Dashboard & recover network interfaces
```

### Option A: Terminal CLI Orchestrator (Recommended for Full Pipeline)
Interactive mode:
```bash
sudo ./vortex_orchestrator.sh
```
Direct non-interactive workflow flags:
```bash
sudo ./vortex_orchestrator.sh --workflow 1                 # Full Automated Pipeline
sudo ./vortex_orchestrator.sh --workflow 2 -i eth0 -p 1    # Direct Traffic Analysis (Profile 1)
sudo ./vortex_orchestrator.sh --workflow 3 -i wlan0        # Standalone Wi-Fi Capture
sudo ./vortex_orchestrator.sh --workflow 4 -i eth0         # Instant Wireshark Live Dissector
sudo ./vortex_orchestrator.sh --workflow 5                 # Extension Plugins & Audit Reports
sudo ./vortex_orchestrator.sh --plugin report_generator    # Generate JSON/HTML/PDF report directly
./vortex_orchestrator.sh --list-plugins                    # List all registered plugins
```

### Option B: Web Operations Dashboard (Port `1337`)
Use the lifecycle manager script `vortex_web.sh`:
```bash
# Start in background (use sudo for active RF capture & ARP spoofing)
sudo ./vortex_web.sh start

# Check server status and health endpoint
./vortex_web.sh status

# Tail live web server logs
./vortex_web.sh logs
```
Once started, open in your browser:
- **Main Pipeline & Plugin Console:** `http://localhost:1337`
- **Bettercap Operations Center (WiFi + ARP/Sniffer):** `http://localhost:1337/bettercap`

*(You can also run the server in the foreground via `cd web && sudo ./venv/bin/python3 server.py`.)*

---

## 3. How to Use Each Workflow & Module

### Workflow `[1]` — Full Automated Pipeline
1. **Stage 1 (Environment Audit):** Validates root privileges, tools, wordlist, and network adapters.
2. **Stage 2 (Wifite Recon):** Stops `NetworkManager`/`wpa_supplicant`, launches monitor mode (`wlan0mon`), and runs `wifite` saving handshakes to `workspace/handshakes/`.
3. **Stage 3 (Recovery & Ingress):** Parses `cracked.txt` / `cracked.json`, tears down monitor mode, restarts `NetworkManager`, connects via `nmcli`, and polls for DHCP lease. If no passphrase was cracked, presents a 3-option recovery menu (manual entry, skip to Stage 4, or clean exit).
4. **Stage 4 (Post-Exploitation & Dissection):** Choose from 5 profiles:
   - `[1]` **Wireshark Live Traffic Inspector** — Colorized terminal packet stream (`wireshark_stream.py`) + PCAP recording.
   - `[2]` **Full MITM Operation & Harvester** — Enables `net.ipv4.ip_forward=1`, runs Bettercap full-duplex ARP spoof + SSLStrip in background while streaming dissected packets in foreground.
   - `[3]` **Passive Network Dissector** — Runs Bettercap `net.probe` + silent PCAP capture + live Wireshark terminal stream.
   - `[4]` **Bettercap Interactive Console** — Spam-free Bettercap REPL with educational command cheatsheet.
   - `[5]` **Launch Wireshark GUI** — Opens desktop Wireshark (falls back to terminal stream on headless hosts).

### Workflow `[2]` — Direct Network Traffic Analysis
For already-connected Ethernet (`eth0`) or Wi-Fi (`wlan0`) lab hosts. Skips Stage 2/3 and launches Stage 4 directly.

### Workflow `[3]` — Wi-Fi Reconnaissance & Capture Only
Runs Stage 2 (`wifite`) and restores managed mode automatically without connecting or launching Stage 4.

### Workflow `[4]` — Instant Wireshark Live Dissector
Runs `modules/wireshark_stream.py` directly on the chosen interface (or offline with `-r <file.cap>`):
- **`p` / `Space`**: Pause or resume scrolling stream
- **`f`**: Apply live protocol/host filter (e.g., `dns`, `http`, `tls`, `arp`, `tcp`)
- **`c`**: Clear terminal table
- **`w`**: Open Wireshark GUI
- **`q`**: Quit cleanly and display packet/protocol summary

Standalone offline inspection example:
```bash
python3 modules/wireshark_stream.py -r workspace/captures/capture_DE2FAE37D566-01.cap
```

### Workflow `[5]` — Extension Plugins & Audit Reports
Plugins in `plugins/` are discovered automatically by both CLI and Web UI:
- **`rogue_ap_detector.sh`**: Detects duplicate SSIDs across multiple hardware OUIs and encryption downgrades (`workspace/logs/rogue_ap_report.json`).
- **`captive_portal_audit.sh`**: Checks HTTP 204 connectivity probe for captive portal redirects and extracts HTML form fields (`workspace/logs/captive_portal_report.json`).
- **`ble_scanner.py`**: Scans Bluetooth Low Energy peripherals via HCI adapters (`workspace/logs/ble_scan.json`).
- **`report_generator.py`**: Compiles PCAP statistics, handshakes, cracked keys, credentials, and plugin findings into `workspace/reports/vortex_audit_report_<timestamp>.{json,html,pdf}`.

---

## 4. How to Stop & Safely Restore Network State

### Stopping CLI Sessions
- **Normal exit:** Press `q` in the Wireshark stream or type `exit` in the Bettercap REPL. Vortex automatically sends `SIGINT` to Bettercap to un-poison victim ARP caches, restores `net.ipv4.ip_forward`, and displays the extraction summary.
- **Emergency interrupt:** Press `Ctrl+C` at any point. The signal trap runs `emergency_cleanup()`, halts background Bettercap, tears down `*mon` monitor interfaces, sets the adapter back to `managed` mode, and restarts `NetworkManager`.
- **Standalone recovery command (if a previous session crashed):**
  ```bash
  sudo ./vortex_orchestrator.sh --cleanup
  ```

### Stopping the Web Dashboard
- **Graceful CLI stop:**
  ```bash
  sudo ./vortex_web.sh stop
  ```
- **In-UI emergency stop:**
  - On `/` (Main Console): click **`[HALT]`** or **`[RESET_SYSTEM]`**.
  - On `/bettercap` (Operations Hub): click **`[TERMINATE_CAPTURE]`**, **`[TERMINATE_SPOOF]`**, **`[HALT_STREAM]`**, or **`🛑 [EMERGENCY_KILLSWITCH // ALL_MODULES]`** to stop all subprocesses and restore interfaces to managed mode.

---

## 5. Configuration Reference (`config.conf`)

Edit `config.conf` to customize defaults without modifying module code:
- `DEFAULT_IFACE`: Pre-select interface (blank = prompt)
- `WORDLIST` / `FALLBACK_WORDLIST`: Cracking dictionary paths
- `WIFITE_TIMEOUT`: Optional timeout in seconds for Wifite (`0` = unlimited)
- `ARP_FULLDUPLEX`: Enable bidirectional ARP spoofing (`"true"` / `"false"`)
- `ENABLE_PCAP_DUMP`, `ENABLE_CREDENTIAL_LOG`, `ENABLE_WIRESHARK_STREAM`, `ENABLE_WIRESHARK_GUI`
- `ENABLE_PLUGINS`: Enable/disable plugin hook execution (`"true"` / `"false"`)
