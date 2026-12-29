# 🌪️ THE VORTEX FRAMEWORK — OPERATOR & USER MANUAL
### Complete Guide to Online Demo, Installing, Starting, Using, and Stopping the Framework

---

## 0. Online Demonstration-Only Edition (Zero Installation)

Before installing Linux tools, educators and students can explore **100% safe simulated demos** right in any browser:
- **Live Demo Site:** https://vortex-framework.vercel.app *(includes **Simple Guide** for young students/beginners, **Full Lab** interactive simulation, **Teaching Guide**, and **Get Real Tool** setup modal)*
- **Standalone Slide Deck:** https://vortex-framework.vercel.app/deck
- **Printable PDF Handout:** https://vortex-framework.vercel.app/handout.pdf

See [TEACHING_GUIDE.md](TEACHING_GUIDE.md) for 10-minute, 25-minute, and 45-minute lesson plans.

---

## 1. System Prerequisites & Installation (Real Local Tool)

### Supported Platforms & Hardware
- **Kali Linux / Parrot OS** (recommended — wireless & MITM tools pre-packaged)
- **Debian / Ubuntu** (`apt-get`)
- **Arch / BlackArch** (`pacman`), **Fedora / RHEL** (`dnf`)
- **Hardware:** USB Wi-Fi adapter supporting **monitor mode & packet injection** for Layer 2 wireless labs (Ethernet or VM works for traffic analysis & replay).

### Step-by-Step Setup
```bash
git clone https://github.com/phantomsujal/vortex-framework.git
cd vortex-framework
sudo ./setup.sh
```
What `setup.sh` configures automatically:
1. Installs core packages (`wifite`, `bettercap`, `tshark`, `wireshark`, `network-manager`, `iw`, `aircrack-ng`, `python3`, `python3-venv`).
2. Adds `$SUDO_USER` to the `wireshark` capture group.
3. Decompresses `/usr/share/wordlists/rockyou.txt.gz` (or generates `/usr/share/wordlists/fasttrack.txt` fallback).
4. Creates `workspace/{captures,handshakes,logs,reports}` and sets executable permissions on all CLI and plugin scripts.
5. Creates `web/venv/` and installs Flask + Socket.IO dependencies from `web/requirements.txt`.

*(Manual Python install alternative: `pip install -r requirements.txt` — which includes `web/requirements.txt`. Optional PDF/DOCX doc converter dependencies are noted in `documentation/README.md`.)*

---

## 2. How to Start Vortex (One-Time Root Grant)

When launched as a normal user, Vortex requests **one-time root access** (`sudo`/`pkexec`) up front so every tool (`wifite`, `bettercap`, `airmon-ng`, `tshark`, `nmcli`, `arp-scan`) and Web module runs with zero repeated password prompts.

### Recommended: Unified Launcher
```bash
./vortex.sh             # Interactive menu: CLI, Web Dashboard, Both, or Stop
./vortex.sh web         # Start Web Dashboard with one-time root grant
./vortex.sh cli         # Start CLI Orchestrator with one-time root grant
./vortex.sh stop        # Stop Web Dashboard & recover network interfaces
```

### Option A: Web Operations Console — Vortex Studio v2 (Port `1337`)
Use the lifecycle manager script `vortex_web.sh`:
```bash
sudo ./vortex_web.sh start      # Start in background with full root privileges
./vortex_web.sh status          # Check PID and /api/health
sudo ./vortex_web.sh restart    # Restart after pulling updates
./vortex_web.sh logs            # Tail live server logs
```
Open in your browser:
- **Spatial Presentation & Keynote UI (`/betaUI`):** `http://localhost:1337/betaUI` *(also `/beta` — 14-act keynote, 8 themes, 4 room lighting presets, `A+ Projector` scale)*
- **Vortex Studio v2 (Stable Operations Console):** `http://localhost:1337/v2`
- **Main Dashboard (Classic v1):** `http://localhost:1337`
- **Bettercap Hub (Classic v1):** `http://localhost:1337/bettercap`

### Option B: Terminal CLI Orchestrator
```bash
sudo ./vortex_orchestrator.sh                              # Interactive menu
sudo ./vortex_orchestrator.sh --workflow 1                 # Full Automated Pipeline
sudo ./vortex_orchestrator.sh --workflow 2 -i eth0 -p 1    # Direct Traffic Analysis
sudo ./vortex_orchestrator.sh --workflow 3 -i wlan0        # Standalone Wi-Fi Capture
sudo ./vortex_orchestrator.sh --workflow 4 -i eth0         # Instant Wireshark Dissector
sudo ./vortex_orchestrator.sh --workflow 5                 # Extension Plugins & Reports
sudo ./vortex_orchestrator.sh --plugin report_generator    # Run a plugin directly
./vortex_orchestrator.sh --list-plugins                    # List registered plugins
```

---

## 3. Using Vortex Studio v2 (`/v2`)

### 3.1 Overview & Guided 4-Stage Pipeline (`1`)
- View live **Posture Score**, **Active Adapter**, **Capture Vault** count, and **Audit Findings**.
- Step through **Stage 01 (Environment)** → **Stage 02 (RF Acquisition / Wifite PTY)** → **Stage 03 (Interconnect / DHCP)** → **Stage 04 (Bettercap Interception)**.
- Use **`Ctrl+K` / `Cmd+K`** anywhere to open the **Command Palette** (navigate views, switch themes, launch Wifite PTY, or replay the latest capture).

### 3.2 Interactive Wifite PTY Terminal (`sudo wifite`)
Launch from **Stage 02 → `Launch Wifite (PTY)`**, **RF & Cracking → `Wifite Terminal`**, or **`Ctrl+K`**.
- Runs native `wifite` inside a real Linux pseudo-terminal (`pty.openpty()`) rendered by bundled **xterm.js** (`web/public/v2/vendor/`).
- **Mode Selector:** `Default (sudo wifite)`, `Selected Adapter (-i)`, `PMKID Only (--pmkid)`, `WPS Only (--wps-only)`, `WPA Only (--wpa)`.
- **Flags:** `--hs-dir workspace/handshakes` (default ON so captures land straight in the Vault), `--kill`, `--dict rockyou`, and custom **Extra flags** (e.g. `-c 6 --nodeauths`).
- **Exact terminal interaction:** Type target indices (`1`, `1-3`, `all`), `y`/`n`, arrow keys, and `Enter` directly inside the terminal. Press **`Ctrl+C`** (or click **Send Ctrl+C**) while scanning to stop scanning and jump straight to Wifite's target selection prompt. *(If text is highlighted, `Ctrl+C` copies it instead.)*
- **Minimize** keeps Wifite running live in the background while you use other tabs.
- **Automatic Wi-Fi Recovery:** Whenever Wifite exits, is killed, or stopped, Vortex automatically runs `airmon-ng stop` on both `<iface>` (e.g. `wlan0`) and `<iface>mon` (plus any `*mon*` or `type monitor` interface), switches back to `managed` mode, brings the interface `up`, and restarts `NetworkManager`. You can also click **Restore Wi-Fi** manually at any time.

### 3.3 RF & Cracking (`2`)
- **Wireless Spectrum:** Enumerate nearby SSIDs/BSSIDs and arm a target for channel-locked EAPOL handshake/PMKID capture (runs without artificial timeouts when launched as root until captured or stopped).
- **Capture Vault:** Lists `.cap`, `.pcap`, `.pcapng`, and `.hc22000` files across `workspace/handshakes/`, `workspace/captures/`, and `workspace/logs/`.
  - **Peek:** Quick metadata modal (frame count, duration, size, top protocols, observed SSIDs).
  - **Crack:** Loads the capture (and auto-extracted BSSID) into the **Key Recovery Engine** (`Aircrack-ng` CPU or `Hashcat 22000` GPU with automatic `hcxpcapngtool` conversion).
  - **Replay:** Opens the capture straight in **MITM & Sniffer**.

### 3.4 MITM & Live Packet Dissector (`3`)
- **ARP Cache Poisoning:** Click **Discover Hosts** to populate targets, toggle **Full-Duplex** and **SSL Strip Proxy**, then click **Start ARP Spoof**. IPv4 forwarding is enabled automatically.
- **Dissector Source (`Live` / `Replay`):**
  - **Live:** Stream real-time traffic from the locked adapter. Preset chips (`Browser / Web`, `http`, `HTTP POST`, `dns`, `arp`, `port 80`, `All`) apply **immediately** even if the stream is already running.
    - *Note on TShark live filters:* Unfiltered and BPF-filtered live sessions automatically record to `workspace/logs/vortex_live_session.pcap` (pre-created `0666` to bypass Debian/Kali `dumpcap` `CAP_DAC_OVERRIDE` restrictions, with `/tmp` and no-disk fallbacks). Display-filter (`-Y`) live sessions skip `-w` automatically because TShark forbids combining `-Y` and `-w` on live capture.
  - **Replay:** Inspect any workspace `.cap` / `.pcap` / `.pcapng` with Wireshark display filters (`Browser / Web`, `HTTPS / TLS`, `http`, `HTTP POST`, `dns`, `eapol`, `All`).
- **Four Color-Coded View Modes:**
  - **`Feed` (Story Cards):** Plain-English event cards with color coding (**Crimson** Login/Auth, **Emerald** HTTP, **Blue** HTTPS/TLS/QUIC, **Cyan** DNS, **Amber** ARP, **Purple** 802.11, **Mint** EAPOL) and **Group noise** (`×N` collapsing for beacons/ACKs).
  - **`Web Traffic` (Browser-Only):** Strips out non-web noise and displays only HTTP URLs, HTTPS/TLS/QUIC website visits, DNS lookups, and **Login/Auth alerts**. Features a **Visited Websites** chip strip (click to filter, click again to clear), full URLs with **Copy URL**, parsed **Browser** name, **Referer**, **Location** redirects, resolved DNS IP, and provenance tags (`HTTP`, `SNI`, `CERT`, `DNS`, `PTR`).
  - **`Flow Map`:** Interactive SVG Talker Topology with volume-weighted curved edges and **Top Conversations** list. Click any host or link to filter.
  - **`Table`:** Classic Wireshark-style monospace grid with color-coded rows and decoded summaries.
- **5-Layer HTTPS Hostname Correlation:** Correlates IPs to domains via `HTTP` headers/redirects → `TLS`/`QUIC` `SNI` → TLS 1.2 Server Certificate SAN (`x509ce.dNSName`) → `DNS` responses (`dns.resp.name` + `dns.a`) → non-blocking background reverse DNS (`PTR`).
- **Protocol Pills & Search:** `All`, `Browser / Web`, `DNS`, `HTTP`, `TLS` (includes `SSL` & `QUIC`), `ARP`, `TCP`, `UDP` (includes `QUIC`), `802.11`, `EAPOL`, `Credentials`, plus free-text search across website, URL, browser, provenance, IP, SSID, and payload. Click **Reset filter** to clear active filters.

### 3.5 Deep Packet Content Inspector
Click **Inspect Contents & Hex** (or **Conversation**) inside the side Frame Inspector, or **double-click any packet row/card**:
- **Dissection & Hex:** Searchable TShark PDML layer tree synchronized with an interactive Hex + ASCII byte dump. Clicking any field highlights its exact byte range in both hex and ASCII; hovering any byte shows offset, hex, decimal, binary, and printable char.
- **Readable Strings:** Printable ASCII strings (`min 4 chars`) with offsets, search filter, and Copy buttons.
- **Conversation:** Bi-directional bubble transcript for the frame's `src ⇄ dst` pair; click any bubble to inspect its bytes.
- **Raw UTF-8:** Full decoded printable text preview.
- **Toolbar actions:** Step frames (`←`/`→` or `[`/`]`), **Copy Hex**, **Copy cURL** (auto-shown for HTTP requests), **Flag** (sends frame to Report Studio), `Esc` to close.

### 3.6 Executive Report Studio (`4`), Extensions (`5`) & Diagnostics (`6`)
- **Report Studio:** Posture score (`0–100`, Grade `A–F`), 5×5 risk matrix, domain health bars, remediation status tracking (persisted), Evidence Locker, and one-click export packages (`JSON`, `PDF`, `CSV`, `MD`, `HTML`).
- **Extensions:** Run modular plugins directly from the Web UI.
- **Diagnostics:** Inspect privilege status, adapter state, toolchain readiness, **8 theme palettes** (`Abyss`, `OLED`, `Signal`, `Vapor`, `Flight`, `Prism`, `Lecture`, `Paper`), **4 optical room lighting modes** (`Standard`, `Projector`, `Low-Light`, `Bright`), and `A+ Projector` text scale inside `/betaUI`.

### 3.7 Rebuilding & Redeploying the Vercel Demo-Only Site
```bash
python3 vercel-site/build_vercel_site.py
npx vercel deploy vercel-site --prod --yes --scope phantom-8b0a --project vortex-framework
```
*(Builds `vercel-site/public/` and automatically excludes `workspace/` and raw `documentation/videos/demostration.mp4`.)*

---

## 4. How to Use CLI Workflows (`vortex_orchestrator.sh`)

- **Workflow `[1]` — Full Automated Pipeline:** Env audit → Wifite capture → Managed mode recovery & DHCP connect → Stage 4 profiles (Wireshark Stream, Full MITM, Passive Dissector, Bettercap REPL, Wireshark GUI).
- **Workflow `[2]` — Direct Network Traffic Analysis:** Skip Stages 2–3 and attach directly to an active interface.
- **Workflow `[3]` — Wi-Fi Reconnaissance & Capture Only:** Runs `wifite` and automatically restores managed mode.
- **Workflow `[4]` — Instant Wireshark Live Dissector:** Runs `modules/wireshark_stream.py` with hotkeys `p` (pause), `f` (filter), `c` (clear), `w` (GUI), `q` (quit). Offline example:
  ```bash
  python3 modules/wireshark_stream.py -r workspace/captures/capture_5C628BFA37E3-01.cap
  ```
- **Workflow `[5]` — Extension Plugins & Audit Reports:** Executes `rogue_ap_detector.sh`, `captive_portal_audit.sh`, `ble_scanner.py`, and `report_generator.py`.

---

## 5. How to Stop & Safely Restore Network State

### Web Console
- Stopping Wifite or Wi-Fi capture automatically executes `airmon-ng stop` on `<iface>` + `<iface>mon` + any monitor interface and restarts `NetworkManager`.
- Use **Restore Wi-Fi** (inside Wifite PTY), **Halt** (top bar), or CLI:
  ```bash
  sudo ./vortex_web.sh stop
  ```

### CLI Sessions
- Press **`q`** in the Wireshark stream, type `exit` in Bettercap, or press **`Ctrl+C`** anywhere.
- Crash recovery command:
  ```bash
  sudo ./vortex_orchestrator.sh --cleanup
  ```

---

## 6. Configuration (`config.conf`) & Troubleshooting

Key variables in `config.conf`: `DEFAULT_IFACE`, `WORDLIST`, `FALLBACK_WORDLIST`, `WIFITE_TIMEOUT` (`0` = unlimited), `ARP_FULLDUPLEX`, `ENABLE_PCAP_DUMP`, `ENABLE_CREDENTIAL_LOG`, `ENABLE_WIRESHARK_STREAM`, `ENABLE_WIRESHARK_GUI`, `ENABLE_PLUGINS`.

- **Wifite / Live Stream requires root:** Restart with `sudo ./vortex_web.sh restart`.
- **`dumpcap: Permission denied` on older installs:** Fixed automatically in `web/bettercap_api.py` (pre-creates `0666` session PCAP + `/tmp` & no-disk fallbacks).
- **Updated backend fields not appearing in UI:** Run `sudo ./vortex_web.sh restart` and hard-refresh your browser (`Ctrl+Shift+R`).
- **Wi-Fi card stuck in monitor mode:** Click **Restore Wi-Fi** in the Wifite terminal or run `sudo airmon-ng stop wlan0 && sudo systemctl restart NetworkManager`.
