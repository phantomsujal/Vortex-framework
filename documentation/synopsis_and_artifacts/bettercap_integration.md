# 🌪️ Vortex — Bettercap Operations Center

## Architecture

The bettercap module has been built as a **fully independent, decoupled system** within the Vortex web framework. It operates completely separately from the main pipeline (Stages 1–4) and is accessible at its own dedicated URL.

```
http://localhost:1337/bettercap
```

```mermaid
graph TB
    subgraph "Web UI Layer"
        MAIN["Main Dashboard<br/>index.html"]
        BC["Bettercap Operations<br/>bettercap.html"]
        MAIN -->|"🚀 Open Module"| BC
        BC -->|"← Back"| MAIN
    end

    subgraph "Module Tabs"
        WIFI["📶 WiFi WPA<br/>Capture & Cracking"]
        ARP["🦈 ARP Full-Duplex<br/>& Live Sniffer"]
    end

    BC --> WIFI
    BC --> ARP

    subgraph "Backend (bettercap_api.py)"
        WIFI_API["WiFi Socket Events<br/>bc_wifi_scan, bc_wifi_capture<br/>bc_wifi_crack"]
        ARP_API["ARP Socket Events<br/>bc_arp_start, bc_sniffer_start<br/>bc_discover_hosts"]
    end

    WIFI -->|"Socket.IO"| WIFI_API
    ARP -->|"Socket.IO"| ARP_API

    subgraph "Process Pool (Independent)"
        AIRMON["airodump-ng / aireplay-ng"]
        CRACK["aircrack-ng / hashcat"]
        BCAP["bettercap (caplet)"]
        TSHARK["tshark (packet stream)"]
    end

    WIFI_API --> AIRMON
    WIFI_API --> CRACK
    ARP_API --> BCAP
    ARP_API --> TSHARK
```

---

## New Files Created

| File | Purpose |
|------|---------|
| [`bettercap_api.py`](file:///home/phantom/PRojects/vortex-framework/web/bettercap_api.py) | Backend module — all Socket.IO event handlers for WiFi + ARP modules |
| [`bettercap.html`](file:///home/phantom/PRojects/vortex-framework/web/public/bettercap.html) | Dedicated dashboard page with two tabbed modules |
| [`bettercap.css`](file:///home/phantom/PRojects/vortex-framework/web/public/css/bettercap.css) | Module-specific styles (tabs, packet table, toggles, stats) |
| [`bettercap.js`](file:///home/phantom/PRojects/vortex-framework/web/public/js/bettercap.js) | Client-side logic for both modules |

## Modified Files

| File | Change |
|------|--------|
| [`server.py`](file:///home/phantom/PRojects/vortex-framework/web/server.py) | Import + register bettercap events, `/bettercap` route |
| [`index.html`](file:///home/phantom/PRojects/vortex-framework/web/public/index.html) | "Independent Modules" card linking to operations center |

---

## Module A: WiFi WPA Capture & Cracking

| Feature | Implementation |
|---------|---------------|
| **AP Scanner** | `nmcli` WiFi scan with signal bars, security badges |
| **Target Selection** | Click "Target" on any AP → populates capture card |
| **Handshake Capture** | `airodump-ng` + optional `aireplay-ng` deauth |
| **Status Indicator** | Animated pills: Idle → Listening → Captured |
| **Capture File Browser** | Lists all `.cap`/`.pcap` in workspace |
| **Cracking Engine** | Toggle between `aircrack-ng` and `hashcat` |
| **Live Crack Output** | WebSocket-streamed stdout in embedded terminal |
| **Result Display** | Green card with password or yellow "exhausted" |

## Module B: ARP Full-Duplex & Live Sniffer

| Feature | Implementation |
|---------|---------------|
| **ARP Spoofer** | Bettercap caplet with `arp.spoof.fullduplex` toggle |
| **Full-Duplex Toggle** | CSS toggle switch → `true/false` in caplet |
| **SSL Strip Toggle** | Optional `http.proxy` + `sslstrip` |
| **Target Selection** | Manual IP input or click "Target" from host discovery |
| **Host Discovery** | `arp-scan` or `ip neigh` fallback |
| **Live Packet Stream** | TShark → WebSocket → protocol-colored HTML rows |
| **Protocol Stats Bar** | Real-time counters: DNS, HTTP, TLS, ARP, TCP, UDP |
| **Credential Detection** | Keyword matching with red-highlighted rows + 🔑 badge |
| **Packet Filter** | Client-side protocol/IP/keyword filter |
| **Credential Panel** | Expandable list of detected auth tokens |

---

## Key Design Decisions

> [!IMPORTANT]
> Each module has **its own process pool** — WiFi capture/cracking and ARP sniffing run in independent subprocesses. Starting ARP spoof does NOT block or interfere with an active WiFi crack.

> [!NOTE]
> The packet sniffer uses **TShark** (Wireshark's CLI engine) for deep protocol dissection, not raw libpcap. This gives full Wireshark-quality protocol identification including DNS query names, TLS SNI, HTTP methods, etc.

> [!TIP]
> The "Emergency Stop All Modules" button kills every subprocess across both modules and restores all network interfaces to managed mode.

---

## Modern UI Enhancements & Debugging Pass

### 1. Robustness & Error Handling
- **System Readiness HUD**: Added `bc_check_system` event and UI indicator pill strip tracking availability of `bettercap`, `tshark`, `aircrack-ng`, `hashcat`, `hcxpcapngtool`, `arp-scan`, and privilege level.
- **Modern Hashcat Mode 22000**: Implemented `hcxpcapngtool` conversion for modern hashcat compatibility (replacing deprecated `cap2hccapx`), with automatic graceful fallback to `aircrack-ng` if conversion yields no valid hashes.
- **Wordlist & Capture File Validation**: Added pre-flight file existence checks preventing hanging processes when paths are invalid.
- **Non-blocking Sudo & Privileges**: Subprocesses use `sudo -n` to prevent blocking on password prompts, gracefully notifying users if elevated privileges are needed.
- **TShark Stderr Diagnostic Capture**: Invalid BPF filters (e.g. syntax errors) are immediately detected, triggering user-friendly error toasts and resetting sniffer buttons.
- **Empty Interface Prevention**: User actions without a selected interface trigger warning toasts and pulse-highlight the interface selector.

### 2. Interactive & Modern Minimal Visuals
- **Floating Toast Notification System**: Added glassmorphic toasts (`.bc-toast`) for real-time operation feedback (info, success, warning, error) with auto-dismiss.
- **Interactive Packet Inspector Drawer**: Clicking any packet in the live stream highlights the row and slides open an inspector featuring a visual direction flow (`Source ──▶ Dest`), packet metadata, decoded payload summary, and quick filter/target buttons.
- **Live Protocol Filter Pills**: Fast 1-click filters for `[All]`, `[DNS]`, `[HTTP]`, `[TLS]`, `[ARP]`, `[TCP]`, `[UDP]`, and `[🔑 Creds Only]`.
- **Auto-Scroll Control**: Added pause/resume toggle for packet stream inspection without being dragged to the bottom.
- **Export to JSON**: Added 1-click export of captured packets buffer to JSON (`vortex_sniff_<timestamp>.json`).
- **Wordlist Presets**: Quick-select buttons for common wordlists (`rockyou.txt`, `fasttrack.txt`, `dirb common`).
- **Password Found Banner**: High-contrast glowing card with copy-to-clipboard button and success toast.
- **Fixed AP Row Bug**: Replaced buggy inline JSON stringification with safe array-indexed target arming (`selectAPByIndex`).

---

## Verification & Status
- **Server Status**: Running on port `1337` (`http://localhost:1337/bettercap`).
- **HTTP Endpoints**: `/` and `/bettercap` returning HTTP 200 OK.
- **Socket.IO Events**: Verified with test client; interface detection, gateway discovery, system status, and error handling all passed.
