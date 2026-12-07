# 🌪️ THE VORTEX FRAMEWORK
### Automated Wireless Audit, Wireshark-Fidelity Traffic Dissector & Post-Exploitation Orchestrator

[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali%20%7C%20Debian%20%7C%20Ubuntu-blue?style=for-the-badge&logo=linux)](https://github.com/)
[![Bash](https://img.shields.io/badge/Shell-Bash%205.0%2B-green?style=for-the-badge&logo=gnu-bash)](https://www.gnu.org/software/bash/)
[![Python](https://img.shields.io/badge/Python-3.8%2B-yellow?style=for-the-badge&logo=python)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-purple?style=for-the-badge)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Field--Tested-brightgreen?style=for-the-badge)]()

---

## 📌 Overview

**Vortex** is a modular cyber security orchestrator designed for **cyber security educators, students, and network penetration testers**. It bridges the gap between Layer 2 wireless reconnaissance and Layer 3/4 packet dissection.

Traditionally, transitioning from capturing a WPA2 handshake to cracking credentials, reconfiguring managed mode, authenticating to the target AP, and launching traffic analysis required disjointed, manual CLI tools. Furthermore, running network analyzers like Bettercap often produced a chaotic flood of raw UDP/MDNS/SSDP noise that obliterated the terminal.

**Vortex automates and unifies the entire lifecycle:**
1. **Layer 2 Wireless Target Acquisition** via an automated `wifite` driver with process-clearing preflights.
2. **Dynamic Credential Parsing & Reconnection** via `nmcli` and DHCP lease polling.
3. **Wireshark-Fidelity Live Terminal Traffic Dissection** providing clean, colorized packet tables with zero raw junk spam.
4. **Clean Post-Exploitation & Post-Authentication Auditing** with full-duplex ARP spoofing, SSL stripping, PCAP dump logging, and interactive cheatsheets.

```
       ┌─────────────────────────────────────────────────────────────┐
       │                 THE VORTEX AUDIT ENGINE                     │
       └─────────────────────────────────────────────────────────────┘
                                      │
          ┌───────────────────────────┴───────────────────────────┐
          ▼                                                       ▼
  ┌───────────────┐                                       ┌───────────────┐
  │   STAGE 1     │ Hardware Audit & Privilege Check      │   STAGE 2     │ Layer 2 Wireless Recon
  │  [env_check]  │ • Wordlist decompress                 │ [wifite_mgr]  │ • Kill blocking procs
  │               │ • Interface discovery (Wi-Fi/Ethernet)│               │ • PMKID & Handshake cap
  └───────────────┘                                       └───────────────┘
          │                                                       │
          └───────────────────────────┬───────────────────────────┘
                                      │
          ┌───────────────────────────┴───────────────────────────┐
          ▼                                                       ▼
  ┌───────────────┐                                       ┌───────────────┐
  │   STAGE 3     │ Interconnect & State Transition       │   STAGE 4     │ Traffic & Post-Exploit
  │ [network_mgr] │ • Extract cracked credentials         │[bettercap_mgr]│ • Wireshark Live Stream
  │               │ • Restore managed mode & DHCP connect │ [wireshark]   │ • Spam-free Bettercap
  └───────────────┘                                       └───────────────┘
```

---

## ✨ Core Features

* 🦈 **Wireshark-Style Live Terminal Stream**: Real-time tabular packet display (`No.`, `Time`, `Source`, `Destination`, `Proto`, `Len`, `Info`) with protocol color highlighting (DNS, HTTP, TLS, ARP, ICMP, DHCP, TCP, UDP).
* 🛡️ **Zero Sniff Mess**: Silences Bettercap's chaotic packet spew (`net.sniff.verbose false`) while logging every packet to `vortex_capture.pcap`.
* 🔑 **Instant Credential Harvester**: Automatically highlights plaintext credentials, HTTP authentication, and tokens in real time on the console and saves them to disk.
* 🎓 **Built for Students & Instructors**: Includes an interactive Workflow Selector. Instructors can jump directly into live packet dissection or MITM without waiting to crack a wireless network.
* 🔄 **Resilient State Recovery**: Guarantees restoration of the network card to managed mode and restarts NetworkManager on exit or `Ctrl+C`.
* 📦 **Portable & Self-Contained**: 1-step installation script (`setup.sh`) configures all dependencies, permissions, and wordlists automatically on any Linux system.

---

## 🚀 Quick Start (Copy & Run on Any Machine)

### 1. Clone or Copy the Repository
```bash
git clone https://github.com/your-repo/vortex-framework.git
cd vortex-framework
```

### 2. Run the Turnkey Automated Setup
The setup script provisions all necessary tools (`wifite`, `bettercap`, `tshark`, `wireshark`, `network-manager`, `python3`), unpacks dictionaries, sets up workspace folders, and configures permissions:
```bash
sudo ./setup.sh
```

### 3. Launch Vortex
Launch the interactive terminal framework:
```bash
sudo ./vortex_orchestrator.sh
```

---

## 🎯 The Four Execution Workflows

Upon launch, Vortex presents four operational workflows tailored to different laboratory scenarios:

| Option | Workflow Name | Best For | Description |
| :---: | :--- | :--- | :--- |
| **`[1]`** | **Full Automated Pipeline** | Penetration testing labs | End-to-end audit: Wifite L2 handshake capture → Passphrase crack → State restoration → DHCP connect → Layer 4 Bettercap / Wireshark analysis. |
| **`[2]`** | **Direct Network Traffic Analysis** | Classroom lectures & demos | Attaches directly to an already-connected active network interface (`wlan0` or `eth0`) for instant packet dissection and MITM auditing. |
| **`[3]`** | **Wi-Fi Reconnaissance & Capture Only** | Wireless attack practice | Standalone Layer 2 attack suite using Wifite to capture PMKID and 4-way WPA handshakes into `workspace/handshakes/`. |
| **`[4]`** | **Instant Wireshark Live Dissector** | Protocol troubleshooting | One-click launch of the colorized real-time terminal traffic table on any chosen network adapter. |

---

## 📁 Repository Structure

```
vortex-framework/
├── config.conf                     # Global configuration (paths, wordlists, timeouts)
├── setup.sh                        # Automated turnkey dependency & system installer
├── vortex_orchestrator.sh          # Master terminal entrypoint & workflow engine
├── modules/
│   ├── env_check.sh                # Stage 1: Hardware auditor & dependency checker
│   ├── wifite_mgr.sh               # Stage 2: Monitor mode & Wifite acquisition driver
│   ├── network_mgr.sh              # Stage 3: Managed mode restoration & DHCP connection
│   ├── bettercap_mgr.sh            # Stage 4: Caplet compiler & Bettercap supervisor
│   └── wireshark_stream.py         # Real-time Wireshark-fidelity terminal packet dissector
├── workspace/
│   ├── handshakes/                 # Captured .cap / .pcap handshake storage
│   └── logs/                       # vortex_capture.pcap & captured_credentials.txt
└── web/
    ├── requirements.txt            # Python dependencies for the Web Dashboard
    ├── server.py                   # Flask + Socket.IO real-time backend
    └── public/                     # Static HTML5/CSS3/JS Web UI
```

---

## ⌨️ Live Wireshark Stream Hotkeys

While viewing live packet traffic in the terminal dissector:

| Hotkey | Action | Description |
| :---: | :---: | :--- |
| **`p`** or **`Space`** | **Pause / Resume** | Freezes the scrolling stream to inspect a packet without losing captured data. |
| **`f`** | **Filter** | Interactively prompts for a protocol filter (e.g. `dns`, `http`, `tls`, `arp`, `tcp`). |
| **`c`** | **Clear** | Clears the terminal screen and resets the table header. |
| **`w`** | **Launch GUI** | Spawns the desktop Wireshark graphical interface in the background. |
| **`q`** | **Quit** | Gracefully stops capture, restores ARP tables, and prints summary statistics. |

---

## 🔒 Ethical & Educational Disclaimer

> [!IMPORTANT]
> **For Authorized Educational and Laboratory Testing Only:**
> The Vortex Framework is engineered strictly for authorized security assessments, defensive network analysis, and academic research. Performing packet capture, ARP cache poisoning, or unauthorized wireless penetration testing against networks without explicit written permission from the network owner is illegal under computer misuse legislation (e.g. CFAA, UK Computer Misuse Act). Always test in a dedicated, isolated lab environment.
