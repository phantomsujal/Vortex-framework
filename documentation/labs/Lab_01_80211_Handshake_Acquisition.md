# Lab 01: IEEE 802.11 Wireless Reconnaissance & WPA2 Handshake Acquisition

**Course:** Network & Wireless Security Laboratory  
**Estimated Duration:** 45 Minutes  
**Prerequisites:** Authorized isolated lab Access Point (WPA2-PSK), Monitor-mode capable USB Wi-Fi adapter (`ath9k_htc` / `rtl8812au`).

---

## 1. Learning Objectives

By the end of this laboratory exercise, students will be able to:
1. Audit wireless adapter capabilities and identify processes that block monitor mode (`wpa_supplicant`, `NetworkManager`).
2. Capture a WPA2 4-way EAPOL handshake or PMKID frame in a controlled lab environment.
3. Verify offline dictionary cracking workflows using `rockyou.txt` / `aircrack-ng` or Hashcat Mode 22000 (`hcxpcapngtool`).
4. Verify resilient interface recovery back to managed mode without requiring a system reboot.

---

## 2. Lab Procedure

### Part A: Environment & Hardware Validation
1. Launch Vortex in root mode:
   ```bash
   sudo ./vortex_orchestrator.sh
   ```
2. Inspect **Stage 1** output and verify:
   - `[+] Privilege check passed (running as root / EUID 0)`
   - All core dependencies (`wifite`, `bettercap`, `nmcli`, `iw`, `airmon-ng`, `tshark`) report `[+] OK`.
   - Your wireless interface (e.g., `wlan0`) appears under `[+] Wireless hardware detected`.

### Part B: Standalone Handshake Acquisition (Workflow 3)
1. At the Workflow Selection Menu, choose **`[3] Wi-Fi Reconnaissance & Capture`**.
2. Select your wireless adapter. Observe Stage 2:
   - `preflight_kill` stops `NetworkManager` and clears `wpa_supplicant`.
   - `setup_monitor_mode` creates the virtual monitor interface (e.g., `wlan0mon`).
3. When Wifite lists nearby lab APs, press `Ctrl+C` to stop scanning and select your authorized lab AP number.
4. Observe the EAPOL 4-way handshake or PMKID capture and verify the `.cap` file is stored in `workspace/handshakes/`.

### Part C: Resilient Teardown Verification
1. After Wifite exits, verify **Stage 3** restores managed mode automatically:
   ```bash
   iw dev
   systemctl status NetworkManager --no-pager
   ```
2. Test interrupt safety by starting Workflow `[3]` again and pressing `Ctrl+C` mid-scan. Confirm the signal trap executes `teardown_monitor_mode` and restores `wlan0`.

### Part D: Offline Inspection via TShark Dissector
Inspect the captured 802.11 frames offline using Vortex's standalone dissector:
```bash
python3 modules/wireshark_stream.py -r workspace/captures/capture_DE2FAE37D566-01.cap
```
Press `f` and type `eapol` or `802.11` to filter frames, then press `q` to view summary statistics.

---

## 3. Lab Questions & Deliverables
1. Why must `NetworkManager` and `wpa_supplicant` be halted prior to calling `airmon-ng start`?
2. Compare PMKID acquisition (clientless) versus 4-way EAPOL handshake capture (requires client re-association).
3. Attach the summary statistics printed by `wireshark_stream.py` and the `iw dev` post-teardown verification output.
