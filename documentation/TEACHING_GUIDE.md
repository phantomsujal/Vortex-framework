# 🎓 The Vortex Framework — Educator & Classroom Teaching Guide

This guide helps teachers, club mentors, and presenters pick the **right teaching mode** for any audience — from young students or non-technical parents (zero installation, visual analogies only) to college cybersecurity labs running real isolated Linux hardware.

---

## Which Mode Should I Use?

| Audience | Duration | Recommended Mode | Needs Linux / Root? |
| :--- | :---: | :--- | :---: |
| **Young Students, Non-Technical Groups & General Public** | 10 min | [Live Demo Site](https://vortex-framework.vercel.app) → **`Simple Guide`** | ❌ No (any phone/laptop browser) |
| **High School & College Lectures / Awareness Seminars** | 25 min | [Live Demo Site](https://vortex-framework.vercel.app) → **`Full Lab`** + `Lecture` theme + `A+ Projector` | ❌ No (browser simulation + video + PDF) |
| **Cybersecurity Clubs & University Hands-On Labs** | 45–90 min | Clone [GitHub Repo](https://github.com/phantomsujal/vortex-framework) → `sudo ./vortex.sh web` | ✅ Yes (Kali/Ubuntu/Parrot + isolated lab AP) |

> **Important:** The live Vercel website (**https://vortex-framework.vercel.app**) is strictly the **Demonstration-Only Edition**. It never scans real Wi-Fi, never captures real traffic, and never modifies any device.

---

## Track 1 — Young Students & Non-Technical Audiences (10 Minutes)

**Goal:** Build lifelong cyber-safety habits without scary code or jargon.

1. Open **https://vortex-framework.vercel.app** on a projector or smartboard.
2. Click **`Simple Guide`** in the top demo bar.
3. Walk through the 4 interactive lessons together:
   - **Lesson 1 — Password Lock:** Invite a student to test `123456` vs `password123` vs `Blue-Tiger-Rain-74!`. Explain why random long passphrases beat birthdays and names.
   - **Lesson 2 — Open Mail vs Locked Safe (HTTP vs HTTPS / VPN):** Click **Send WITHOUT Padlock (HTTP)** first — ask the room *"Who could read that postcard?"* Then click **Send WITH Padlock (HTTPS / VPN)** and show how scrambled noise keeps it safe.
   - **Lesson 3 — 3 Golden Rules:** Look for `https://`, use 3+ random words, turn on a VPN on public Wi-Fi.
   - **Lesson 4 — 3-Question Cyber-Safe Quiz:** Let the class vote on each answer and celebrate `3 / 3 — Cyber Safe Champion!`.

---

## Track 2 — High School & College Lecture Demo (25 Minutes)

**Goal:** Show how real wireless reconnaissance, ARP spoofing, credential exposure, deep packet inspection, and executive reporting fit together — safely, zero hardware setup needed.

1. Open **https://vortex-framework.vercel.app** and keep **`Full Lab`** selected.
2. Click the Palette icon → select **`Low-Q Proj`** (`Lecture` theme + `Projector` optical mode + `A+ Projector` text scale).
3. Click **`▶ Tour`** (or step through chips manually):
   - **Pipeline:** 12/12 tool audit → 6 lab access points → simulated DHCP connection.
   - **RF & Wifite PTY:** Show how `wifite` lists targets, captures a 4-way EAPOL handshake, and cracks weak passphrases (`LabPass2026!`).
   - **MITM Stream:** Show ARP cache poisoning (`192.168.10.42 ↔ 192.168.10.1`), color-coded Web Traffic (`SNI`/`HTTP`/`DNS`), and live cleartext `POST /doLogin` detection.
   - **Inspect (Deep Packet Inspector):** Click a protocol layer to highlight exact matching bytes in Hex & ASCII — explain why HTTP exposes form fields while TLS encrypts payloads.
   - **Plugins & Reports:** Run `rogue_ap_detector`, toggle a finding from `open` → `resolved` to show the live posture score jump (`29/100` → `61/100`), and click **Export Full Package** for live HTML/JSON downloads.
4. Share the standalone resources with students:
   - **Offline Slide Deck:** https://vortex-framework.vercel.app/deck
   - **Printable 16-Page Handout (PDF):** https://vortex-framework.vercel.app/handout.pdf
   - **Clean Walkthrough Video:** Built right into the home page (`15-part` walkthrough).

---

## Track 3 — Advanced Hands-On Lab Using Real Hardware (45–90 Minutes)

**Goal:** Move beyond simulation into an authorized, isolated classroom network.

### Required Lab Setup
- Dedicated isolated test AP (never a campus production or neighbor Wi-Fi).
- Kali Linux, Parrot OS, Ubuntu, or Debian machine with `sudo` access.
- USB Wi-Fi adapter supporting monitor mode & packet injection (or Ethernet/VM for traffic analysis labs).

### Installation Steps
```bash
git clone https://github.com/phantomsujal/vortex-framework.git
cd vortex-framework
sudo ./setup.sh
sudo ./vortex.sh web
```
Open `http://localhost:1337/betaUI` (keynote + themes) or `http://localhost:1337/v2` (classic studio).

### Included Laboratory Worksheets
1. [Lab 01 — 802.11 Handshake Acquisition](labs/Lab_01_80211_Handshake_Acquisition.md)
2. [Lab 02 — ARP MITM & Wireshark Dissection](labs/Lab_02_ARP_MITM_and_Wireshark_Dissection.md)
3. [Lab 03 — Rogue AP & BLE Reconnaissance](labs/Lab_03_Rogue_AP_and_BLE_Reconnaissance.md)

### Safe Teardown After Class
```bash
sudo ./vortex_orchestrator.sh --cleanup
```

---

## Ethical & Classroom Agreement
Before running Track 3, ensure students understand:
- Testing is strictly limited to **owned or explicitly authorized lab equipment**.
- Unencrypted demos should target local test servers or public training apps such as `demo.testfire.net`.
- Keep **`mask_keys`** enabled before sharing generated PDF/HTML reports.
