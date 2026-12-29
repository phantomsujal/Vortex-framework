#!/usr/bin/env python3
"""
Generate standalone offline presentation artifacts from the 14-slide /betaUI keynote:
  1. documentation/Vortex_Framework_Keynote_Handout.pdf  (WeasyPrint A4 Landscape, 16 pages)
  2. documentation/Vortex_Framework_Keynote_Deck.html    (Single-file offline interactive deck)

Zero external network dependencies at view time; all screenshots are resized and
base64-encoded directly into the HTML deck and referenced safely via file:// in PDF.
"""

import base64
import html
import io
import json
from pathlib import Path
from PIL import Image
from weasyprint import HTML

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "documentation"
SHOTS = DOCS / "screenshots"
OUT_PDF = DOCS / "Vortex_Framework_Keynote_Handout.pdf"
OUT_HTML = DOCS / "Vortex_Framework_Keynote_Deck.html"


def img_data_uri(filename: str, max_w: int = 1040, quality: int = 80) -> str:
    src = SHOTS / filename
    im = Image.open(src).convert("RGB")
    if im.width > max_w:
        nh = int(im.height * (max_w / im.width))
        im = im.resize((max_w, nh), Image.Resampling.LANCZOS)
    buf = io.BytesIO()
    im.save(buf, format="JPEG", quality=quality, optimize=True)
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/jpeg;base64,{b64}"


# Crisp inline vector diagrams (work offline in both PDF and single-file HTML)
SVG_ARP_DIAGRAM = """
<svg viewBox="0 0 640 230" xmlns="http://www.w3.org/2000/svg" style="width:100%;height:auto;border-radius:12px;background:#070B12;border:1px solid #24324D;">
  <defs>
    <marker id="arR" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#FF6B7E"/></marker>
    <marker id="arY" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#FBBF24"/></marker>
  </defs>
  <line x1="175" y1="66" x2="465" y2="66" stroke="#2EE6A6" stroke-width="2" stroke-dasharray="6 5" opacity="0.35"/>
  <text x="320" y="50" text-anchor="middle" fill="#6EE7B7" font-size="11" font-family="monospace">Direct L2 path (bypassed during ARP spoof)</text>
  <path d="M125,94 Q185,172 248,176" fill="none" stroke="#FF6B7E" stroke-width="2.6" marker-end="url(#arR)"/>
  <path d="M392,176 Q455,172 515,94" fill="none" stroke="#FBBF24" stroke-width="2.6" marker-end="url(#arY)"/>
  <text x="148" y="156" text-anchor="middle" fill="#FDA4AF" font-size="10" font-family="monospace">"I am Gateway"</text>
  <text x="492" y="156" text-anchor="middle" fill="#FDE68A" font-size="10" font-family="monospace">"I am Victim"</text>
  <rect x="28" y="38" width="152" height="56" rx="12" fill="#0F172A" stroke="#38BDF8" stroke-width="1.8"/>
  <text x="104" y="62" text-anchor="middle" fill="#F8FAFC" font-size="12.5" font-weight="700" font-family="sans-serif">Student / Lab Host</text>
  <text x="104" y="80" text-anchor="middle" fill="#7DD3FC" font-size="10.5" font-family="monospace">192.168.10.42</text>
  <rect x="460" y="38" width="152" height="56" rx="12" fill="#0F172A" stroke="#2EE6A6" stroke-width="1.8"/>
  <text x="536" y="62" text-anchor="middle" fill="#F8FAFC" font-size="12.5" font-weight="700" font-family="sans-serif">Wi-Fi Gateway</text>
  <text x="536" y="80" text-anchor="middle" fill="#6EE7B7" font-size="10.5" font-family="monospace">192.168.10.1</text>
  <rect x="235" y="148" width="170" height="58" rx="12" fill="#1F1022" stroke="#FF6B7E" stroke-width="2"/>
  <text x="320" y="172" text-anchor="middle" fill="#FFFFFF" font-size="12.5" font-weight="700" font-family="sans-serif">Vortex MITM Node</text>
  <text x="320" y="191" text-anchor="middle" fill="#FDA4AF" font-size="10" font-family="monospace">ip_forward=1 · TShark</text>
</svg>
"""

SVG_VPN_DIAGRAM = """
<svg viewBox="0 0 680 228" xmlns="http://www.w3.org/2000/svg" style="width:100%;height:auto;border-radius:12px;background:#070B12;border:1px solid #24324D;">
  <!-- Top row: NO VPN -->
  <rect x="18" y="18" width="644" height="88" rx="12" fill="#230E16" stroke="#E11D48" stroke-width="1.5"/>
  <text x="34" y="39" fill="#FF8FA3" font-size="11" font-weight="700" font-family="monospace">NO VPN  ·  PLAINTEXT &amp; METADATA EXPOSED</text>
  <rect x="34" y="50" width="136" height="42" rx="8" fill="#0F172A" stroke="#38BDF8"/>
  <text x="102" y="75" text-anchor="middle" fill="#F8FAFC" font-size="11" font-family="sans-serif">Student Browser</text>
  <line x1="170" y1="71" x2="230" y2="71" stroke="#FF6B7E" stroke-width="2.5"/>
  <rect x="230" y="48" width="256" height="46" rx="8" fill="#3B101E" stroke="#FF6B7E"/>
  <text x="358" y="67" text-anchor="middle" fill="#FFD1DC" font-size="9.5" font-family="monospace">DNS: demo.testfire.net · SNI: youtube.com</text>
  <text x="358" y="83" text-anchor="middle" fill="#FF8FA3" font-size="9.5" font-weight="700" font-family="monospace">POST /doLogin uid=jsmith&amp;passw=demo1234</text>
  <line x1="486" y1="71" x2="544" y2="71" stroke="#FF6B7E" stroke-width="2.5"/>
  <rect x="544" y="50" width="102" height="42" rx="8" fill="#0F172A" stroke="#64748B"/>
  <text x="595" y="75" text-anchor="middle" fill="#F8FAFC" font-size="10.5" font-family="sans-serif">MITM Sees All</text>

  <!-- Bottom row: VPN ACTIVE -->
  <rect x="18" y="122" width="644" height="88" rx="12" fill="#08241A" stroke="#10B981" stroke-width="1.5"/>
  <text x="34" y="143" fill="#6EE7B7" font-size="11" font-weight="700" font-family="monospace">VPN ACTIVE  ·  WIREGUARD / OPENVPN AEAD TUNNEL (256-BIT)</text>
  <rect x="34" y="154" width="136" height="42" rx="8" fill="#0F172A" stroke="#34D399"/>
  <text x="102" y="179" text-anchor="middle" fill="#F8FAFC" font-size="11" font-family="sans-serif">Browser + VPN</text>
  <line x1="170" y1="175" x2="230" y2="175" stroke="#2EE6A6" stroke-width="3"/>
  <rect x="230" y="152" width="256" height="46" rx="8" fill="#0B3B2B" stroke="#2EE6A6"/>
  <text x="358" y="171" text-anchor="middle" fill="#A7F3D0" font-size="9.5" font-family="monospace">UDP 192.168.10.42:51820 → Exit:51820</text>
  <text x="358" y="187" text-anchor="middle" fill="#34D399" font-size="9.5" font-weight="700" font-family="monospace">7f 3a c9 12 e4 b8 0d 55 ... [CIPHERTEXT]</text>
  <line x1="486" y1="175" x2="544" y2="175" stroke="#2EE6A6" stroke-width="3"/>
  <rect x="544" y="154" width="102" height="42" rx="8" fill="#0F172A" stroke="#2EE6A6"/>
  <text x="595" y="179" text-anchor="middle" fill="#6EE7B7" font-size="10.5" font-family="sans-serif">Opaque UDP</text>
</svg>
"""

SLIDES = [
    {
        "num": 1, "kicker": "Introduction", "title": "The Vortex Framework",
        "sub": "Automated Wireless Audit, Real Wifite PTY, Color-Coded MITM Dissector & Executive Reporting Suite.",
        "img": "01_vortex_ui_overview.png",
        "bullets": [
            "Built for educators, students, cyber clubs, and authorized penetration testers.",
            "Unifies IEEE 802.11 recon, key recovery, full-duplex ARP MITM, and PDF reporting.",
            "Dual interface: CLI Orchestrator (Workflows 1–5) + Web Studio (/v2 & /betaUI).",
            "Released open source under the MIT License (Copyright 2026).",
        ],
        "note": "Welcome to The Vortex Framework — an open-source wireless auditing, live MITM dissection, and executive reporting suite built to turn complex terminal security labs into clear, visual, repeatable demonstrations.",
    },
    {
        "num": 2, "kicker": "Execution Walkthrough", "title": "End-to-End Demo: First to Last",
        "sub": "15 sequential screens from environment verification through real generated PDF export.",
        "img": "13_pipeline_stage2_rf.png",
        "bullets": [
            "Stages 01–04: Env Check → RF & Wifite PTY → Auto-DHCP Join → Bettercap MITM.",
            "All 4 MITM stream views: Feed, Web Traffic, Flow Map, and Wireshark-style Table.",
            "Forensics & output: Deep Packet Inspector + Executive Report Studio + Real PDF.",
            "Included as a clean 1280×720 VP9 video (documentation/videos/vortex_full_demo.webm).",
        ],
        "note": "Our clean walkthrough covers every Vortex stage from start to finish without desktop pop-ups or visual clutter — including Flow Map, Table Grid, Deep Inspector, Report Studio, Real PDF export, Plugins, and 6+ Themes.",
    },
    {
        "num": 3, "kicker": "Problem Statement", "title": "The World Without Vortex — Why We Drafted It",
        "sub": "Traditional wireless labs force beginners to fight 6 fragile terminals instead of learning security.",
        "bullets": [
            "PS-01 · Dead Wi-Fi cards: killing NetworkManager leaves wlan0mon stuck until reboot.",
            "PS-02 · Manual key handoff: operators copy cracked PSKs into nmcli by hand.",
            "PS-03 · Packet flood noise: mDNS/SSDP broadcasts bury DNS queries and HTTP logins.",
            "PS-04 · Headless gap: Wireshark requires a desktop GUI unavailable over SSH labs.",
            "PS-05 · Zero reporting: fragmented scripts produce no risk score or PDF evidence.",
        ],
        "extra_html": """
        <div class="compare-grid">
          <div class="cmp bad"><div class="cmp-h">Before Vortex (6 Terminals)</div><p>airmon-ng → airodump-ng → aireplay-ng → hashcat → nmcli → tshark. Manual teardown, frequent driver lockups, unreadable raw output.</p></div>
          <div class="cmp good"><div class="cmp-h">With Vortex (1 Safe Orchestrator)</div><p>Deterministic state machine, automatic airmon-ng stop + NetworkManager recovery, auto-parsed keys, color-coded Web tracker &amp; PDF exports.</p></div>
        </div>""",
        "note": "Without Vortex, students and testers juggle 6 fragile terminals — airmon-ng kills Wi-Fi and forgets to recover it, cracked keys never hand off to nmcli, and raw sniffers drown logins in mDNS noise. We unified it into one safe, state-managed orchestrator.",
    },
    {
        "num": 4, "kicker": "Architecture & Stack", "title": "How Vortex Works & Every Tool Inside",
        "sub": "Deterministic multi-stage pipeline wrapping battle-tested Linux security engines.",
        "img": "11_diagnostics_themes.png",
        "bullets": [
            "Wireless & Crack: wifite2, airmon-ng, iw, airodump-ng, aireplay-ng, aircrack-ng, hashcat 22000.",
            "MITM & Dissect: bettercap, tshark / dumpcap (0666 PCAP fix + PDML/Hex engine).",
            "Core & UI: Bash 5 POSIX traps, Python 3 Flask + Socket.IO (port 1337), xterm.js PTY.",
            "4 Dynamic Plugins: rogue_ap_detector, captive_portal_audit, ble_scanner, report_generator.",
        ],
        "note": "Vortex wraps industry-standard Linux engines behind a Flask + Socket.IO backend, real Linux PTY, and extensible plugin hooks across 5 CLI workflows and Web UI.",
    },
    {
        "num": 5, "kicker": "Session 01 · Preflight", "title": "Environment & Hardware Verification",
        "sub": "Checks privileges, validates 8/8 binaries in PATH, and profiles wireless vs Ethernet NICs.",
        "img": "01_vortex_ui_overview.png",
        "bullets": [
            "One-time root grant via ./vortex.sh web unlocks raw sockets & monitor mode.",
            "Auto-detects /usr/sbin tools: wifite, bettercap, nmcli, iw, airmon-ng, tshark, aircrack-ng, python3.",
            "Enumerates adapters via iw dev, ip link, and /sys/class/net fallback.",
            "Shared Adapter Lock keeps the chosen interface synced across every module.",
        ],
        "note": "Stage 01 verifies root/sudo privileges, audits all 8 required binaries, and profiles wireless/wired adapters before touching any interface. Operators lock an adapter once and share it across every module.",
    },
    {
        "num": 6, "kicker": "Session 02 · Recon & Attack", "title": "Scanning APs & Native Interactive Wifite PTY",
        "sub": "Real Linux pseudo-terminal rendered in xterm.js — identical to running sudo wifite directly.",
        "img": "03_wifite_pty_terminal.png",
        "bullets": [
            "Uses pty.openpty() + TIOCSWINSZ resize for zero buffering & full ANSI colors.",
            "Press Ctrl+C (or click Send Ctrl+C) during scan to jump straight to target selection.",
            "Supports --hs-dir, --kill, --dict rockyou, PMKID-only, WPS-only, and custom flags.",
            "Auto Recovery runs airmon-ng stop on <iface> & <iface>mon + restarts NetworkManager.",
        ],
        "note": "Stage 02 scans nearby APs and launches real sudo wifite inside a true Linux PTY rendered by xterm.js — full colors, direct keyboard input, and native Ctrl+C target selection with automatic airmon-ng stop recovery.",
    },
    {
        "num": 7, "kicker": "Session 03 · Crack & Join", "title": "Capture Vault, Key Recovery & DHCP Connect",
        "sub": "Quick Peek captures, crack via CPU/GPU, auto-parse cracked.json, and join the subnet.",
        "img": "02_module_wpa_capture_crack.png",
        "bullets": [
            "Capture Vault indexes workspace/handshakes, captures, and logs (*.cap, *.pcap, *.hc22000).",
            "Quick Peek displays frame count, duration, protocol mix, and beacon SSIDs before cracking.",
            "Dual Engines: Aircrack-ng (CPU) & hcxpcapngtool → Hashcat mode 22000 (GPU).",
            "Stage 3 auto-fills SSID + PSK (masked in reports by default) and acquires DHCP IPv4.",
        ],
        "note": "Captured EAPOL handshakes and PMKIDs land in the Capture Vault with Quick Peek metadata. Operators test passphrases via Aircrack-ng or Hashcat 22000, parse cracked.json automatically, and reconnect cleanly via nmcli and DHCP.",
    },
    {
        "num": 8, "kicker": "Session 04 · Subnet & MITM", "title": "Host Discovery & Full-Duplex ARP Spoofing",
        "sub": "Discover connected devices, target a lab host, and reroute traffic with ip_forward=1.",
        "svg": SVG_ARP_DIAGRAM,
        "bullets": [
            "Bettercap discovers active IPs, MAC addresses, vendors, and the default gateway.",
            "Full-duplex poisoning sends forged ARP replies to both victim and gateway cleanly.",
            "net.ipv4.ip_forward=1 preserves victim internet connectivity during lab inspection.",
            "Emergency Halt / Stop Spoof restores original ARP caches immediately.",
        ],
        "note": "Once on the lab subnet, Bettercap discovers connected hosts and gateways. Toggle Full-Duplex ARP Spoof to show how forged ARP replies route victim traffic through Vortex with ip_forward=1.",
    },
    {
        "num": 9, "kicker": "Session 05 · Monitoring", "title": "Color-Coded Web Traffic & 5-Layer HTTPS Tracking",
        "sub": "Separates browser activity from broadcast noise and alerts instantly on unencrypted logins.",
        "img": "04_mitm_web_traffic_live.png",
        "bullets": [
            "4 View Modes: Feed (story cards), Web Traffic (browser-only), Flow Map (SVG), Table.",
            "Color coding: Crimson (Auth), Emerald (HTTP), Blue (HTTPS/QUIC), Cyan (DNS), Amber (ARP), Mint (EAPOL).",
            "5-Layer hostname correlation: HTTP Host → TLS/QUIC SNI → Cert SAN → DNS → PTR.",
            "Flags cleartext POST login fields & session cookies (e.g., demo.testfire.net training lab).",
        ],
        "note": "Color-coded Web Traffic isolates browser events from broadcast noise. Five correlation layers reveal visited domains even on HTTPS, while crimson cards flag unencrypted HTTP logins and cookies immediately.",
    },
    {
        "num": 10, "kicker": "Session 06 · Forensics", "title": "Deep Packet Content Inspector (PDML + Hex Sync)",
        "sub": "Wireshark-fidelity layer inspection directly in the browser without leaving Vortex.",
        "img": "06_deep_packet_inspector.png",
        "bullets": [
            "4 Tabs: Dissection & Hex, Readable Strings, Conversation transcript, Raw UTF-8.",
            "Click any tshark -T pdml field to highlight exact matching bytes in Hex & ASCII.",
            "Keyboard frame stepping (← / →), Copy Hex, Copy cURL, and one-click Flag in Report.",
            "Works identically on both live session PCAPs and offline Capture Vault replays.",
        ],
        "note": "Click any packet to open the Wireshark-fidelity Deep Packet Inspector powered by tshark -T pdml and -x. Clicking a protocol field highlights its exact corresponding bytes in Hex and ASCII.",
    },
    {
        "num": 11, "kicker": "Defense Showcase", "title": "How a VPN Ciphers Everything in Transit",
        "sub": "Before vs After: what an ARP spoofer sees without a VPN vs with WireGuard / OpenVPN.",
        "svg": SVG_VPN_DIAGRAM,
        "bullets": [
            "Without VPN: DNS queries, TLS SNI domains, HTTP URLs, cookies & logins are exposed.",
            "With VPN: ChaCha20-Poly1305 / AES-256-GCM wraps everything inside an opaque UDP tunnel.",
            "VPN stops local Wi-Fi eavesdroppers, rogue APs & ARP spoofers; HTTPS protects past the exit.",
            "Layer-2 defense completes the stack: WPA3-SAE, 802.11w PMF, Client Isolation & DAI.",
        ],
        "note": "Here is the aha moment for classrooms: without a VPN, the ARP spoofer sees DNS, HTTPS SNI domains, HTTP URLs, and login payloads. With WireGuard/OpenVPN active, the attacker sees only opaque encrypted UDP ciphertext.",
    },
    {
        "num": 12, "kicker": "Session 07 · Reporting", "title": "Executive Report Studio & Real Generated PDF",
        "sub": "Evidence-backed grading mapped to CWE, OWASP, NIST, and CIS — exported in 5 formats.",
        "img": "12_generated_pdf_report.png",
        "bullets": [
            "Computes 0–100 Posture Score (Grade A–F), Current vs Residual view & 5×5 Risk Heatmap.",
            "Sample real audit (VTX-RPT-20261226): 29/100 Grade F · 11 captures · 32,910 frames.",
            "Actionable findings: VTX-001 (CVSS 9.1 CWE-319) through VTX-009 with SLAs & checks.",
            "One-click bundle export: JSON, WeasyPrint PDF, CSV, Markdown, and standalone HTML.",
        ],
        "note": "Evidence becomes action inside Report Studio. Vortex computes a 0–100 posture score, 5×5 risk matrix, CWE/OWASP/NIST mappings, and exports ready-to-share JSON, PDF, CSV, Markdown, and HTML bundles automatically.",
    },
    {
        "num": 13, "kicker": "Complete Coverage", "title": "Feature Atlas — All 12 Live Views Documented",
        "sub": "Flow Map, Table Grid, Feed, Web Traffic, Plugins, and 8 Room-Adaptive Themes.",
        "img": "05_mitm_flow_map.png",
        "bullets": [
            "8 Themes for any room: Abyss, OLED Stage, Signal Noir, Vapor, Flight, Prism, Lecture Hall, Paper.",
            "A+ Projector Scale toggle enlarges text & contrast for back-row classroom visibility.",
            "MITM modes include Flow Map SVG topology, sortable Table grid & noise-grouped Feed.",
            "Global hotkeys: 1–6 (views), Ctrl+K (palette), ` (logs), P/N (keynote/notes), Halt.",
        ],
        "note": "Every single view in Vortex — Feed, Web Traffic, Flow Map, Table, Deep Inspector, Report Studio, Real PDF, Plugins, and Diagnostics with 8 room-adaptive themes — is documented inside the interactive Feature Atlas.",
    },
    {
        "num": 14, "kicker": "Open Source & Impact", "title": "MIT License & Security Awareness for Campuses",
        "sub": "Free to study, fork, teach, and deploy in authorized classrooms & cyber clubs.",
        "bullets": [
            "MIT License (Copyright 2026 The Vortex Framework Contributors) — no vendor lock-in.",
            "Turns abstract threats into visual lessons students remember permanently.",
            "6 Student Rules: VPN on public Wi-Fi, HTTPS/HSTS, WPA3-SAE, 16+ char PSK, DAI, consent.",
            "Quick setup: sudo ./setup.sh  →  ./vortex.sh web  →  open http://localhost:1337/betaUI.",
        ],
        "extra_html": """
        <div class="labs-row">
          <div class="lab-box"><strong>Lab 01 · 45 min</strong><span>802.11 Recon &amp; WPA2 Handshake Acquisition</span><p>Audit adapters, capture a lab handshake, prove why weak PSKs fall offline, and verify WPA3-SAE defense.</p></div>
          <div class="lab-box"><strong>Lab 02 · 45 min</strong><span>ARP MITM, Dissection &amp; VPN Ciphering</span><p>Full-duplex ARP spoofing between lab VMs, inspect plaintext HTTP forms, then verify VPN tunnel protection.</p></div>
          <div class="lab-box"><strong>Lab 03 · 40 min</strong><span>Plugins: Rogue AP, BLE &amp; Reporting</span><p>Run Evil Twin detection, BLE peripheral scan, and compile graded JSON/HTML/PDF executive reports.</p></div>
        </div>""",
        "note": "Released under the MIT License for authorized education, Vortex ships 3 ready-to-run lab worksheets so schools, colleges, and cyber clubs can demonstrate real wireless and MITM risks visually — and teach students how to defend against them.",
    },
]

# Pre-encode screenshots once (shared by single-file HTML deck)
URI_CACHE = {}
for s in SLIDES:
    fn = s.get("img")
    if fn and fn not in URI_CACHE:
        URI_CACHE[fn] = img_data_uri(fn, max_w=1080, quality=80)

# Extra images for appendix / reference
EXTRA_THUMBS = [
    ("08_mitm_table_view.png", "MITM Table Grid"),
    ("09_mitm_feed_view.png", "MITM Feed Mode"),
    ("10_extensions_plugins.png", "Extension Plugins"),
]
for fn, _ in EXTRA_THUMBS:
    if fn not in URI_CACHE:
        URI_CACHE[fn] = img_data_uri(fn, max_w=720, quality=76)


def build_pdf() -> None:
    slide_pages = []
    for s in SLIDES:
        visual = ""
        if s.get("svg"):
            visual = f'<div class="visual-svg">{s["svg"]}</div>'
        elif s.get("img"):
            p = (SHOTS / s["img"]).as_uri()
            visual = f'<div class="visual-img"><img src="{p}" alt="{html.escape(s["title"])}"/></div>'
        elif s.get("extra_html"):
            visual = s["extra_html"]

        bullets_html = "".join(f"<li>{html.escape(b)}</li>" for b in s["bullets"])
        layout_cls = "slide-body" if (s.get("svg") or s.get("img")) else "slide-body slide-body--full"

        slide_pages.append(f"""
        <section class="page slide">
          <div class="slide-top">
            <span class="kicker">SLIDE {s['num']:02d} / 14  ·  {html.escape(s['kicker'].upper())}</span>
            <span class="brand">THE VORTEX FRAMEWORK</span>
          </div>
          <h1>{html.escape(s['title'])}</h1>
          <p class="sub">{html.escape(s['sub'])}</p>
          <div class="{layout_cls}">
            <div class="col-text">
              <ul>{bullets_html}</ul>
            </div>
            <div class="col-vis">{visual}</div>
          </div>
          <div class="notes-box">
            <div class="notes-h">Speaker Notes</div>
            <p>{html.escape(s['note'])}</p>
          </div>
        </section>
        """)

    thumbs_html = "".join(
        f'<div class="thumb"><img src="{(SHOTS / fn).as_uri()}" alt="{lbl}"/><span>{lbl}</span></div>'
        for fn, lbl in EXTRA_THUMBS
    )

    doc_html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"/>
<title>The Vortex Framework — Keynote Handout</title>
<style>
  @page {{ size: A4 landscape; margin: 11mm 13mm; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: 'Inter', 'DejaVu Sans', sans-serif; color: #0F172A; background: #FFFFFF; }}
  .page {{ page-break-after: always; display: flex; flex-direction: column; height: 186mm; position: relative; }}
  .page:last-child {{ page-break-after: auto; }}

  /* Cover */
  .cover {{
    background: linear-gradient(135deg, #070C18 0%, #0F1D3A 58%, #063129 100%);
    color: #F8FAFC; border-radius: 6mm; padding: 18mm 18mm 14mm; justify-content: space-between;
  }}
  .cover-tag {{
    display: inline-block; padding: 2mm 4.5mm; border-radius: 99px;
    border: 1px solid #38BDF8; color: #7DD3FC; font-family: monospace; font-size: 9pt; font-weight: 700;
  }}
  .cover h1 {{ font-size: 38pt; line-height: 1.05; margin: 8mm 0 4mm; letter-spacing: -0.03em; color: #FFFFFF; }}
  .cover p {{ font-size: 14pt; line-height: 1.45; color: #CBD5E1; max-width: 190mm; margin: 0; }}
  .cover-meta {{
    display: flex; justify-content: space-between; border-top: 1px solid rgba(148,175,255,0.28);
    padding-top: 5mm; font-family: monospace; font-size: 9pt; color: #94A3B8;
  }}
  .cover-meta strong {{ color: #F8FAFC; display: block; margin-top: 1mm; font-size: 10pt; }}

  /* Slide */
  .slide-top {{
    display: flex; justify-content: space-between; align-items: center;
    padding-bottom: 2.5mm; border-bottom: 1.5px solid #1D4ED8; margin-bottom: 3.5mm;
  }}
  .kicker {{ font-family: monospace; font-size: 8.5pt; font-weight: 700; color: #1D4ED8; letter-spacing: 0.06em; }}
  .brand {{ font-family: monospace; font-size: 8pt; font-weight: 700; color: #64748B; letter-spacing: 0.08em; }}
  .slide h1 {{ font-size: 20pt; margin: 0 0 1.5mm; color: #090F1D; letter-spacing: -0.02em; }}
  .sub {{ font-size: 10.5pt; color: #475569; margin: 0 0 4mm; }}
  .slide-body {{ display: flex; gap: 6mm; flex: 1; min-height: 0; align-items: center; }}
  .slide-body--full {{ flex-direction: column; align-items: stretch; justify-content: flex-start; }}
  .col-text {{ flex: 0 0 41%; }}
  .slide-body--full .col-text {{ flex: 0 0 auto; }}
  .col-vis {{ flex: 1; min-width: 0; display: flex; align-items: center; justify-content: center; }}
  ul {{ margin: 0; padding-left: 5mm; font-size: 9.8pt; line-height: 1.55; color: #1E293B; }}
  li {{ margin-bottom: 2.2mm; }}
  .visual-img {{ width: 100%; border-radius: 3mm; overflow: hidden; border: 1px solid #CBD5E1; background: #070B12; }}
  .visual-img img {{ width: 100%; height: auto; max-height: 104mm; object-fit: contain; display: block; }}
  .visual-svg {{ width: 100%; }}

  .compare-grid {{ display: flex; gap: 5mm; width: 100%; margin-top: 3mm; }}
  .cmp {{ flex: 1; border-radius: 3mm; padding: 4.5mm; font-size: 9.5pt; line-height: 1.5; }}
  .cmp.bad {{ background: #FEF2F2; border: 1px solid #FCA5A5; }}
  .cmp.good {{ background: #ECFDF5; border: 1px solid #6EE7B7; }}
  .cmp-h {{ font-weight: 700; margin-bottom: 1.5mm; font-size: 10.5pt; }}
  .cmp.bad .cmp-h {{ color: #991B1B; }}
  .cmp.good .cmp-h {{ color: #065F46; }}
  .cmp p {{ margin: 0; color: #1E293B; }}

  .labs-row {{ display: flex; gap: 4mm; width: 100%; margin-top: 2mm; }}
  .lab-box {{
    flex: 1; border-radius: 3mm; padding: 4mm; background: #F1F5F9; border: 1px solid #CBD5E1;
  }}
  .lab-box strong {{ display: block; font-family: monospace; font-size: 8.5pt; color: #047857; margin-bottom: 1mm; }}
  .lab-box span {{ display: block; font-size: 10pt; font-weight: 700; color: #0F172A; margin-bottom: 1.5mm; }}
  .lab-box p {{ margin: 0; font-size: 8.5pt; line-height: 1.45; color: #334155; }}

  .notes-box {{
    margin-top: 4mm; padding: 3mm 4mm; border-radius: 2.5mm;
    background: #F8FAFC; border-left: 3.5px solid #1D4ED8; border-top: 1px solid #E2E8F0;
    border-right: 1px solid #E2E8F0; border-bottom: 1px solid #E2E8F0;
  }}
  .notes-h {{ font-family: monospace; font-size: 7.5pt; font-weight: 700; color: #1D4ED8; text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 0.8mm; }}
  .notes-box p {{ margin: 0; font-size: 8.8pt; line-height: 1.42; color: #334155; }}

  /* Appendix */
  .app-grid {{ display: flex; gap: 4mm; margin: 3mm 0; }}
  .thumb {{ flex: 1; border: 1px solid #CBD5E1; border-radius: 2.5mm; overflow: hidden; background: #070B12; text-align: center; }}
  .thumb img {{ width: 100%; height: 42mm; object-fit: cover; object-position: top; display: block; }}
  .thumb span {{ display: block; padding: 1.5mm; font-family: monospace; font-size: 8pt; color: #E2E8F0; }}
  .rules {{ display: flex; flex-wrap: wrap; gap: 2.5mm; margin: 2.5mm 0 4mm; }}
  .rule {{
    width: 31.8%; padding: 2.5mm 3mm; border-radius: 2mm;
    background: #ECFDF5; border: 1px solid #A7F3D0; font-size: 8.4pt; color: #064E3B;
  }}
  .mit-box {{
    padding: 3.5mm 4.5mm; border-radius: 2.5mm; background: #EFF6FF; border: 1px solid #93C5FD;
    font-size: 8.2pt; line-height: 1.45; color: #1E3A8A;
  }}
  .theme-strip {{ display: flex; gap: 2mm; margin-top: 2.5mm; }}
  .th-chip {{ flex: 1; padding: 2mm; border-radius: 2mm; border: 1px solid #CBD5E1; font-size: 7.4pt; text-align: center; background: #F8FAFC; }}
  .th-chip b {{ display: block; color: #0F172A; font-size: 8pt; }}
</style></head>
<body>
  <!-- COVER -->
  <section class="page cover">
    <div>
      <span class="cover-tag">OFFLINE KEYNOTE HANDOUT  ·  14 SLIDES + LABS + DEFENSE</span>
      <h1>The Vortex Framework</h1>
      <p>Automated Wireless Auditing, Real Interactive Wifite PTY, Color-Coded MITM Dissection, VPN Defense Visualization &amp; Executive Security Reporting — Built for Educators, Students, and Authorized Labs.</p>
    </div>
    <div class="cover-meta">
      <div>EDITION<strong>Presentation Release 2026</strong></div>
      <div>LICENSE<strong>MIT Open Source</strong></div>
      <div>MODULES<strong>RF · MITM · Inspector · Reports · Plugins</strong></div>
      <div>INTERFACES<strong>CLI · /v2 · /betaUI (8 Themes)</strong></div>
    </div>
  </section>

  {''.join(slide_pages)}

  <!-- APPENDIX: ADDITIONAL VIEWS, CLASSROOM RULES, THEMES & MIT -->
  <section class="page">
    <div class="slide-top">
      <span class="kicker">APPENDIX  ·  FEATURE COVERAGE, THEMES &amp; ETHICS</span>
      <span class="brand">THE VORTEX FRAMEWORK</span>
    </div>
    <h1 style="font-size:18pt;">Additional Live Views, Defense Rules &amp; Room Lighting Guide</h1>
    <div class="app-grid">{thumbs_html}</div>
    <div style="font-family:monospace;font-size:8pt;font-weight:700;color:#047857;margin-top:1mm;">6 RULES EVERY STUDENT TAKES HOME</div>
    <div class="rules">
      <div class="rule"><b>01</b> Always enable a trusted VPN on public &amp; campus Wi-Fi.</div>
      <div class="rule"><b>02</b> Enforce HTTPS-only, HSTS &amp; Secure/HttpOnly cookies.</div>
      <div class="rule"><b>03</b> Upgrade wireless APs to WPA3-SAE &amp; 802.11w PMF.</div>
      <div class="rule"><b>04</b> Use 16–20+ character randomized Wi-Fi passphrases.</div>
      <div class="rule"><b>05</b> Enable Client Isolation &amp; Dynamic ARP Inspection (DAI).</div>
      <div class="rule"><b>06</b> Test strictly with written permission in isolated labs.</div>
    </div>
    <div style="font-family:monospace;font-size:8pt;font-weight:700;color:#1D4ED8;">8 ENVIRONMENT-ADAPTIVE THEMES (/betaUI)</div>
    <div class="theme-strip">
      <div class="th-chip"><b>Abyss</b>Dark Room</div>
      <div class="th-chip"><b>OLED Stage</b>Pitch Dark</div>
      <div class="th-chip"><b>Signal Noir</b>Dark Room</div>
      <div class="th-chip"><b>Vapor Dusk</b>Dim Room</div>
      <div class="th-chip"><b>Flight Deck</b>Dim Room</div>
      <div class="th-chip"><b>Prism</b>Bright Room</div>
      <div class="th-chip"><b>Lecture Hall</b>Projector</div>
      <div class="th-chip"><b>Parchment</b>Warm / Print</div>
    </div>
    <div class="mit-box" style="margin-top:3.5mm;">
      <strong>MIT License · Copyright (c) 2026 The Vortex Framework Contributors.</strong>
      Permission is hereby granted, free of charge, to study, fork, modify, and teach this software in authorized educational labs, classrooms, cyber clubs, and defensive assessments. Performing packet capture, ARP spoofing, or wireless auditing without explicit written owner permission is illegal.
    </div>
    <p style="font-family:monospace;font-size:8pt;color:#64748B;margin-top:3mm;">
      Quick Start: sudo ./setup.sh  ·  ./vortex.sh web  ·  http://localhost:1337/betaUI  ·  Press P (Keynote) / N (Notes) / A+ (Projector Text)
    </p>
  </section>
</body></html>"""

    HTML(string=doc_html, base_url=str(DOCS)).write_pdf(str(OUT_PDF))
    print(f"WROTE {OUT_PDF} ({OUT_PDF.stat().st_size:,} bytes)")


def build_offline_html() -> None:
    slides_payload = []
    for s in SLIDES:
        entry = {
            "num": s["num"],
            "kicker": s["kicker"],
            "title": s["title"],
            "sub": s["sub"],
            "bullets": s["bullets"],
            "note": s["note"],
            "img": URI_CACHE[s["img"]] if s.get("img") else "",
            "svg": s.get("svg", ""),
            "extra": s.get("extra_html", ""),
        }
        slides_payload.append(entry)

    data_json = json.dumps(slides_payload)
    deck_html = f"""<!doctype html>
<html lang="en" data-theme="abyss" data-scale="normal">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>The Vortex Framework — Offline Keynote Deck (14 Slides)</title>
<style>
  :root, [data-theme="abyss"] {{
    --bg:#060A14; --card:#101727; --ink:#F4F7FC; --muted:#9FB0CA; --line:rgba(148,175,255,.18);
    --acc:#6094FF; --acc2:#2EE6A6; --acc-ink:#FFFFFF; --bad-bg:rgba(225,29,72,.12); --bad-bd:rgba(255,107,126,.45); --bad:#FF8FA3;
    --ok-bg:rgba(16,185,129,.12); --ok-bd:rgba(46,230,166,.42); --ok:#6EE7B7;
  }}
  [data-theme="lecture-hall"] {{
    --bg:#EEF2F7; --card:#FFFFFF; --ink:#090F1D; --muted:#334155; --line:rgba(15,23,42,.22);
    --acc:#1D4ED8; --acc2:#047857; --acc-ink:#FFFFFF; --bad-bg:#FEF2F2; --bad-bd:#FCA5A5; --bad:#991B1B;
    --ok-bg:#ECFDF5; --ok-bd:#6EE7B7; --ok:#065F46;
  }}
  [data-theme="oled-stage"] {{
    --bg:#000000; --card:#0B0E15; --ink:#FFFFFF; --muted:#B8C4D9; --line:rgba(148,163,184,.26);
    --acc:#38BDF8; --acc2:#34D399; --acc-ink:#03131E; --bad-bg:rgba(225,29,72,.14); --bad-bd:rgba(255,92,119,.5); --bad:#FF8FA3;
    --ok-bg:rgba(52,211,153,.13); --ok-bd:rgba(52,211,153,.45); --ok:#6EE7B7;
  }}
  [data-scale="projector"] {{ font-size: 18px; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin:0; font-family: system-ui, -apple-system, 'Segoe UI', Inter, sans-serif;
    background: var(--bg); color: var(--ink); min-height: 100vh;
    display: flex; flex-direction: column; transition: background .25s ease, color .2s ease;
  }}
  header {{
    display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap;
    padding: 12px 24px; border-bottom: 1px solid var(--line); background: var(--card);
  }}
  .brand {{ font-family: ui-monospace, monospace; font-weight:700; font-size:.82rem; letter-spacing:.08em; color:var(--acc); }}
  .controls {{ display:flex; align-items:center; gap:6px; flex-wrap:wrap; }}
  button {{
    border:1px solid var(--line); background:transparent; color:var(--ink);
    padding:6px 11px; border-radius:99px; font-family:ui-monospace, monospace; font-size:.7rem; font-weight:600; cursor:pointer;
  }}
  button:hover {{ border-color:var(--acc); color:var(--acc); }}
  button.primary {{ background:var(--acc); color:var(--acc-ink); border-color:transparent; }}
  main {{
    flex:1; width:min(1360px, 95vw); margin:0 auto; padding:26px 0 92px;
    display:flex; flex-direction:column; justify-content:center;
  }}
  .kicker {{ font-family:ui-monospace, monospace; font-size:.72rem; font-weight:700; color:var(--acc2); letter-spacing:.1em; text-transform:uppercase; margin-bottom:8px; }}
  h1 {{ font-size:clamp(1.7rem, 3vw, 2.65rem); line-height:1.1; margin:0 0 8px; letter-spacing:-.03em; }}
  .sub {{ margin:0 0 22px; color:var(--muted); font-size:1rem; max-width:72ch; line-height:1.5; }}
  .grid {{ display:grid; grid-template-columns: minmax(0, .86fr) minmax(0, 1.2fr); gap:26px; align-items:center; }}
  .grid.full {{ grid-template-columns: 1fr; }}
  ul {{ margin:0; padding-left:20px; font-size:.98rem; line-height:1.65; }}
  li {{ margin-bottom:10px; }}
  .vis {{ border-radius:16px; overflow:hidden; border:1px solid var(--line); background:#06090F; box-shadow:0 22px 60px -24px rgba(0,0,0,.55); }}
  .vis img {{ display:block; width:100%; height:auto; max-height:62vh; object-fit:contain; }}
  .compare-grid, .labs-row {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(240px, 1fr)); gap:14px; margin-top:16px; }}
  .cmp, .lab-box {{ padding:18px; border-radius:14px; border:1px solid var(--line); background:var(--card); }}
  .cmp.bad {{ background:var(--bad-bg); border-color:var(--bad-bd); }}
  .cmp.good {{ background:var(--ok-bg); border-color:var(--ok-bd); }}
  .cmp-h {{ font-weight:700; margin-bottom:6px; }}
  .cmp.bad .cmp-h {{ color:var(--bad); }} .cmp.good .cmp-h {{ color:var(--ok); }}
  .lab-box strong {{ display:block; font-family:ui-monospace, monospace; font-size:.72rem; color:var(--acc2); margin-bottom:4px; }}
  .lab-box span {{ display:block; font-weight:700; margin-bottom:6px; }}
  .lab-box p, .cmp p {{ margin:0; color:var(--muted); font-size:.88rem; line-height:1.5; }}
  .notes {{
    position:fixed; left:50%; bottom:64px; transform:translateX(-50%); width:min(900px, 92vw);
    padding:12px 18px; border-radius:14px; background:var(--card); border:1px solid var(--acc);
    box-shadow:0 18px 48px rgba(0,0,0,.45); display:none; font-size:.88rem; line-height:1.5;
  }}
  .notes.open {{ display:block; }}
  .notes b {{ color:var(--acc); font-family:ui-monospace, monospace; font-size:.7rem; text-transform:uppercase; letter-spacing:.08em; display:block; margin-bottom:4px; }}
  footer {{
    position:fixed; left:0; right:0; bottom:0; padding:10px 20px; background:var(--card);
    border-top:1px solid var(--line); display:flex; align-items:center; justify-content:space-between; gap:10px;
  }}
  .dots {{ display:flex; gap:5px; align-items:center; flex-wrap:wrap; }}
  .dots i {{ width:8px; height:8px; border-radius:99px; background:var(--line); cursor:pointer; transition:all .2s ease; }}
  .dots i.active {{ width:24px; background:var(--acc); }}
  .overview {{
    position:fixed; inset:0; background:var(--bg); z-index:40; padding:26px; overflow:auto; display:none;
  }}
  .overview.open {{ display:block; }}
  .ov-grid {{ display:grid; grid-template-columns:repeat(auto-fill, minmax(230px, 1fr)); gap:12px; margin-top:14px; }}
  .ov-card {{ padding:14px; border-radius:12px; border:1px solid var(--line); background:var(--card); cursor:pointer; text-align:left; }}
  .ov-card:hover {{ border-color:var(--acc); }}
  @media (max-width: 900px) {{ .grid {{ grid-template-columns: 1fr; }} }}
  @media print {{
    header, footer, .notes, .overview {{ display:none !important; }}
    main {{ padding:0; }}
  }}
</style>
</head>
<body>
<header>
  <span class="brand">THE VORTEX FRAMEWORK · OFFLINE KEYNOTE</span>
  <div class="controls">
    <button onclick="cycleTheme()" id="themeBtn">Theme: Dark Room (T)</button>
    <button onclick="toggleScale()" id="scaleBtn">A+ Projector (A)</button>
    <button onclick="toggleNotes()">Notes (N)</button>
    <button onclick="toggleOverview()">Grid (G)</button>
    <button onclick="toggleFS()">Fullscreen (F)</button>
  </div>
</header>
<main id="slideRoot"></main>
<aside class="notes" id="notesBox"><b>Speaker Notes</b><span id="notesText"></span></aside>
<footer>
  <div class="controls"><button onclick="go(idx-1)">← Prev</button><button class="primary" onclick="go(idx+1)">Next →</button></div>
  <div class="dots" id="dots"></div>
  <span style="font-family:ui-monospace,monospace;font-size:.75rem;color:var(--muted);" id="counter">1 / 14</span>
</footer>
<div class="overview" id="overview">
  <div style="display:flex;justify-content:space-between;align-items:center;">
    <h2 style="margin:0;">Slide Overview (14 Slides)</h2>
    <button onclick="toggleOverview()">Close (Esc)</button>
  </div>
  <div class="ov-grid" id="ovGrid"></div>
</div>
<script>
const SLIDES = {data_json};
const THEMES = [['abyss','Dark Room'],['lecture-hall','Lecture Hall'],['oled-stage','OLED Stage']];
let idx = 0, tIdx = 0;
function esc(s) {{ return String(s).replace(/[&<>]/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;'}}[c])); }}
function render() {{
  const s = SLIDES[idx];
  const hasVis = Boolean(s.img || s.svg);
  const visHtml = s.svg
    ? `<div class="vis" style="padding:10px;">${{s.svg}}</div>`
    : (s.img ? `<div class="vis"><img src="${{s.img}}" alt="${{esc(s.title)}}"/></div>` : '');
  document.getElementById('slideRoot').innerHTML = `
    <div class="kicker">Slide ${{String(s.num).padStart(2,'0')}} / ${{SLIDES.length}} · ${{esc(s.kicker)}}</div>
    <h1>${{esc(s.title)}}</h1>
    <p class="sub">${{esc(s.sub)}}</p>
    <div class="grid ${{hasVis ? '' : 'full'}}">
      <ul>${{s.bullets.map(b => `<li>${{esc(b)}}</li>`).join('')}}</ul>
      ${{visHtml}}
    </div>
    ${{s.extra || ''}}`;
  document.getElementById('notesText').textContent = s.note;
  document.getElementById('counter').textContent = `${{idx+1}} / ${{SLIDES.length}}`;
  document.getElementById('dots').innerHTML = SLIDES.map((_,i) => `<i class="${{i===idx?'active':''}}" onclick="go(${{i}})" title="Slide ${{i+1}}"></i>`).join('');
}}
function go(n) {{ idx = (n + SLIDES.length) % SLIDES.length; render(); }}
function toggleNotes() {{ document.getElementById('notesBox').classList.toggle('open'); }}
function toggleOverview() {{ document.getElementById('overview').classList.toggle('open'); }}
function cycleTheme() {{
  tIdx = (tIdx + 1) % THEMES.length;
  document.documentElement.setAttribute('data-theme', THEMES[tIdx][0]);
  document.getElementById('themeBtn').textContent = `Theme: ${{THEMES[tIdx][1]}} (T)`;
}}
function toggleScale() {{
  const next = document.documentElement.getAttribute('data-scale') === 'projector' ? 'normal' : 'projector';
  document.documentElement.setAttribute('data-scale', next);
  document.getElementById('scaleBtn').classList.toggle('primary', next === 'projector');
}}
function toggleFS() {{
  if (document.fullscreenElement) document.exitFullscreen?.();
  else document.documentElement.requestFullscreen?.();
}}
document.getElementById('ovGrid').innerHTML = SLIDES.map((s,i) =>
  `<button class="ov-card" onclick="go(${{i}});toggleOverview()"><div class="kicker" style="margin-bottom:4px;">${{String(s.num).padStart(2,'0')}} · ${{esc(s.kicker)}}</div><strong>${{esc(s.title)}}</strong></button>`
).join('');
document.addEventListener('keydown', e => {{
  if (e.key === 'ArrowRight' || e.key === ' ') {{ e.preventDefault(); go(idx+1); }}
  else if (e.key === 'ArrowLeft') {{ e.preventDefault(); go(idx-1); }}
  else if (e.key.toLowerCase() === 'n') toggleNotes();
  else if (e.key.toLowerCase() === 't') cycleTheme();
  else if (e.key.toLowerCase() === 'a') toggleScale();
  else if (e.key.toLowerCase() === 'g') toggleOverview();
  else if (e.key.toLowerCase() === 'f') toggleFS();
  else if (e.key === 'Escape') {{ document.getElementById('overview').classList.remove('open'); document.getElementById('notesBox').classList.remove('open'); }}
}});
render();
</script>
</body></html>"""
    OUT_HTML.write_text(deck_html, encoding="utf-8")
    print(f"WROTE {OUT_HTML} ({OUT_HTML.stat().st_size:,} bytes)")


if __name__ == "__main__":
    build_pdf()
    build_offline_html()
