#!/usr/bin/env python3
# VORTEX_PLUGIN_ID: report_generator
# VORTEX_PLUGIN_NAME: Automated Audit Report Generator (JSON/HTML/PDF)
# VORTEX_PLUGIN_DESC: Compiles PCAP statistics, cracked/harvested credentials, handshakes, and plugin telemetry into compliance reports.
# VORTEX_PLUGIN_STAGE: post_session
# VORTEX_PLUGIN_VERSION: 1.0.0

import argparse
import html
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

PLUGIN_META = {
    "id": "report_generator",
    "name": "Automated Audit Report Generator (JSON/HTML/PDF)",
    "desc": "Compiles PCAP statistics, cracked/harvested credentials, handshakes, and plugin telemetry into compliance reports.",
    "stage": "post_session",
    "version": "1.0.0",
}


def inspect_pcap(pcap_path: Path):
    info = {
        "file": str(pcap_path),
        "name": pcap_path.name,
        "size_bytes": pcap_path.stat().st_size,
        "packet_count": 0,
        "protocols": {},
    }
    if info["size_bytes"] == 0:
        return info

    tshark = shutil.which("tshark")
    if not tshark:
        return info

    try:
        res = subprocess.run(
            [tshark, "-r", str(pcap_path), "-T", "fields", "-e", "_ws.col.Protocol"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode == 0:
            lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
            info["packet_count"] = len(lines)
            counts = {}
            for proto in lines:
                counts[proto] = counts.get(proto, 0) + 1
            info["protocols"] = dict(sorted(counts.items(), key=lambda x: -x[1])[:12])
    except Exception:
        pass
    return info


def collect_audit_data(workspace: Path, log_dir: Path):
    hs_dir = workspace / "handshakes"
    captures_dir = workspace / "captures"

    handshakes = []
    for d in (hs_dir, captures_dir):
        if d.exists():
            for ext in ("*.cap", "*.pcap", "*.22000", "*.hc22000"):
                for f in sorted(d.glob(ext)):
                    handshakes.append({
                        "name": f.name,
                        "path": str(f),
                        "size_bytes": f.stat().st_size,
                    })

    pcaps = []
    if log_dir.exists():
        for f in sorted(log_dir.glob("*.pcap")):
            pcaps.append(inspect_pcap(f))

    cracked_entries = []
    cracked_txt = workspace / "cracked.txt"
    if cracked_txt.exists():
        for idx, line in enumerate(cracked_txt.read_text(errors="ignore").splitlines()):
            if idx == 0 and ("ESSID" in line or "BSSID" in line):
                continue
            if line.strip():
                cracked_entries.append(line.strip())

    cracked_json = workspace / "cracked.json"
    if cracked_json.exists():
        try:
            data = json.loads(cracked_json.read_text(errors="ignore"))
            if isinstance(data, list):
                for item in data:
                    cracked_entries.append(
                        f"{item.get('essid', '?')} ({item.get('bssid', '?')}): {item.get('psk', item.get('pin', ''))}"
                    )
        except Exception:
            pass

    harvested_creds = []
    creds_file = log_dir / "captured_credentials.txt"
    if creds_file.exists():
        harvested_creds = [
            l.strip() for l in creds_file.read_text(errors="ignore").splitlines() if l.strip()
        ]

    plugin_reports = {}
    for fname in ("rogue_ap_report.json", "captive_portal_report.json", "ble_scan.json"):
        fpath = log_dir / fname
        if fpath.exists():
            try:
                plugin_reports[fname] = json.loads(fpath.read_text(errors="ignore"))
            except Exception:
                pass

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "workspace": str(workspace),
        "summary": {
            "handshake_files": len(handshakes),
            "pcap_captures": len(pcaps),
            "total_pcap_packets": sum(p["packet_count"] for p in pcaps),
            "cracked_networks": len(cracked_entries),
            "harvested_credentials": len(harvested_creds),
            "plugin_reports": len(plugin_reports),
        },
        "handshakes": handshakes,
        "pcaps": pcaps,
        "cracked_networks": cracked_entries,
        "harvested_credentials": harvested_creds,
        "plugin_reports": plugin_reports,
    }


def render_html(data: dict) -> str:
    s = data["summary"]
    pcap_rows = "".join(
        f"<tr><td>{html.escape(p['name'])}</td><td>{p['size_bytes']} B</td>"
        f"<td>{p['packet_count']}</td><td>{html.escape(', '.join(f'{k}:{v}' for k,v in p['protocols'].items()) or 'N/A')}</td></tr>"
        for p in data["pcaps"]
    ) or "<tr><td colspan='4'>No PCAP files recorded.</td></tr>"

    hs_rows = "".join(
        f"<tr><td>{html.escape(h['name'])}</td><td>{h['size_bytes']} B</td><td>{html.escape(h['path'])}</td></tr>"
        for h in data["handshakes"]
    ) or "<tr><td colspan='3'>No handshake captures recorded.</td></tr>"

    cred_items = "".join(
        f"<li><code>{html.escape(c)}</code></li>" for c in data["harvested_credentials"]
    ) or "<li>None intercepted in workspace logs.</li>"

    cracked_items = "".join(
        f"<li><code>{html.escape(c)}</code></li>" for c in data["cracked_networks"]
    ) or "<li>None recorded in workspace.</li>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Vortex Framework — Executive Audit Report</title>
<style>
body {{ font-family: 'Liberation Sans', Arial, sans-serif; color: #0f172a; margin: 28px; line-height: 1.5; }}
h1 {{ color: #0f172a; border-bottom: 2px solid #0284c7; padding-bottom: 8px; }}
h2 {{ color: #1e3a8a; margin-top: 24px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }}
.kpi-grid {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 16px 0; }}
.kpi {{ background: #f8fafc; border: 1px solid #cbd5e1; border-left: 4px solid #0284c7; padding: 10px 14px; min-width: 140px; }}
.kpi .val {{ font-size: 20px; font-weight: 700; color: #0f172a; }}
.kpi .lbl {{ font-size: 11px; color: #64748b; text-transform: uppercase; }}
table {{ width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 12px; }}
th {{ background: #1e293b; color: #fff; text-align: left; padding: 8px; }}
td {{ border: 1px solid #cbd5e1; padding: 7px 8px; }}
tr:nth-child(even) td {{ background: #f8fafc; }}
code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 3px; font-size: 11px; }}
.footer {{ margin-top: 32px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 8px; }}
</style>
</head>
<body>
<h1>The Vortex Framework — Security Audit Report</h1>
<p><strong>Generated At:</strong> {html.escape(data['generated_at'])}<br>
<strong>Workspace:</strong> <code>{html.escape(data['workspace'])}</code></p>

<div class="kpi-grid">
  <div class="kpi"><div class="val">{s['handshake_files']}</div><div class="lbl">Handshake Captures</div></div>
  <div class="kpi"><div class="val">{s['pcap_captures']}</div><div class="lbl">PCAP Dumps</div></div>
  <div class="kpi"><div class="val">{s['total_pcap_packets']}</div><div class="lbl">Dissected Packets</div></div>
  <div class="kpi"><div class="val">{s['cracked_networks']}</div><div class="lbl">Cracked Keys</div></div>
  <div class="kpi"><div class="val">{s['harvested_credentials']}</div><div class="lbl">Harvested Tokens</div></div>
</div>

<h2>1. Packet Capture Archives</h2>
<table><thead><tr><th>File</th><th>Size</th><th>Packets</th><th>Top Protocols</th></tr></thead><tbody>{pcap_rows}</tbody></table>

<h2>2. Handshake &amp; PMKID Vault</h2>
<table><thead><tr><th>Filename</th><th>Size</th><th>Path</th></tr></thead><tbody>{hs_rows}</tbody></table>

<h2>3. Recovered Wireless Keys</h2>
<ul>{cracked_items}</ul>

<h2>4. Intercepted Plaintext Credentials &amp; Tokens</h2>
<ul>{cred_items}</ul>

<div class="footer">Generated by Vortex Framework Automated Audit Reporting Engine (MIT License). For authorized educational and laboratory assessments only.</div>
</body>
</html>"""


def main():
    parser = argparse.ArgumentParser(description=PLUGIN_META["name"])
    parser.add_argument("--iface", default="", help="Optional interface context")
    parser.add_argument("--workspace", default="./workspace")
    parser.add_argument("--log-dir", default="")
    parser.add_argument("--output-dir", default="")
    parser.add_argument("--meta", action="store_true", help="Print plugin metadata JSON")
    args = parser.parse_args()

    if args.meta:
        print(json.dumps(PLUGIN_META))
        return 0

    workspace = Path(args.workspace).resolve()
    log_dir = Path(args.log_dir).resolve() if args.log_dir else (workspace / "logs")
    reports_dir = Path(args.output_dir).resolve() if args.output_dir else (workspace / "reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    data = collect_audit_data(workspace, log_dir)

    json_path = reports_dir / f"vortex_audit_report_{ts}.json"
    html_path = reports_dir / f"vortex_audit_report_{ts}.html"
    pdf_path = reports_dir / f"vortex_audit_report_{ts}.pdf"

    json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    html_content = render_html(data)
    html_path.write_text(html_content, encoding="utf-8")

    pdf_generated = False
    try:
        import weasyprint
        weasyprint.HTML(string=html_content).write_pdf(str(pdf_path))
        pdf_generated = True
    except Exception:
        pass

    print(f"[+] JSON Audit Report : {json_path}")
    print(f"[+] HTML Audit Report : {html_path}")
    if pdf_generated:
        print(f"[+] PDF Audit Report  : {pdf_path}")
    else:
        print("[*] PDF skipped (WeasyPrint unavailable in current Python environment); HTML & JSON generated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
