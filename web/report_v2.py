#!/usr/bin/env python3
"""
Vortex Framework — UI v2 Extensive Executive Security Reporting Engine
----------------------------------------------------------------------
Produces evidence-backed security assessments from real workspace artifacts
(captures, handshakes, PCAPs, intercepted credentials, cracked keys, plugin
telemetry, and host readiness).

Exports:
  - Self-contained interactive HTML Executive Report (print/PDF-optimized)
  - Publication-grade PDF via WeasyPrint CLI (when installed)
  - Structured JSON Audit Package
  - Markdown Executive Brief (.md)
  - Remediation Findings Matrix (.csv)

Kept strictly independent from plugins/report_generator.py so v1/CLI remain unchanged.
"""

import csv
import html
import io
import json
import os
import re
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
META_FILENAME = "v2_report_meta.json"

CRED_LINE_RE = re.compile(
    r"^\[(?P<time>[^\]]+)\]\s+\[(?P<proto>[^\]]+)\]\s+(?P<src>\S+)\s*(?:->|→)\s*(?P<dst>[^:]+):\s*(?P<detail>.*)$"
)
HTTP_PATH_RE = re.compile(r"\b(GET|POST|PUT|DELETE|PATCH|HEAD)\s+(\S+)")


def _grade_for_score(score: int):
    if score >= 90:
        return "A", "Strong"
    if score >= 80:
        return "B", "Low Risk"
    if score >= 68:
        return "C", "Moderate"
    if score >= 50:
        return "D", "High Risk"
    return "F", "Critical"


def _decode_ssid(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return "<hidden>"
    # Newer TShark outputs SSIDs as hex bytes
    if len(s) >= 2 and len(s) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", s):
        try:
            decoded = bytes.fromhex(s).decode("utf-8", errors="ignore")
            cleaned = "".join(ch for ch in decoded if 32 <= ord(ch) <= 126)
            if cleaned:
                return cleaned
        except Exception:
            pass
    return "".join(ch for ch in s if 32 <= ord(ch) <= 126) or "<hidden>"


def _format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def _safe_filename(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", (name or "").strip()).strip("_") or "vortex_assessment"


def load_v2_report_state(reports_dir: Path) -> dict:
    meta_path = reports_dir / META_FILENAME
    defaults = {
        "metadata": {
            "title": "Wireless & Network Security Assessment",
            "client": "Internal Lab Environment",
            "auditor": "Vortex Security Operator",
            "assessment_type": "Authorized Lab Audit",
            "scope": "IEEE 802.11 RF Layer, Local Subnet Interception, and Credential Hygiene",
            "executive_note": "",
            "mask_keys": True,
        },
        "finding_statuses": {},
        "finding_notes": {},
    }
    if not meta_path.exists():
        return defaults
    try:
        loaded = json.loads(meta_path.read_text(errors="ignore"))
        if isinstance(loaded, dict):
            defaults["metadata"].update(loaded.get("metadata") or {})
            defaults["finding_statuses"] = loaded.get("finding_statuses") or {}
            defaults["finding_notes"] = loaded.get("finding_notes") or {}
    except Exception:
        pass
    return defaults


def save_v2_report_state(reports_dir: Path, state_data: dict) -> dict:
    reports_dir.mkdir(parents=True, exist_ok=True)
    meta_path = reports_dir / META_FILENAME
    meta_path.write_text(json.dumps(state_data, indent=2))
    return state_data


def _inspect_capture(path: Path, source_label: str) -> dict:
    stat = path.stat()
    info = {
        "name": path.name,
        "path": str(path),
        "source": source_label,
        "size_bytes": stat.st_size,
        "size_human": _format_bytes(stat.st_size),
        "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"),
        "packet_count": 0,
        "sampled": False,
        "duration_sec": 0.0,
        "packets_per_sec": 0.0,
        "protocols": {},
        "eapol_frames": 0,
        "deauth_frames": 0,
        "access_points": [],
        "top_ips": [],
    }
    if stat.st_size == 0:
        return info

    tshark = shutil.which("tshark")
    if not tshark:
        return info

    # Cap large files (> 2.5 MB) to keep report generation snappy during demos
    packet_cap = 8000 if stat.st_size > 2_500_000 else 0
    cmd = [
        tshark, "-r", str(path),
        "-t", "r",
        "-T", "fields",
        "-e", "_ws.col.Time",
        "-e", "_ws.col.Protocol",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "wlan.fc.type_subtype",
        "-e", "wlan.bssid",
        "-e", "wlan.ssid",
    ]
    if packet_cap:
        cmd.extend(["-c", str(packet_cap)])
        info["sampled"] = True

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=18)
        if res.returncode not in (0, 2):  # 2 = truncated capture warning (still usable)
            return info

        proto_counts = Counter()
        ip_counts = Counter()
        ap_map = {}
        first_t = None
        last_t = None
        total = 0
        eapol = 0
        deauth = 0

        for line in res.stdout.splitlines():
            if not line:
                continue
            parts = line.split("\t")
            while len(parts) < 7:
                parts.append("")
            raw_t, proto, ip_src, ip_dst, subtype, bssid, ssid_raw = parts[:7]
            total += 1
            if raw_t:
                try:
                    t_val = float(raw_t)
                    if first_t is None or t_val < first_t:
                        first_t = t_val
                    if last_t is None or t_val > last_t:
                        last_t = t_val
                except ValueError:
                    pass

            p_name = (proto or "OTHER").strip()
            proto_counts[p_name] += 1
            if "EAPOL" in p_name.upper():
                eapol += 1

            if ip_src:
                ip_counts[ip_src.split(",")[0]] += 1
            if ip_dst:
                ip_counts[ip_dst.split(",")[0]] += 1

            sub_low = subtype.strip().lower()
            if sub_low in ("0x000c", "0x0c", "12", "0x000a", "0x0a", "10"):
                deauth += 1
            elif sub_low in ("0x0008", "0x08", "8") and bssid:
                bssid_clean = bssid.split(",")[0].upper()
                ssid_clean = _decode_ssid(ssid_raw.split(",")[0])
                if bssid_clean not in ap_map or ap_map[bssid_clean]["ssid"] == "<hidden>":
                    ap_map[bssid_clean] = {"bssid": bssid_clean, "ssid": ssid_clean, "beacons": 0}
                ap_map[bssid_clean]["beacons"] += 1

        info["packet_count"] = total
        info["protocols"] = dict(proto_counts.most_common(12))
        info["eapol_frames"] = eapol
        info["deauth_frames"] = deauth
        info["access_points"] = sorted(ap_map.values(), key=lambda x: -x["beacons"])[:12]
        info["top_ips"] = [{"ip": ip, "packets": cnt} for ip, cnt in ip_counts.most_common(8)]

        if first_t is not None and last_t is not None and last_t > first_t:
            dur = round(last_t - first_t, 2)
            info["duration_sec"] = dur
            info["packets_per_sec"] = round(total / dur, 1) if dur > 0 else 0.0
    except Exception:
        pass

    return info


def _parse_credentials(log_dir: Path, mask_keys: bool = True) -> list:
    entries = []
    seen_keys = set()

    # 1. Rich structured JSONL exposures written by UI v2-enhanced sniffer / manual packet flags
    jsonl_file = log_dir / "credential_exposures.jsonl"
    if jsonl_file.exists():
        for raw in jsonl_file.read_text(errors="ignore").splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            time_s = str(obj.get("time", "")).strip()
            proto = str(obj.get("proto") or obj.get("protocol") or "HTTP").strip()
            src = str(obj.get("src", "")).strip()
            dst = str(obj.get("dst", "")).strip()
            host = str(obj.get("host", "")).strip()
            method = str(obj.get("method", "")).strip()
            uri = str(obj.get("uri", "")).strip()
            info = str(obj.get("info", "")).strip()
            frame_num = str(obj.get("frame_num", "")).strip()

            hp = HTTP_PATH_RE.search(info)
            if not method and hp:
                method = hp.group(1)
            if not uri and hp:
                uri = hp.group(2)

            fields_out = []
            for f in (obj.get("exposed_fields") or []):
                fname = str(f.get("name", "")).strip()
                loc = str(f.get("location", "body")).strip()
                masked_v = str(f.get("masked", "")).strip()
                plain_v = str(f.get("value", "")).strip()
                display_v = masked_v if mask_keys else (plain_v or masked_v)
                fields_out.append({
                    "name": fname,
                    "location": loc,
                    "masked": masked_v,
                    "display_value": display_v,
                })

            dedup_key = (time_s, src, dst, method, uri or info[:80], frame_num)
            seen_keys.add((time_s, src, dst, info[:80]))
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            raw_line = f"[{time_s}] [{proto}] {src} -> {dst}: {info}" if info else json.dumps(obj)[:220]
            entries.append({
                "time": time_s,
                "frame_num": frame_num,
                "protocol": proto,
                "src": src,
                "dst": dst,
                "host": host,
                "method": method,
                "path": uri,
                "detail": info or f"{method} {host}{uri}".strip(),
                "exposed_fields": fields_out,
                "body_preview": str(obj.get("body_preview_masked") if mask_keys else (obj.get("body_preview_raw") or obj.get("body_preview_masked") or ""))[:400],
                "source": str(obj.get("source", "sniffer")),
                "cleartext": bool(obj.get("cleartext", True)),
                "flagged_manually": bool(obj.get("flagged_manually", False)),
                "raw": raw_line,
            })

    # 2. Legacy plain text log (deduplicated against JSONL entries)
    creds_file = log_dir / "captured_credentials.txt"
    if creds_file.exists():
        for raw in creds_file.read_text(errors="ignore").splitlines():
            line = raw.strip()
            if not line:
                continue
            m = CRED_LINE_RE.match(line)
            if m:
                time_s = m.group("time").strip()
                proto = m.group("proto").strip()
                src = m.group("src").strip()
                dst = m.group("dst").strip()
                detail = m.group("detail").strip()
                if (time_s, src, dst, detail[:80]) in seen_keys:
                    continue
                hp = HTTP_PATH_RE.search(detail)
                entries.append({
                    "time": time_s,
                    "frame_num": "",
                    "protocol": proto,
                    "src": src,
                    "dst": dst,
                    "host": "",
                    "method": hp.group(1) if hp else "",
                    "path": hp.group(2) if hp else "",
                    "detail": detail,
                    "exposed_fields": [],
                    "body_preview": "",
                    "source": "captured_credentials.txt",
                    "cleartext": proto.upper() in ("HTTP", "FTP", "TELNET", "SMTP", "POP", "IMAP"),
                    "flagged_manually": False,
                    "raw": line,
                })
            else:
                entries.append({
                    "time": "",
                    "frame_num": "",
                    "protocol": "RAW",
                    "src": "",
                    "dst": "",
                    "host": "",
                    "method": "",
                    "path": "",
                    "detail": line,
                    "exposed_fields": [],
                    "body_preview": "",
                    "source": "captured_credentials.txt",
                    "cleartext": True,
                    "flagged_manually": False,
                    "raw": line,
                })
    return entries


def record_flagged_credential(log_dir: Path, payload: dict) -> dict:
    """Persist an operator-flagged packet/credential exposure into workspace logs."""
    log_dir.mkdir(parents=True, exist_ok=True)
    now_str = datetime.now().strftime("%H:%M:%S")
    proto = str(payload.get("proto", "HTTP")).strip() or "HTTP"
    src = str(payload.get("src", "")).strip()
    dst = str(payload.get("dst", "")).strip()
    info = str(payload.get("info", "")).strip()[:260]
    http = payload.get("http") or {}
    raw_fields = payload.get("exposed_fields") or []

    safe_fields = []
    for f in raw_fields:
        val = str(f.get("value", "")).strip()[:180]
        masked = str(f.get("masked", "")).strip() or _mask_secret(val)
        safe_fields.append({
            "name": str(f.get("name", "")).strip()[:64],
            "location": str(f.get("location", "body")).strip()[:24],
            "masked": masked,
            "value": val,
        })

    record = {
        "time": now_str,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "frame_num": str(payload.get("num") or payload.get("frame_num") or "").strip(),
        "proto": proto,
        "src": src,
        "dst": dst,
        "host": str(http.get("host") or payload.get("host") or "").strip(),
        "method": str(http.get("method") or payload.get("method") or "").strip(),
        "uri": str(http.get("uri") or payload.get("uri") or "").strip(),
        "info": info,
        "exposed_fields": safe_fields,
        "body_preview_masked": str(http.get("body_preview_masked") or "")[:400],
        "body_preview_raw": str(http.get("body_preview_raw") or "")[:400],
        "cleartext": True,
        "flagged_manually": True,
        "source": "inspector_flagged",
    }

    with open(log_dir / "credential_exposures.jsonl", "a", encoding="utf-8") as jf:
        jf.write(json.dumps(record) + "\n")
    with open(log_dir / "captured_credentials.txt", "a", encoding="utf-8") as cf:
        cf.write(f"[{now_str}] [{proto}] {src} -> {dst}: {info}\n")
    return record


def _parse_cracked(workspace: Path, mask_keys: bool = True) -> list:
    results = []
    cracked_txt = workspace / "cracked.txt"
    if cracked_txt.exists():
        for idx, line in enumerate(cracked_txt.read_text(errors="ignore").splitlines()):
            if idx == 0 and ("ESSID" in line or "BSSID" in line):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 5 and parts[4]:
                key_val = parts[4]
                results.append({
                    "date": parts[0],
                    "bssid": parts[1].upper(),
                    "ssid": parts[2],
                    "encryption": parts[3],
                    "key": _mask_secret(key_val) if mask_keys else key_val,
                    "masked": mask_keys,
                })
    cracked_json = workspace / "cracked.json"
    if cracked_json.exists():
        try:
            data = json.loads(cracked_json.read_text(errors="ignore"))
            if isinstance(data, list):
                for item in data:
                    key_val = str(item.get("psk") or item.get("pin") or "")
                    if not key_val:
                        continue
                    results.append({
                        "date": str(item.get("date", "")),
                        "bssid": str(item.get("bssid", "")).upper(),
                        "ssid": str(item.get("essid", "<unknown>")),
                        "encryption": str(item.get("type", "WPA/WPA2")),
                        "key": _mask_secret(key_val) if mask_keys else key_val,
                        "masked": mask_keys,
                    })
        except Exception:
            pass
    return results


def _mask_secret(secret: str) -> str:
    if len(secret) <= 3:
        return "*" * len(secret)
    return secret[:2] + ("•" * min(8, len(secret) - 3)) + secret[-1]


def _load_plugin_reports(log_dir: Path) -> dict:
    loaded = {}
    for fname in ("rogue_ap_report.json", "captive_portal_report.json", "ble_scan.json"):
        fpath = log_dir / fname
        if fpath.exists():
            try:
                loaded[fname] = json.loads(fpath.read_text(errors="ignore"))
            except Exception:
                pass
    return loaded


def compute_posture(findings: list) -> dict:
    """Calculate initial and residual (post-remediation) posture metrics deterministically."""
    domain_penalties_init = {
        "Wireless Encryption": 0,
        "Transport Security": 0,
        "Credential Hygiene": 0,
        "RF Availability": 0,
        "Monitoring & Audit": 0,
    }
    domain_penalties_res = dict(domain_penalties_init)
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    risk_matrix = {}

    weight_map = {"critical": 26, "high": 16, "medium": 9, "low": 4, "info": 0}
    total_init_deduction = 0
    total_res_deduction = 0

    for f in findings:
        sev = f.get("severity", "info")
        if sev in sev_counts:
            sev_counts[sev] += 1

        cell_key = f"{int(f.get('likelihood', 1))}x{int(f.get('impact', 1))}"
        risk_matrix.setdefault(cell_key, []).append(f["id"])

        ded = weight_map.get(sev, 0)
        total_init_deduction += ded
        domain = f.get("domain", "Monitoring & Audit")
        if domain in domain_penalties_init:
            domain_penalties_init[domain] += min(45, ded * 1.4)

        status = f.get("status", "open")
        if status not in ("fixed", "accepted"):
            total_res_deduction += ded
            if domain in domain_penalties_res:
                domain_penalties_res[domain] += min(45, ded * 1.4)

    init_score = max(12, min(100, 100 - min(88, total_init_deduction)))
    res_score = max(12, min(100, 100 - min(88, total_res_deduction)))
    init_grade, init_label = _grade_for_score(init_score)
    res_grade, res_label = _grade_for_score(res_score)

    domain_scores = []
    for name in domain_penalties_init:
        d_init = max(15, round(100 - min(85, domain_penalties_init[name])))
        d_res = max(15, round(100 - min(85, domain_penalties_res[name])))
        domain_scores.append({
            "name": name,
            "initial": d_init,
            "residual": d_res,
        })

    return {
        "initial_score": init_score,
        "initial_grade": init_grade,
        "initial_label": init_label,
        "residual_score": res_score,
        "residual_grade": res_grade,
        "residual_label": res_label,
        "severity_counts": sev_counts,
        "domain_scores": domain_scores,
        "risk_matrix": risk_matrix,
        "open_findings": sum(1 for f in findings if f.get("status", "open") in ("open", "in_progress")),
        "resolved_findings": sum(1 for f in findings if f.get("status", "open") in ("fixed", "accepted")),
    }


def _synthesize_findings(captures, credentials, cracked, plugin_reports, statuses, notes) -> list:
    findings = []

    def add_finding(fid, title, severity, cvss, likelihood, impact, domain, cwe, ref, asset, summary, business_impact, evidence, steps, effort, sla, verification):
        findings.append({
            "id": fid,
            "title": title,
            "severity": severity,
            "cvss": cvss,
            "likelihood": likelihood,
            "impact": impact,
            "domain": domain,
            "cwe": cwe,
            "reference": ref,
            "asset": asset,
            "summary": summary,
            "business_impact": business_impact,
            "evidence": evidence[:10],
            "remediation_steps": steps,
            "effort": effort,
            "sla": sla,
            "verification": verification,
            "status": statuses.get(fid, "open"),
            "analyst_note": notes.get(fid, ""),
        })

    # 1. Plaintext HTTP authentication / credential exposure traffic
    http_auth = [c for c in credentials if c.get("protocol", "").upper().startswith("HTTP") or c.get("cleartext")]
    post_auth = [
        c for c in http_auth
        if c.get("method") == "POST"
        or "login" in c.get("detail", "").lower()
        or bool(c.get("exposed_fields"))
        or c.get("flagged_manually")
    ]
    if post_auth:
        dst_hosts = sorted({(c.get("host") or c.get("dst")) for c in post_auth if (c.get("host") or c.get("dst"))})
        src_hosts = sorted({c["src"] for c in post_auth if c.get("src")})
        endpoints = sorted({f"{c['method']} {c['path']}".strip() for c in post_auth if c.get("path")})
        exposed_names = sorted({f["name"] for c in post_auth for f in (c.get("exposed_fields") or []) if f.get("name")})
        field_clause = f" Exposed field(s): {', '.join(exposed_names[:6])}." if exposed_names else ""
        evidence_lines = []
        for c in post_auth[:10]:
            f_tag = f" [Frame #{c['frame_num']}]" if c.get("frame_num") else ""
            fields_tag = (
                " | Fields: " + ", ".join(f"{f['name']}={f.get('display_value') or f.get('masked')}" for f in (c.get("exposed_fields") or [])[:4])
                if c.get("exposed_fields") else ""
            )
            evidence_lines.append(f"{c['raw']}{f_tag}{fields_tag}")
        add_finding(
            "VTX-001",
            "Cleartext HTTP Authentication Form Submission Detected",
            "critical",
            9.1,
            5,
            5,
            "Transport Security",
            "CWE-319",
            "OWASP A02:2021 / NIST SC-8",
            ", ".join(dst_hosts[:3]) or "Captured HTTP endpoint",
            f"Observed {len(post_auth)} unencrypted HTTP authentication/credential event(s) across {len(src_hosts)} internal client host(s) targeting {', '.join(endpoints[:3]) or 'login endpoints'}.{field_clause} Credentials and session tokens sent over cleartext HTTP can be passively captured or modified in transit.",
            "Direct account takeover, session hijacking, and credential reuse exposure for any user authenticating over the local wireless or routed segment.",
            evidence_lines,
            [
                "Enforce TLS 1.3 / HTTPS across all authentication endpoints and disable plaintext HTTP form listeners.",
                "Configure HSTS (Strict-Transport-Security: max-age=31536000; includeSubDomains) and redirect port 80 requests with HTTP 308.",
                "Mark authentication session cookies with Secure, HttpOnly, and SameSite=Lax/Strict attributes.",
                "Rotate any accounts or credentials exposed during the capture window immediately.",
            ],
            "Low",
            "Immediate (24h)",
            "Re-capture authentication traffic with TShark (http.request.method == POST) and confirm zero plaintext form submissions appear.",
        )

    # 2. Internal clients transmitting sensitive flows on unsegmented LAN
    unique_srcs = sorted({c["src"] for c in credentials if c.get("src")})
    if len(unique_srcs) >= 2:
        add_finding(
            "VTX-002",
            "Multiple Internal Endpoints Observed on Unprotected HTTP Auth Path",
            "high",
            7.5,
            4,
            4,
            "Credential Hygiene",
            "CWE-523",
            "CIS Control 3.10 / NIST IA-5",
            f"{len(unique_srcs)} client hosts ({', '.join(unique_srcs[:4])})",
            f"Multiple distinct source IP addresses transmitted login requests to the same unencrypted target service ({', '.join(sorted({c['dst'] for c in credentials if c.get('dst')})[:2])}), indicating a systemic transport misconfiguration rather than an isolated test client.",
            "Broad blast radius across the wireless subnet; any passive listener or ARP MITM position harvests credentials from multiple users.",
            [f"Host {ip} — {sum(1 for c in credentials if c.get('src') == ip)} auth-related frame(s)" for ip in unique_srcs[:6]],
            [
                "Deploy centralized HTTPS reverse proxy / load balancer policy so clients cannot fall back to cleartext HTTP.",
                "Enable client isolation on guest/shared wireless VLANs to block lateral Layer-2 sniffing.",
                "Audit SSO and legacy portal bookmarks still referencing `http://` schemes.",
            ],
            "Medium",
            "7 Days",
            "Confirm subsequent network captures show TLS-only handshakes for all listed client IPs.",
        )

    # 3. Cracked WPA keys
    if cracked:
        add_finding(
            "VTX-003",
            "Weak Wireless Pre-Shared Key Recovered Offline",
            "critical",
            8.8,
            4,
            5,
            "Wireless Encryption",
            "CWE-521",
            "IEEE 802.11i / NIST SP 800-63B",
            ", ".join(sorted({c["ssid"] for c in cracked})[:3]),
            f"{len(cracked)} wireless passphrase(s) were recovered from captured handshake material using offline dictionary analysis.",
            "Full Layer-2 bypass of wireless perimeter controls; unauthorized devices can join the internal subnet directly.",
            [f"SSID: {c['ssid']} | BSSID: {c['bssid']} | Key: {c['key']}" for c in cracked],
            [
                "Replace recovered PSKs with high-entropy passphrases (20+ random characters) or migrate to WPA3-SAE.",
                "For corporate/campus deployments, transition from PSK to WPA2/WPA3-Enterprise (802.1X + RADIUS).",
                "Rotate keys periodically and revoke access for unmanaged endpoints.",
            ],
            "Medium",
            "Immediate (24h)",
            "Capture a fresh handshake and verify it resists standard wordlist auditing.",
        )

    # 4. EAPOL Handshakes captured
    eapol_caps = [c for c in captures if c.get("eapol_frames", 0) > 0]
    if eapol_caps:
        total_eapol = sum(c["eapol_frames"] for c in eapol_caps)
        add_finding(
            "VTX-004",
            "WPA/WPA2 EAPOL 4-Way Handshake Material Captured",
            "high",
            7.2,
            4,
            4,
            "Wireless Encryption",
            "CWE-326",
            "IEEE 802.11-2020 / WPA3-SAE",
            ", ".join(c["name"] for c in eapol_caps[:3]),
            f"Detected {total_eapol} EAPOL authentication frame(s) across {len(eapol_caps)} capture archive(s). Captured handshakes allow unlimited offline password-guessing attacks without alerting the access point.",
            "Elevated risk of offline PSK compromise if weak or dictionary-based passphrases are used.",
            [f"{c['name']}: {c['eapol_frames']} EAPOL frame(s)" for c in eapol_caps],
            [
                "Enable WPA3-Personal (SAE) transition or pure WPA3 mode to defeat offline dictionary cracking.",
                "Enforce minimum 16–20 character randomized passphrases on legacy WPA2-only SSIDs.",
                "Restrict management frame exposure and monitor for anomalous client reconnect bursts.",
            ],
            "Medium",
            "14 Days",
            "Confirm AP beacons advertise SAE (AKM Suite 00-0F-AC:8) where client hardware supports WPA3.",
        )

    # 5. Deauthentication / Disassociation frames
    deauth_caps = [c for c in captures if c.get("deauth_frames", 0) > 0]
    if deauth_caps:
        total_deauth = sum(c["deauth_frames"] for c in deauth_caps)
        add_finding(
            "VTX-005",
            "Unprotected 802.11 Deauthentication / Disassociation Frames Observed",
            "medium",
            6.1,
            3,
            3,
            "RF Availability",
            "CWE-294",
            "IEEE 802.11w (PMF)",
            ", ".join(c["name"] for c in deauth_caps[:3]),
            f"Identified {total_deauth} deauthentication/disassociation management frame(s) within wireless captures. Without Protected Management Frames (PMF), attackers can forcibly disconnect clients to trigger handshake capture or denial of service.",
            "Wireless service disruption and forced re-authentication enabling handshake harvesting.",
            [f"{c['name']}: {c['deauth_frames']} deauth/disassoc frame(s)" for c in deauth_caps],
            [
                "Enable IEEE 802.11w Protected Management Frames (PMF) as Optional/Required on all APs (mandatory in WPA3).",
                "Deploy Wireless Intrusion Detection (WIDS) alerting on elevated deauth frame rates.",
            ],
            "Low",
            "30 Days",
            "Inspect AP beacon RSN capabilities for MFPR/MFPC bits enabled.",
        )

    # 6. Rogue AP / Evil Twin alerts from plugin
    rogue = plugin_reports.get("rogue_ap_report.json") or {}
    rogue_alerts = rogue.get("alerts") or []
    if rogue_alerts:
        add_finding(
            "VTX-006",
            "Rogue AP / Evil Twin Beacon Anomalies Flagged",
            "high",
            7.8,
            3,
            5,
            "Wireless Encryption",
            "CWE-290",
            "NIST SP 800-153",
            "RF Environment",
            f"The Rogue AP Detector plugin raised {len(rogue_alerts)} duplicate-SSID or encryption-downgrade alert(s) in the local airspace.",
            "Clients may auto-associate to spoofed access points, enabling credential phishing and MITM interception.",
            [str(a) for a in rogue_alerts[:6]],
            [
                "Cross-check flagged BSSIDs against the authorized wireless controller inventory.",
                "Physically locate and isolate unauthorized rogue access points broadcasting corporate SSIDs.",
                "Use 802.1X certificate validation on client supplicants to prevent evil-twin connection.",
            ],
            "Medium",
            "7 Days",
            "Re-run Rogue AP Detector and confirm zero unauthorized BSSIDs match production SSIDs.",
        )

    # 7. Captive Portal plugin check
    portal = plugin_reports.get("captive_portal_report.json") or {}
    if portal.get("portal_detected") or portal.get("forms"):
        add_finding(
            "VTX-007",
            "Captive Portal Authentication Form Exposure",
            "medium",
            5.8,
            3,
            3,
            "Transport Security",
            "CWE-319",
            "OWASP WSTG-CONF-04",
            str(portal.get("redirect_url") or "Captive Portal"),
            "An HTTP captive portal redirect or authentication form was detected during post-connection probing.",
            "Captive portals lacking HTTPS allow spoofing and session hijacking on guest networks.",
            [json.dumps(portal)[:220]],
            [
                "Serve captive portal login pages exclusively over valid TLS certificates.",
                "Isolate guest VLANs from internal corporate subnets via strict firewall ACLs.",
            ],
            "Medium",
            "30 Days",
            "Re-run Captive Portal Audit plugin and confirm HTTPS redirect enforcement.",
        )

    # 8. Raw 802.11 capture / inventory hygiene observations
    non_empty_caps = [c for c in captures if c.get("size_bytes", 0) > 0]
    discovered_aps = []
    seen_bssid = set()
    for c in non_empty_caps:
        for ap in c.get("access_points", []):
            if ap["bssid"] not in seen_bssid:
                seen_bssid.add(ap["bssid"])
                discovered_aps.append(ap)

    if non_empty_caps:
        add_finding(
            "VTX-008",
            "Passive RF Reconnaissance & Capture Storage Hygiene",
            "low",
            3.7,
            2,
            2,
            "Monitoring & Audit",
            "CWE-312",
            "NIST AU-9 / CIS Control 8",
            f"{len(non_empty_caps)} capture file(s) ({_format_bytes(sum(c['size_bytes'] for c in non_empty_caps))})",
            f"Workspace contains {len(non_empty_caps)} non-empty packet/RF capture archive(s) covering {len(discovered_aps)} beacon-observed BSSID(s). Raw PCAP/CAP archives may retain sensitive metadata, SSIDs, MAC addresses, or payload fragments.",
            "Unencrypted long-term retention of capture files risks accidental data leakage after the authorized audit ends.",
            [
                f"{c['name']} ({c['size_human']}, {c['packet_count']} frames{' sampled' if c['sampled'] else ''})"
                for c in non_empty_caps[:6]
            ],
            [
                "Encrypt archived captures at rest (AES-256 / age / GPG) when moving off the lab host.",
                "Establish a documented retention schedule and securely wipe temporary captures post-report sign-off.",
            ],
            "Low",
            "60 Days",
            "Verify workspace archives are purged or encrypted following executive delivery.",
        )

    # 9. Always include baseline zero-byte/empty PCAP observability note when applicable
    empty_caps = [c for c in captures if c.get("size_bytes", 0) == 0]
    if empty_caps:
        add_finding(
            "VTX-009",
            "Zero-Byte Capture File(s) Detected in Workspace",
            "info",
            0.0,
            1,
            1,
            "Monitoring & Audit",
            "N/A",
            "Operational Telemetry",
            ", ".join(c["name"] for c in empty_caps[:3]),
            f"{len(empty_caps)} PCAP/CAP artifact(s) are empty (0 B). This typically occurs when Bettercap or a capture job stops before receiving matching frames.",
            "No direct security impact, though incomplete captures reduce audit evidence coverage.",
            [f"{c['name']} — 0 bytes (modified {c['modified']})" for c in empty_caps[:4]],
            [
                "Verify interface monitor/promiscuous mode permissions and confirm active traffic during capture.",
                "Remove stale zero-byte artifacts prior to final client archive handoff.",
            ],
            "Low",
            "90 Days",
            "Confirm non-zero packet counts exist in workspace archives before closing engagement.",
        )

    # Sort by severity then CVSS desc
    findings.sort(key=lambda item: (SEVERITY_ORDER.get(item["severity"], 9), -item["cvss"]))
    return findings


def build_comprehensive_report(workspace_dir: Path, log_dir: Path, reports_dir: Path, metadata_override: dict = None) -> dict:
    state = load_v2_report_state(reports_dir)
    metadata = dict(state["metadata"])
    if metadata_override:
        for k in ("title", "client", "auditor", "assessment_type", "scope", "executive_note", "mask_keys"):
            if k in metadata_override and metadata_override[k] is not None:
                metadata[k] = metadata_override[k]
        state["metadata"] = metadata
        save_v2_report_state(reports_dir, state)

    captures = []
    seen = set()
    for src_label, directory in (
        ("captures", workspace_dir / "captures"),
        ("handshakes", workspace_dir / "handshakes"),
        ("logs", log_dir),
    ):
        if not directory.exists():
            continue
        for ext in ("*.cap", "*.pcap", "*.pcapng"):
            for f in sorted(directory.glob(ext)):
                rp = str(f)
                if rp in seen or not f.is_file():
                    continue
                seen.add(rp)
                captures.append(_inspect_capture(f, src_label))

    credentials = _parse_credentials(log_dir, mask_keys=bool(metadata.get("mask_keys", True)))
    cracked = _parse_cracked(workspace_dir, mask_keys=bool(metadata.get("mask_keys", True)))
    plugin_reports = _load_plugin_reports(log_dir)

    findings = _synthesize_findings(
        captures,
        credentials,
        cracked,
        plugin_reports,
        state.get("finding_statuses", {}),
        state.get("finding_notes", {}),
    )
    posture = compute_posture(findings)

    # Aggregate global protocol distribution
    total_proto = Counter()
    all_aps = []
    seen_b = set()
    for c in captures:
        for p, cnt in (c.get("protocols") or {}).items():
            total_proto[p] += cnt
        for ap in c.get("access_points") or []:
            if ap["bssid"] not in seen_b:
                seen_b.add(ap["bssid"])
                all_aps.append(ap)

    tool_names = [
        "bettercap", "tshark", "wifite", "airmon-ng", "aircrack-ng",
        "hashcat", "hcxpcapngtool", "arp-scan", "nmcli", "iw", "weasyprint",
    ]
    tools_ready = {t: bool(shutil.which(t)) for t in tool_names}

    # Executive narrative bullets strictly derived from real data
    narrative = []
    sc = posture["severity_counts"]
    narrative.append(
        f"Overall wireless and local transport security posture scored {posture['initial_score']}/100 "
        f"(Grade {posture['initial_grade']} — {posture['initial_label']}), based on {len(findings)} "
        f"evidence-backed finding(s): {sc['critical']} Critical, {sc['high']} High, {sc['medium']} Medium, and {sc['low']} Low."
    )
    if credentials:
        unique_clients = len({c["src"] for c in credentials if c.get("src")})
        exposed_names = sorted({
            f["name"] for c in credentials for f in (c.get("exposed_fields") or []) if f.get("name")
        })
        field_note = f" Exposed parameter(s): {', '.join(exposed_names[:6])}." if exposed_names else ""
        narrative.append(
            f"Transport inspection identified {len(credentials)} cleartext authentication/credential exposure event(s) "
            f"involving {unique_clients} distinct client host(s), warranting immediate TLS enforcement.{field_note}"
        )
    if captures:
        total_pkts = sum(c["packet_count"] for c in captures)
        narrative.append(
            f"Analyzed {len(captures)} capture archive(s) totaling {total_pkts:,} inspected frames "
            f"and {len(all_aps)} unique beacon-observed access point(s)."
        )
    if posture["resolved_findings"] > 0:
        narrative.append(
            f"Tracking {posture['resolved_findings']} remediated/accepted finding(s) raises the "
            f"projected residual posture score to {posture['residual_score']}/100 (Grade {posture['residual_grade']})."
        )
    if metadata.get("executive_note"):
        narrative.append(metadata["executive_note"])

    now_utc = datetime.now(timezone.utc)
    report_id = f"VTX-RPT-{now_utc.strftime('%Y%m%d-%H%M%S')}"

    return {
        "report_id": report_id,
        "generated_at": now_utc.isoformat(),
        "generated_human": now_utc.strftime("%Y-%m-%d %H:%M UTC"),
        "metadata": metadata,
        "summary": {
            "handshake_files": len([c for c in captures if c["source"] in ("captures", "handshakes")]),
            "pcap_captures": len([c for c in captures if c["source"] == "logs"]),
            "total_captures": len(captures),
            "total_packets": sum(c["packet_count"] for c in captures),
            "total_size_human": _format_bytes(sum(c["size_bytes"] for c in captures)),
            "unique_aps": len(all_aps),
            "cracked_networks": len(cracked),
            "harvested_credentials": len(credentials),
            "plugin_reports": len(plugin_reports),
            "total_findings": len(findings),
        },
        "posture": posture,
        "executive_narrative": narrative,
        "protocols": dict(total_proto.most_common(10)),
        "access_points": all_aps,
        "findings": findings,
        "captures": captures,
        "credentials": credentials,
        "cracked_networks": cracked,
        "plugin_reports": plugin_reports,
        "environment": {
            "tools": tools_ready,
            "tools_ready_count": sum(1 for v in tools_ready.values() if v),
            "tools_total_count": len(tools_ready),
            "pdf_engine": "weasyprint" if shutil.which("weasyprint") else None,
        },
    }


def _svg_posture_ring(score: int, grade: str, color: str) -> str:
    radius = 52
    circ = 2 * 3.14159 * radius
    dash = (max(0, min(100, score)) / 100.0) * circ
    return f"""
    <svg width="136" height="136" viewBox="0 0 136 136" xmlns="http://www.w3.org/2000/svg">
      <circle cx="68" cy="68" r="{radius}" fill="none" stroke="#E2E8F0" stroke-width="11"/>
      <circle cx="68" cy="68" r="{radius}" fill="none" stroke="{color}" stroke-width="11"
              stroke-linecap="round" stroke-dasharray="{dash:.1f} {circ:.1f}"
              transform="rotate(-90 68 68)"/>
      <text x="68" y="64" text-anchor="middle" font-family="Inter, Arial, sans-serif" font-size="30" font-weight="700" fill="#0F172A">{score}</text>
      <text x="68" y="84" text-anchor="middle" font-family="Inter, Arial, sans-serif" font-size="11" font-weight="600" fill="#64748B">GRADE {html.escape(grade)}</text>
    </svg>"""


def render_executive_html(report: dict) -> str:
    m = report["metadata"]
    p = report["posture"]
    s = report["summary"]
    sc = p["severity_counts"]
    score_color = "#059669" if p["initial_score"] >= 80 else "#D97706" if p["initial_score"] >= 55 else "#DC2626"

    sev_colors = {
        "critical": ("#FEE2E2", "#991B1B", "#FCA5A5"),
        "high": ("#FFEDD5", "#9A3412", "#FDBA74"),
        "medium": ("#FEF3C7", "#92400E", "#FCD34D"),
        "low": ("#DBEAFE", "#1E40AF", "#93C5FD"),
        "info": ("#F1F5F9", "#334155", "#CBD5E1"),
    }

    def sev_badge(sev):
        bg, fg, bd = sev_colors.get(sev, sev_colors["info"])
        return (
            f'<span style="display:inline-block;padding:2px 8px;border-radius:99px;'
            f'font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;'
            f'background:{bg};color:{fg};border:1px solid {bd};">{html.escape(sev)}</span>'
        )

    # 5x5 Risk Matrix HTML
    matrix_rows = []
    for imp in (5, 4, 3, 2, 1):
        cells = [f'<th class="mx-axis">{imp}</th>']
        for lik in (1, 2, 3, 4, 5):
            ids = p["risk_matrix"].get(f"{lik}x{imp}", [])
            risk_prod = lik * imp
            bg = "#FEE2E2" if risk_prod >= 20 else "#FFEDD5" if risk_prod >= 12 else "#FEF3C7" if risk_prod >= 6 else "#F1F5F9"
            val = f'<strong>{len(ids)}</strong>' if ids else '<span style="color:#CBD5E1;">·</span>'
            cells.append(f'<td style="background:{bg};text-align:center;">{val}</td>')
        matrix_rows.append("<tr>" + "".join(cells) + "</tr>")

    domain_bars = []
    for d in p["domain_scores"]:
        col = "#059669" if d["initial"] >= 80 else "#D97706" if d["initial"] >= 55 else "#DC2626"
        domain_bars.append(
            f'<div class="domain-row">'
            f'<span class="domain-name">{html.escape(d["name"])}</span>'
            f'<div class="domain-track"><div class="domain-fill" style="width:{d["initial"]}%;background:{col};"></div></div>'
            f'<span class="domain-val">{d["initial"]}/100</span>'
            f'</div>'
        )

    findings_rows = []
    findings_details = []
    for f in report["findings"]:
        findings_rows.append(
            f'<tr>'
            f'<td><code>{html.escape(f["id"])}</code></td>'
            f'<td>{sev_badge(f["severity"])}</td>'
            f'<td><strong>{html.escape(f["title"])}</strong><br><span class="muted">{html.escape(f["asset"])}</span></td>'
            f'<td style="text-align:center;"><strong>{f["cvss"]:.1f}</strong></td>'
            f'<td>{html.escape(f["sla"])}</td>'
            f'<td><span class="status-tag">{html.escape(f["status"].replace("_", " ").title())}</span></td>'
            f'</tr>'
        )
        ev_items = "".join(f"<li><code>{html.escape(e)}</code></li>" for e in f["evidence"])
        step_items = "".join(f"<li>{html.escape(st)}</li>" for st in f["remediation_steps"])
        findings_details.append(
            f'<article class="finding-card">'
            f'<div class="finding-head">'
            f'<div><span class="muted" style="font-size:11px;font-family:monospace;">{html.escape(f["id"])} · {html.escape(f["cwe"])} · {html.escape(f["reference"])}</span>'
            f'<h3>{html.escape(f["title"])}</h3></div>'
            f'<div style="text-align:right;">{sev_badge(f["severity"])}<div class="muted" style="margin-top:4px;font-size:11px;">CVSS {f["cvss"]:.1f} · SLA: {html.escape(f["sla"])}</div></div>'
            f'</div>'
            f'<p>{html.escape(f["summary"])}</p>'
            f'<p class="impact-box"><strong>Business Impact:</strong> {html.escape(f["business_impact"])}</p>'
            f'<div class="two-col">'
            f'<div><h4>Observed Evidence</h4><ul class="ev-list">{ev_items}</ul></div>'
            f'<div><h4>Remediation Playbook ({html.escape(f["effort"])} Effort)</h4><ol class="step-list">{step_items}</ol>'
            f'<p class="muted" style="margin-top:8px;"><strong>Verification:</strong> {html.escape(f["verification"])}</p></div>'
            f'</div>'
            f'</article>'
        )

    cap_rows = []
    for c in report["captures"]:
        top_p = ", ".join(f"{k} ({v})" for k, v in list(c["protocols"].items())[:4]) or "—"
        cap_rows.append(
            f'<tr>'
            f'<td><code>{html.escape(c["name"])}</code></td>'
            f'<td>{html.escape(c["source"])}</td>'
            f'<td>{html.escape(c["size_human"])}</td>'
            f'<td>{c["packet_count"]:,}{" *" if c["sampled"] else ""}</td>'
            f'<td>{c["duration_sec"]:.1f}s</td>'
            f'<td>{c["eapol_frames"]} / {c["deauth_frames"]}</td>'
            f'<td class="muted">{html.escape(top_p)}</td>'
            f'</tr>'
        )

    ap_rows = []
    for ap in report["access_points"][:15]:
        ap_rows.append(
            f'<tr><td><strong>{html.escape(ap["ssid"])}</strong></td>'
            f'<td><code>{html.escape(ap["bssid"])}</code></td>'
            f'<td>{ap["beacons"]}</td></tr>'
        )

    cred_rows = []
    for c in report.get("credentials", [])[:40]:
        target_str = f'{c["method"]} {c["host"]}{c["path"]}'.strip() if (c.get("host") or c.get("path")) else c.get("detail", "")
        if c.get("exposed_fields"):
            field_html = "<br>".join(
                f'<code>{html.escape(f["name"])}</code> ({html.escape(f["location"])}): <code>{html.escape(f.get("display_value") or f.get("masked") or "")}</code>'
                for f in c["exposed_fields"][:5]
            )
        else:
            field_html = '<span class="muted">Auth flow / endpoint match</span>'
        cred_rows.append(
            f'<tr>'
            f'<td><code>{html.escape(c.get("time") or "—")}</code><br><span class="muted">{("Frame #" + html.escape(c["frame_num"])) if c.get("frame_num") else html.escape(c.get("source", ""))}</span></td>'
            f'<td><strong>{html.escape(c.get("protocol", "HTTP"))}</strong><br><span class="muted">Cleartext</span></td>'
            f'<td><code>{html.escape(c.get("src", ""))}</code> → <code>{html.escape(c.get("dst", ""))}</code><br><span class="muted">{html.escape(target_str[:90])}</span></td>'
            f'<td>{field_html}</td>'
            f'</tr>'
        )

    narrative_html = "".join(f"<li>{html.escape(item)}</li>" for item in report["executive_narrative"])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(m["title"])} — {html.escape(report["report_id"])}</title>
<style>
  @page {{ size: A4; margin: 16mm 14mm; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 0;
    font-family: 'Inter', -apple-system, 'Liberation Sans', sans-serif;
    background: #F4F5F7; color: #0F172A; line-height: 1.5; font-size: 13px;
  }}
  .page {{
    max-width: 1020px; margin: 24px auto; background: #FFFFFF;
    border: 1px solid #E2E8F0; border-radius: 12px; overflow: hidden;
    box-shadow: 0 10px 30px -15px rgba(15,23,42,.12);
  }}
  @media print {{
    body {{ background: #FFFFFF; }}
    .page {{ margin: 0; border: none; border-radius: 0; box-shadow: none; max-width: none; }}
    .finding-card {{ break-inside: avoid; }}
  }}
  .cover {{
    padding: 36px 40px 28px;
    background: linear-gradient(135deg, #0F172A 0%, #1E293B 100%);
    color: #FFFFFF;
    border-bottom: 4px solid #1E5AF6;
  }}
  .brand-row {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 22px; }}
  .brand {{ font-size: 12px; font-weight: 700; letter-spacing: .14em; text-transform: uppercase; color: #93C5FD; }}
  .rpt-id {{ font-family: monospace; font-size: 11px; color: #CBD5E1; background: rgba(255,255,255,.1); padding: 4px 10px; border-radius: 99px; }}
  .cover h1 {{ margin: 0 0 8px; font-size: 28px; font-weight: 700; letter-spacing: -0.02em; }}
  .cover p {{ margin: 0; color: #CBD5E1; font-size: 13px; max-width: 720px; }}
  .meta-grid {{
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px;
    margin-top: 24px; padding-top: 18px; border-top: 1px solid rgba(255,255,255,.14);
    font-size: 11px;
  }}
  .meta-grid label {{ display: block; color: #94A3B8; text-transform: uppercase; letter-spacing: .06em; margin-bottom: 2px; }}
  .meta-grid strong {{ font-size: 12px; color: #F8FAFC; }}
  .content {{ padding: 30px 40px 38px; }}
  h2 {{
    font-size: 16px; font-weight: 700; color: #0F172A; margin: 28px 0 12px;
    padding-bottom: 6px; border-bottom: 1px solid #E2E8F0; letter-spacing: -0.01em;
  }}
  h2:first-child {{ margin-top: 0; }}
  .hero-grid {{ display: grid; grid-template-columns: 165px 1fr; gap: 24px; align-items: center; background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 10px; padding: 20px; }}
  .sev-row {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 14px; }}
  .sev-box {{ background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 8px; padding: 10px 12px; text-align: center; }}
  .sev-box .v {{ font-size: 22px; font-weight: 700; line-height: 1.1; }}
  .sev-box .k {{ font-size: 10px; text-transform: uppercase; letter-spacing: .06em; color: #64748B; margin-top: 3px; }}
  .narrative {{ margin: 0; padding-left: 18px; color: #334155; font-size: 12.5px; }}
  .narrative li + li {{ margin-top: 6px; }}
  .split {{ display: grid; grid-template-columns: 1.15fr 1fr; gap: 22px; margin-top: 16px; }}
  .panel {{ border: 1px solid #E2E8F0; border-radius: 10px; padding: 16px; background: #FFFFFF; }}
  .panel h3 {{ margin: 0 0 12px; font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: #475569; }}
  .domain-row {{ display: grid; grid-template-columns: 140px 1fr 48px; align-items: center; gap: 10px; margin-bottom: 9px; font-size: 12px; }}
  .domain-track {{ height: 8px; background: #E2E8F0; border-radius: 99px; overflow: hidden; }}
  .domain-fill {{ height: 100%; border-radius: 99px; }}
  .domain-val {{ font-family: monospace; font-size: 11px; text-align: right; color: #334155; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th {{ background: #F1F5F9; color: #334155; text-align: left; padding: 8px 10px; font-size: 10.5px; text-transform: uppercase; letter-spacing: .05em; border-bottom: 1px solid #CBD5E1; }}
  td {{ padding: 8px 10px; border-bottom: 1px solid #E2E8F0; vertical-align: top; }}
  .mx-table th, .mx-table td {{ padding: 7px; border: 1px solid #FFFFFF; font-size: 11px; }}
  .mx-axis {{ background: #F8FAFC; color: #64748B; text-align: center; width: 32px; }}
  .muted {{ color: #64748B; font-size: 11.5px; }}
  .status-tag {{ display: inline-block; padding: 2px 7px; border-radius: 5px; background: #F1F5F9; color: #334155; font-size: 10.5px; font-weight: 600; }}
  .finding-card {{ border: 1px solid #E2E8F0; border-radius: 10px; padding: 16px 18px; margin-bottom: 14px; background: #FFFFFF; }}
  .finding-head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 14px; margin-bottom: 8px; }}
  .finding-head h3 {{ margin: 3px 0 0; font-size: 14.5px; color: #0F172A; }}
  .impact-box {{ background: #F8FAFC; border-left: 3px solid #1E5AF6; padding: 8px 12px; border-radius: 0 6px 6px 0; font-size: 12px; color: #334155; }}
  .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; margin-top: 10px; }}
  .two-col h4 {{ margin: 0 0 6px; font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: #475569; }}
  .ev-list, .step-list {{ margin: 0; padding-left: 17px; font-size: 11.5px; color: #334155; }}
  .ev-list code {{ font-size: 10.5px; background: #F1F5F9; padding: 1px 4px; border-radius: 3px; word-break: break-all; }}
  .ev-list li + li, .step-list li + li {{ margin-top: 4px; }}
  .foot {{ margin-top: 28px; padding-top: 12px; border-top: 1px solid #E2E8F0; display: flex; justify-content: space-between; font-size: 10.5px; color: #64748B; }}
</style>
</head>
<body>
<div class="page">
  <header class="cover">
    <div class="brand-row">
      <span class="brand">Vortex Security Assessment Suite</span>
      <span class="rpt-id">{html.escape(report["report_id"])}</span>
    </div>
    <h1>{html.escape(m["title"])}</h1>
    <p>{html.escape(m["scope"])}</p>
    <div class="meta-grid">
      <div><label>Client / Target</label><strong>{html.escape(m["client"])}</strong></div>
      <div><label>Lead Auditor</label><strong>{html.escape(m["auditor"])}</strong></div>
      <div><label>Assessment Type</label><strong>{html.escape(m["assessment_type"])}</strong></div>
      <div><label>Generated</label><strong>{html.escape(report["generated_human"])}</strong></div>
    </div>
  </header>

  <main class="content">
    <h2>1. Executive Summary &amp; Security Posture</h2>
    <div class="hero-grid">
      <div style="text-align:center;">
        {_svg_posture_ring(p["initial_score"], p["initial_grade"], score_color)}
        <div class="muted" style="font-weight:600;margin-top:2px;">{html.escape(p["initial_label"])}</div>
      </div>
      <div>
        <div class="sev-row">
          <div class="sev-box"><div class="v" style="color:#DC2626;">{sc["critical"]}</div><div class="k">Critical</div></div>
          <div class="sev-box"><div class="v" style="color:#EA580C;">{sc["high"]}</div><div class="k">High</div></div>
          <div class="sev-box"><div class="v" style="color:#D97706;">{sc["medium"]}</div><div class="k">Medium</div></div>
          <div class="sev-box"><div class="v" style="color:#2563EB;">{sc["low"]}</div><div class="k">Low</div></div>
          <div class="sev-box"><div class="v" style="color:#475569;">{sc["info"]}</div><div class="k">Info</div></div>
        </div>
        <ul class="narrative">{narrative_html}</ul>
      </div>
    </div>

    <div class="split">
      <div class="panel">
        <h3>Security Domain Scorecard</h3>
        {"".join(domain_bars)}
      </div>
      <div class="panel">
        <h3>5×5 Risk Heatmap (Impact vs. Likelihood)</h3>
        <table class="mx-table">
          <thead><tr><th></th><th>1</th><th>2</th><th>3</th><th>4</th><th>5</th></tr></thead>
          <tbody>{"".join(matrix_rows)}</tbody>
        </table>
        <p class="muted" style="margin:6px 0 0;font-size:10.5px;">Rows: Impact (5 Critical → 1 Minimal) · Columns: Likelihood (1 Rare → 5 Certain)</p>
      </div>
    </div>

    <h2>2. Prioritized Remediation Matrix</h2>
    <table>
      <thead><tr><th>ID</th><th>Severity</th><th>Finding &amp; Affected Asset</th><th style="text-align:center;">CVSS</th><th>Target SLA</th><th>Status</th></tr></thead>
      <tbody>{"".join(findings_rows)}</tbody>
    </table>

    <h2>3. Technical Findings &amp; Remediation Playbooks</h2>
    {"".join(findings_details)}

    <h2>4. Unencrypted Stream Credential Exposures</h2>
    <table>
      <thead><tr><th>Time / Frame</th><th>Transport</th><th>Flow &amp; Target</th><th>Exposed Fields {"(Masked)" if m.get("mask_keys", True) else "(Revealed — Authorized Lab)"}</th></tr></thead>
      <tbody>{"".join(cred_rows) or '<tr><td colspan="4" class="muted">No cleartext credential exposures recorded.</td></tr>'}</tbody>
    </table>

    <h2>5. Capture Archives &amp; Observed Wireless Inventory</h2>
    <table>
      <thead><tr><th>Archive</th><th>Source</th><th>Size</th><th>Frames</th><th>Duration</th><th>EAPOL / Deauth</th><th>Top Protocols</th></tr></thead>
      <tbody>{"".join(cap_rows) or '<tr><td colspan="7" class="muted">No capture files recorded.</td></tr>'}</tbody>
    </table>
    <p class="muted" style="margin-top:6px;">* Large archives (&gt;2.5 MB) sampled to first 8,000 frames for fast analysis. Total inspected packets: {s["total_packets"]:,}.</p>

    {f'<h3 style="font-size:13px;margin:18px 0 8px;">Beacon-Observed Access Points ({len(report["access_points"])})</h3><table><thead><tr><th>SSID</th><th>BSSID</th><th>Beacons</th></tr></thead><tbody>{"".join(ap_rows)}</tbody></table>' if ap_rows else ''}

    <footer class="foot">
      <span>Generated by Vortex Framework UI v2 Reporting Engine · {html.escape(report["report_id"])}</span>
      <span>For authorized educational and laboratory security assessments only.</span>
    </footer>
  </main>
</div>
</body>
</html>"""


def render_markdown(report: dict) -> str:
    m = report["metadata"]
    p = report["posture"]
    sc = p["severity_counts"]
    lines = [
        f"# {m['title']}",
        f"**Report ID:** `{report['report_id']}` · **Generated:** {report['generated_human']}",
        f"**Client:** {m['client']} · **Auditor:** {m['auditor']} · **Type:** {m['assessment_type']}",
        f"**Scope:** {m['scope']}",
        "",
        "## Executive Summary",
        f"- **Posture Score:** **{p['initial_score']}/100 (Grade {p['initial_grade']} — {p['initial_label']})**",
        f"- **Projected Residual Score:** {p['residual_score']}/100 (Grade {p['residual_grade']})",
        f"- **Severity Breakdown:** Critical `{sc['critical']}` | High `{sc['high']}` | Medium `{sc['medium']}` | Low `{sc['low']}` | Info `{sc['info']}`",
        "",
    ]
    for b in report["executive_narrative"]:
        lines.append(f"- {b}")
    lines.extend(["", "## Prioritized Findings", "", "| ID | Severity | CVSS | Title | SLA | Status |", "| :--- | :---: | :---: | :--- | :--- | :--- |"])
    for f in report["findings"]:
        lines.append(f"| `{f['id']}` | **{f['severity'].upper()}** | {f['cvss']:.1f} | {f['title']} | {f['sla']} | {f['status']} |")

    lines.extend(["", "## Technical Details & Remediation"])
    for f in report["findings"]:
        lines.extend([
            "",
            f"### {f['id']} — {f['title']} ({f['severity'].upper()}, CVSS {f['cvss']:.1f})",
            f"- **Asset:** `{f['asset']}` · **Mapping:** {f['cwe']} / {f['reference']}",
            f"- **Summary:** {f['summary']}",
            f"- **Business Impact:** {f['business_impact']}",
            "- **Remediation Steps:**",
        ])
        for st in f["remediation_steps"]:
            lines.append(f"  1. {st}")
        lines.append(f"- **Verification:** {f['verification']}")

    lines.extend(["", "## Unencrypted Stream Credential Exposures", ""])
    if report.get("credentials"):
        lines.append("| Time | Frame | Flow | Target | Exposed Fields |")
        lines.append("| :--- | :---: | :--- | :--- | :--- |")
        for c in report["credentials"][:40]:
            target_str = f"{c.get('method', '')} {c.get('host', '')}{c.get('path', '')}".strip() or c.get("detail", "")[:60]
            fields_str = ", ".join(f"`{f['name']}={f.get('display_value') or f.get('masked')}`" for f in (c.get("exposed_fields") or [])[:4]) or "auth request"
            lines.append(f"| {c.get('time', '—')} | {c.get('frame_num', '—')} | `{c.get('src', '')} -> {c.get('dst', '')}` | `{target_str}` | {fields_str} |")
    else:
        lines.append("_No cleartext credential exposures recorded._")

    lines.extend(["", "## Capture Inventory", "", "| File | Source | Size | Frames | EAPOL | Deauth |", "| :--- | :--- | :--- | :---: | :---: | :---: |"])
    for c in report["captures"]:
        lines.append(f"| `{c['name']}` | {c['source']} | {c['size_human']} | {c['packet_count']} | {c['eapol_frames']} | {c['deauth_frames']} |")
    lines.append("")
    return "\n".join(lines)


def render_csv(report: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Severity", "CVSS", "Likelihood", "Impact", "Domain", "Title", "Asset", "CWE", "Reference", "SLA", "Effort", "Status", "Verification"])
    for f in report["findings"]:
        writer.writerow([
            f["id"], f["severity"].upper(), f["cvss"], f["likelihood"], f["impact"],
            f["domain"], f["title"], f["asset"], f["cwe"], f["reference"],
            f["sla"], f["effort"], f["status"], f["verification"],
        ])
    return buf.getvalue()


def export_report_bundle(report: dict, reports_dir: Path, render_pdf: bool = True) -> dict:
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    slug = _safe_filename(report["metadata"].get("client", "assessment"))[:24]
    base_name = f"vortex_exec_{slug}_{stamp}"

    json_path = reports_dir / f"{base_name}.json"
    html_path = reports_dir / f"{base_name}.html"
    md_path = reports_dir / f"{base_name}.md"
    csv_path = reports_dir / f"{base_name}.csv"
    pdf_path = reports_dir / f"{base_name}.pdf"

    html_content = render_executive_html(report)
    html_path.write_text(html_content, encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    csv_path.write_text(render_csv(report), encoding="utf-8")

    artifacts = [
        {"name": html_path.name, "format": "HTML", "size": html_path.stat().st_size, "url": f"/api/reports/{html_path.name}"},
        {"name": md_path.name, "format": "MD", "size": md_path.stat().st_size, "url": f"/api/reports/{md_path.name}"},
        {"name": csv_path.name, "format": "CSV", "size": csv_path.stat().st_size, "url": f"/api/reports/{csv_path.name}"},
    ]

    pdf_error = None
    if render_pdf and shutil.which("weasyprint"):
        try:
            proc = subprocess.run(
                ["weasyprint", str(html_path), str(pdf_path)],
                capture_output=True, text=True, timeout=30,
            )
            if proc.returncode == 0 and pdf_path.exists() and pdf_path.stat().st_size > 0:
                artifacts.append({
                    "name": pdf_path.name,
                    "format": "PDF",
                    "size": pdf_path.stat().st_size,
                    "url": f"/api/reports/{pdf_path.name}",
                })
            else:
                pdf_error = (proc.stderr or "WeasyPrint returned non-zero").strip()[:200]
        except Exception as exc:
            pdf_error = str(exc)

    report["artifacts"] = artifacts
    report["pdf_error"] = pdf_error

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    artifacts.insert(1, {
        "name": json_path.name,
        "format": "JSON",
        "size": json_path.stat().st_size,
        "url": f"/api/reports/{json_path.name}",
    })

    # Re-write JSON so its embedded artifacts list includes itself
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return {"base_name": base_name, "artifacts": artifacts, "pdf_error": pdf_error}
