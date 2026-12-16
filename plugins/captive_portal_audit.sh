#!/bin/bash
# VORTEX_PLUGIN_ID: captive_portal_audit
# VORTEX_PLUGIN_NAME: Captive Portal Detection & Form Harvester
# VORTEX_PLUGIN_DESC: Probes active interface for HTTP captive portal redirects and extracts authentication form endpoints.
# VORTEX_PLUGIN_STAGE: post_connect
# VORTEX_PLUGIN_VERSION: 1.0.0

set -u

IFACE="${VORTEX_IFACE:-}"
WORKSPACE="${VORTEX_WORKSPACE:-./workspace}"
LOG_DIR="${VORTEX_LOG_DIR:-}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface) IFACE="$2"; shift 2 ;;
        --workspace) WORKSPACE="$2"; shift 2 ;;
        --log-dir) LOG_DIR="$2"; shift 2 ;;
        *) shift ;;
    esac
done

LOG_DIR="${LOG_DIR:-${WORKSPACE}/logs}"

mkdir -p "$LOG_DIR"
REPORT_FILE="${LOG_DIR}/captive_portal_report.json"

echo -e "\e[34m[*] [Captive Portal Audit] Probing network path for captive portals...\e[0m"

python3 - "$IFACE" "$REPORT_FILE" <<'PYEOF'
import json
import re
import sys
import urllib.request
import urllib.error
from datetime import datetime, timezone
from html.parser import HTMLParser

iface = sys.argv[1]
report_file = sys.argv[2]

class FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self._current = None

    def handle_starttag(self, tag, attrs):
        attr_map = dict(attrs)
        if tag.lower() == "form":
            self._current = {
                "action": attr_map.get("action", ""),
                "method": attr_map.get("method", "GET").upper(),
                "inputs": [],
            }
        elif tag.lower() == "input" and self._current is not None:
            self._current["inputs"].append({
                "name": attr_map.get("name", ""),
                "type": attr_map.get("type", "text"),
            })

    def handle_endtag(self, tag):
        if tag.lower() == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

probe_url = "http://connectivitycheck.gstatic.com/generate_204"
result = {
    "plugin": "captive_portal_audit",
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "interface": iface or "default-route",
    "probe_url": probe_url,
    "captive_portal_detected": False,
    "http_status": None,
    "redirect_url": None,
    "forms": [],
    "status": "completed",
}

opener = urllib.request.build_opener(NoRedirect())
try:
    resp = opener.open(probe_url, timeout=4)
    result["http_status"] = resp.status
    if resp.status != 204:
        result["captive_portal_detected"] = True
        body = resp.read(32768).decode("utf-8", errors="ignore")
        parser = FormParser()
        parser.feed(body)
        result["forms"] = parser.forms
except urllib.error.HTTPError as e:
    result["http_status"] = e.code
    if e.code in (301, 302, 303, 307, 308):
        loc = e.headers.get("Location", "")
        result["captive_portal_detected"] = True
        result["redirect_url"] = loc
        if loc:
            try:
                portal_resp = urllib.request.urlopen(loc, timeout=5)
                body = portal_resp.read(32768).decode("utf-8", errors="ignore")
                parser = FormParser()
                parser.feed(body)
                result["forms"] = parser.forms
            except Exception as inner_e:
                result["portal_fetch_error"] = str(inner_e)
except Exception as e:
    result["status"] = "offline_or_unreachable"
    result["error"] = str(e)

with open(report_file, "w") as f:
    json.dump(result, f, indent=2)

if result["captive_portal_detected"]:
    print(f"[!] Captive Portal Detected! Redirect: {result['redirect_url']} (Forms found: {len(result['forms'])})")
elif result["status"] == "completed":
    print("[+] Direct Internet connectivity verified (HTTP 204, no captive portal intercept).")
else:
    print(f"[*] Probe could not reach external endpoint ({result.get('error', 'offline')}).")
print(f"[+] Report written to: {report_file}")
PYEOF
