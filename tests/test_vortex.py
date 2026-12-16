#!/usr/bin/env python3
"""
Vortex Framework — Automated Integration & Regression Test Suite
Tests CLI syntax, plugin discovery & execution, TShark stream dissector,
Flask HTTP endpoints, and Socket.IO event handlers.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT / "web"
MODULES_DIR = ROOT / "modules"
PLUGINS_DIR = ROOT / "plugins"
CAP_FILE = ROOT / "workspace" / "captures" / "capture_DE2FAE37D566-01.cap"

sys.path.insert(0, str(WEB_DIR))
import server as vortex_server  # noqa: E402
import bettercap_api  # noqa: E402


class TestBashAndPythonSyntax(unittest.TestCase):
    def test_all_shell_scripts_valid_syntax(self):
        sh_files = [
            ROOT / "setup.sh",
            ROOT / "vortex.sh",
            ROOT / "vortex_orchestrator.sh",
            ROOT / "vortex_web.sh",
            *sorted(MODULES_DIR.glob("*.sh")),
            *sorted(PLUGINS_DIR.glob("*.sh")),
        ]
        for path in sh_files:
            res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"Syntax error in {path}: {res.stderr}")

    def test_all_python_scripts_compile(self):
        py_files = [
            MODULES_DIR / "wireshark_stream.py",
            WEB_DIR / "server.py",
            WEB_DIR / "bettercap_api.py",
            *sorted(PLUGINS_DIR.glob("*.py")),
        ]
        for path in py_files:
            res = subprocess.run(
                [sys.executable, "-m", "py_compile", str(path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"Compile error in {path}: {res.stderr}")


class TestPluginSystem(unittest.TestCase):
    def test_cli_list_plugins(self):
        res = subprocess.run(
            ["bash", str(ROOT / "vortex_orchestrator.sh"), "--list-plugins"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        for pid in ("rogue_ap_detector", "captive_portal_audit", "ble_scanner", "report_generator"):
            self.assertIn(pid, res.stdout)

    def test_discover_plugins_web(self):
        plugins = vortex_server.discover_plugins()
        ids = {p["id"] for p in plugins}
        self.assertEqual(
            ids,
            {"rogue_ap_detector", "captive_portal_audit", "ble_scanner", "report_generator"},
        )

    def test_ble_scanner_plugin_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run(
                [sys.executable, str(PLUGINS_DIR / "ble_scanner.py"), "--workspace", tmp, "--duration", "1"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            report = Path(tmp) / "logs" / "ble_scan.json"
            self.assertTrue(report.exists())
            data = json.loads(report.read_text())
            self.assertEqual(data["plugin"], "ble_scanner")

    def test_rogue_ap_plugin_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run(
                ["bash", str(PLUGINS_DIR / "rogue_ap_detector.sh"), "--workspace", tmp],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            report = Path(tmp) / "logs" / "rogue_ap_report.json"
            self.assertTrue(report.exists())
            data = json.loads(report.read_text())
            self.assertEqual(data["plugin"], "rogue_ap_detector")

    def test_captive_portal_plugin_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run(
                ["bash", str(PLUGINS_DIR / "captive_portal_audit.sh"), "--workspace", tmp],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            report = Path(tmp) / "logs" / "captive_portal_report.json"
            self.assertTrue(report.exists())
            data = json.loads(report.read_text())
            self.assertEqual(data["plugin"], "captive_portal_audit")

    def test_report_generator_plugin_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "reports"
            res = subprocess.run(
                [
                    sys.executable,
                    str(PLUGINS_DIR / "report_generator.py"),
                    "--workspace",
                    str(ROOT / "workspace"),
                    "--output-dir",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            json_reports = list(out_dir.glob("*.json"))
            html_reports = list(out_dir.glob("*.html"))
            self.assertEqual(len(json_reports), 1)
            self.assertEqual(len(html_reports), 1)
            report_data = json.loads(json_reports[0].read_text())
            self.assertGreaterEqual(report_data["summary"]["handshake_files"], 1)


class TestWiresharkStream(unittest.TestCase):
    def test_offline_pcap_dissection_and_filter(self):
        self.assertTrue(CAP_FILE.exists(), "Sample .cap file missing")
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run(
                [
                    sys.executable,
                    str(MODULES_DIR / "wireshark_stream.py"),
                    "-r",
                    str(CAP_FILE),
                    "-f",
                    "wlan.fc.type_subtype == 8",
                    "-l",
                    tmp,
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("TShark", res.stdout)
            self.assertIn("Pkts:", res.stdout)
            self.assertIn("Beacon frame", res.stdout)

    def test_invalid_pcap_path_returns_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run(
                [
                    sys.executable,
                    str(MODULES_DIR / "wireshark_stream.py"),
                    "-r",
                    "/nonexistent/missing.pcap",
                    "-l",
                    tmp,
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Capture file not found", res.stdout)


class TestNetworkMgrParsing(unittest.TestCase):
    def test_parse_crack_logs_csv_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "cracked.txt"
            csv_path.write_text(
                "Date,Target BSSID,Target ESSID,Encrypted?,Key\n"
                "2026-12-16,00:11:22:33:44:55,LabNet_5G,WPA2,SecretPass99\n"
            )
            cmd = (
                f"source '{MODULES_DIR}/network_mgr.sh' && "
                f"parse_crack_logs '{tmp}/wifite_stream.log' >/dev/null && "
                f"printf '%s|%s' \"$PARSED_SSID\" \"$PARSED_PASS\""
            )
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout, "LabNet_5G|SecretPass99")

            # Also verify cracked.json fallback
            csv_path.unlink()
            json_path = Path(tmp) / "cracked.json"
            json_path.write_text(json.dumps([{"essid": "JsonAP", "bssid": "AA:BB:CC:DD:EE:FF", "psk": "JsonKey123"}]))
            res2 = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertEqual(res2.stdout, "JsonAP|JsonKey123")


class TestWebServerAndSocketIO(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        bettercap_api.register_bettercap_events(vortex_server.socketio)
        cls.http_client = vortex_server.app.test_client()
        cls.sio_client = vortex_server.socketio.test_client(
            vortex_server.app, flask_test_client=cls.http_client
        )

    @classmethod
    def tearDownClass(cls):
        if cls.sio_client.is_connected():
            cls.sio_client.disconnect()

    def test_http_routes(self):
        for route in ("/", "/bettercap", "/api/state", "/api/health", "/api/plugins", "/api/reports"):
            resp = self.http_client.get(route)
            self.assertEqual(resp.status_code, 200, f"Route {route} returned {resp.status_code}")
            resp.close()

        resp = self.http_client.get("/api/plugins")
        plugins_json = resp.get_json()
        resp.close()
        self.assertEqual(len(plugins_json["plugins"]), 4)

    def test_socketio_env_check_and_plugins(self):
        self.sio_client.get_received()
        self.sio_client.emit("run_env_check")
        events = {e["name"]: e["args"][0] for e in self.sio_client.get_received() if e["args"]}
        self.assertIn("dep_check_result", events)
        self.assertIn("interfaces_found", events)
        for tool in ("wifite", "bettercap", "nmcli", "iw", "airmon-ng", "tshark", "aircrack-ng"):
            self.assertTrue(events["dep_check_result"][tool], f"Tool {tool} should be detected in PATH")

        self.sio_client.emit("list_plugins")
        events = {e["name"]: e["args"][0] for e in self.sio_client.get_received() if e["args"]}
        self.assertIn("plugins_list", events)
        self.assertEqual(len(events["plugins_list"]["plugins"]), 4)

    def test_bettercap_socketio_events(self):
        self.sio_client.get_received()
        self.sio_client.emit("bc_check_system")
        self.sio_client.emit("bc_detect_interfaces")
        self.sio_client.emit("bc_detect_gateway")
        self.sio_client.emit("bc_wifi_list_handshakes")
        self.sio_client.emit("bc_get_state")

        events = {e["name"]: e["args"][0] for e in self.sio_client.get_received() if e["args"]}
        self.assertIn("bc_system_status", events)
        self.assertTrue(events["bc_system_status"]["tools"]["tshark"])
        self.assertTrue(events["bc_system_status"]["tools"]["wifite"])
        self.assertTrue(events["bc_system_status"]["tools"]["airmon_ng"])
        self.assertTrue(events["bc_system_status"]["tools"]["bettercap"])
        self.assertTrue(events["bc_system_status"]["tools"]["arp_scan"])
        self.assertIn("bc_interfaces", events)
        self.assertIn("bc_gateway_detected", events)
        self.assertIn("bc_wifi_handshake_list", events)
        self.assertGreaterEqual(len(events["bc_wifi_handshake_list"]["files"]), 1)
        self.assertIn("bc_state_update", events)

    def test_bettercap_sniffer_pcap_replay_and_invalid_filter(self):
        self.sio_client.get_received()
        # Replay existing sample capture file
        self.sio_client.emit("bc_sniffer_start", {"pcap_file": str(CAP_FILE), "filter": ""})
        import time
        time.sleep(0.8)
        received = self.sio_client.get_received()
        pkt_events = [e for e in received if e["name"] == "bc_packet"]
        self.assertGreater(len(pkt_events), 0, "Expected packets replayed from sample .cap")

        # Invalid BPF filter on live mode without interface -> emits bc_error
        self.sio_client.emit("bc_sniffer_start", {"interface": "", "filter": "invalid"})
        received_err = self.sio_client.get_received()
        err_events = [e for e in received_err if e["name"] == "bc_error"]
        self.assertGreater(len(err_events), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
