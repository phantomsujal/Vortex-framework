/**
 * Vortex Studio — Full Interactive Demonstration Engine (Vercel Demo Edition)
 * Simulates every module client-side with sanitized educational lab fixtures:
 *   1. Guided Pipeline (Env Check, Recon Scan, Wifite PTY, Connect, Bettercap Core)
 *   2. RF & Cracking Studio (AP Scan, Deauth/Handshake Capture, Vault Peek, Aircrack/Hashcat)
 *   3. MITM & Live Packet Dissector (Host Discovery, ARP Spoof, Live Stream, Flow Map, Byte-Synced Deep Inspect)
 *   4. Executive Report Studio (Live Posture Recalc, Finding Drawer, Notes, Real Blob HTML/JSON Exports)
 *   5. Extensions / Plugins (Interactive streamed runs for all 4 plugins)
 *   6. Diagnostics, 8 Themes & Optical Display Optimizer
 *
 * Strictly zero real network traffic — all events are synthetic classroom simulations.
 */
(function () {
    'use strict';

    window.__VORTEX_STATIC_DEMO__ = true;

    // ─── State & Active Simulation Timers ─────────────────────────────
    const timers = new Set();
    let liveStreamInterval = null;
    let bcCoreInterval = null;
    let rfCaptureTimers = [];
    let rfCrackTimers = [];
    let wifiteTimers = [];
    let wifiteActive = false;
    let wifitePhase = 'idle'; // idle | menu | cracking | done
    let nextPktNum = 100;
    let sessionStartMs = Date.now();
    let activeSocketFire = null;

    function later(fn, ms) {
        const id = setTimeout(() => {
            timers.delete(id);
            fn();
        }, ms);
        timers.add(id);
        return id;
    }
    function stopAllSims() {
        timers.forEach((id) => clearTimeout(id));
        timers.clear();
        rfCaptureTimers.forEach(clearTimeout); rfCaptureTimers = [];
        rfCrackTimers.forEach(clearTimeout); rfCrackTimers = [];
        wifiteTimers.forEach(clearTimeout); wifiteTimers = [];
        if (liveStreamInterval) { clearInterval(liveStreamInterval); liveStreamInterval = null; }
        if (bcCoreInterval) { clearInterval(bcCoreInterval); bcCoreInterval = null; }
        wifiteActive = false;
        wifitePhase = 'idle';
    }

    function nowHms() {
        const d = new Date();
        return d.toTimeString().slice(0, 8);
    }
    function elapsedSec() {
        return ((Date.now() - sessionStartMs) / 1000).toFixed(3);
    }

    // ─── Sanitized Lab Fixtures ───────────────────────────────────────
    const DEMO_TOOLS = {
        wifite: true, bettercap: true, nmcli: true, iw: true,
        'airmon-ng': true, airmon_ng: true, tshark: true,
        'aircrack-ng': true, python3: true, hashcat: true,
        hcxpcapngtool: true, arp_scan: true,
    };

    const DEMO_IFACES = [
        { name: 'wlan0', type: 'wireless', ip: '192.168.10.15/24', mac: 'aa:bb:cc:15:15:15', mode: 'managed' },
        { name: 'eth0',  type: 'ethernet', ip: '10.0.2.15/24',     mac: 'de:ad:be:ef:00:10', mode: 'standby' },
    ];

    const DEMO_PLUGINS = [
        { id: 'rogue_ap_detector',    name: 'Rogue AP & Evil Twin Detector',                    desc: 'Scans nearby 802.11 beacons for duplicate SSIDs, multi-BSSID anomalies, and encryption downgrades.', stage: 'recon',        version: '1.0.0', type: 'sh' },
        { id: 'captive_portal_audit', name: 'Captive Portal Detection & Form Harvester',        desc: 'Probes active interface for HTTP captive portal redirects and extracts authentication form endpoints.', stage: 'post_connect', version: '1.0.0', type: 'sh' },
        { id: 'ble_scanner',          name: 'Bluetooth Low Energy (BLE) Reconnaissance',        desc: 'Discovers nearby BLE peripherals, MAC addresses, RSSI, and adapter capabilities.', stage: 'recon',        version: '1.0.0', type: 'py' },
        { id: 'report_generator',     name: 'Automated Audit Report Generator (JSON/HTML/PDF)', desc: 'Compiles PCAP statistics, credentials, handshakes, and plugin telemetry into compliance reports.', stage: 'post_session', version: '1.0.0', type: 'py' },
    ];

    const DEMO_APS = [
        { ssid: 'Campus-Lab-AP',     bssid: 'DE:AD:BE:EF:10:01', channel: '6',  signal: '84', security: 'WPA2-PSK', beacons: 142 },
        { ssid: 'Guest-Sandbox',     bssid: 'DE:AD:BE:EF:10:02', channel: '11', signal: '68', security: 'WPA2-PSK', beacons: 96 },
        { ssid: 'Edu-WPA3-Test',     bssid: 'DE:AD:BE:EF:10:03', channel: '36', signal: '58', security: 'WPA3-SAE', beacons: 64 },
        { ssid: 'Library-IoT-2G',    bssid: 'DE:AD:BE:EF:10:04', channel: '1',  signal: '72', security: 'WPA',      beacons: 81 },
        { ssid: 'CS-Dept-5G',        bssid: 'DE:AD:BE:EF:10:05', channel: '149', signal: '47', security: 'WPA2-PSK', beacons: 49 },
        { ssid: 'Open-Captive-Demo', bssid: 'DE:AD:BE:EF:10:06', channel: '3',  signal: '63', security: 'OPEN',     beacons: 55 },
    ];

    const DEMO_HOSTS = [
        { ip: '192.168.10.1',  mac: 'f8:0d:a9:00:00:01', vendor: 'Lab Gateway Router' },
        { ip: '192.168.10.42', mac: 'aa:bb:cc:44:55:66', vendor: 'Student-Laptop (Demo)' },
        { ip: '192.168.10.58', mac: 'de:f0:12:34:56:78', vendor: 'Lab-Tablet (Demo)' },
        { ip: '192.168.10.71', mac: '02:1a:2b:3c:4d:5e', vendor: 'IoT-Sensor-Sim (Demo)' },
        { ip: '192.168.10.84', mac: 'c4:9d:ed:11:22:33', vendor: 'Dev-Workstation (Demo)' },
        { ip: '192.168.10.95', mac: '70:85:c2:99:88:77', vendor: 'Campus-Printer (Demo)' },
    ];

    // Note: beta.js expects { file, name, size, modified } on bc_wifi_handshake_list
    // and { path, name, source, size, modified } on /api/v2/workspace captures
    const vaultFiles = [
        {
            name: 'handshake_Campus-Lab-AP.cap',
            file: 'workspace/handshakes/handshake_Campus-Lab-AP.cap',
            path: 'workspace/handshakes/handshake_Campus-Lab-AP.cap',
            source: 'handshakes', size: 286400, modified: '2026-12-26 11:40',
            ssids: ['Campus-Lab-AP'], duration_sec: 42.3, sampled_frames: 428,
            protocols: [{ name: '802.11', count: 388 }, { name: 'EAPOL', count: 40 }],
        },
        {
            name: 'vortex_lab_web_demo.pcap',
            file: 'workspace/captures/vortex_lab_web_demo.pcap',
            path: 'workspace/captures/vortex_lab_web_demo.pcap',
            source: 'captures', size: 148200, modified: '2026-12-26 11:44',
            ssids: ['Campus-Lab-AP'], duration_sec: 18.4, sampled_frames: 126,
            protocols: [{ name: 'TLSv1.3', count: 48 }, { name: 'DNS', count: 36 }, { name: 'HTTP', count: 24 }, { name: 'ARP', count: 18 }],
        },
        {
            name: 'handshake_Guest-Sandbox.cap',
            file: 'workspace/handshakes/handshake_Guest-Sandbox.cap',
            path: 'workspace/handshakes/handshake_Guest-Sandbox.cap',
            source: 'handshakes', size: 194560, modified: '2026-12-27 09:15',
            ssids: ['Guest-Sandbox'], duration_sec: 29.1, sampled_frames: 312,
            protocols: [{ name: '802.11', count: 292 }, { name: 'EAPOL', count: 20 }],
        },
    ];

    // Rich packet template library for continuous realistic stream & replay
    const PACKET_TEMPLATES = [
        { src: '192.168.10.42', dst: '192.168.10.1',   proto: 'ARP',   length: '42',   info: '192.168.10.1 is at aa:bb:cc:15:15:15 (spoofed — lab sim)' },
        { src: '192.168.10.42', dst: '192.168.10.1',   proto: 'DNS',   length: '78',   info: 'Standard query A demo.testfire.net', web: { is_browser: true, kind: 'dns', website: 'demo.testfire.net', url: 'http://demo.testfire.net', host_source: 'DNS' } },
        { src: '192.168.10.1',  dst: '192.168.10.42',  proto: 'DNS',   length: '94',   info: 'Standard query response A demo.testfire.net 65.61.137.117', web: { is_browser: true, kind: 'dns', website: 'demo.testfire.net', host_source: 'DNS' } },
        { src: '192.168.10.42', dst: '65.61.137.117',  proto: 'HTTP',  length: '312',  info: 'GET /login.jsp HTTP/1.1', http: { method: 'GET', host: 'demo.testfire.net', uri: '/login.jsp' }, web: { is_browser: true, kind: 'http', website: 'demo.testfire.net', url: 'http://demo.testfire.net/login.jsp', host_source: 'HTTP', browser: 'Chrome' } },
        {
            src: '192.168.10.42', dst: '65.61.137.117', proto: 'HTTP', length: '428', credential: true,
            info: 'POST /doLogin HTTP/1.1 (uid=de•••nt&passw=La••••26)',
            http: { method: 'POST', host: 'demo.testfire.net', uri: '/doLogin', content_type: 'application/x-www-form-urlencoded', body_preview_raw: 'uid=demo_student&passw=LabDemo2026' },
            exposed_fields: [{ name: 'uid', masked: 'de•••nt' }, { name: 'passw', masked: 'La••••26' }],
            web: { is_browser: true, kind: 'login', is_login: true, website: 'demo.testfire.net', url: 'http://demo.testfire.net/doLogin', host_source: 'HTTP', browser: 'Chrome' },
        },
        { src: '192.168.10.42', dst: '140.82.113.4',   proto: 'TLS',   length: '517',  info: 'Client Hello (SNI=github.com)', web: { is_browser: true, kind: 'https', website: 'github.com', url: 'https://github.com/', host_source: 'SNI', browser: 'Chrome' } },
        { src: '192.168.10.58', dst: '192.168.10.1',   proto: 'DNS',   length: '82',   info: 'Standard query A developer.mozilla.org', web: { is_browser: true, kind: 'dns', website: 'developer.mozilla.org', host_source: 'DNS' } },
        { src: '192.168.10.58', dst: '34.117.59.81',   proto: 'TLS',   length: '612',  info: 'Client Hello (SNI=developer.mozilla.org)', web: { is_browser: true, kind: 'https', website: 'developer.mozilla.org', url: 'https://developer.mozilla.org/en-US/', host_source: 'SNI', browser: 'Firefox' } },
        { src: '192.168.10.84', dst: '172.217.160.78', proto: 'TLS',   length: '1250', info: 'Client Hello (SNI=owasp.org)', web: { is_browser: true, kind: 'https', website: 'owasp.org', url: 'https://owasp.org/www-project-top-ten/', host_source: 'SNI', browser: 'Chrome' } },
        { src: 'de:ad:be:ef:10:01', dst: '192.168.10.42', proto: 'EAPOL', length: '121', info: 'Key (Message 1 of 4) — WPA2 4-Way Handshake' },
        { src: '192.168.10.42', dst: 'de:ad:be:ef:10:01', proto: 'EAPOL', length: '155', info: 'Key (Message 2 of 4) — MIC Present (Campus-Lab-AP)' },
        { src: 'de:ad:be:ef:10:01', dst: 'ff:ff:ff:ff:ff:ff', proto: '802.11', length: '188', info: 'Beacon frame, SN=1042, BI=100, SSID="Campus-Lab-AP"', meta: { wlan_ssid: 'Campus-Lab-AP' } },
        { src: '192.168.10.58', dst: '198.35.26.96',   proto: 'TLS',   length: '544',  info: 'Client Hello (SNI=en.wikipedia.org)', web: { is_browser: true, kind: 'https', website: 'en.wikipedia.org', url: 'https://en.wikipedia.org/wiki/ARP_spoofing', host_source: 'SNI', browser: 'Firefox' } },
        { src: '192.168.10.71', dst: '192.168.10.1',   proto: 'HTTP',  length: '268',  info: 'GET /api/sensor/status HTTP/1.1', http: { method: 'GET', host: 'iot-portal.lab.local', uri: '/api/sensor/status' }, web: { is_browser: true, kind: 'http', website: 'iot-portal.lab.local', url: 'http://iot-portal.lab.local/api/sensor/status', host_source: 'HTTP', browser: 'IoT' } },
        { src: '192.168.10.42', dst: '65.61.137.117',  proto: 'TCP',   length: '66',   info: '50200 → 80 [ACK] Seq=429 Ack=181 Win=65535' },
        { src: '192.168.10.84', dst: '142.250.193.78', proto: 'TLS',   length: '528',  info: 'Client Hello (SNI=www.youtube.com)', web: { is_browser: true, kind: 'https', website: 'www.youtube.com', url: 'https://www.youtube.com/', host_source: 'SNI', browser: 'Chrome' } },
        {
            src: '192.168.10.58', dst: '192.168.10.1', proto: 'HTTP', length: '396', credential: true,
            info: 'POST /portal/auth HTTP/1.1 (user=la•••02&token=vtx••••9)',
            http: { method: 'POST', host: 'captive.lab.local', uri: '/portal/auth', content_type: 'application/x-www-form-urlencoded', body_preview_raw: 'user=lab_user02&token=vtx_demo9' },
            exposed_fields: [{ name: 'user', masked: 'la•••02' }, { name: 'token', masked: 'vtx••••9' }],
            web: { is_browser: true, kind: 'login', is_login: true, website: 'captive.lab.local', url: 'http://captive.lab.local/portal/auth', host_source: 'HTTP', browser: 'Firefox' },
        },
        { src: 'de:ad:be:ef:10:01', dst: '192.168.10.42', proto: '802.11', length: '74', info: 'Deauthentication, SN=1051 (Lab Test Frame)', meta: { wlan_ssid: 'Campus-Lab-AP' } },
        { src: '192.168.10.95', dst: '192.168.10.1',   proto: 'DNS',   length: '76',   info: 'Standard query A updates.vendor.local' },
    ];

    const packetHistory = new Map();
    const DEMO_REPORT = {
        report_id: 'VTX-DEMO-20261229',
        generated_at: new Date().toISOString(),
        generated_human: 'Live Interactive Demo (Sanitized Lab Fixtures)',
        metadata: {
            title: 'Wireless & Network Security Assessment (Interactive Demo)',
            client: 'Campus Cyber Lab (Sanitized)',
            auditor: 'Vortex Security Operator',
            assessment_type: 'Interactive Classroom Demo',
            scope: 'IEEE 802.11 RF Layer, Local Subnet Interception, and Credential Hygiene',
            executive_note: 'Interactive browser-side demonstration running on sanitized lab fixtures. Modify findings, run plugins, or export live HTML/JSON packages right in your browser.',
            mask_keys: true,
        },
        summary: {
            handshake_files: 2, pcap_captures: 1, total_captures: 3,
            total_packets: 32910, total_size_human: '21.3 MB',
            unique_aps: 6, cracked_networks: 1, harvested_credentials: 2,
            plugin_reports: 1, total_findings: 6,
        },
        posture: {
            initial_score: 29, initial_grade: 'F', initial_label: 'Critical',
            residual_score: 86, residual_grade: 'B', residual_label: 'Good (Post-Remediation)',
            severity_counts: { critical: 1, high: 2, medium: 1, low: 1, info: 1 },
            domain_scores: [
                { name: 'Wireless Encryption', initial: 48, residual: 92 },
                { name: 'Transport Security',  initial: 36, residual: 88 },
                { name: 'Credential Hygiene',  initial: 42, residual: 86 },
                { name: 'RF Availability',     initial: 74, residual: 90 },
                { name: 'Monitoring & Audit',  initial: 94, residual: 94 },
            ],
            risk_matrix: { '5x5': ['VTX-001'], '4x4': ['VTX-002', 'VTX-004'], '3x3': ['VTX-005'], '2x2': ['VTX-008'], '1x1': ['VTX-009'] },
            open_findings: 6, resolved_findings: 0,
        },
        executive_narrative: [
            'Overall simulated lab posture scored 29/100 (Grade F — Critical) across 6 evidence-backed demo findings.',
            'Transport inspection demonstrates cleartext HTTP login exposure on demo.testfire.net — completely mitigated when HTTPS/HSTS or VPN tunneling is enabled.',
            'Captured 4-way WPA2 EAPOL handshake frames demonstrate why WPA3-SAE and 16–20+ character passphrases are essential.',
        ],
        protocols: { '802.11': 32871, 'EAPOL': 40, 'TLSv1.3': 22, 'HTTP': 14 },
        access_points: DEMO_APS,
        findings: [
            {
                id: 'VTX-001', title: 'Cleartext HTTP Authentication Form Submission Detected', severity: 'critical',
                cvss: 9.1, likelihood: 5, impact: 5, domain: 'Transport Security', cwe: 'CWE-319',
                reference: 'OWASP A02:2021 / NIST SC-8', asset: 'demo.testfire.net (Lab Training App)',
                summary: 'Unencrypted HTTP POST login form and session cookie observed on the local lab segment.',
                business_impact: 'Direct account takeover and session hijacking for any user on shared Wi-Fi.',
                evidence: ['Frame #108: POST http://demo.testfire.net/doLogin (uid=de•••nt, passw=La••••26)'],
                remediation_steps: ['Enforce TLS 1.3 / HTTPS across all login endpoints.', 'Enable HSTS and Secure/HttpOnly/SameSite cookies.', 'Use a trusted VPN on shared wireless networks.'],
                effort: 'Low', sla: 'Immediate (24h)', verification: 'Re-capture and confirm zero plaintext HTTP POST logins.', status: 'open', analyst_note: '',
            },
            {
                id: 'VTX-002', title: 'Multiple Internal Hosts on Unprotected HTTP Auth Path', severity: 'high',
                cvss: 7.5, likelihood: 4, impact: 4, domain: 'Credential Hygiene', cwe: 'CWE-523',
                reference: 'CIS Control 3.10 / NIST IA-5', asset: '192.168.10.42, 192.168.10.58',
                summary: 'Multiple simulated student endpoints contacted cleartext authentication URLs.',
                business_impact: 'Broad lateral exposure to any passive listener or ARP MITM node.',
                evidence: ['2 distinct lab clients observed targeting unencrypted HTTP portals.'],
                remediation_steps: ['Redirect port 80 to 443 with HTTP 308.', 'Enable client isolation on campus/guest VLANs.'],
                effort: 'Medium', sla: '7 Days', verification: 'Confirm TLS-only flows from all lab clients.', status: 'open', analyst_note: '',
            },
            {
                id: 'VTX-004', title: 'WPA/WPA2 EAPOL 4-Way Handshake Material Captured', severity: 'high',
                cvss: 7.2, likelihood: 4, impact: 4, domain: 'Wireless Encryption', cwe: 'CWE-326',
                reference: 'IEEE 802.11-2020 / WPA3-SAE', asset: 'Campus-Lab-AP (handshake_Campus-Lab-AP.cap)',
                summary: 'Captured EAPOL frames allow offline dictionary verification without alerting the AP.',
                business_impact: 'Weak passphrases can be cracked offline via Aircrack-ng or Hashcat 22000.',
                evidence: ['handshake_Campus-Lab-AP.cap (Messages 1–4 observed)'],
                remediation_steps: ['Enable WPA3-SAE transition or pure WPA3.', 'Use 16–20+ character randomized passphrases.'],
                effort: 'Medium', sla: '14 Days', verification: 'Verify AP beacons advertise SAE AKM suite.', status: 'open', analyst_note: '',
            },
            {
                id: 'VTX-005', title: 'Unprotected 802.11 Deauthentication Frames Observed', severity: 'medium',
                cvss: 6.1, likelihood: 3, impact: 3, domain: 'RF Availability', cwe: 'CWE-294',
                reference: 'IEEE 802.11w (PMF)', asset: 'Campus-Lab-AP',
                summary: 'Unprotected management frames allow forced client disconnections in lab testing.',
                business_impact: 'Enables handshake capture acceleration and brief wireless DoS.',
                evidence: ['Simulated lab deauth sequence observed on CH 6'],
                remediation_steps: ['Enable IEEE 802.11w Protected Management Frames (Required).'],
                effort: 'Low', sla: '30 Days', verification: 'Confirm MFPC/MFPR flags in beacon RSN IE.', status: 'open', analyst_note: '',
            },
            {
                id: 'VTX-008', title: 'Capture Storage Hygiene & Key Masking Policy', severity: 'low',
                cvss: 3.7, likelihood: 2, impact: 2, domain: 'Monitoring & Audit', cwe: 'CWE-312',
                reference: 'Vortex Lab Standard', asset: 'workspace/captures/',
                summary: 'Ensure lab PCAP files are purged after grading and exported reports keep mask_keys enabled.',
                business_impact: 'Reduces accidental exposure of classroom test traces.',
                evidence: ['mask_keys: true verified on demo report bundle'],
                remediation_steps: ['Purge old lab captures post-course.', 'Keep mask_keys enabled for shared PDFs.'],
                effort: 'Low', sla: '60 Days', verification: 'Check exported reports contain masked tokens.', status: 'open', analyst_note: '',
            },
            {
                id: 'VTX-009', title: 'Browser Demonstration Mode Active (Simulated Lab Data)', severity: 'info',
                cvss: 0.0, likelihood: 1, impact: 1, domain: 'Monitoring & Audit', cwe: 'INFO',
                reference: 'Vercel Demo Edition', asset: 'Browser Sandbox',
                summary: 'Every module executes interactive client-side simulations with sanitized classroom fixtures and zero real network traffic.',
                business_impact: 'None — safe public showcase environment.',
                evidence: ['window.__VORTEX_STATIC_DEMO__ === true'],
                remediation_steps: ['Clone repo and run sudo ./setup.sh on Kali/Ubuntu for live lab hardware execution.'],
                effort: 'Low', sla: '90 Days', verification: 'N/A', status: 'open', analyst_note: '',
            },
        ],
        captures: [
            { name: 'handshake_Campus-Lab-AP.cap', path: 'workspace/handshakes/handshake_Campus-Lab-AP.cap', source: 'handshakes', size_bytes: 286400, size_human: '279.7 KB', modified: '2026-12-26 11:40', packet_count: 428, sampled: false, duration_sec: 42.3, packets_per_sec: 10.1, protocols: { '802.11': 388, 'EAPOL': 40 }, eapol_frames: 40, deauth_frames: 2, access_points: [{ bssid: 'DE:AD:BE:EF:10:01', ssid: 'Campus-Lab-AP', beacons: 142 }], top_ips: [] },
            { name: 'handshake_Guest-Sandbox.cap', path: 'workspace/handshakes/handshake_Guest-Sandbox.cap', source: 'handshakes', size_bytes: 194560, size_human: '190.0 KB', modified: '2026-12-27 09:15', packet_count: 312, sampled: false, duration_sec: 29.1, packets_per_sec: 10.7, protocols: { '802.11': 292, 'EAPOL': 20 }, eapol_frames: 20, deauth_frames: 1, access_points: [{ bssid: 'DE:AD:BE:EF:10:02', ssid: 'Guest-Sandbox', beacons: 96 }], top_ips: [] },
            { name: 'vortex_lab_web_demo.pcap', path: 'workspace/captures/vortex_lab_web_demo.pcap', source: 'captures', size_bytes: 148200, size_human: '144.7 KB', modified: '2026-12-26 11:44', packet_count: 126, sampled: false, duration_sec: 18.4, packets_per_sec: 6.8, protocols: { 'HTTP': 14, 'TLSv1.3': 22, 'DNS': 18 }, eapol_frames: 0, deauth_frames: 0, access_points: [], top_ips: ['192.168.10.42', '65.61.137.117'] },
        ],
        credentials: [
            { time: '11:43:59', frame_num: '108', protocol: 'HTTP', src: '192.168.10.42', dst: '65.61.137.117', host: 'demo.testfire.net', method: 'POST', path: '/doLogin', detail: 'POST http://demo.testfire.net/doLogin', exposed_fields: [{ name: 'uid', location: 'form', masked: 'de•••nt' }, { name: 'passw', location: 'form', masked: 'La••••26' }], body_preview: 'uid=de•••nt&passw=La••••26', source: 'demo', cleartext: true, flagged_manually: false, raw: '' },
        ],
        cracked_networks: [{ type: 'WPA2-EAPOL', essid: 'Campus-Lab-AP', bssid: 'DE:AD:BE:EF:10:01', psk: 'Lab••••••26!' }],
        plugin_reports: [],
        environment: { is_root: true, os: 'Interactive Demo Sandbox (Browser)' },
        artifacts: [],
        pdf_error: null,
    };

    const reportFiles = [
        { name: 'Vortex_Framework_Keynote_Handout.pdf', format: 'PDF',  size: 2390757, modified: '2026-12-28', url: '/docs-handouts/Vortex_Framework_Keynote_Handout.pdf', is_executive: true },
        { name: 'Vortex_Framework_Keynote_Deck.html',   format: 'HTML', size: 885531,  modified: '2026-12-28', url: '/docs-handouts/Vortex_Framework_Keynote_Deck.html',   is_executive: true },
    ];

    function recomputePosture() {
        const sevWeights = { critical: 26, high: 14, medium: 8, low: 3, info: 0 };
        let openPenalty = 0;
        let openCount = 0;
        let resolvedCount = 0;
        const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        DEMO_REPORT.findings.forEach((f) => {
            const s = (f.severity || 'info').toLowerCase();
            sevCounts[s] = (sevCounts[s] || 0) + 1;
            if (f.status === 'resolved' || f.status === 'mitigated' || f.status === 'accepted') {
                resolvedCount += 1;
            } else {
                openCount += 1;
                openPenalty += sevWeights[s] || 0;
            }
        });
        const score = Math.max(12, Math.min(100, 100 - openPenalty));
        const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 45 ? 'D' : 'F';
        const label = score >= 85 ? 'Strong' : score >= 70 ? 'Moderate' : score >= 45 ? 'Elevated Risk' : 'Critical';
        DEMO_REPORT.posture.initial_score = score;
        DEMO_REPORT.posture.initial_grade = grade;
        DEMO_REPORT.posture.initial_label = label;
        DEMO_REPORT.posture.open_findings = openCount;
        DEMO_REPORT.posture.resolved_findings = resolvedCount;
        DEMO_REPORT.posture.severity_counts = sevCounts;
        DEMO_REPORT.summary.total_findings = DEMO_REPORT.findings.length;
    }

    // ─── Real Synthetic Frame Byte Builder (for Byte-Synced Deep Inspect) ─
    function ipToBytes(ip) {
        const m = String(ip || '').match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
        return m ? [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])] : [192, 168, 10, 42];
    }
    function strToBytes(s) {
        const out = [];
        for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i) & 0xff);
        return out;
    }
    function extractStrings(bytes) {
        const res = [];
        let start = -1;
        let cur = '';
        for (let i = 0; i < bytes.length; i++) {
            const b = bytes[i];
            if (b >= 32 && b <= 126) {
                if (start === -1) start = i;
                cur += String.fromCharCode(b);
            } else {
                if (cur.length >= 4) res.push({ offset: start, text: cur });
                start = -1; cur = '';
            }
        }
        if (cur.length >= 4) res.push({ offset: start, text: cur });
        return res;
    }
    function buildSyntheticInspect(frameNum) {
        const pkt = packetHistory.get(String(frameNum)) || {
            num: frameNum, proto: 'HTTP', src: '192.168.10.42', dst: '65.61.137.117', length: '312',
            info: 'POST /doLogin HTTP/1.1 (uid=demo_student&passw=LabDemo2026)',
            http: { method: 'POST', host: 'demo.testfire.net', uri: '/doLogin', content_type: 'application/x-www-form-urlencoded', body_preview_raw: 'uid=demo_student&passw=LabDemo2026' },
        };
        const pUp = String(pkt.proto || 'HTTP').toUpperCase();
        const eth = [0xf8, 0x0d, 0xa9, 0x00, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0x44, 0x55, 0x66, 0x08, 0x00];
        if (pUp.includes('ARP')) eth[12] = 0x08, eth[13] = 0x06;
        const srcIp = ipToBytes(pkt.src);
        const dstIp = ipToBytes(pkt.dst);

        let payloadStr = '';
        if (pkt.http && pkt.http.method) {
            payloadStr = `${pkt.http.method} ${pkt.http.uri || '/'} HTTP/1.1\r\nHost: ${pkt.http.host || 'demo.testfire.net'}\r\nUser-Agent: Mozilla/5.0 (Lab Demo)\r\n`;
            if (pkt.http.content_type) payloadStr += `Content-Type: ${pkt.http.content_type}\r\n`;
            payloadStr += '\r\n';
            if (pkt.http.body_preview_raw) payloadStr += pkt.http.body_preview_raw;
        } else if (pUp.includes('DNS')) {
            payloadStr = `DNS_QRY ${pkt.web?.website || 'demo.testfire.net'} IN A -> ${pkt.info || ''}`;
        } else if (pUp.includes('TLS')) {
            payloadStr = `TLSv1.3 ClientHello SNI=${pkt.web?.website || 'github.com'} ALPN=h2,http/1.1`;
        } else if (pUp.includes('EAPOL')) {
            payloadStr = `802.1X EAPOL-Key WPA2 RSN ${pkt.info || 'Message 1 of 4'} SSID=Campus-Lab-AP`;
        } else if (pUp.includes('ARP')) {
            payloadStr = `ARP Reply ${pkt.src} -> ${pkt.dst}: ${pkt.info || ''}`;
        } else {
            payloadStr = `${pkt.proto || 'FRAME'} ${pkt.src} -> ${pkt.dst}: ${pkt.info || ''}`;
        }
        const appBytes = strToBytes(payloadStr);
        const l4Len = pUp.includes('ARP') ? 0 : (pUp.includes('DNS') ? 8 : 20);
        const ipLen = pUp.includes('ARP') ? 0 : 20;
        const totalIpLen = ipLen + l4Len + appBytes.length;

        const ipHdr = ipLen ? [
            0x45, 0x00, (totalIpLen >> 8) & 0xff, totalIpLen & 0xff,
            0x3a, 0x4b, 0x40, 0x00, 0x40, pUp.includes('DNS') ? 17 : 6,
            0x00, 0x00, ...srcIp, ...dstIp,
        ] : [];
        const l4Hdr = l4Len === 8
            ? [0xc4, 0x10, 0x00, 0x35, ((8 + appBytes.length) >> 8) & 0xff, (8 + appBytes.length) & 0xff, 0x00, 0x00]
            : l4Len === 20
                ? [0xc4, 0x18, pUp.includes('TLS') ? 0x01 : 0x00, pUp.includes('TLS') ? 0xbb : 0x50,
                   0x00, 0x00, 0x01, 0xad, 0x00, 0x00, 0x00, 0xb5,
                   0x50, 0x18, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00]
                : [];

        const bytes = [...eth, ...ipHdr, ...l4Hdr, ...appBytes];
        const rawHex = bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
        const appOff = eth.length + ipHdr.length + l4Hdr.length;

        const layers = [
            {
                label: `Frame ${pkt.num}: ${bytes.length} bytes on wire (Synthetic Lab Frame)`,
                name: 'frame', show: `${bytes.length} bytes`, pos: 0, size: bytes.length,
                children: [
                    { label: `Arrival Time: ${nowHms()} UTC (Demo Simulation)`, name: 'frame.time', show: nowHms(), pos: 0, size: 0, children: [] },
                    { label: `Protocols in frame: eth:${pUp.includes('ARP') ? 'arp' : 'ip'}:${pUp.toLowerCase()}`, name: 'frame.protocols', show: pkt.proto, pos: 0, size: 0, children: [] },
                ],
            },
            {
                label: `Ethernet II, Src: aa:bb:cc:44:55:66, Dst: f8:0d:a9:00:00:01`,
                name: 'eth', show: 'Ethernet II', pos: 0, size: 14,
                children: [
                    { label: 'Destination: f8:0d:a9:00:00:01 (Lab Gateway)', name: 'eth.dst', show: 'f8:0d:a9:00:00:01', pos: 0, size: 6, children: [] },
                    { label: 'Source: aa:bb:cc:44:55:66 (Demo Client)', name: 'eth.src', show: 'aa:bb:cc:44:55:66', pos: 6, size: 6, children: [] },
                    { label: `Type: ${pUp.includes('ARP') ? 'ARP (0x0806)' : 'IPv4 (0x0800)'}`, name: 'eth.type', show: pUp.includes('ARP') ? '0x0806' : '0x0800', pos: 12, size: 2, children: [] },
                ],
            },
        ];

        if (ipLen) {
            layers.push({
                label: `Internet Protocol Version 4, Src: ${pkt.src}, Dst: ${pkt.dst}`,
                name: 'ip', show: `${pkt.src} -> ${pkt.dst}`, pos: 14, size: 20,
                children: [
                    { label: `Source Address: ${pkt.src}`, name: 'ip.src', show: pkt.src, pos: 26, size: 4, children: [] },
                    { label: `Destination Address: ${pkt.dst}`, name: 'ip.dst', show: pkt.dst, pos: 30, size: 4, children: [] },
                    { label: `Time to Live: 64`, name: 'ip.ttl', show: '64', pos: 22, size: 1, children: [] },
                    { label: `Protocol: ${pUp.includes('DNS') ? 'UDP (17)' : 'TCP (6)'}`, name: 'ip.proto', show: pUp.includes('DNS') ? '17' : '6', pos: 23, size: 1, children: [] },
                ],
            });
        }
        if (l4Len === 20) {
            layers.push({
                label: `Transmission Control Protocol, Src Port: 50200, Dst Port: ${pUp.includes('TLS') ? 443 : 80}`,
                name: 'tcp', show: 'TCP', pos: 34, size: 20,
                children: [
                    { label: 'Source Port: 50200', name: 'tcp.srcport', show: '50200', pos: 34, size: 2, children: [] },
                    { label: `Destination Port: ${pUp.includes('TLS') ? 443 : 80}`, name: 'tcp.dstport', show: pUp.includes('TLS') ? '443' : '80', pos: 36, size: 2, children: [] },
                    { label: 'Flags: 0x018 (PSH, ACK)', name: 'tcp.flags', show: '0x018', pos: 46, size: 2, children: [] },
                ],
            });
        } else if (l4Len === 8) {
            layers.push({
                label: 'User Datagram Protocol, Src Port: 50192, Dst Port: 53',
                name: 'udp', show: 'UDP', pos: 34, size: 8,
                children: [
                    { label: 'Source Port: 50192', name: 'udp.srcport', show: '50192', pos: 34, size: 2, children: [] },
                    { label: 'Destination Port: 53', name: 'udp.dstport', show: '53', pos: 36, size: 2, children: [] },
                ],
            });
        }
        const appChildren = [];
        let cursor = appOff;
        payloadStr.split('\r\n').filter(Boolean).forEach((line, idx) => {
            const p = payloadStr.indexOf(line, cursor - appOff);
            const pos = p >= 0 ? appOff + p : appOff;
            appChildren.push({ label: line, name: `${pUp.toLowerCase()}.line${idx}`, show: line, pos, size: line.length, children: [] });
        });
        layers.push({
            label: `${pkt.proto} Payload (${appBytes.length} bytes)`,
            name: pUp.toLowerCase(), show: payloadStr.slice(0, 48), pos: appOff, size: appBytes.length,
            children: appChildren,
        });

        return {
            frame: String(pkt.num),
            source_name: `${pkt.proto} · Synthetic Demo Frame`,
            length: bytes.length,
            raw_hex: rawHex,
            strings: extractStrings(bytes),
            utf8_preview: payloadStr,
            layers,
        };
    }

    // ─── Packet Emission Helper ───────────────────────────────────────
    function emitTemplatePacket(tpl, fire) {
        const pkt = {
            ...tpl,
            num: nextPktNum++,
            time: elapsedSec(),
            meta: tpl.meta ? { ...tpl.meta } : undefined,
            web: tpl.web ? { ...tpl.web } : undefined,
            http: tpl.http ? { ...tpl.http } : undefined,
        };
        packetHistory.set(String(pkt.num), pkt);
        if (packetHistory.size > 400) {
            const k = packetHistory.keys().next().value;
            packetHistory.delete(k);
        }
        fire('bc_packet', pkt);
        if (pkt.credential) {
            fire('bc_credential_detected', {
                time: nowHms(),
                frame_num: String(pkt.num),
                src: pkt.src, dst: pkt.dst, proto: pkt.proto,
                host: pkt.http?.host || pkt.web?.website || pkt.dst,
                method: pkt.http?.method || 'POST',
                uri: pkt.http?.uri || '/login',
                info: pkt.info,
                exposed_fields: pkt.exposed_fields || [{ name: 'user', masked: 'la•••02' }],
            });
        }
        return pkt;
    }

    function startPacketStream(fire, burstFirst = true, intervalMs = 850) {
        if (liveStreamInterval) { clearInterval(liveStreamInterval); liveStreamInterval = null; }
        let idx = 0;
        fire('bc_sniffer_status', { active: true, source_file: '' });
        fire('bc_terminal', { module: 'arp', line: '[DEMO] Live packet dissector started (synthetic classroom stream — zero real sniffing).' });
        if (burstFirst) {
            for (let i = 0; i < 6; i++) {
                const tpl = PACKET_TEMPLATES[idx % PACKET_TEMPLATES.length];
                idx += 1;
                later(() => emitTemplatePacket(tpl, fire), i * 110);
            }
        }
        liveStreamInterval = setInterval(() => {
            const tpl = PACKET_TEMPLATES[idx % PACKET_TEMPLATES.length];
            idx += 1;
            emitTemplatePacket(tpl, fire);
            if (idx % 6 === 0) {
                fire('bc_host_resolved', { ip: '140.82.113.4', hostname: 'github.com', source: 'PTR-DEMO' });
            }
        }, intervalMs);
    }

    function startCaptureReplayDemo(fire, filePath) {
        if (liveStreamInterval) { clearInterval(liveStreamInterval); liveStreamInterval = null; }
        fire('bc_sniffer_status', { active: true, source_file: filePath || vaultFiles[0].file });
        fire('bc_terminal', { module: 'arp', line: `[DEMO] Replaying ${String(filePath || 'demo.pcap').split('/').pop()}...` });
        PACKET_TEMPLATES.forEach((tpl, i) => {
            later(() => emitTemplatePacket(tpl, fire), 120 + i * 150);
        });
        later(() => {
            fire('bc_sniffer_status', { active: false, source_file: filePath || vaultFiles[0].file });
            fire('bc_terminal', { module: 'arp', line: `[DEMO] Replay complete (${PACKET_TEMPLATES.length} sanitized frames loaded). Click any row to Deep Inspect bytes.` });
        }, 120 + PACKET_TEMPLATES.length * 150 + 250);
    }

    // ─── Interactive Wifite ANSI PTY Simulation ───────────────────────
    function runWifiteDemo(fire, payload) {
        wifiteTimers.forEach(clearTimeout); wifiteTimers = [];
        wifiteActive = true;
        wifitePhase = 'menu';
        const cmd = `sudo wifite ${payload?.extra_args || '--kill --dict wordlist.txt'}`.trim();
        fire('wifite_pty_status', { running: true, cmd });
        const write = (txt, delay) => {
            const id = setTimeout(() => { if (wifiteActive) fire('wifite_pty_output', { data: txt }); }, delay);
            wifiteTimers.push(id);
        };
        write('\x1b[32m   .               .    \r\n .´  ·  .     .  ·  `.  \x1b[1;37mwifite 2.7.0 (INTERACTIVE DEMO)\x1b[0m\r\n', 60);
        write('\x1b[32m :  :  :  \x1b[36m(¯)\x1b[32m  :  :  :  \x1b[90mSimulated lab PTY — zero real RF transmission\x1b[0m\r\n', 140);
        write('\x1b[32m `.  ·  ` / \\ ´  ·  .´  \x1b[90mhttps://github.com/derv82/wifite2\x1b[0m\r\n\r\n', 220);
        write('\x1b[34m[+]\x1b[0m option: \x1b[33musing simulated wireless interface wlan0mon\x1b[0m\r\n', 420);
        write('\x1b[34m[+]\x1b[0m scanning nearby wireless lab targets... \x1b[32mdone\x1b[0m\r\n\r\n', 800);
        write('\x1b[1m   NUM  ESSID                  CH  ENCR     POWER  WPS  CLIENT\x1b[0m\r\n', 1000);
        write('   ---  ---------------------  --  -------  -----  ---  ------\r\n', 1050);
        write('     \x1b[32m1\x1b[0m  Campus-Lab-AP           6  WPA2       84%  no    \x1b[32m3\x1b[0m\r\n', 1120);
        write('     \x1b[32m2\x1b[0m  Guest-Sandbox          11  WPA2       68%  yes   1\r\n', 1180);
        write('     \x1b[33m3\x1b[0m  Library-IoT-2G          1  WPA        72%  no    2\r\n', 1240);
        write('     \x1b[36m4\x1b[0m  Edu-WPA3-Test          36  WPA3-SAE   58%  no    1\r\n', 1300);
        write('     \x1b[32m5\x1b[0m  CS-Dept-5G            149  WPA2       47%  no    1\r\n\r\n', 1360);
        write('\x1b[34m[+]\x1b[0m select target(s) (\x1b[32m1-5\x1b[0m) separated by commas, dashes or \x1b[32mall\x1b[0m: ', 1480);
        // Auto-demo if user doesn't type within 5.5s
        wifiteTimers.push(setTimeout(() => {
            if (wifiteActive && wifitePhase === 'menu') {
                fire('wifite_pty_output', { data: '1\r\n' });
                advanceWifiteCrack(fire, 'Campus-Lab-AP');
            }
        }, 5500));
    }

    function advanceWifiteCrack(fire, ssid) {
        wifitePhase = 'cracking';
        const write = (txt, delay) => {
            const id = setTimeout(() => { if (wifiteActive) fire('wifite_pty_output', { data: txt }); }, delay);
            wifiteTimers.push(id);
        };
        write(`\r\n\x1b[34m[+]\x1b[0m (1/1) starting attacks against \x1b[1;32m${ssid}\x1b[0m (DE:AD:BE:EF:10:01)\r\n`, 150);
        write('\x1b[34m[+]\x1b[0m \x1b[33m[DEMO]\x1b[0m listening for WPA 4-way EAPOL handshake on CH 6...\r\n', 550);
        write('\x1b[34m[+]\x1b[0m sending 1 simulated deauth frame to lab client AA:BB:CC:44:55:66\r\n', 1050);
        write('\x1b[32m[+]\x1b[0m captured \x1b[1;32mEAPOL Handshake (M1/M2/M3/M4)\x1b[0m → hs/handshake_Campus-Lab-AP.cap\r\n', 1650);
        write('\x1b[34m[+]\x1b[0m cracking with simulated wordlist (top-lab-passphrases.txt)...\r\n', 2100);
        write('\x1b[90m    tested 4,812 / 14,200 keys  [========>           ]  33%\x1b[0m\r\n', 2600);
        write('\x1b[90m    tested 11,090 / 14,200 keys [===============>    ]  78%\x1b[0m\r\n', 3100);
        write('\r\n\x1b[1;32m[+] CRACKED WPA2 KEY:  "LabPass2026!"  (Campus-Lab-AP)\x1b[0m\r\n', 3600);
        write('\x1b[34m[+]\x1b[0m saving result to workspace/cracked.json (simulated)\r\n', 3900);
        write('\x1b[90m[DEMO] Key auto-populated into Pipeline Stage 3. Press Restore Wi-Fi to simulate airmon-ng stop.\x1b[0m\r\n', 4200);
        wifiteTimers.push(setTimeout(() => {
            if (!wifiteActive) return;
            wifiteActive = false;
            wifitePhase = 'done';
            fire('credentials_found', { ssid, password: 'LabPass2026!' });
            fire('wifite_pty_exit', { code: 0 });
        }, 4400));
    }

    // ─── Plugin Stream Runners ────────────────────────────────────────
    const PLUGIN_SCRIPTS = {
        rogue_ap_detector: [
            '[DEMO] Initializing Rogue AP & Evil Twin Detector v1.0.0 on wlan0...',
            '[DEMO] Collecting 802.11 beacon frames (simulated 4s sweep)...',
            '  • Campus-Lab-AP     DE:AD:BE:EF:10:01  CH 6   WPA2-PSK  [OK — Authorized]',
            '  • Guest-Sandbox     DE:AD:BE:EF:10:02  CH 11  WPA2-PSK  [OK — Single BSSID]',
            '  • Open-Captive-Demo DE:AD:BE:EF:10:06  CH 3   OPEN      [WARN — Unencrypted SSID]',
            '[DEMO] Anomaly check complete: 0 evil twins, 1 open network warning saved to report.',
        ],
        captive_portal_audit: [
            '[DEMO] Probing http://connectivitycheck.lab/generate_204...',
            '[DEMO] Intercepted HTTP 302 redirect → http://captive.lab.local/portal/auth',
            '[DEMO] Discovered HTML <form method="POST"> with fields: user, token',
            '[DEMO] Finding logged: Portal login lacks HTTPS/HSTS protection (CWE-319).',
        ],
        ble_scanner: [
            '[DEMO] Starting Bluetooth Low Energy passive discovery...',
            '  • AA:11:22:33:44:01  RSSI -54 dBm  Lab-Sensor-Node-01  (GATT Environmental)',
            '  • AA:11:22:33:44:02  RSSI -68 dBm  Smart-Badge-Demo    (Manufacturer Data)',
            '  • AA:11:22:33:44:03  RSSI -79 dBm  Wireless-Presenter  (HID Service)',
            '[DEMO] Found 3 nearby simulated BLE peripherals.',
        ],
        report_generator: [
            '[DEMO] Compiling PCAP telemetry, handshake artifacts & plugin results...',
            '[DEMO] Recalculating CVSS & 5×5 likelihood/impact posture scores...',
            '[DEMO] Exported demo summary: 6 findings, 3 captures, 2 credentials (masked).',
            '[DEMO] Ready inside Report Studio → Export Full Package for live HTML/JSON downloads.',
        ],
    };

    // ─── Dynamic Browser-Generated Blob Report Downloads ──────────────
    function createLiveReportBlob(payload) {
        const meta = { ...DEMO_REPORT.metadata, ...(payload || {}) };
        DEMO_REPORT.metadata = meta;
        DEMO_REPORT.generated_at = new Date().toISOString();
        const jsonText = JSON.stringify(DEMO_REPORT, null, 2);
        const jsonBlobUrl = URL.createObjectURL(new Blob([jsonText], { type: 'application/json' }));

        const htmlRows = DEMO_REPORT.findings.map((f) =>
            `<tr><td><b>${f.id}</b></td><td>${f.title}</td><td>${f.severity.toUpperCase()}</td><td>${f.cvss}</td><td>${f.status}</td></tr>`
        ).join('');
        const htmlDoc = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>${meta.title}</title>
<style>body{font-family:Inter,system-ui,sans-serif;max-width:960px;margin:40px auto;padding:0 24px;color:#0f172a;line-height:1.55}
h1{font-size:26px;margin-bottom:4px}.meta{color:#475569;font-size:13px;margin-bottom:24px}
.score{display:inline-block;padding:12px 18px;border-radius:10px;background:#fef2f2;color:#b91c1c;font-weight:700;font-size:22px;margin-bottom:20px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{border:1px solid #e2e8f0;padding:8px 10px;text-align:left}th{background:#f1f5f9}</style></head>
<body><h1>${meta.title}</h1><div class="meta">Client: ${meta.client} · Auditor: ${meta.auditor} · Generated: ${new Date().toLocaleString()} (Interactive Demo Export)</div>
<div class="score">Posture Score: ${DEMO_REPORT.posture.initial_score}/100 (Grade ${DEMO_REPORT.posture.initial_grade} — ${DEMO_REPORT.posture.initial_label})</div>
<p>${meta.executive_note || ''}</p>
<h2>Findings (${DEMO_REPORT.findings.length})</h2>
<table><thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>CVSS</th><th>Status</th></tr></thead><tbody>${htmlRows}</tbody></table>
<p style="margin-top:28px;font-size:12px;color:#64748b;">Generated client-side by The Vortex Framework Interactive Demo Edition (sanitized lab fixtures).</p></body></html>`;
        const htmlBlobUrl = URL.createObjectURL(new Blob([htmlDoc], { type: 'text/html' }));

        const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 12);
        const newHtml = { name: `vortex_demo_report_${stamp}.html`, format: 'HTML', size: htmlDoc.length, modified: nowHms(), url: htmlBlobUrl, is_executive: true };
        const newJson = { name: `vortex_demo_report_${stamp}.json`, format: 'JSON', size: jsonText.length, modified: nowHms(), url: jsonBlobUrl, is_executive: false };
        reportFiles.unshift(newJson);
        reportFiles.unshift(newHtml);
        return [newHtml, newJson, reportFiles[reportFiles.length - 2]];
    }

    // ─── Socket.IO Mock Implementation ────────────────────────────────
    window.io = function () {
        const listeners = {};
        function fire(evt, payload) {
            (listeners[evt] || []).forEach((fn) => {
                try { fn(payload); } catch (_) {}
            });
        }
        activeSocketFire = fire;

        const mockSocket = {
            connected: true,
            _callbacks: listeners,
            on(evt, fn) {
                (listeners[evt] = listeners[evt] || []).push(fn);
                return mockSocket;
            },
            off(evt, fn) {
                if (!fn) delete listeners[evt];
                else listeners[evt] = (listeners[evt] || []).filter((x) => x !== fn);
                return mockSocket;
            },
            emit(evt, data) {
                setTimeout(() => {
                    if (evt === 'run_env_check') {
                        fire('dep_check_result', DEMO_TOOLS);
                        fire('interfaces_found', { interfaces: ['wlan0', 'eth0'], details: DEMO_IFACES, wireless_count: 1, is_root: true, has_privileges: true });
                        fire('stage_complete', { stage: 'env_check', exit_code: 0 });
                        fire('terminal_output', { stage: 'env_check', clean: '[DEMO] 12/12 lab dependencies simulated ready. Monitor-capable adapter wlan0 locked.' });
                    } else if (evt === 'list_plugins') {
                        fire('plugins_list', { plugins: DEMO_PLUGINS });
                    } else if (evt === 'bc_check_system') {
                        fire('bc_system_status', { is_root: true, can_sudo: true, tools: DEMO_TOOLS });
                    } else if (evt === 'bc_get_state') {
                        fire('bc_state_update', { arp: { spoof_active: false, sniffer_active: Boolean(liveStreamInterval) } });
                    } else if (evt === 'bc_detect_interfaces') {
                        fire('bc_interfaces', { interfaces: DEMO_IFACES });
                    } else if (evt === 'bc_detect_gateway') {
                        fire('bc_gateway_detected', { gateway: '192.168.10.1', subnet: '192.168.10.0/24' });
                    } else if (evt === 'bc_wifi_list_handshakes') {
                        fire('bc_wifi_handshake_list', { files: vaultFiles });
                    } else if (evt === 'scan_networks') {
                        fire('stage_start', { stage: 'scan' });
                        fire('terminal_output', { stage: 'scan', clean: '[DEMO] Scanning 2.4 GHz & 5 GHz spectrum on wlan0...' });
                        later(() => {
                            fire('networks_found', { networks: DEMO_APS });
                            fire('stage_complete', { stage: 'scan', exit_code: 0 });
                            fire('terminal_output', { stage: 'scan', clean: `[DEMO] Found ${DEMO_APS.length} simulated lab access points.` });
                        }, 650);
                    } else if (evt === 'bc_wifi_scan') {
                        fire('bc_terminal', { module: 'wifi', line: '[DEMO] Starting 802.11 passive scan on wlan0 (2.4/5 GHz)...' });
                        later(() => {
                            fire('bc_wifi_aps', { access_points: DEMO_APS });
                            fire('bc_terminal', { module: 'wifi', line: `[DEMO] Scan complete: ${DEMO_APS.length} access points loaded.` });
                        }, 650);
                    } else if (evt === 'bc_wifi_capture') {
                        rfCaptureTimers.forEach(clearTimeout); rfCaptureTimers = [];
                        const ssid = data?.ssid || 'Campus-Lab-AP';
                        const bssid = data?.bssid || 'DE:AD:BE:EF:10:01';
                        const ch = data?.channel || '6';
                        fire('bc_wifi_capture_status', { status: 'listening' });
                        fire('bc_terminal', { module: 'wifi', line: `[DEMO] Monitor mode enabled on wlan0mon (CH ${ch}). Targeting ${ssid} (${bssid})...` });
                        rfCaptureTimers.push(setTimeout(() => fire('bc_terminal', { module: 'wifi', line: '[DEMO] Beacon frames locked. Observed active lab station aa:bb:cc:44:55:66.' }), 700));
                        if (data?.deauth !== false) {
                            rfCaptureTimers.push(setTimeout(() => fire('bc_terminal', { module: 'wifi', line: `[DEMO] Sending simulated deauth burst to ${bssid} (client reconnect trigger)...` }), 1400));
                        }
                        rfCaptureTimers.push(setTimeout(() => fire('bc_terminal', { module: 'wifi', line: '[DEMO] Captured EAPOL Key (Message 1 of 4) ... Message 2 of 4 ... Message 3 & 4!' }), 2300));
                        rfCaptureTimers.push(setTimeout(() => {
                            const fname = `handshake_${ssid.replace(/[^A-Za-z0-9_-]/g, '_')}.cap`;
                            const fpath = `workspace/handshakes/${fname}`;
                            if (!vaultFiles.some((f) => f.file === fpath)) {
                                vaultFiles.unshift({
                                    name: fname, file: fpath, path: fpath, source: 'handshakes', size: 248320, modified: nowHms(),
                                    ssids: [ssid], duration_sec: 12.4, sampled_frames: 214,
                                    protocols: [{ name: '802.11', count: 194 }, { name: 'EAPOL', count: 20 }],
                                });
                            }
                            fire('bc_wifi_capture_status', { status: 'captured' });
                            fire('bc_wifi_handshake_captured', { type: 'WPA2 4-Way Handshake', ssid, bssid, file: fpath });
                            fire('bc_wifi_handshake_list', { files: vaultFiles });
                        }, 3100));
                    } else if (evt === 'bc_wifi_stop_capture') {
                        rfCaptureTimers.forEach(clearTimeout); rfCaptureTimers = [];
                        fire('bc_wifi_capture_status', { status: 'idle' });
                        fire('bc_terminal', { module: 'wifi', line: '[DEMO] Capture stopped. Simulated adapter restored to managed mode.' });
                    } else if (evt === 'bc_wifi_crack') {
                        rfCrackTimers.forEach(clearTimeout); rfCrackTimers = [];
                        const method = (data?.method || 'aircrack').toUpperCase();
                        fire('bc_wifi_crack_status', { status: 'running', method });
                        const lines = method === 'HASHCAT'
                            ? [
                                '[DEMO] hcxpcapngtool: converted EAPOL M1/M2 to mode 22000 hash (lab sim)',
                                '[DEMO] hashcat v6.2.6 starting in GPU simulation mode...',
                                '[DEMO] Speed.#1: 428.6 kH/s | Progress: 3,200/14,200 (22.5%)',
                                '[DEMO] Speed.#1: 441.2 kH/s | Progress: 9,840/14,200 (69.3%)',
                                '[DEMO] Status: Cracked — Recovered passphrase: LabPass2026!',
                            ]
                            : [
                                '[DEMO] Aircrack-ng 1.7 (Simulated Dictionary Audit)',
                                '[DEMO] Opening handshake file — 1 handshake detected (Campus-Lab-AP)',
                                '[DEMO] [00:00:01] 2,410/14,200 keys tested (2410.22 k/s)  16.9%',
                                '[DEMO] [00:00:02] 8,960/14,200 keys tested (4480.10 k/s)  63.1%',
                                '[DEMO] KEY FOUND! [ LabPass2026! ]  (Master Key matched)',
                            ];
                        lines.forEach((line, i) => {
                            rfCrackTimers.push(setTimeout(() => fire('bc_wifi_crack_output', { line }), 220 + i * 520));
                        });
                        rfCrackTimers.push(setTimeout(() => {
                            fire('bc_wifi_crack_status', { status: 'found', method });
                            fire('bc_wifi_crack_result', { status: 'found', password: 'LabPass2026!' });
                            fire('credentials_found', { ssid: 'Campus-Lab-AP', password: 'LabPass2026!' });
                        }, 220 + lines.length * 520 + 250));
                    } else if (evt === 'bc_wifi_stop_crack') {
                        rfCrackTimers.forEach(clearTimeout); rfCrackTimers = [];
                        fire('bc_wifi_crack_status', { status: 'idle' });
                    } else if (evt === 'set_credentials') {
                        // accepted for connect_network demo
                    } else if (evt === 'connect_network') {
                        fire('stage_start', { stage: 'connect' });
                        fire('terminal_output', { stage: 'connect', clean: '[DEMO] Bringing up managed mode on wlan0 via nmcli...' });
                        later(() => fire('terminal_output', { stage: 'connect', clean: '[DEMO] WPA2-PSK 4-way handshake succeeded. Requesting DHCP lease...' }), 500);
                        later(() => {
                            fire('terminal_output', { stage: 'connect', clean: '[DEMO] DHCPACK 192.168.10.15/24 · Gateway 192.168.10.1 · DNS 192.168.10.1' });
                            fire('connection_established', { ssid: document.getElementById('p3InputSsid')?.value || 'Campus-Lab-AP', ip: '192.168.10.15' });
                            fire('stage_complete', { stage: 'connect', exit_code: 0 });
                        }, 1150);
                    } else if (evt === 'run_bettercap') {
                        if (bcCoreInterval) clearInterval(bcCoreInterval);
                        fire('stage_start', { stage: 'bettercap' });
                        const stratLabel = data?.strategy === 2 ? 'Full-Duplex ARP Spoof + HTTP Sniffer' : 'Passive LAN Recon + DNS/SNI Monitor';
                        fire('terminal_output', { stage: 'bettercap', clean: `[DEMO] bettercap v2.33 — Strategy: ${stratLabel}` });
                        later(() => fire('terminal_output', { stage: 'bettercap', clean: '[DEMO] [net.probe] active — discovered 6 simulated hosts on 192.168.10.0/24' }), 450);
                        later(() => fire('terminal_output', { stage: 'bettercap', clean: '[DEMO] [net.sniff] live — streaming sanitized lab HTTP/DNS/TLS events' }), 900);
                        let bIdx = 0;
                        bcCoreInterval = setInterval(() => {
                            const sample = PACKET_TEMPLATES[bIdx % PACKET_TEMPLATES.length];
                            bIdx += 1;
                            fire('terminal_output', { stage: 'bettercap', clean: `[DEMO] [${sample.proto}] ${sample.src} → ${sample.dst}  ${sample.info}` });
                        }, 1100);
                    } else if (evt === 'bc_discover_hosts') {
                        fire('bc_terminal', { module: 'arp', line: '[DEMO] ARP sweep across 192.168.10.0/24...' });
                        later(() => {
                            fire('bc_hosts_discovered', { hosts: DEMO_HOSTS });
                            fire('bc_terminal', { module: 'arp', line: `[DEMO] Discovered ${DEMO_HOSTS.length} simulated lab hosts.` });
                        }, 480);
                    } else if (evt === 'bc_arp_start') {
                        fire('bc_arp_status', { spoof_active: true });
                        const tgt = data?.targets || '192.168.10.42';
                        fire('bc_terminal', { module: 'arp', line: `[DEMO] ARP spoofing ACTIVE (${data?.fullduplex !== false ? 'full-duplex' : 'half-duplex'}): ${tgt} ↔ 192.168.10.1 (simulated lab)` });
                        if (data?.sslstrip) fire('bc_terminal', { module: 'arp', line: '[DEMO] HTTP downgrade demo monitor enabled (educational visualization only).' });
                        // Auto-start live packet stream so user immediately sees intercepted flow!
                        if (!liveStreamInterval) startPacketStream(fire, true, 900);
                    } else if (evt === 'bc_arp_stop') {
                        fire('bc_arp_status', { spoof_active: false });
                        fire('bc_terminal', { module: 'arp', line: '[DEMO] ARP spoof stopped. Lab ARP tables restored.' });
                    } else if (evt === 'bc_sniffer_start') {
                        if (data?.pcap_file) startCaptureReplayDemo(fire, data.pcap_file);
                        else startPacketStream(fire, true, 850);
                    } else if (evt === 'bc_sniffer_stop') {
                        if (liveStreamInterval) { clearInterval(liveStreamInterval); liveStreamInterval = null; }
                        fire('bc_sniffer_status', { active: false });
                        fire('bc_terminal', { module: 'arp', line: '[DEMO] Packet stream paused.' });
                    } else if (evt === 'bc_sniffer_get_stats') {
                        fire('bc_sniffer_stats', {
                            packet_count: packetHistory.size,
                            proto_stats: { DNS: 4, HTTP: 5, TLS: 6, ARP: 2, TCP: 2 },
                            credentials_count: DEMO_REPORT.credentials.length,
                        });
                    } else if (evt === 'run_plugin') {
                        const pid = data?.plugin_id || 'rogue_ap_detector';
                        const lines = PLUGIN_SCRIPTS[pid] || PLUGIN_SCRIPTS.rogue_ap_detector;
                        lines.forEach((line, i) => {
                            later(() => fire('terminal_output', { stage: 'plugin', clean: line }), 180 + i * 380);
                        });
                        later(() => fire('plugin_complete', { plugin_id: pid, exit_code: 0 }), 180 + lines.length * 380 + 250);
                    } else if (evt === 'wifite_pty_status') {
                        fire('wifite_pty_status', { running: wifiteActive, cmd: 'sudo wifite --kill --dict wordlist.txt (DEMO)' });
                    } else if (evt === 'wifite_pty_start') {
                        runWifiteDemo(fire, data);
                    } else if (evt === 'wifite_pty_input') {
                        const ch = String(data?.data || '');
                        fire('wifite_pty_output', { data: ch });
                        if (wifiteActive && wifitePhase === 'menu' && (ch === '\r' || ch === '\n' || /[1-5aA]/.test(ch))) {
                            const label = ch === '2' ? 'Guest-Sandbox' : ch === '3' ? 'Library-IoT-2G' : ch === '4' ? 'Edu-WPA3-Test' : ch === '5' ? 'CS-Dept-5G' : 'Campus-Lab-AP';
                            advanceWifiteCrack(fire, label);
                        }
                    } else if (evt === 'wifite_pty_signal') {
                        wifiteTimers.forEach(clearTimeout); wifiteTimers = [];
                        wifiteActive = false; wifitePhase = 'idle';
                        fire('wifite_pty_output', { data: '^C\r\n\x1b[33m[!] interrupted by user (DEMO)\x1b[0m\r\n' });
                        fire('wifite_pty_exit', { code: 130 });
                    } else if (evt === 'wifite_restore_wifi') {
                        later(() => {
                            fire('wifite_pty_output', { data: '\r\n\x1b[32m[+]\x1b[0m airmon-ng stop wlan0mon → managed mode restored (DEMO)\r\n\x1b[32m[+]\x1b[0m NetworkManager restarted.\r\n' });
                            fire('wifite_wifi_restored', {});
                        }, 450);
                    } else if (evt === 'stop_process' || evt === 'bc_full_stop' || evt === 'full_reset') {
                        stopAllSims();
                        fire('bc_arp_status', { spoof_active: false });
                        fire('bc_sniffer_status', { active: false });
                        fire('bc_wifi_capture_status', { status: 'idle' });
                        fire('bc_wifi_crack_status', { status: 'idle' });
                        fire('stage_complete', { stage: 'bettercap', exit_code: 0 });
                    }
                }, 60);
                return mockSocket;
            },
            disconnect() {},
        };

        // Deterministic boot seed invoked from public/betaUI/js/beta.js tail
        window.__VORTEX_SEED_WORKSPACE__ = function (state) {
            const chip = document.getElementById('connChipText');
            if (chip) chip.textContent = 'Demo · Safe Sim';
            const sub = document.getElementById('sidebarActivityMeta');
            if (sub) sub.textContent = 'Demo-Only · Simulated Lab';
            const chipEl = document.getElementById('connChip');
            if (chipEl) chipEl.className = 'vx-status-chip';

            PACKET_TEMPLATES.slice(0, 9).forEach((t, i) => {
                const num = String(101 + i);
                packetHistory.set(num, { ...t, num, time: (0.12 + i * 0.31).toFixed(3) });
            });
            if (!state) return;
            state.accessPoints = DEMO_APS;
            state.filteredAps = DEMO_APS;
            state.discoveredHosts = DEMO_HOSTS;
            if (typeof filterRfAccessPoints === 'function') filterRfAccessPoints();
            const b = document.getElementById('navRfBadge');
            if (b) { b.textContent = String(DEMO_APS.length); b.style.display = 'inline-block'; }
            const hc = document.getElementById('mitmHostsCard');
            const hb = document.getElementById('mitmHostsTable');
            if (hc && hb) {
                hc.style.display = 'block';
                hb.innerHTML = `<div class="vx-table-wrap" style="max-height:220px;"><table class="vx-table"><thead><tr><th>IP</th><th>MAC</th><th>Vendor</th><th style="text-align:right;">Target</th></tr></thead><tbody>` +
                    DEMO_HOSTS.map((h) => `<tr><td class="vx-mono">${h.ip}</td><td class="vx-mono">${h.mac}</td><td>${h.vendor}</td><td style="text-align:right;"><button class="vx-btn vx-btn--ghost vx-btn--xs" onclick="addTargetIp('${h.ip}')">+ Target</button></td></tr>`).join('') +
                    `</tbody></table></div>`;
            }
            if (!state.packets.length) {
                Array.from(packetHistory.values()).forEach((p) => fire('bc_packet', p));
            }
        };
        setTimeout(() => {
            fire('connect');
        }, 120);
        return mockSocket;
    };

    // ─── REST /api/* Interception ─────────────────────────────────────
    const origFetch = window.fetch.bind(window);
    function jsonRes(obj, status = 200) {
        return Promise.resolve(new Response(JSON.stringify(obj), {
            status,
            headers: { 'Content-Type': 'application/json' },
        }));
    }
    window.fetch = function (input, init) {
        const url = typeof input === 'string' ? input : (input && input.url) || '';
        if (url.startsWith('/api/health')) {
            return jsonRes({ status: 'ok', demo: true, is_root: true, stage: 0, running: false });
        }
        if (url.startsWith('/api/v2/workspace')) {
            return jsonRes({
                captures: vaultFiles,
                credentials_log: ['[11:43:59] [HTTP] 192.168.10.42 → demo.testfire.net POST /doLogin (uid=de•••nt, passw=La••••26)'],
                plugins: DEMO_PLUGINS,
                reports: reportFiles,
            });
        }
        if (url.startsWith('/api/v2/reports/latest')) {
            return jsonRes({ report: DEMO_REPORT, files: reportFiles });
        }
        if (url.startsWith('/api/v2/reports/bundle')) {
            return jsonRes({ reports: reportFiles });
        }
        if (url.startsWith('/api/v2/reports/generate')) {
            let body = {};
            try { body = JSON.parse(init?.body || '{}'); } catch (_) {}
            const artifacts = createLiveReportBlob(body);
            return jsonRes({ report: DEMO_REPORT, export: { artifacts }, files: reportFiles });
        }
        if (url.startsWith('/api/v2/reports/finding-status')) {
            let body = {};
            try { body = JSON.parse(init?.body || '{}'); } catch (_) {}
            const f = DEMO_REPORT.findings.find((x) => x.id === body.id);
            if (f) {
                if (body.status) f.status = body.status;
                if (typeof body.analyst_note === 'string') f.analyst_note = body.analyst_note;
                recomputePosture();
            }
            return jsonRes({ status: 'ok', posture: DEMO_REPORT.posture, findings: DEMO_REPORT.findings, report: DEMO_REPORT });
        }
        if (url.startsWith('/api/v2/reports/flag-credential')) {
            let pkt = {};
            try { pkt = JSON.parse(init?.body || '{}'); } catch (_) {}
            const fid = `VTX-F${pkt.num || nextPktNum++}`;
            if (!DEMO_REPORT.findings.some((x) => x.id === fid)) {
                DEMO_REPORT.findings.unshift({
                    id: fid,
                    title: `Flagged Frame #${pkt.num}: ${pkt.proto || 'HTTP'} Exposure`,
                    severity: pkt.credential ? 'high' : 'medium',
                    cvss: pkt.credential ? 7.8 : 5.4,
                    likelihood: 4, impact: 4,
                    domain: 'Transport Security', cwe: 'CWE-319',
                    reference: 'Analyst Flagged (Demo)',
                    asset: `${pkt.src || '192.168.10.42'} → ${pkt.dst || 'demo.testfire.net'}`,
                    summary: pkt.info || 'Manually flagged packet during interactive demo review.',
                    business_impact: 'Demonstrates evidence-to-report escalation workflow.',
                    evidence: [`Frame #${pkt.num}: ${pkt.info || ''}`],
                    remediation_steps: ['Encrypt traffic using TLS 1.3 or VPN tunneling.'],
                    effort: 'Low', sla: '7 Days', verification: 'Re-test capture post-remediation.',
                    status: 'open', analyst_note: 'Flagged via Deep Packet Inspector (Demo).',
                });
                DEMO_REPORT.credentials.unshift({
                    time: nowHms(), frame_num: String(pkt.num || ''), protocol: pkt.proto || 'HTTP',
                    src: pkt.src || '192.168.10.42', dst: pkt.dst || '65.61.137.117',
                    host: pkt.web?.website || pkt.dst || '', method: pkt.http?.method || '',
                    path: pkt.http?.uri || '', detail: pkt.info || '',
                    exposed_fields: pkt.exposed_fields || [], flagged_manually: true,
                });
                recomputePosture();
            }
            return jsonRes({ status: 'ok', report: DEMO_REPORT });
        }
        if (url.startsWith('/api/v2/captures/peek')) {
            const u = new URL(url, window.location.origin);
            const src = u.searchParams.get('source') || '';
            const vf = vaultFiles.find((f) => f.file === src || f.name === src) || vaultFiles[0];
            return jsonRes({
                sampled_frames: vf.sampled_frames, capped: false,
                duration_sec: vf.duration_sec, size_bytes: vf.size,
                protocols: vf.protocols, ssids: vf.ssids,
            });
        }
        if (url.startsWith('/api/v2/packets/inspect')) {
            const u = new URL(url, window.location.origin);
            const frame = u.searchParams.get('frame') || '108';
            return jsonRes(buildSyntheticInspect(frame));
        }
        return origFetch(input, init);
    };

    // ─── One-Click Module Demo Launchers (for Demo Ribbon) ────────────
    let tourAbort = false;
    window.VortexDemo = {
        runEnvDemo() {
            switchView('pipeline'); focusPipelineStage(1);
            if (typeof runPipelineEnvCheck === 'function') runPipelineEnvCheck();
            showToast('Demo · Pipeline Stage 1', 'Running simulated 12-tool environment audit...', 'info', 2200);
        },
        runRfDemo() {
            switchView('rf');
            if (typeof rfScanAps === 'function') rfScanAps();
            setTimeout(() => {
                if (typeof armRfTarget === 'function') armRfTarget(0);
                if (typeof rfStartCapture === 'function') rfStartCapture();
                setTimeout(() => {
                    if (typeof loadVaultIntoCracker === 'function') loadVaultIntoCracker(0);
                    if (typeof rfStartCrack === 'function') rfStartCrack();
                }, 3600);
            }, 900);
            showToast('Demo · RF & Cracking Studio', 'Scanning APs → capturing handshake → running cracker...', 'info', 3000);
        },
        runWifiteDemo() {
            if (typeof openWifiteModal === 'function') openWifiteModal(true);
            showToast('Demo · Wifite PTY', 'Type 1–5 or wait 5s for auto-capture & key crack!', 'info', 3600);
        },
        runMitmDemo() {
            switchView('mitm');
            if (typeof discoverSubnetHosts === 'function') discoverSubnetHosts();
            const tgt = document.getElementById('mitmTargets');
            if (tgt && !tgt.value) tgt.value = '192.168.10.42';
            setTimeout(() => {
                if (typeof startMitmArp === 'function') startMitmArp();
            }, 600);
            showToast('Demo · MITM & Live Stream', 'Starting simulated ARP spoof & live packet dissector...', 'info', 3000);
        },
        runInspectDemo() {
            switchView('mitm');
            setTimeout(() => {
                let credFrame = '105';
                for (const [k, v] of packetHistory.entries()) {
                    if (v && v.credential) credFrame = k;
                }
                if (typeof inspectPacket === 'function') inspectPacket(credFrame);
                if (typeof openDeepPacketModal === 'function') openDeepPacketModal('dissect');
            }, 250);
        },
        runPluginDemo() {
            switchView('plugins');
            if (typeof runPluginById === 'function') runPluginById('rogue_ap_detector');
        },
        runReportDemo() {
            switchView('reports');
            setTimeout(() => {
                if (typeof generateExecutiveBundle === 'function') generateExecutiveBundle();
            }, 350);
        },
        stopAll() {
            tourAbort = true;
            stopAllSims();
            if (activeSocketFire) {
                activeSocketFire('bc_arp_status', { spoof_active: false });
                activeSocketFire('bc_sniffer_status', { active: false });
            }
            const btn = document.getElementById('vdTourBtn');
            if (btn) btn.textContent = '▶ Run Full Tour';
            showToast('Demo Paused', 'All simulated streams stopped.', 'info', 2000);
        },
        runFullTour() {
            tourAbort = false;
            const btn = document.getElementById('vdTourBtn');
            if (btn) btn.textContent = 'Running Tour...';
            const step = (fn, delay) => setTimeout(() => { if (!tourAbort) fn(); }, delay);
            window.VortexDemo.runEnvDemo();
            step(() => { if (typeof scanPipelineNetworks === 'function') scanPipelineNetworks(); }, 2200);
            step(() => window.VortexDemo.runRfDemo(), 4800);
            step(() => window.VortexDemo.runMitmDemo(), 12500);
            step(() => window.VortexDemo.runInspectDemo(), 16500);
            step(() => { if (typeof closeDeepPacketModal === 'function') closeDeepPacketModal(); window.VortexDemo.runPluginDemo(); }, 21500);
            step(() => { if (typeof toggleConsoleDrawer === 'function') toggleConsoleDrawer(false); window.VortexDemo.runReportDemo(); }, 25500);
            step(() => {
                if (btn) btn.textContent = '▶ Run Full Tour';
                showToast('Full Tour Complete', 'Explore any module, keynote slide, or downloadable report!', 'success', 4800);
            }, 27500);
        },
        dismissBar() {
            const bar = document.getElementById('vortexDemoBar');
            if (bar) bar.style.display = 'none';
        },
    };
})();
