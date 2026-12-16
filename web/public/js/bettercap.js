/**
 * Vortex Framework — Bettercap Operations Center JavaScript
 * =========================================================
 * Full client-side controller for independent Bettercap operations:
 *   - System Readiness HUD
 *   - Network Interface & Gateway management
 *   - Module A: WiFi WPA Capture & Cracking (AP Scan, Target Arming, Crack Worker)
 *   - Module B: Full-Duplex ARP Spoofing & Live Packet Sniffer (TShark Stream)
 *   - Interactive Packet Inspector Drawer
 *   - Real-time Protocol Filtering & Export
 *   - Floating Toast Notification System
 */

// ─── Socket & State ────────────────────────────────────────────────
const socket = io();

let currentAccessPoints = [];
let renderedAccessPoints = [];
let selectedTarget = null;
let selectedEngine = 'aircrack';
let discoveredHosts = [];
let capturedPackets = [];
let selectedPacketNum = null;
let autoScroll = true;
let currentProtoFilter = 'ALL';
let currentSearchFilter = '';
const MAX_PACKETS = 500;

// ─── Toast Notification System ─────────────────────────────────────
function showToast(title, message, type = 'info', duration = 4000) {
    const container = document.getElementById('toastContainer');
    if (!container) return;

    const icons = {
        success: '✓',
        error: '✕',
        warning: '⚠️',
        info: 'ℹ️',
    };

    const toast = document.createElement('div');
    toast.className = `bc-toast bc-toast--${type}`;
    toast.innerHTML = `
        <span class="bc-toast__icon">${icons[type] || 'ℹ️'}</span>
        <div class="bc-toast__content">
            <div class="bc-toast__title">${escapeHtml(title)}</div>
            ${message ? `<div class="bc-toast__msg">${escapeHtml(message)}</div>` : ''}
        </div>
        <button class="bc-toast__close" aria-label="Close notification">&times;</button>
    `;

    const closeBtn = toast.querySelector('.bc-toast__close');
    const dismiss = () => {
        toast.classList.add('toast-out');
        setTimeout(() => {
            if (toast.parentNode) toast.parentNode.removeChild(toast);
        }, 260);
    };

    closeBtn.addEventListener('click', dismiss);
    container.appendChild(toast);

    if (duration > 0) {
        setTimeout(dismiss, duration);
    }
}

function escapeHtml(str) {
    if (!str) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

// ─── Connection Lifecycle ──────────────────────────────────────────
socket.on('connect', () => {
    const status = document.getElementById('connStatus');
    const label = document.getElementById('connLabel');
    if (status && label) {
        status.className = 'connection-status connected';
        label.textContent = 'Connected';
    }
    socket.emit('bc_get_state');
    checkSystemCapabilities();
    detectInterfaces();
    detectGateway();
    listHandshakes();
});

socket.on('disconnect', () => {
    const status = document.getElementById('connStatus');
    const label = document.getElementById('connLabel');
    if (status && label) {
        status.className = 'connection-status disconnected';
        label.textContent = 'Disconnected';
    }
    showToast('Disconnected', 'Lost connection to backend server.', 'warning');
});

// ─── System Readiness & Capabilities ──────────────────────────────
function checkSystemCapabilities() {
    socket.emit('bc_check_system');
}

socket.on('bc_system_status', (data) => {
    const tools = data.tools || {};

    const toolMap = {
        bettercap: 'toolBettercap',
        tshark: 'toolTshark',
        wifite: 'toolWifite',
        aircrack_ng: 'toolAircrack',
        hashcat: 'toolHashcat',
        arp_scan: 'toolArpScan',
    };

    for (const [key, elId] of Object.entries(toolMap)) {
        const el = document.getElementById(elId);
        if (!el) continue;
        const isPresent = Boolean(tools[key]);
        const statusSpan = el.querySelector('.bc-hud-status');
        el.className = `bc-hud-item ${isPresent ? 'ready' : 'missing'}`;
        if (statusSpan) statusSpan.textContent = isPresent ? 'Ready' : 'Missing';
    }

    const privEl = document.getElementById('toolPrivileges');
    const privLabel = document.getElementById('privLabel');
    if (privEl && privLabel) {
        if (data.is_root) {
            privEl.className = 'bc-hud-item ready';
            privLabel.textContent = 'Root (Full)';
        } else if (data.can_sudo) {
            privEl.className = 'bc-hud-item ready';
            privLabel.textContent = 'Sudo OK';
        } else {
            privEl.className = 'bc-hud-item missing';
            privLabel.textContent = 'Limited (Non-root)';
            if (!window._warnedNoRoot) {
                window._warnedNoRoot = true;
                showToast('Root Access Recommended', 'Restart via "./vortex.sh web" or "./vortex_web.sh start" for one-time root grant across all tools.', 'warning', 7000);
            }
        }
    }
});

// ─── Network Interfaces & Gateway ──────────────────────────────────
function detectInterfaces() {
    const btn = document.getElementById('btnDetectIface');
    if (btn) btn.innerHTML = '<span class="spinner"></span> [DETECTING...]';
    socket.emit('bc_detect_interfaces');
}

function detectGateway() {
    const btn = document.getElementById('btnDetectGw');
    if (btn) btn.innerHTML = '<span class="spinner"></span> [RESOLVING...]';
    socket.emit('bc_detect_gateway');
}

socket.on('bc_interfaces', (data) => {
    const select = document.getElementById('bcIfaceSelect');
    const btn = document.getElementById('btnDetectIface');
    if (btn) btn.innerHTML = '[DETECT_INTERFACES]';
    if (!select) return;

    const prevVal = select.value;
    select.innerHTML = '';

    const ifaces = data.interfaces || [];
    if (ifaces.length === 0) {
        select.innerHTML = '<option value="">No interfaces found</option>';
        return;
    }

    let defaultPicked = false;
    ifaces.forEach((iface) => {
        const opt = document.createElement('option');
        opt.value = iface.name;
        const icon = iface.type === 'wireless' ? '📶' : '🔌';
        const ipStr = iface.ip ? ` — ${iface.ip}` : ' (No IP)';
        opt.textContent = `${icon} ${iface.name} [${iface.type}]${ipStr}`;
        opt.setAttribute('data-type', iface.type);
        opt.setAttribute('data-mac', iface.mac || 'N/A');
        opt.setAttribute('data-ip', iface.ip || 'N/A');

        // Prefer previously selected, or first wireless interface
        if (prevVal && iface.name === prevVal) {
            opt.selected = true;
            defaultPicked = true;
        } else if (!defaultPicked && iface.type === 'wireless') {
            opt.selected = true;
            defaultPicked = true;
        }

        select.appendChild(opt);
    });

    if (!defaultPicked && ifaces.length > 0) {
        select.selectedIndex = 0;
    }

    onInterfaceChanged();
});

function onInterfaceChanged() {
    const select = document.getElementById('bcIfaceSelect');
    const details = document.getElementById('ifaceDetails');
    if (!select || !details) return;

    const opt = select.selectedOptions[0];
    if (opt && opt.value) {
        const mac = opt.getAttribute('data-mac') || '—';
        const type = opt.getAttribute('data-type') || 'adapter';
        details.textContent = `${type.toUpperCase()} · MAC: ${mac}`;
    } else {
        details.textContent = 'Select network adapter';
    }
}

function getSelectedInterface() {
    const select = document.getElementById('bcIfaceSelect');
    return select ? select.value : '';
}

socket.on('bc_gateway_detected', (data) => {
    const btn = document.getElementById('btnDetectGw');
    if (btn) btn.innerHTML = '[RESOLVE_GATEWAY]';
    const gw = document.getElementById('bcGateway');
    if (gw) {
        gw.value = data.gateway || 'Not detected';
        if (data.gateway) {
            showToast('Gateway Detected', `Default route: ${data.gateway}`, 'info', 2500);
        }
    }
});

// ─── Module Tab Switching ──────────────────────────────────────────
function switchModule(targetId, tabEl) {
    document.querySelectorAll('.bc-tab').forEach((t) => t.classList.remove('active'));
    document.querySelectorAll('.bc-module').forEach((m) => m.classList.remove('active'));

    tabEl.classList.add('active');
    const target = document.getElementById(targetId);
    if (target) target.classList.add('active');
}

// ═══════════════════════════════════════════════════════════════════
// MODULE A: WiFi WPA Capture & Cracking
// ═══════════════════════════════════════════════════════════════════

function wifiScan() {
    const iface = getSelectedInterface();
    if (!iface) {
        showToast('Interface Required', 'Please select a wireless interface first.', 'warning');
        highlightInterfaceCard();
        return;
    }

    const table = document.getElementById('wifiApTable');
    const btn = document.getElementById('btnWifiScan');
    if (btn) btn.innerHTML = '<span class="spinner"></span> [SCANNING...]';

    table.innerHTML = `
        <div class="bc-empty-state">
            <span class="spinner" style="font-size:1.8rem; margin-bottom:12px;"></span>
            <div class="bc-empty-state__text">Scanning wireless channels on <code>${escapeHtml(iface)}</code>...</div>
        </div>
    `;

    socket.emit('bc_wifi_scan', { interface: iface });
}

function highlightInterfaceCard() {
    const card = document.getElementById('ifaceCard');
    if (card) {
        card.style.borderColor = 'var(--accent-red)';
        card.scrollIntoView({ behavior: 'smooth', block: 'center' });
        setTimeout(() => { card.style.borderColor = ''; }, 2000);
    }
}

socket.on('bc_wifi_aps', (data) => {
    const btn = document.getElementById('btnWifiScan');
    if (btn) btn.innerHTML = '[SCAN_APS]';

    currentAccessPoints = data.access_points || [];
    renderAccessPoints(currentAccessPoints);

    const badge = document.getElementById('wifiBadge');
    if (badge) {
        badge.textContent = currentAccessPoints.length;
        badge.style.display = currentAccessPoints.length > 0 ? 'inline-flex' : 'none';
    }

    if (currentAccessPoints.length > 0) {
        showToast('Scan Complete', `Discovered ${currentAccessPoints.length} wireless networks.`, 'success', 3000);
    } else {
        showToast('Scan Finished', 'No wireless networks found in range.', 'info', 3000);
    }
});

function filterAccessPoints() {
    const query = (document.getElementById('wifiApSearch').value || '').trim().toLowerCase();
    if (!query) {
        renderAccessPoints(currentAccessPoints);
        return;
    }
    const filtered = currentAccessPoints.filter((ap) => {
        const ssid = (ap.ssid || '').toLowerCase();
        const bssid = (ap.bssid || '').toLowerCase();
        return ssid.includes(query) || bssid.includes(query);
    });
    renderAccessPoints(filtered);
}

function renderAccessPoints(aps) {
    const container = document.getElementById('wifiApTable');
    if (!container) return;

    renderedAccessPoints = aps || [];
    if (!aps || aps.length === 0) {
        container.innerHTML = `
            <div class="bc-empty-state">
                <div class="bc-empty-state__icon">📡</div>
                <div class="bc-empty-state__text">No access points match your query. Try rescanning or adjusting filter.</div>
            </div>
        `;
        return;
    }

    let html = `
        <div class="bc-table-container">
            <table class="bc-table">
                <thead>
                    <tr>
                        <th style="width:36px;">#</th>
                        <th>SSID</th>
                        <th>BSSID</th>
                        <th style="width:50px;">CH</th>
                        <th style="width:90px;">Signal</th>
                        <th style="width:75px;">Security</th>
                        <th style="width:80px; text-align:right;">Action</th>
                    </tr>
                </thead>
                <tbody>
    `;

    aps.forEach((ap, i) => {
        const sigNum = parseInt(ap.signal, 10) || 0;
        let sigClass = 'bc-sig-weak';
        let barCount = 1;

        if (sigNum < 0) {
            // dBm signal scale
            if (sigNum > -60) { sigClass = 'bc-sig-strong'; barCount = 4; }
            else if (sigNum > -70) { sigClass = 'bc-sig-good'; barCount = 3; }
            else if (sigNum > -80) { sigClass = 'bc-sig-fair'; barCount = 2; }
        } else {
            // 0..100 percentage scale from nmcli
            if (sigNum >= 75) { sigClass = 'bc-sig-strong'; barCount = 4; }
            else if (sigNum >= 50) { sigClass = 'bc-sig-good'; barCount = 3; }
            else if (sigNum >= 30) { sigClass = 'bc-sig-fair'; barCount = 2; }
        }

        let barsHtml = `<div class="bc-signal-bars ${sigClass}">`;
        for (let b = 1; b <= 4; b++) {
            barsHtml += `<div class="bc-sig-bar ${b <= barCount ? 'active' : ''}"></div>`;
        }
        barsHtml += '</div>';

        const secLower = (ap.security || '').toLowerCase();
        let badgeClass = 'badge--open';
        let secLabel = ap.security || 'OPEN';
        if (secLower.includes('wpa3')) badgeClass = 'badge--wpa3';
        else if (secLower.includes('wpa2') || secLower.includes('rsn')) badgeClass = 'badge--wpa2';
        else if (secLower.includes('wpa')) badgeClass = 'badge--wpa';
        else if (secLower.includes('wep')) badgeClass = 'badge--wep';

        const isSelected = selectedTarget && selectedTarget.bssid === ap.bssid;

        html += `
            <tr class="${isSelected ? 'selected' : ''}" id="apRow_${i}">
                <td style="color:var(--text-dim);">${i + 1}</td>
                <td class="ssid" title="${escapeHtml(ap.ssid)}">${escapeHtml(ap.ssid || '<hidden>')}</td>
                <td class="bssid">${escapeHtml(ap.bssid)}</td>
                <td><span class="badge" style="background:rgba(255,255,255,0.05);">${escapeHtml(ap.channel)}</span></td>
                <td>
                    <div class="bc-signal-wrap">
                        ${barsHtml}
                        <span class="bc-signal-text">${ap.signal}%</span>
                    </div>
                </td>
                <td><span class="badge ${badgeClass}">${escapeHtml(secLabel)}</span></td>
                <td style="text-align:right;">
                    <button class="btn btn--primary btn--xs select-ap-btn" onclick="selectAPByIndex(${i})">
                        ${isSelected ? '✓ Armed' : '🎯 Target'}
                    </button>
                </td>
            </tr>
        `;
    });

    html += '</tbody></table></div>';
    container.innerHTML = html;
}

function selectAPByIndex(index) {
    const ap = renderedAccessPoints[index] || currentAccessPoints[index];
    if (!ap) return;

    selectedTarget = ap;
    const bssidInput = document.getElementById('crackBssid');
    if (bssidInput && ap.bssid) bssidInput.value = ap.bssid;

    // Re-render current view to show selected highlight
    filterAccessPoints();

    // Update Armed Target card
    document.getElementById('captureTargetInfo').style.display = 'none';
    document.getElementById('captureActions').style.display = 'block';

    document.getElementById('targetSSID').textContent = ap.ssid || '<hidden>';
    document.getElementById('targetBSSID').textContent = ap.bssid;
    document.getElementById('targetCH').textContent = ap.channel || '?';

    const secBadge = document.getElementById('targetSec');
    secBadge.textContent = ap.security || 'OPEN';
    const secLower = (ap.security || '').toLowerCase();
    secBadge.className = 'badge ' + (
        secLower.includes('wpa3') ? 'badge--wpa3' :
        secLower.includes('wpa2') ? 'badge--wpa2' :
        secLower.includes('wpa') ? 'badge--wpa' :
        secLower.includes('wep') ? 'badge--wep' : 'badge--open'
    );

    const card = document.getElementById('selectedTargetCard');
    if (card) {
        card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    showToast('Target Armed', `Targeting: ${ap.ssid || ap.bssid} (CH ${ap.channel})`, 'info', 2500);
}

function startCapture() {
    if (!selectedTarget) {
        showToast('No Target', 'Select an access point first.', 'warning');
        return;
    }
    const iface = getSelectedInterface();
    if (!iface) {
        showToast('Interface Required', 'Please select a wireless interface.', 'warning');
        return;
    }

    const btn = document.getElementById('btnStartCapture');
    if (btn) btn.innerHTML = '<span class="spinner"></span> [LISTENING...]';

    socket.emit('bc_wifi_capture', {
        interface: iface,
        bssid: selectedTarget.bssid,
        channel: selectedTarget.channel,
        ssid: selectedTarget.ssid,
        deauth: document.getElementById('deauthToggle').checked,
    });
}

function stopCapture() {
    socket.emit('bc_wifi_stop_capture');
    const btn = document.getElementById('btnStartCapture');
    if (btn) btn.innerHTML = '[START_CAPTURE]';
}

socket.on('bc_wifi_capture_status', (data) => {
    const pill = document.getElementById('captureStatusPill');
    const text = document.getElementById('captureStatusText');
    const btn = document.getElementById('btnStartCapture');
    if (!pill || !text) return;

    pill.className = 'bc-status-pill';

    switch (data.status) {
        case 'listening':
            pill.classList.add('listening');
            text.textContent = 'Listening...';
            if (btn) btn.innerHTML = '<span class="spinner"></span> [CAPTURING...]';
            break;
        case 'captured':
            pill.classList.add('captured');
            text.textContent = 'Handshake Captured!';
            if (btn) btn.innerHTML = '[START_CAPTURE]';
            break;
        default:
            text.textContent = 'Idle';
            if (btn) btn.innerHTML = '[START_CAPTURE]';
            break;
    }
});

socket.on('bc_wifi_handshake_captured', (hs) => {
    showToast('🎉 Handshake Captured!', `Captured ${hs.type} from ${hs.ssid || hs.bssid}`, 'success', 6000);
    appendTerm('wifiTerminal', `[+] ✅ HANDSHAKE CAPTURED: ${hs.ssid} (${hs.bssid}) [${hs.type}]`, 'terminal__line--success');
    listHandshakes();
});

function listHandshakes() {
    socket.emit('bc_wifi_list_handshakes');
}

socket.on('bc_wifi_handshake_list', (data) => {
    const container = document.getElementById('handshakeList');
    const crackSelect = document.getElementById('crackFileSelect');
    if (!container || !crackSelect) return;

    const files = data.files || [];
    if (files.length === 0) {
        container.innerHTML = `
            <div class="bc-empty-state">
                <div class="bc-empty-state__icon">📦</div>
                <div class="bc-empty-state__text">No handshakes captured yet. Capture one or add .cap files to workspace.</div>
            </div>
        `;
        crackSelect.innerHTML = '<option value="">— No captures available —</option>';
        return;
    }

    let html = '';
    const currentVal = crackSelect.value;
    crackSelect.innerHTML = '<option value="">— Select capture file —</option>';

    files.forEach((f, idx) => {
        const sizeKB = (f.size / 1024).toFixed(1);
        html += `
            <div class="bc-hs-entry">
                <div class="bc-hs-entry__info">
                    <div class="bc-hs-entry__name">${escapeHtml(f.name)}</div>
                    <div class="bc-hs-entry__meta">${sizeKB} KB · ${escapeHtml(f.modified)}</div>
                </div>
                <button class="btn btn--ghost btn--xs" onclick="loadCaptureForCracking(${idx})">
                    🔨 Load Cracker
                </button>
            </div>
        `;

        const opt = document.createElement('option');
        opt.value = f.file;
        opt.textContent = `${f.name} (${sizeKB} KB)`;
        if (currentVal && currentVal === f.file) opt.selected = true;
        crackSelect.appendChild(opt);
    });

    container.innerHTML = html;
    window._cachedHandshakeFiles = files;
});

function loadCaptureForCracking(index) {
    const files = window._cachedHandshakeFiles || [];
    const f = files[index];
    if (!f) return;

    const select = document.getElementById('crackFileSelect');
    if (select) select.value = f.file;

    // Auto-extract BSSID if filename follows capture_XXXXXXXXXXXX pattern
    const bssidInput = document.getElementById('crackBssid');
    if (bssidInput && !bssidInput.value) {
        const m = f.name.match(/([0-9A-Fa-f]{12})/);
        if (m) {
            bssidInput.value = m[1].match(/.{2}/g).join(':').toUpperCase();
        }
    }

    const crackSection = document.getElementById('crackFileSelect').closest('.card');
    if (crackSection) {
        crackSection.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }

    showToast('Loaded in Cracker', f.name, 'info', 2000);
}

function setWordlist(path) {
    const input = document.getElementById('crackWordlist');
    if (input) {
        input.value = path;
        showToast('Wordlist Selected', path, 'info', 2000);
    }
}

function selectEngine(engine) {
    selectedEngine = engine;
    document.getElementById('engineAircrack').classList.toggle('selected', engine === 'aircrack');
    document.getElementById('engineHashcat').classList.toggle('selected', engine === 'hashcat');
}

function startCrack() {
    const file = document.getElementById('crackFileSelect').value;
    const wordlist = document.getElementById('crackWordlist').value.trim();

    if (!file) {
        showToast('File Required', 'Please select a capture file to crack.', 'warning');
        return;
    }
    if (!wordlist) {
        showToast('Wordlist Required', 'Please specify a wordlist path.', 'warning');
        return;
    }

    clearTerm('crackTerminal');
    const resultDiv = document.getElementById('crackResult');
    if (resultDiv) resultDiv.style.display = 'none';

    const btn = document.getElementById('btnStartCrack');
    if (btn) btn.innerHTML = '<span class="spinner"></span> [CRACKING...]';

    const bssidEl = document.getElementById('crackBssid');
    const bssidVal = (bssidEl && bssidEl.value.trim()) || (selectedTarget ? selectedTarget.bssid : '');

    socket.emit('bc_wifi_crack', {
        file: file,
        wordlist: wordlist,
        bssid: bssidVal,
        method: selectedEngine,
    });
}

function stopCrack() {
    socket.emit('bc_wifi_stop_crack');
    const btn = document.getElementById('btnStartCrack');
    if (btn) btn.innerHTML = '[START_CRACK]';
}

socket.on('bc_wifi_crack_status', (data) => {
    const pill = document.getElementById('crackStatusPill');
    const text = document.getElementById('crackStatusText');
    const btn = document.getElementById('btnStartCrack');
    if (!pill || !text) return;

    pill.className = 'bc-status-pill';

    switch (data.status) {
        case 'running':
            pill.classList.add('running');
            text.textContent = `Cracking (${data.method || 'active'})...`;
            if (btn) btn.innerHTML = '<span class="spinner"></span> [IN_PROGRESS...]';
            break;
        case 'found':
            pill.classList.add('active');
            text.textContent = 'KEY FOUND!';
            if (btn) btn.innerHTML = '[START_CRACK]';
            break;
        case 'exhausted':
            pill.classList.add('error');
            text.textContent = 'Exhausted';
            if (btn) btn.innerHTML = '[START_CRACK]';
            break;
        default:
            text.textContent = 'Idle';
            if (btn) btn.innerHTML = '[START_CRACK]';
            break;
    }
});

socket.on('bc_wifi_crack_output', (data) => {
    appendTerm('crackTerminal', data.line, classifyLine(data.line));
});

function copyCrackedPassword() {
    if (window._crackedPassword == null) return;
    navigator.clipboard.writeText(window._crackedPassword);
    showToast('Copied', 'Password copied to clipboard', 'success', 2000);
}

socket.on('bc_wifi_crack_result', (data) => {
    const container = document.getElementById('crackResult');
    if (!container) return;
    container.style.display = 'block';

    if (data.status === 'found') {
        window._crackedPassword = data.password;
        container.innerHTML = `
            <div class="bc-crack-result found">
                <div class="bc-crack-result__header">
                    <span class="bc-crack-result__label">🔑 Password Recovered Successfully</span>
                    <button class="btn btn--ghost btn--xs" onclick="copyCrackedPassword()">
                        📋 Copy Password
                    </button>
                </div>
                <div class="bc-crack-result__value-box">
                    <span class="bc-crack-result__value">${escapeHtml(data.password)}</span>
                </div>
            </div>
        `;
        showToast('Password Found!', `Key: ${data.password}`, 'success', 10000);
    } else {
        container.innerHTML = `
            <div class="bc-crack-result exhausted">
                <div class="bc-crack-result__label">Wordlist Exhausted</div>
                <div style="font-size:0.8rem; color:var(--text-secondary); margin-top:4px;">
                    No matching password found in the provided wordlist. Try a larger dictionary (e.g. rockyou.txt).
                </div>
            </div>
        `;
        showToast('Cracking Exhausted', 'No match found in wordlist.', 'warning', 4000);
    }
});

// ═══════════════════════════════════════════════════════════════════
// MODULE B: ARP Full-Duplex & Live Sniffer
// ═══════════════════════════════════════════════════════════════════

function discoverHosts() {
    const iface = getSelectedInterface();
    if (!iface) {
        showToast('Interface Required', 'Please select a network interface first.', 'warning');
        return;
    }

    const table = document.getElementById('hostTable');
    const btn = document.getElementById('btnDiscoverHosts');
    if (btn) btn.innerHTML = '<span class="spinner"></span> [SCANNING...]';

    table.innerHTML = `
        <div class="bc-empty-state">
            <span class="spinner" style="font-size:1.8rem; margin-bottom:12px;"></span>
            <div class="bc-empty-state__text">Scanning local subnet on <code>${escapeHtml(iface)}</code> for active endpoints...</div>
        </div>
    `;

    socket.emit('bc_discover_hosts', { interface: iface });
}

socket.on('bc_hosts_discovered', (data) => {
    const btn = document.getElementById('btnDiscoverHosts');
    if (btn) btn.innerHTML = '[DISCOVER_HOSTS]';

    discoveredHosts = data.hosts || [];
    const container = document.getElementById('hostTable');
    if (!container) return;

    if (discoveredHosts.length === 0) {
        container.innerHTML = `
            <div class="bc-empty-state">
                <div class="bc-empty-state__icon">🌐</div>
                <div class="bc-empty-state__text">No endpoints discovered. Ensure interface has an assigned IPv4 address on the subnet.</div>
            </div>
        `;
        return;
    }

    let html = `
        <div class="bc-table-container">
            <table class="bc-table">
                <thead>
                    <tr>
                        <th>IP Address</th>
                        <th>MAC Address</th>
                        <th>Vendor</th>
                        <th style="text-align:right;">Action</th>
                    </tr>
                </thead>
                <tbody>
    `;

    discoveredHosts.forEach((h, i) => {
        html += `
            <tr>
                <td class="ip">${escapeHtml(h.ip)}</td>
                <td class="mac">${escapeHtml(h.mac)}</td>
                <td><span class="badge" style="background:rgba(255,255,255,0.04);">${escapeHtml(h.vendor || 'Unknown')}</span></td>
                <td style="text-align:right;">
                    <button class="btn btn--ghost btn--xs" onclick="addHostToTargets('${escapeHtml(h.ip)}')">
                        + Target
                    </button>
                </td>
            </tr>
        `;
    });

    html += '</tbody></table></div>';
    container.innerHTML = html;

    showToast('Hosts Discovered', `Found ${discoveredHosts.length} active network devices.`, 'success', 3000);
});

function addHostToTargets(ip) {
    const input = document.getElementById('arpTargets');
    if (!input) return;
    const current = input.value.trim();
    if (current) {
        const parts = current.split(',').map((s) => s.trim());
        if (!parts.includes(ip)) {
            input.value = `${current}, ${ip}`;
            showToast('Target Added', ip, 'info', 1800);
        }
    } else {
        input.value = ip;
        showToast('Target Added', ip, 'info', 1800);
    }
}

function addAllHostsToTargets() {
    if (!discoveredHosts || discoveredHosts.length === 0) {
        showToast('No Hosts', 'Discover hosts first before targeting all.', 'warning');
        return;
    }
    const input = document.getElementById('arpTargets');
    if (!input) return;
    const ips = discoveredHosts.map((h) => h.ip);
    input.value = ips.join(', ');
    showToast('All Targets Added', `Added ${ips.length} endpoints to targets.`, 'success', 2500);
}

function clearTargets() {
    const input = document.getElementById('arpTargets');
    if (input) input.value = '';
}

function startArpSpoof() {
    const iface = getSelectedInterface();
    if (!iface) {
        showToast('Interface Required', 'Please select a network interface first.', 'warning');
        return;
    }

    const targets = document.getElementById('arpTargets').value.trim();
    const fullduplex = document.getElementById('fullduplexToggle').checked;
    const sslstrip = document.getElementById('sslstripToggle').checked;
    const gateway = document.getElementById('bcGateway').value.trim();

    const btn = document.getElementById('btnArpStart');
    if (btn) btn.innerHTML = '<span class="spinner"></span> [LAUNCHING...]';

    socket.emit('bc_arp_start', {
        interface: iface,
        targets: targets,
        fullduplex: fullduplex,
        sslstrip: sslstrip,
        gateway: gateway,
    });
}

function stopArpSpoof() {
    socket.emit('bc_arp_stop');
    const btn = document.getElementById('btnArpStart');
    if (btn) btn.innerHTML = '[START_ARP_SPOOF]';
}

socket.on('bc_arp_status', (data) => {
    const pill = document.getElementById('arpStatusPill');
    const text = document.getElementById('arpStatusText');
    const btn = document.getElementById('btnArpStart');
    if (!pill || !text) return;

    pill.className = 'bc-status-pill';

    if (data.spoof_active) {
        pill.classList.add('active');
        text.textContent = 'Spoofing Active';
        if (btn) {
            btn.disabled = true;
            btn.innerHTML = '<span class="spinner"></span> [SPOOFING_ACTIVE]';
        }
    } else {
        text.textContent = 'Inactive';
        if (btn) {
            btn.disabled = false;
            btn.innerHTML = '[START_ARP_SPOOF]';
        }
    }
});

// ─── Live Sniffer Implementation ──────────────────────────────────
function startSniffer() {
    const iface = getSelectedInterface();
    if (!iface) {
        showToast('Interface Required', 'Please select an interface for the sniffer.', 'warning');
        return;
    }

    clearPacketStream();
    resetStats();

    const bpfInput = document.getElementById('snifferBpfFilter');
    const filterVal = bpfInput ? bpfInput.value.trim() : '';

    socket.emit('bc_sniffer_start', {
        interface: iface,
        filter: filterVal,
    });

    const badge = document.getElementById('arpBadge');
    if (badge) badge.style.display = 'inline-flex';
    const dot = document.getElementById('snifferPulseDot');
    if (dot) dot.style.display = 'inline-block';
}

function stopSniffer() {
    socket.emit('bc_sniffer_stop');
    const badge = document.getElementById('arpBadge');
    if (badge) badge.style.display = 'none';
    const dot = document.getElementById('snifferPulseDot');
    if (dot) dot.style.display = 'none';
}

socket.on('bc_sniffer_status', (data) => {
    const badge = document.getElementById('arpBadge');
    const dot = document.getElementById('snifferPulseDot');
    const startBtn = document.getElementById('btnSnifferStart');

    if (data.active) {
        if (badge) badge.style.display = 'inline-flex';
        if (dot) dot.style.display = 'inline-block';
        if (startBtn) {
            startBtn.disabled = true;
            startBtn.innerHTML = '<span class="spinner"></span> [SNIFFING_ACTIVE]';
        }
    } else {
        if (badge) badge.style.display = 'none';
        if (dot) dot.style.display = 'none';
        if (startBtn) {
            startBtn.disabled = false;
            startBtn.innerHTML = '[START_STREAM]';
        }
    }
});

function toggleAutoScroll() {
    autoScroll = !autoScroll;
    const btn = document.getElementById('btnToggleScroll');
    if (btn) {
        btn.textContent = autoScroll ? '⬇ Auto-Scroll' : '⏸️ Paused';
        btn.style.color = autoScroll ? 'var(--text-primary)' : 'var(--accent-yellow)';
    }
}

function setProtoFilter(proto, btnEl) {
    currentProtoFilter = proto.toUpperCase();
    document.querySelectorAll('.bc-proto-pill').forEach((p) => p.classList.remove('active'));
    if (btnEl) btnEl.classList.add('active');
    rebuildVisiblePacketStream();
}

function onFilterInputChanged() {
    currentSearchFilter = (document.getElementById('snifferFilter').value || '').trim().toLowerCase();
    rebuildVisiblePacketStream();
}

function applySnifferFilter() {
    onFilterInputChanged();
}

function clearSnifferFilter() {
    const input = document.getElementById('snifferFilter');
    if (input) input.value = '';
    currentSearchFilter = '';
    rebuildVisiblePacketStream();
}

function clearPacketStream() {
    capturedPackets = [];
    selectedPacketNum = null;
    closeInspector();
    const stream = document.getElementById('packetStream');
    if (stream) {
        stream.innerHTML = `
            <div class="bc-empty-state bc-empty-state--compact" id="packetEmptyState">
                <div class="bc-empty-state__icon">🦈</div>
                <div class="bc-empty-state__text">Packet buffer cleared. Waiting for network traffic...</div>
            </div>
        `;
    }
}

function resetStats() {
    ['statPackets', 'statDNS', 'statHTTP', 'statTLS', 'statARP', 'statTCP', 'statUDP', 'statCreds'].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.textContent = '0';
    });
}

// ─── Incoming Packets ──────────────────────────────────────────────
socket.on('bc_packet', (pkt) => {
    // Add to buffer
    capturedPackets.push(pkt);
    if (capturedPackets.length > MAX_PACKETS) {
        capturedPackets.shift();
    }

    // Remove empty state placeholder if present
    const empty = document.getElementById('packetEmptyState');
    if (empty) empty.remove();

    // Check filters before rendering row
    if (!matchesFilter(pkt)) return;

    appendPacketRow(pkt);
});

function matchesFilter(pkt) {
    // Protocol pill filter
    if (currentProtoFilter !== 'ALL') {
        if (currentProtoFilter === 'CRED') {
            if (!pkt.credential) return false;
        } else {
            const pUpper = (pkt.proto || '').toUpperCase();
            if (!pUpper.includes(currentProtoFilter)) return false;
        }
    }

    // Text search filter
    if (currentSearchFilter) {
        const combo = `${pkt.num} ${pkt.proto} ${pkt.src} ${pkt.dst} ${pkt.info}`.toLowerCase();
        if (!combo.includes(currentSearchFilter)) return false;
    }

    return true;
}

function appendPacketRow(pkt) {
    const stream = document.getElementById('packetStream');
    if (!stream) return;

    const row = document.createElement('div');
    const protoCat = getProtoCategory(pkt.proto);

    row.className = `bc-packet-row ${pkt.credential ? 'credential-row' : ''} ${selectedPacketNum === pkt.num ? 'selected' : ''}`;
    row.setAttribute('data-proto', protoCat);
    row.setAttribute('data-num', pkt.num);
    row.onclick = () => inspectPacket(pkt.num);

    const srcDisp = pkt.src && pkt.src.length > 22 ? `${pkt.src.substring(0, 20)}..` : (pkt.src || '—');
    const dstDisp = pkt.dst && pkt.dst.length > 22 ? `${pkt.dst.substring(0, 20)}..` : (pkt.dst || '—');

    row.innerHTML = `
        <span class="bc-pkt-col bc-pkt-no">${escapeHtml(pkt.num)}</span>
        <span class="bc-pkt-col bc-pkt-time">${escapeHtml(pkt.time)}</span>
        <span class="bc-pkt-col bc-pkt-src" title="${escapeHtml(pkt.src)}">${escapeHtml(srcDisp)}</span>
        <span class="bc-pkt-col bc-pkt-dst" title="${escapeHtml(pkt.dst)}">${escapeHtml(dstDisp)}</span>
        <span class="bc-pkt-col bc-pkt-proto"><strong>${escapeHtml(pkt.proto)}</strong></span>
        <span class="bc-pkt-col bc-pkt-len">${escapeHtml(pkt.length)}</span>
        <span class="bc-pkt-col bc-pkt-info" title="${escapeHtml(pkt.info)}">${pkt.credential ? '🔑 ' : ''}${escapeHtml(pkt.info)}</span>
    `;

    stream.appendChild(row);

    if (autoScroll) {
        stream.scrollTop = stream.scrollHeight;
    }
}

function rebuildVisiblePacketStream() {
    const stream = document.getElementById('packetStream');
    if (!stream) return;
    stream.innerHTML = '';

    const matching = capturedPackets.filter(matchesFilter);
    if (matching.length === 0) {
        stream.innerHTML = `
            <div class="bc-empty-state bc-empty-state--compact">
                <div class="bc-empty-state__icon">🔍</div>
                <div class="bc-empty-state__text">No packets match current filter (${currentProtoFilter}${currentSearchFilter ? ` / "${currentSearchFilter}"` : ''}).</div>
            </div>
        `;
        return;
    }

    matching.forEach(appendPacketRow);
}

function getProtoCategory(proto) {
    const p = (proto || '').toUpperCase();
    if (p.includes('DNS')) return 'DNS';
    if (p.includes('HTTP') && !p.includes('TLS') && !p.includes('SSL')) return 'HTTP';
    if (p.includes('TLS') || p.includes('SSL')) return 'TLS';
    if (p.includes('ARP')) return 'ARP';
    if (p.includes('ICMP')) return 'ICMP';
    if (p.includes('DHCP') || p.includes('BOOTP')) return 'DHCP';
    if (p.includes('TCP')) return 'TCP';
    if (p.includes('UDP')) return 'UDP';
    return 'OTHER';
}

// ─── Interactive Packet Inspector Drawer ──────────────────────────
function inspectPacket(pktNum) {
    selectedPacketNum = pktNum;
    const pkt = capturedPackets.find((p) => String(p.num) === String(pktNum));
    if (!pkt) return;

    // Highlight row
    document.querySelectorAll('.bc-packet-row').forEach((r) => {
        r.classList.toggle('selected', r.getAttribute('data-num') === String(pktNum));
    });

    const drawer = document.getElementById('packetInspector');
    if (!drawer) return;

    document.getElementById('inspNum').textContent = pkt.num;
    document.getElementById('inspTime').textContent = pkt.time;
    document.getElementById('inspProto').textContent = pkt.proto;
    document.getElementById('inspSrc').textContent = pkt.src;
    document.getElementById('inspDst').textContent = pkt.dst;
    document.getElementById('inspLen').textContent = `${pkt.length} bytes`;
    document.getElementById('inspInfo').textContent = pkt.info;

    window._inspectingPkt = pkt;
    drawer.style.display = 'block';
}

function closeInspector() {
    const drawer = document.getElementById('packetInspector');
    if (drawer) drawer.style.display = 'none';
    selectedPacketNum = null;
    document.querySelectorAll('.bc-packet-row').forEach((r) => r.classList.remove('selected'));
}

function filterByField(field) {
    const pkt = window._inspectingPkt;
    if (!pkt) return;
    const val = field === 'src' ? pkt.src : pkt.dst;
    // Strip port if IP:port
    const ipOnly = val.split(':')[0];
    document.getElementById('snifferFilter').value = ipOnly;
    onFilterInputChanged();
    showToast('Filter Applied', `Filtering on: ${ipOnly}`, 'info', 2000);
}

function addNodeToTargets(field) {
    const pkt = window._inspectingPkt;
    if (!pkt) return;
    const val = field === 'src' ? pkt.src : pkt.dst;
    const ipOnly = val.split(':')[0];
    addHostToTargets(ipOnly);
}

function copyInspectorDetails() {
    const pkt = window._inspectingPkt;
    if (!pkt) return;
    const txt = `Packet #${pkt.num} [${pkt.proto}]\nTime: ${pkt.time}\nSource: ${pkt.src}\nDest: ${pkt.dst}\nLength: ${pkt.length} bytes\nInfo: ${pkt.info}`;
    navigator.clipboard.writeText(txt);
    showToast('Copied', 'Packet summary copied to clipboard.', 'success', 2000);
}

function exportPacketsJSON() {
    if (!capturedPackets || capturedPackets.length === 0) {
        showToast('Empty Stream', 'No packets to export.', 'warning');
        return;
    }
    const blob = new Blob([JSON.stringify(capturedPackets, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vortex_sniff_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Export Complete', `Saved ${capturedPackets.length} packets to JSON.`, 'success', 2500);
}

// ─── Sniffer Stats Updates ─────────────────────────────────────────
socket.on('bc_sniffer_stats', (data) => {
    animateStat('statPackets', data.packet_count);
    if (data.proto_stats) {
        animateStat('statDNS', data.proto_stats.DNS || 0);
        animateStat('statHTTP', data.proto_stats.HTTP || 0);
        animateStat('statTLS', data.proto_stats.TLS || 0);
        animateStat('statARP', data.proto_stats.ARP || 0);
        animateStat('statTCP', data.proto_stats.TCP || 0);
        animateStat('statUDP', data.proto_stats.UDP || 0);
    }
    animateStat('statCreds', data.credentials_count || 0);
});

function animateStat(elementId, newVal) {
    const el = document.getElementById(elementId);
    if (!el) return;
    const formatted = typeof newVal === 'number' ? newVal.toLocaleString() : newVal;
    if (el.textContent !== formatted) {
        el.textContent = formatted;
        el.style.transform = 'scale(1.15)';
        setTimeout(() => { el.style.transform = 'scale(1)'; }, 200);
    }
}

// ─── Credential Harvesting ─────────────────────────────────────────
socket.on('bc_credential_detected', (cred) => {
    const panel = document.getElementById('credentialPanel');
    if (panel) panel.style.display = 'block';

    const list = document.getElementById('credentialList');
    if (list) {
        const entry = document.createElement('div');
        entry.className = 'bc-cred-entry';
        entry.innerHTML = `
            <span class="bc-cred-entry__time">${escapeHtml(cred.time)}</span>
            <span class="bc-cred-entry__proto">${escapeHtml(cred.proto)}</span>
            <span class="bc-cred-entry__info">${escapeHtml(cred.src)} → ${escapeHtml(cred.dst)}: ${escapeHtml(cred.info)}</span>
        `;
        list.insertBefore(entry, list.firstChild);
    }

    showToast('🔑 Auth Credential Captured!', `${cred.proto} credentials from ${cred.src}`, 'warning', 8000);
});

function clearCredentials() {
    const list = document.getElementById('credentialList');
    if (list) list.innerHTML = '';
    const panel = document.getElementById('credentialPanel');
    if (panel) panel.style.display = 'none';
}

function scrollToCredentials() {
    const panel = document.getElementById('credentialPanel');
    if (panel) {
        panel.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
}

// ═══════════════════════════════════════════════════════════════════
// GLOBAL CONTROLS & ERROR TOASTS
// ═══════════════════════════════════════════════════════════════════

socket.on('bc_error', (data) => {
    showToast(data.message || 'Error', data.detail || '', 'error', 6000);

    // Reset button states on error
    const btnScan = document.getElementById('btnWifiScan');
    if (btnScan) btnScan.innerHTML = '[SCAN_APS]';
    const btnCapture = document.getElementById('btnStartCapture');
    if (btnCapture) btnCapture.innerHTML = '[START_CAPTURE]';
    const btnCrack = document.getElementById('btnStartCrack');
    if (btnCrack) btnCrack.innerHTML = '[START_CRACK]';
    const btnArp = document.getElementById('btnArpStart');
    if (btnArp) {
        btnArp.disabled = false;
        btnArp.innerHTML = '[START_ARP_SPOOF]';
    }
    const btnSniffer = document.getElementById('btnSnifferStart');
    if (btnSniffer) {
        btnSniffer.disabled = false;
        btnSniffer.innerHTML = '[START_STREAM]';
    }
});

socket.on('bc_success', (data) => {
    showToast(data.message || 'Success', '', 'success', 3000);
});

function fullModuleStop() {
    socket.emit('bc_full_stop');

    document.querySelectorAll('.bc-status-pill').forEach((p) => {
        p.className = 'bc-status-pill';
    });
    document.getElementById('captureStatusText').textContent = 'Idle';
    document.getElementById('crackStatusText').textContent = 'Idle';
    document.getElementById('arpStatusText').textContent = 'Inactive';

    const btnArp = document.getElementById('btnArpStart');
    if (btnArp) {
        btnArp.disabled = false;
        btnArp.innerHTML = '[START_ARP_SPOOF]';
    }
    const btnSniffer = document.getElementById('btnSnifferStart');
    if (btnSniffer) {
        btnSniffer.disabled = false;
        btnSniffer.innerHTML = '[START_STREAM]';
    }

    const badge = document.getElementById('arpBadge');
    if (badge) badge.style.display = 'none';
    const dot = document.getElementById('snifferPulseDot');
    if (dot) dot.style.display = 'none';

    showToast('Emergency Stop', 'All operations terminated. Interfaces restored.', 'warning', 4000);
}

// ─── Terminal Helpers ──────────────────────────────────────────────
function appendTerm(termId, text, className = '') {
    const term = document.getElementById(termId);
    if (!term) return;

    const line = document.createElement('div');
    line.className = `terminal__line ${className}`;
    line.textContent = text;
    term.appendChild(line);

    term.scrollTop = term.scrollHeight;
}

function clearTerm(termId) {
    const term = document.getElementById(termId);
    if (term) term.innerHTML = '';
}

function classifyLine(line) {
    const l = (line || '').toLowerCase();
    if (l.includes('[+]') || l.includes('success') || l.includes('found!') || l.includes('key found')) {
        return 'terminal__line--success';
    }
    if (l.includes('[-]') || l.includes('error') || l.includes('failed')) {
        return 'terminal__line--error';
    }
    if (l.includes('[*]') || l.includes('info') || l.includes('starting')) {
        return 'terminal__line--info';
    }
    return '';
}

socket.on('bc_terminal', (data) => {
    const termId = data.module === 'wifi' ? 'wifiTerminal' : 'arpTerminal';
    appendTerm(termId, data.clean || data.line, classifyLine(data.clean || data.line));
});

// ─── Global State Synchronization ──────────────────────────────────
socket.on('bc_state_update', (state) => {
    if (!state) return;

    // WiFi State
    if (state.wifi) {
        const cPill = document.getElementById('captureStatusPill');
        const cText = document.getElementById('captureStatusText');
        if (cPill && cText) {
            cPill.className = 'bc-status-pill';
            if (state.wifi.capture_status === 'listening') {
                cPill.classList.add('listening');
                cText.textContent = 'Listening...';
            } else if (state.wifi.capture_status === 'captured') {
                cPill.classList.add('captured');
                cText.textContent = 'Handshake Captured!';
            }
        }
    }

    // ARP State
    if (state.arp) {
        const aPill = document.getElementById('arpStatusPill');
        const aText = document.getElementById('arpStatusText');
        if (aPill && aText) {
            aPill.className = 'bc-status-pill';
            if (state.arp.spoof_active) {
                aPill.classList.add('active');
                aText.textContent = 'Spoofing Active';
            }
        }
    }
});
