/**
 * Vortex Framework — Web Dashboard Client
 * Socket.IO real-time connection to the Python backend.
 */

// ─── Socket Connection ──────────────────────────────────────────────
const socket = io();
let selectedStrategy = null;

// ─── Connection Status ──────────────────────────────────────────────
socket.on('connect', () => {
    const el = document.getElementById('connStatus');
    el.classList.remove('disconnected');
    document.getElementById('connLabel').textContent = 'CONNECTED // TELEMETRY ACTIVE';
});

socket.on('disconnect', () => {
    const el = document.getElementById('connStatus');
    el.classList.add('disconnected');
    document.getElementById('connLabel').textContent = 'DISCONNECTED // LINK LOST';
});

// ─── Terminal Output ────────────────────────────────────────────────
function appendToTerminal(termId, line, cssClass) {
    const term = document.getElementById(termId);
    if (!term) return;

    const div = document.createElement('div');
    div.className = 'terminal__line' + (cssClass ? ' ' + cssClass : '');
    div.textContent = line;
    term.appendChild(div);
    term.scrollTop = term.scrollHeight;

    // Keep buffer reasonable
    while (term.children.length > 500) {
        term.removeChild(term.firstChild);
    }
}

function classifyLine(cleanLine) {
    const l = cleanLine.toLowerCase();
    if (l.includes('[+]') || l.includes('success') || l.includes('✓'))  return 'terminal__line--success';
    if (l.includes('[-]') || l.includes('error') || l.includes('fail'))  return 'terminal__line--error';
    if (l.includes('[!]') || l.includes('warning'))                       return 'terminal__line--warning';
    if (l.includes('[*]'))                                                 return 'terminal__line--info';
    if (l.startsWith('$') || l.startsWith('>'))                            return 'terminal__line--cmd';
    return '';
}

socket.on('terminal_output', (data) => {
    const cls = classifyLine(data.clean);

    // Route to stage-specific terminal
    const stageTermMap = {
        'wifite': 'terminal2',
        'scan': 'terminal2',
        'connect': 'terminal3',
        'bettercap': 'terminal4',
    };

    const stageTerm = stageTermMap[data.stage];
    if (stageTerm) {
        appendToTerminal(stageTerm, data.clean, cls);
    }

    // Always append to main log
    appendToTerminal('terminalMain', `[${data.stage}] ${data.clean}`, cls);
});

// ─── Stage Management ───────────────────────────────────────────────
function setActiveStage(num) {
    for (let i = 1; i <= 4; i++) {
        const el = document.getElementById('pStage' + i);
        el.classList.remove('active');
        if (i < num) el.classList.add('complete');
    }
    if (num >= 1 && num <= 4) {
        document.getElementById('pStage' + num).classList.add('active');
    }
}

function showPanel(stageNum) {
    // Show all panels up to and including the current stage
    for (let i = 1; i <= 4; i++) {
        const panel = document.getElementById('stage' + i + 'Panel');
        if (panel) {
            panel.classList.toggle('visible', i <= stageNum);
        }
    }
}

socket.on('stage_start', (data) => {
    const stageMap = { 'env_check': 1, 'scan': 2, 'wifite': 2, 'connect': 3, 'bettercap': 4 };
    const num = stageMap[data.stage] || 0;
    setActiveStage(num);
    showPanel(num);
});

socket.on('stage_complete', (data) => {
    const stageMap = { 'env_check': 1, 'scan': 2, 'wifite': 2, 'connect': 3, 'bettercap': 4 };
    const num = stageMap[data.stage] || 0;
    const el = document.getElementById('pStage' + num);
    if (el) {
        el.classList.remove('active');
        el.classList.add(data.exit_code === 0 ? 'complete' : 'error');
    }
    // After env_check or wifite completes, show the next panel
    if (num < 4) showPanel(num + 1);
});

// ─── Stage 1: Environment Check ─────────────────────────────────────
function runEnvCheck() {
    const btn = document.getElementById('btnEnvCheck');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> [AUDITING...]';
    document.getElementById('depResults').innerHTML = '';
    socket.emit('run_env_check');
}

socket.on('dep_check_result', (results) => {
    const container = document.getElementById('depResults');
    container.innerHTML = '';

    for (const [tool, found] of Object.entries(results)) {
        const row = document.createElement('div');
        row.className = 'status-row';
        row.innerHTML = `
            <span class="label">${tool}</span>
            <span class="value" style="color:${found ? 'var(--accent-green)' : 'var(--accent-red)'}">
                ${found ? '✓ INSTALLED' : '✗ MISSING'}
            </span>
        `;
        container.appendChild(row);
    }

    const btn = document.getElementById('btnEnvCheck');
    btn.disabled = false;
    btn.innerHTML = '[INIT_ENV_AUDIT]';
});

socket.on('interfaces_found', (data) => {
    const container = document.getElementById('ifaceList');
    const selectContainer = document.getElementById('ifaceSelect');
    const dropdown = document.getElementById('ifaceDropdown');

    if (data.interfaces.length === 0) {
        container.innerHTML = '<p style="color:var(--accent-red);">No wireless interfaces detected. Check your hardware.</p>';
        selectContainer.style.display = 'none';
        return;
    }

    container.innerHTML = '';
    dropdown.innerHTML = '';

    data.interfaces.forEach(iface => {
        // List item
        const row = document.createElement('div');
        row.className = 'status-row';
        row.innerHTML = `
            <span class="label">Interface</span>
            <span class="value">${iface}</span>
        `;
        container.appendChild(row);

        // Dropdown option
        const opt = document.createElement('option');
        opt.value = iface;
        opt.textContent = iface;
        dropdown.appendChild(opt);
    });

    selectContainer.style.display = 'block';
});

function selectInterface() {
    const iface = document.getElementById('ifaceDropdown').value;
    if (!iface) return;
    socket.emit('select_interface', { iface });
    showPanel(2);
    setActiveStage(2);

    // Update connection info in stage 3
    document.getElementById('connIface').textContent = iface;
}

// ─── Stage 2: Network Scan + Wifite ─────────────────────────────────
function scanNetworks() {
    document.getElementById('networkTable').innerHTML = '<p style="color:var(--text-secondary)"><span class="spinner"></span> Scanning...</p>';
    socket.emit('scan_networks');
}

socket.on('networks_found', (data) => {
    const container = document.getElementById('networkTable');

    if (!data.networks || data.networks.length === 0) {
        container.innerHTML = '<p style="color:var(--text-dim)">No networks found. Try rescanning.</p>';
        return;
    }

    let html = `<table class="network-table">
        <thead>
            <tr>
                <th>#</th>
                <th>SSID</th>
                <th>BSSID</th>
                <th>CH</th>
                <th>Signal</th>
                <th>Security</th>
            </tr>
        </thead>
        <tbody>`;

    data.networks.forEach((net, i) => {
        const sig = parseInt(net.signal) || 0;
        const bars = Math.ceil((sig > 0 ? sig : Math.min(100, Math.max(0, 100 + sig))) / 20);
        let barHtml = '<div class="signal-bar">';
        for (let b = 1; b <= 5; b++) {
            barHtml += `<div class="bar ${b <= bars ? 'active' : ''}"></div>`;
        }
        barHtml += '</div>';

        const secLower = (net.security || '').toLowerCase();
        let badgeClass = 'badge--open';
        let secLabel = net.security || 'OPEN';
        if (secLower.includes('wpa2') || secLower.includes('rsn')) badgeClass = 'badge--wpa2';
        else if (secLower.includes('wpa')) badgeClass = 'badge--wpa';
        else if (secLower.includes('wep')) badgeClass = 'badge--wep';

        html += `<tr>
            <td>${i}</td>
            <td class="ssid">${net.ssid || '&lt;hidden&gt;'}</td>
            <td class="bssid">${net.bssid}</td>
            <td>${net.channel}</td>
            <td>${barHtml}</td>
            <td><span class="badge ${badgeClass}">${secLabel}</span></td>
        </tr>`;
    });

    html += '</tbody></table>';
    container.innerHTML = html;
});

function runWifite() {
    clearTerminal('terminal2');
    const btn = document.getElementById('btnWifite');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> [DEPLOYING_WIFITE...]';
    socket.emit('run_wifite');
}

// ─── Stage 3: Connect ───────────────────────────────────────────────
socket.on('credentials_found', (data) => {
    document.getElementById('inputSSID').value = data.ssid || '';
    document.getElementById('inputPass').value = data.password || '';
    showPanel(3);

    // Flash the credential card
    const credCard = document.getElementById('credDisplay');
    if (credCard) {
        credCard.classList.add('cred-display');
    }
});

function connectNetwork() {
    const ssid = document.getElementById('inputSSID').value.trim();
    const pass = document.getElementById('inputPass').value.trim();

    if (!ssid || !pass) {
        appendToTerminal('terminal3', '[-] SSID and password required', 'terminal__line--error');
        return;
    }

    socket.emit('set_credentials', { ssid, password: pass });
    socket.emit('connect_network');

    document.getElementById('connState').textContent = 'Connecting...';
    document.getElementById('connSSID').textContent = ssid;
    clearTerminal('terminal3');
}

socket.on('connection_established', (data) => {
    document.getElementById('connState').textContent = '✓ Connected';
    document.getElementById('connState').style.color = 'var(--accent-green)';
    document.getElementById('connSSID').textContent = data.ssid;
    document.getElementById('connIP').textContent = data.ip;
    showPanel(4);
    setActiveStage(4);
});

// ─── Stage 4: Bettercap ─────────────────────────────────────────────
function selectStrategy(num) {
    selectedStrategy = num;
    document.getElementById('strat1').classList.toggle('selected', num === 1);
    document.getElementById('strat2').classList.toggle('selected', num === 2);
    document.getElementById('btnBettercap').disabled = false;
}

function runBettercap() {
    if (!selectedStrategy) return;
    clearTerminal('terminal4');
    document.getElementById('btnBettercap').disabled = true;
    document.getElementById('btnBettercap').innerHTML = '<span class="spinner"></span> [DEPLOYING_CORE...]';
    socket.emit('run_bettercap', { strategy: selectedStrategy });
}

// ─── Controls ───────────────────────────────────────────────────────
function sendInput() {
    const input = document.getElementById('termInput');
    const text = input.value.trim();
    if (!text) return;
    socket.emit('send_input', { text });
    input.value = '';
}

function stopProcess() {
    socket.emit('stop_process');
    // Re-enable buttons
    resetButtons();
}

function fullReset() {
    socket.emit('full_reset');
    resetButtons();
    // Reset all panels
    showPanel(1);
    setActiveStage(0);
    for (let i = 1; i <= 4; i++) {
        document.getElementById('pStage' + i).classList.remove('complete', 'error', 'active');
    }
    clearTerminal('terminal2');
    clearTerminal('terminal3');
    clearTerminal('terminal4');
    clearTerminal('terminalMain');
    document.getElementById('connState').textContent = 'Not connected';
    document.getElementById('connState').style.color = '';
    document.getElementById('connSSID').textContent = '—';
    document.getElementById('connIP').textContent = '—';
    document.getElementById('inputSSID').value = '';
    document.getElementById('inputPass').value = '';
    selectedStrategy = null;
    document.getElementById('strat1').classList.remove('selected');
    document.getElementById('strat2').classList.remove('selected');
}

function clearTerminal(termId) {
    const term = document.getElementById(termId);
    if (term) term.innerHTML = '';
}

function resetButtons() {
    const btnWifite = document.getElementById('btnWifite');
    if (btnWifite) { btnWifite.disabled = false; btnWifite.innerHTML = '[DEPLOY_WIFITE]'; }

    const btnBetter = document.getElementById('btnBettercap');
    if (btnBetter) { btnBetter.innerHTML = '[DEPLOY_INTERCEPTION_CORE]'; }

    const btnEnv = document.getElementById('btnEnvCheck');
    if (btnEnv) { btnEnv.disabled = false; btnEnv.innerHTML = '[INIT_ENV_AUDIT]'; }
}

// ─── State sync ─────────────────────────────────────────────────────
socket.on('state_update', (st) => {
    if (st.stage > 0) {
        setActiveStage(st.stage);
        showPanel(st.stage);
    }
    if (st.target_ssid) document.getElementById('inputSSID').value = st.target_ssid;
    if (st.target_pass) document.getElementById('inputPass').value = st.target_pass;
    if (st.connected_ip) {
        document.getElementById('connIP').textContent = st.connected_ip;
        document.getElementById('connState').textContent = '✓ Connected';
        document.getElementById('connState').style.color = 'var(--accent-green)';
    }
    if (st.selected_iface) {
        document.getElementById('connIface').textContent = st.selected_iface;
    }
    if (!st.running) {
        resetButtons();
    }
});
