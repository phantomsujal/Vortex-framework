/**
 * Vortex Studio — UI v2 Controller
 * Semantic Themes · Scroll Choreography · Extensive Executive Report Studio
 * Full Socket.IO binding to Vortex Pipeline (server.py) and Bettercap API (bettercap_api.py)
 */

const socket = io();

const THEME_META = {
    light:    { label: 'Porcelain',      isLight: true  },
    paper:    { label: 'Editorial Sand', isLight: true  },
    graphite: { label: 'Obsidian',       isLight: false },
    titanium: { label: 'Flight Deck',    isLight: false },
};

const VIEW_META = {
    pipeline: { title: 'Overview & Pipeline' },
    rf:       { title: 'RF & Cracking' },
    mitm:     { title: 'MITM & Sniffer' },
    reports:  { title: 'Report Studio' },
    plugins:  { title: 'Extensions' },
    system:   { title: 'Diagnostics & Preferences' },
};

const PROTOCOL_BRIEFS = {
    1: {
        eyebrow: 'STAGE 01 · ENVIRONMENT',
        title: 'Hardware & Toolchain Verification',
        copy: 'Before capturing or injecting frames, Vortex validates required security binaries (wifite, bettercap, aircrack-ng, tshark) and profiles network interfaces for monitor mode support.',
        points: [
            'Checks root / sudo privileges required for raw packet injection and interface mode switching.',
            'Enumerates wireless and wired adapters via iw, ip, and /sys/class/net.',
            'Use Direct Traffic Audit to bypass Stage 2/3 and attach directly to Layer-3 analysis.',
        ],
    },
    2: {
        eyebrow: 'STAGE 02 · RF ACQUISITION',
        title: 'Beacon Recon & Handshake Capture',
        copy: 'Enumerates nearby 802.11 access points across 2.4/5 GHz channels and optionally drives Wifite to harvest PMKID or 4-way EAPOL handshakes.',
        points: [
            'Scan Wi-Fi uses nmcli without disrupting active connections.',
            'Deploy Wifite enables monitor mode and orchestrates targeted handshake capture.',
            'Use the inline prompt to pass interactive target selection numbers to Wifite.',
        ],
    },
    3: {
        eyebrow: 'STAGE 03 · INTERCONNECT',
        title: 'Managed Mode Recovery & DHCP Lease',
        copy: 'Returns the wireless adapter to managed station mode, associates with the authorized target SSID using recovered credentials, and acquires an IPv4 DHCP lease.',
        points: [
            'Auto-populates SSID and PSK when Wifite writes cracked.txt or cracked.json.',
            'Supports manual entry for authorized test network association.',
            'Confirms IPv4 address assignment before Layer-3 interception.',
        ],
    },
    4: {
        eyebrow: 'STAGE 04 · INTERCEPTION',
        title: 'Bettercap Layer-3 Core',
        copy: 'Runs Bettercap in silent passive observation mode or active full-duplex ARP spoofing with HTTP downgrade proxy inspection.',
        points: [
            'Passive Sniffer runs net.probe and net.sniff without modifying ARP neighbor caches.',
            'Active Full MITM enables IP forwarding, full-duplex ARP spoofing, and SSL strip proxy.',
            'Switch to MITM & Sniffer for live packet dissection and visual flow inspection.',
        ],
    },
    rf: {
        eyebrow: 'MODULE A · RF OPS',
        title: 'Targeted Handshake Capture & Recovery',
        copy: 'Arms individual access points for channel-locked handshake capture (airodump-ng / aireplay-ng) and offline passphrase strength testing via Aircrack-ng or Hashcat 22000.',
        points: [
            'Vault lists .cap, .pcap, and .hc22000 files across workspace/captures and workspace/handshakes.',
            'Hashcat mode 22000 converts .cap files automatically using hcxpcapngtool when present.',
            'Click Replay on any vault archive to dissect frames instantly in MITM & Sniffer.',
        ],
    },
    mitm: {
        eyebrow: 'MODULE B · LIVE DISSECTOR',
        title: 'Full-Duplex ARP Spoofing & Packet Stream',
        copy: 'Pairs Bettercap ARP interception with a TShark packet stream supporting both live interface capture and offline PCAP/CAP replay.',
        points: [
            'Replay mode lets you demonstrate packet dissection safely using stored captures.',
            'Click any packet row to open the flow inspector, filter by IP, or add targets.',
            'Plaintext credential patterns trigger instant alerts and log evidence for Report Studio.',
        ],
    },
};

const appState = {
    theme: document.documentElement.getAttribute('data-theme') || 'graphite',
    lastDarkTheme: 'graphite',
    lastLightTheme: 'light',
    density: document.documentElement.getAttribute('data-density') || 'comfortable',
    currentView: 'pipeline',
    activeStage: 1,
    pipelineStrategy: null,
    selectedIface: '',
    gateway: '',
    interfaces: [],
    tools: {},
    isRoot: false,
    canSudo: false,
    accessPoints: [],
    filteredAps: [],
    armedTarget: null,
    crackEngine: 'aircrack',
    discoveredHosts: [],
    snifferMode: 'live',
    packets: [],
    retainedPackets: new Map(),
    inspectorRevealSecrets: false,
    packetProtoFilter: 'ALL',
    packetSearch: '',
    autoScrollPackets: true,
    inspectedPacketNum: null,
    liveStats: { total: 0, DNS: 0, HTTP: 0, TLS: 0, ARP: 0, TCP: 0, UDP: 0, OTHER: 0, creds: 0 },
    liveCredentials: [],
    workspaceCreds: [],
    workspaceCaptures: [],
    plugins: [],
    reportFiles: [],
    comprehensiveReport: null,
    postureMode: 'initial',
    matrixFilterCell: null,
    activeFindingId: null,
    consoleLogs: [],
    consoleChannel: 'all',
    consoleCollapsed: true,
    unreadConsole: 0,
    runningFlags: { pipeline: false, wifiCapture: false, wifiCrack: false, arpSpoof: false, sniffer: false },
    cmdActiveIdx: 0,
};

const MAX_PACKETS = 2000;
const MAX_DOM_PACKETS = 500;
const MAX_LOGS = 500;

// ─── Utilities ──────────────────────────────────────────────────────
function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function classifyLog(line) {
    const l = (line || '').toLowerCase();
    if (l.includes('[+]') || l.includes('success') || l.includes('✓') || l.includes('key found')) return 'ok';
    if (l.includes('[-]') || l.includes('error') || l.includes('fail')) return 'err';
    if (l.includes('[!]') || l.includes('warning')) return 'warn';
    if (l.includes('[*]')) return 'info';
    if (l.startsWith('$') || l.startsWith('>')) return 'cmd';
    return '';
}

function showToast(title, message = '', type = 'info', duration = 3600) {
    const stack = document.getElementById('toastStack');
    if (!stack) return;
    const toast = document.createElement('div');
    toast.className = `vx-toast ${type}`;
    toast.innerHTML = `
        <div>
            <div class="vx-toast__title">${escapeHtml(title)}</div>
            ${message ? `<div class="vx-toast__msg">${escapeHtml(message)}</div>` : ''}
        </div>
        <button class="vx-toast__close" aria-label="Dismiss">&times;</button>
    `;
    const close = () => { if (toast.parentNode) toast.parentNode.removeChild(toast); };
    toast.querySelector('.vx-toast__close').addEventListener('click', close);
    stack.appendChild(toast);
    if (duration > 0) setTimeout(close, duration);
}

function severityIconSvg(sev) {
    if (sev === 'critical') return '<svg width="11" height="11" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2L1 21h22L12 2zm1 14h-2v-2h2v2zm0-4h-2V8h2v4z"/></svg>';
    if (sev === 'high') return '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/></svg>';
    if (sev === 'medium') return '<svg width="11" height="11" viewBox="0 0 24 24" fill="currentColor"><rect x="4" y="4" width="16" height="16" rx="3"/></svg>';
    if (sev === 'low') return '<svg width="11" height="11" viewBox="0 0 24 24" fill="currentColor"><circle cx="12" cy="12" r="6"/></svg>';
    return '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><circle cx="12" cy="12" r="9"/></svg>';
}

function renderSevBadge(sev) {
    const s = (sev || 'info').toLowerCase();
    return `<span class="vx-sev-badge ${escapeHtml(s)}">${severityIconSvg(s)}<span>${escapeHtml(s)}</span></span>`;
}

// ─── Themes & Density System ────────────────────────────────────────
function applyThemeUI() {
    const t = appState.theme;
    const meta = THEME_META[t] || THEME_META.graphite;
    document.documentElement.setAttribute('data-theme', t);

    document.querySelectorAll('[data-theme-opt]').forEach((el) => {
        el.classList.toggle('active', el.getAttribute('data-theme-opt') === t);
    });

    const pill = document.getElementById('diagThemePill');
    if (pill) pill.textContent = meta.label;

    const icon = document.getElementById('themeQuickIcon');
    if (icon) {
        icon.innerHTML = meta.isLight
            ? '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>'
            : '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>';
    }
    const quickBtn = document.getElementById('btnThemeQuick');
    if (quickBtn) {
        quickBtn.title = meta.isLight ? 'Switch to dark theme' : 'Switch to light theme';
    }
}

function setTheme(themeId) {
    if (!THEME_META[themeId]) return;
    appState.theme = themeId;
    if (THEME_META[themeId].isLight) appState.lastLightTheme = themeId;
    else appState.lastDarkTheme = themeId;
    try { localStorage.setItem('vortex_v2_theme', themeId); } catch (_) {}
    applyThemeUI();
    closeThemePopover();
    if (appState.comprehensiveReport) {
        renderReportStudio(appState.comprehensiveReport);
    }
}

function toggleQuickLightDark() {
    const isLight = THEME_META[appState.theme]?.isLight;
    setTheme(isLight ? appState.lastDarkTheme : appState.lastLightTheme);
}

function toggleThemePopover(ev) {
    if (ev) ev.stopPropagation();
    document.getElementById('themePopover')?.classList.toggle('open');
}

function closeThemePopover() {
    document.getElementById('themePopover')?.classList.remove('open');
}

function setDensity(mode) {
    const d = mode === 'compact' ? 'compact' : 'comfortable';
    appState.density = d;
    document.documentElement.setAttribute('data-density', d);
    try { localStorage.setItem('vortex_v2_density', d); } catch (_) {}

    document.getElementById('densComfort')?.classList.toggle('active', d === 'comfortable');
    document.getElementById('densCompact')?.classList.toggle('active', d === 'compact');
    const popBtn = document.getElementById('popoverDensityBtn');
    if (popBtn) popBtn.textContent = d === 'compact' ? 'Comfortable rows' : 'Compact rows';
    const rptBtn = document.getElementById('btnDensityToggle');
    if (rptBtn) rptBtn.textContent = d === 'compact' ? 'Comfortable' : 'Compact';
}

function toggleTableDensity() {
    setDensity(appState.density === 'compact' ? 'comfortable' : 'compact');
}

// ─── Scroll Choreography & Reveal Observer ──────────────────────────
let revealObserver = null;

function initScrollEffects() {
    const viewport = document.getElementById('mainViewport');
    const topbar = document.getElementById('topbar');
    const progress = document.getElementById('scrollProgress');

    if (viewport) {
        viewport.addEventListener('scroll', () => {
            const st = viewport.scrollTop;
            const max = Math.max(1, viewport.scrollHeight - viewport.clientHeight);
            if (topbar) topbar.classList.toggle('scrolled', st > 8);
            if (progress) progress.style.width = `${Math.min(100, (st / max) * 100).toFixed(1)}%`;
            if (appState.currentView === 'reports') updateReportScrollSpy();
        }, { passive: true });
    }

    if ('IntersectionObserver' in window) {
        revealObserver = new IntersectionObserver(
            (entries) => {
                entries.forEach((entry) => {
                    if (entry.isIntersecting) {
                        entry.target.classList.add('in-view');
                        revealObserver.unobserve(entry.target);
                    }
                });
            },
            { root: viewport, threshold: 0.04, rootMargin: '0px 0px -16px 0px' }
        );
    }
    observeReveals();
}

function observeReveals() {
    const activeView = document.querySelector('.vx-view.active');
    if (!activeView) return;
    const nodes = activeView.querySelectorAll('.vx-reveal');
    nodes.forEach((el, idx) => {
        el.style.transitionDelay = `${Math.min(180, idx * 32)}ms`;
        if (!revealObserver) {
            el.classList.add('in-view');
        } else {
            el.classList.remove('in-view');
            revealObserver.observe(el);
        }
    });
    // Guarantee above-the-fold elements settle even if rootHeight reports 0
    setTimeout(() => {
        nodes.forEach((el) => {
            const r = el.getBoundingClientRect();
            if (r.top < window.innerHeight + 120) el.classList.add('in-view');
        });
    }, 60);
}

function updateReportScrollSpy() {
    const ids = ['rpt-summary', 'rpt-matrix', 'rpt-findings', 'rpt-evidence', 'rpt-exports'];
    let current = ids[0];
    for (const id of ids) {
        const el = document.getElementById(id);
        if (!el) continue;
        const top = el.getBoundingClientRect().top;
        if (top <= 165) current = id;
    }
    document.querySelectorAll('.vx-anchor-pill').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.anchor === current);
    });
}

function scrollToReportSection(id) {
    const el = document.getElementById(id);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ─── Navigation & Shell Controls ────────────────────────────────────
function switchView(viewId) {
    if (!VIEW_META[viewId]) viewId = 'pipeline';
    appState.currentView = viewId;

    document.querySelectorAll('.vx-view').forEach((el) => el.classList.remove('active'));
    document.getElementById(`view-${viewId}`)?.classList.add('active');

    document.querySelectorAll('.vx-nav__item').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.view === viewId);
    });

    document.getElementById('topbarTitle').textContent = VIEW_META[viewId].title;
    document.getElementById('sidebar')?.classList.remove('mobile-open');

    const viewport = document.getElementById('mainViewport');
    if (viewport) viewport.scrollTop = 0;
    const progress = document.getElementById('scrollProgress');
    if (progress) progress.style.width = '0%';
    document.getElementById('topbar')?.classList.remove('scrolled');

    observeReveals();

    if (viewId === 'mitm') refreshWorkspaceInventory();
    if (viewId === 'plugins') refreshPluginsAndReports();
    if (viewId === 'reports') loadComprehensiveReport(false);
}

function toggleMobileSidebar() {
    document.getElementById('sidebar')?.classList.toggle('mobile-open');
}

function toggleFocusMode() {
    const shell = document.getElementById('appShell');
    const btn = document.getElementById('btnFocusMode');
    if (!shell) return;
    const enabled = shell.classList.toggle('focus-mode');
    if (btn) btn.classList.toggle('active', enabled);
}

function updateSidebarPulse() {
    const card = document.getElementById('sidebarPulseCard');
    const statusEl = document.getElementById('sidebarActivityText');
    const metaEl = document.getElementById('sidebarActivityMeta');
    const flags = appState.runningFlags;
    const labels = [];
    if (flags.pipeline) labels.push('Pipeline Running');
    if (flags.wifiCapture) labels.push('RF Capturing');
    if (flags.wifiCrack) labels.push('Key Recovery');
    if (flags.arpSpoof) labels.push('ARP Spoofing');
    if (flags.sniffer) labels.push(`Sniffing (${appState.liveStats.total})`);

    const busy = labels.length > 0;
    if (card) card.classList.toggle('busy', busy);
    if (statusEl) statusEl.textContent = busy ? labels[0] : 'Standby';
    if (metaEl) metaEl.textContent = busy ? labels.join(' · ') : (appState.selectedIface ? `Adapter: ${appState.selectedIface}` : 'Ready for assessment');
}

// ─── Bottom Telemetry Console Drawer ────────────────────────────────
function toggleConsoleDrawer(forceOpen) {
    const drawer = document.getElementById('consoleDrawer');
    const btn = document.getElementById('btnConsoleToggle');
    if (!drawer) return;
    const shouldCollapse = forceOpen === true ? false : !drawer.classList.contains('collapsed');
    drawer.classList.toggle('collapsed', shouldCollapse);
    appState.consoleCollapsed = shouldCollapse;
    if (btn) btn.classList.toggle('active', !shouldCollapse);
    if (!shouldCollapse) {
        appState.unreadConsole = 0;
        const badge = document.getElementById('consoleUnreadBadge');
        if (badge) badge.style.display = 'none';
        renderGlobalConsole();
    }
}

function setConsoleChannel(channel, btnEl) {
    appState.consoleChannel = channel;
    document.querySelectorAll('.vx-console-tab').forEach((t) => t.classList.remove('active'));
    if (btnEl) btnEl.classList.add('active');
    renderGlobalConsole();
}

function pushConsoleLog(channel, text) {
    const cls = classifyLog(text);
    appState.consoleLogs.push({ channel, text, cls });
    if (appState.consoleLogs.length > MAX_LOGS) appState.consoleLogs.shift();

    if (appState.consoleCollapsed) {
        appState.unreadConsole += 1;
        const badge = document.getElementById('consoleUnreadBadge');
        if (badge) {
            badge.textContent = appState.unreadConsole > 99 ? '99+' : String(appState.unreadConsole);
            badge.style.display = 'inline-block';
        }
    } else if (appState.consoleChannel === 'all' || appState.consoleChannel === channel) {
        appendConsoleNode(document.getElementById('v2ConsoleBody'), `[${channel}] ${text}`, cls);
    }
}

function appendConsoleNode(container, text, cls) {
    if (!container) return;
    container.querySelector('.vx-mini-term__placeholder')?.remove();
    const line = document.createElement('div');
    line.className = `vx-log-line ${cls || ''}`;
    line.textContent = text;
    container.appendChild(line);
    while (container.children.length > 350) container.removeChild(container.firstChild);
    container.scrollTop = container.scrollHeight;
}

function renderGlobalConsole() {
    const body = document.getElementById('v2ConsoleBody');
    if (!body) return;
    body.innerHTML = '';
    const ch = appState.consoleChannel;
    const rows = ch === 'all' ? appState.consoleLogs : appState.consoleLogs.filter((r) => r.channel === ch);
    rows.slice(-250).forEach((r) => appendConsoleNode(body, `[${r.channel}] ${r.text}`, r.cls));
}

function clearGlobalConsole() { appState.consoleLogs = []; document.getElementById('v2ConsoleBody').innerHTML = ''; }
function clearMiniTerm(id) { const el = document.getElementById(id); if (el) el.innerHTML = ''; }
function sendGlobalConsoleInput() {
    const input = document.getElementById('v2ConsoleInput');
    const text = input?.value.trim();
    if (!text) return;
    socket.emit('send_input', { text });
    input.value = '';
}

// ─── Modals & Command Palette ───────────────────────────────────────
function openBrief(key) {
    const brief = PROTOCOL_BRIEFS[key];
    if (!brief) return;
    document.getElementById('briefEyebrow').textContent = brief.eyebrow;
    document.getElementById('briefTitle').textContent = brief.title;
    document.getElementById('briefCopy').textContent = brief.copy;
    document.getElementById('briefPoints').innerHTML = brief.points.map((pt) => `<div class="vx-brief-point">${escapeHtml(pt)}</div>`).join('');
    document.getElementById('briefBackdrop').classList.add('open');
}
function closeBriefModal() { document.getElementById('briefBackdrop').classList.remove('open'); }

async function openReportModal(url, name, format) {
    const modal = document.getElementById('reportBackdrop');
    const body = document.getElementById('reportModalBody');
    document.getElementById('reportModalFormat').textContent = `${format} AUDIT REPORT`;
    document.getElementById('reportModalName').textContent = name;
    document.getElementById('reportModalOpenTab').href = url;
    modal.classList.add('open');

    if (format === 'HTML' || format === 'PDF') {
        body.innerHTML = `<iframe class="vx-report-iframe" src="${escapeHtml(url)}" title="${escapeHtml(name)}"></iframe>`;
        return;
    }
    body.innerHTML = '<div class="vx-empty">Loading file preview...</div>';
    try {
        const res = await fetch(url);
        const text = await res.text();
        if (format === 'JSON') {
            const parsed = JSON.parse(text);
            const s = parsed.summary || {};
            body.innerHTML = `
                <div class="vx-kpi-grid" style="margin-bottom:14px;">
                    <div class="vx-kpi"><span class="vx-kpi__label">Frames</span><span class="vx-kpi__val">${escapeHtml(s.total_packets ?? s.total_pcap_packets ?? 0)}</span></div>
                    <div class="vx-kpi"><span class="vx-kpi__label">Captures</span><span class="vx-kpi__val">${escapeHtml(s.total_captures ?? s.handshake_files ?? 0)}</span></div>
                    <div class="vx-kpi"><span class="vx-kpi__label">Findings</span><span class="vx-kpi__val">${escapeHtml(s.total_findings ?? 0)}</span></div>
                    <div class="vx-kpi"><span class="vx-kpi__label">Credentials</span><span class="vx-kpi__val">${escapeHtml(s.harvested_credentials ?? 0)}</span></div>
                </div>
                <pre class="vx-payload-box" style="max-height:48vh;">${escapeHtml(JSON.stringify(parsed, null, 2))}</pre>
            `;
        } else {
            body.innerHTML = `<pre class="vx-payload-box" style="max-height:60vh;">${escapeHtml(text)}</pre>`;
        }
    } catch (err) {
        body.innerHTML = `<div class="vx-empty">Preview failed: ${escapeHtml(err.message)}</div>`;
    }
}
function closeReportModal() { document.getElementById('reportBackdrop').classList.remove('open'); document.getElementById('reportModalBody').innerHTML = ''; }

const COMMANDS = [
    { label: 'Go to Overview & Pipeline', cat: 'Workspace', run: () => switchView('pipeline') },
    { label: 'Go to RF & Cracking', cat: 'Workspace', run: () => switchView('rf') },
    { label: 'Go to MITM & Sniffer', cat: 'Workspace', run: () => switchView('mitm') },
    { label: 'Go to Report Studio', cat: 'Analysis', run: () => switchView('reports') },
    { label: 'Go to Extensions', cat: 'Plugins', run: () => switchView('plugins') },
    { label: 'Go to Diagnostics & Preferences', cat: 'System', run: () => switchView('system') },
    { label: 'Theme: Porcelain Light', cat: 'Appearance', run: () => setTheme('light') },
    { label: 'Theme: Editorial Sand (Warm Light)', cat: 'Appearance', run: () => setTheme('paper') },
    { label: 'Theme: Obsidian Studio (Dark)', cat: 'Appearance', run: () => setTheme('graphite') },
    { label: 'Theme: Flight Deck (Aero Dark)', cat: 'Appearance', run: () => setTheme('titanium') },
    { label: 'Toggle Table Density (Compact / Comfortable)', cat: 'Appearance', run: () => toggleTableDensity() },
    { label: 'Export Full Audit Package (PDF/HTML/JSON/MD/CSV)', cat: 'Reports', run: () => quickGenerateReport() },
    { label: 'Replay Latest Capture in Sniffer', cat: 'Demo', run: () => replayFirstAvailableCapture() },
    { label: 'Scan Wireless Access Points', cat: 'RF Ops', run: () => { switchView('rf'); rfScanAps(); } },
    { label: 'Discover Subnet Hosts', cat: 'MITM', run: () => { switchView('mitm'); discoverSubnetHosts(); } },
    { label: 'Run Full Diagnostics', cat: 'System', run: () => { switchView('system'); runFullDiagnostics(); } },
    { label: 'Toggle Telemetry Console Drawer', cat: 'View', run: () => toggleConsoleDrawer() },
    { label: 'Toggle Focus Mode', cat: 'View', run: () => toggleFocusMode() },
    { label: 'Halt All Operations', cat: 'Safety', run: () => haltAllOperations() },
];

function openCmdPalette() {
    document.getElementById('cmdPaletteBackdrop').classList.add('open');
    const input = document.getElementById('cmdPaletteInput');
    input.value = '';
    appState.cmdActiveIdx = 0;
    renderCmdList('');
    setTimeout(() => input.focus(), 20);
}
function closeCmdPalette() { document.getElementById('cmdPaletteBackdrop').classList.remove('open'); }
function renderCmdList(query) {
    const q = (query || '').trim().toLowerCase();
    const matches = q ? COMMANDS.filter((c) => `${c.label} ${c.cat}`.toLowerCase().includes(q)) : COMMANDS;
    const list = document.getElementById('cmdPaletteList');
    if (!matches.length) { list.innerHTML = '<div class="vx-empty vx-empty--compact">No matching commands</div>'; window._cmdMatches = []; return; }
    if (appState.cmdActiveIdx >= matches.length) appState.cmdActiveIdx = 0;
    window._cmdMatches = matches;
    list.innerHTML = matches.map((c, i) => `
        <button class="vx-cmd-item ${i === appState.cmdActiveIdx ? 'active' : ''}" onclick="execCmdAt(${i})">
            <span>${escapeHtml(c.label)}</span>
            <span class="vx-cmd-item__cat">${escapeHtml(c.cat)}</span>
        </button>
    `).join('');
}
function execCmdAt(idx) { const cmd = (window._cmdMatches || [])[idx]; closeCmdPalette(); if (cmd) cmd.run(); }

// ─── Socket Lifecycle ───────────────────────────────────────────────
socket.on('connect', () => {
    updateConnectionChip(true);
    socket.emit('run_env_check');
    socket.emit('list_plugins');
    socket.emit('bc_check_system');
    socket.emit('bc_get_state');
    socket.emit('bc_detect_interfaces');
    socket.emit('bc_detect_gateway');
    socket.emit('bc_wifi_list_handshakes');
    refreshWorkspaceInventory();
    loadComprehensiveReport(false);
});
socket.on('disconnect', () => { updateConnectionChip(false); showToast('Connection Lost', 'Backend Socket.IO disconnected.', 'warning'); });

function updateConnectionChip(connected) {
    const chip = document.getElementById('connChip');
    const text = document.getElementById('connChipText');
    if (!chip || !text) return;
    if (!connected) { chip.className = 'vx-status-chip offline'; text.textContent = 'Offline'; return; }
    if (appState.isRoot) { chip.className = 'vx-status-chip'; text.textContent = 'Live · Root'; }
    else if (appState.canSudo) { chip.className = 'vx-status-chip'; text.textContent = 'Live · Sudo'; }
    else { chip.className = 'vx-status-chip limited'; text.textContent = 'Live · Inspect'; }
}

async function refreshWorkspaceInventory() {
    try {
        const res = await fetch('/api/v2/workspace');
        if (!res.ok) return;
        const data = await res.json();
        appState.workspaceCaptures = data.captures || [];
        appState.workspaceCreds = data.credentials_log || [];
        if (data.plugins) appState.plugins = data.plugins;
        populateReplayDropdown();
        updateOverviewKPIs();
        renderPluginsGrid();
        if (appState.liveCredentials.length === 0 && appState.workspaceCreds.length > 0) renderWorkspaceCredentialsHistory();
    } catch (_) {}
}

function populateReplayDropdown() {
    const select = document.getElementById('mitmReplayFile');
    if (!select) return;
    const prev = select.value;
    const files = (appState.workspaceCaptures || []).filter((f) => f.size > 0);
    select.innerHTML = files.length
        ? files.map((f) => `<option value="${escapeHtml(f.path)}">${escapeHtml(f.name)} (${formatBytes(f.size)})</option>`).join('')
        : '<option value="">No non-empty captures found</option>';
    if (prev && files.some((f) => f.path === prev)) select.value = prev;
}

function replayFirstAvailableCapture() {
    switchView('mitm');
    setSnifferSourceMode('replay');
    const sel = document.getElementById('mitmReplayFile');
    if (sel && sel.value) startCaptureReplay();
    else showToast('No Capture Available', 'No non-empty .cap/.pcap file in workspace.', 'warning');
}

// ─── Unified Hardware Management ────────────────────────────────────
function refreshAllHardware() {
    socket.emit('run_env_check');
    socket.emit('bc_detect_interfaces');
    socket.emit('bc_detect_gateway');
    showToast('Refreshing Hardware', 'Scanning network interfaces and gateway...', 'info', 2000);
}

function syncInterfaceUI(ifaces) {
    appState.interfaces = ifaces || [];
    const globalSelect = document.getElementById('globalIfaceSelect');
    const prev = appState.selectedIface || globalSelect?.value || '';

    if (globalSelect) {
        if (!ifaces.length) {
            globalSelect.innerHTML = '<option value="">No adapters</option>';
        } else {
            globalSelect.innerHTML = ifaces
                .map((i) => `<option value="${escapeHtml(i.name)}" title="${escapeHtml(i.ip || 'No IP')}">${escapeHtml(i.name)} · ${i.type === 'wireless' ? 'Wi-Fi' : 'LAN'}</option>`)
                .join('');
            let picked = prev && ifaces.some((i) => i.name === prev) ? prev : (ifaces.find((i) => i.type === 'wireless') || ifaces[0]).name;
            globalSelect.value = picked;
            setGlobalSelectedInterface(picked, false);
        }
    }

    const p1Count = document.getElementById('p1IfaceCount');
    const p1List = document.getElementById('p1IfaceList');
    if (p1Count) p1Count.textContent = `${ifaces.length} adapter${ifaces.length === 1 ? '' : 's'}`;
    if (p1List) {
        p1List.innerHTML = ifaces.length
            ? ifaces.map((i) => `
                <div class="vx-kv">
                    <div>
                        <div class="vx-kv__v">${escapeHtml(i.name)} <span class="vx-pill ${i.type === 'wireless' ? 'vx-pill--accent' : ''}">${escapeHtml(i.type)}</span></div>
                        <div class="vx-label-muted vx-mono" style="font-size:0.7rem;">${escapeHtml(i.ip || 'No IPv4')}${i.mac ? ' · ' + escapeHtml(i.mac) : ''}</div>
                    </div>
                    <button class="vx-btn vx-btn--ghost vx-btn--xs" onclick="lockPipelineInterface('${escapeHtml(i.name)}')">${appState.selectedIface === i.name ? 'Locked' : 'Lock'}</button>
                </div>`).join('')
            : '<div class="vx-empty vx-empty--compact">No interfaces detected.</div>';
    }

    const sysTable = document.getElementById('v2IfacesTable');
    if (sysTable) {
        sysTable.innerHTML = ifaces.length
            ? `<table class="vx-table"><thead><tr><th>Interface</th><th>Type</th><th>IPv4</th><th>MAC</th><th style="text-align:right;">Action</th></tr></thead><tbody>` +
              ifaces.map((i) => `
                <tr class="${appState.selectedIface === i.name ? 'selected' : ''}">
                    <td class="vx-mono"><strong>${escapeHtml(i.name)}</strong></td>
                    <td><span class="vx-pill ${i.type === 'wireless' ? 'vx-pill--accent' : ''}">${escapeHtml(i.type)}</span></td>
                    <td class="vx-mono">${escapeHtml(i.ip || '—')}</td>
                    <td class="vx-mono">${escapeHtml(i.mac || '—')}</td>
                    <td style="text-align:right;"><button class="vx-btn vx-btn--ghost vx-btn--xs" onclick="setGlobalSelectedInterface('${escapeHtml(i.name)}', true)">${appState.selectedIface === i.name ? 'Active' : 'Use Adapter'}</button></td>
                </tr>`).join('') + `</tbody></table>`
            : '<div class="vx-empty">No network interfaces found.</div>';
    }
}

function setGlobalSelectedInterface(iface, notify = false) {
    if (!iface) return;
    const changed = appState.selectedIface !== iface;
    appState.selectedIface = iface;
    const sel = document.getElementById('globalIfaceSelect');
    if (sel && sel.value !== iface) sel.value = iface;
    if (changed) socket.emit('select_interface', { iface });
    const connIface = document.getElementById('p3ConnIface');
    if (connIface) connIface.textContent = iface;
    updateOverviewKPIs();
    updateSidebarPulse();
    if (notify) { showToast('Adapter Selected', `Active interface: ${iface}`, 'info', 2000); syncInterfaceUI(appState.interfaces); }
}
function onGlobalInterfaceChange() { const s = document.getElementById('globalIfaceSelect'); if (s?.value) setGlobalSelectedInterface(s.value, true); }
function lockPipelineInterface(iface) { setGlobalSelectedInterface(iface, true); focusPipelineStage(2); }

socket.on('interfaces_found', (data) => {
    const details = data.details || (data.interfaces || []).map((name) => ({ name, type: 'adapter', ip: null }));
    if (typeof data.is_root === 'boolean') appState.isRoot = data.is_root;
    if (typeof data.has_privileges === 'boolean') appState.canSudo = data.has_privileges;
    updateConnectionChip(socket.connected);
    updatePrivilegeBanner();
    const macMap = {};
    appState.interfaces.forEach((i) => { if (i.mac) macMap[i.name] = i.mac; });
    syncInterfaceUI(details.map((d) => ({ ...d, mac: d.mac || macMap[d.name] || null })));
});
socket.on('bc_interfaces', (data) => syncInterfaceUI(data.interfaces || []));
socket.on('bc_gateway_detected', (data) => {
    appState.gateway = data.gateway || '';
    const chip = document.getElementById('globalGwChip');
    if (chip) chip.textContent = appState.gateway ? `GW: ${appState.gateway}` : 'GW: —';
});

// ─── Overview KPIs & Pipeline ───────────────────────────────────────
function updateOverviewKPIs() {
    const ifaceObj = appState.interfaces.find((i) => i.name === appState.selectedIface);
    document.getElementById('kpiAdapter').textContent = appState.selectedIface || '—';
    document.getElementById('kpiAdapterMeta').textContent = ifaceObj ? `${ifaceObj.type}${ifaceObj.ip ? ' · ' + ifaceObj.ip : ' · unassociated'}` : 'Select interface above';

    const capCount = appState.workspaceCaptures.length;
    document.getElementById('kpiCaptures').textContent = String(capCount);
    document.getElementById('kpiCapturesMeta').textContent = `${appState.workspaceCaptures.filter((c) => c.size > 0).length} replayable archive(s)`;

    if (appState.comprehensiveReport) {
        const p = appState.comprehensiveReport.posture;
        const sc = p.severity_counts;
        document.getElementById('kpiPostureScore').textContent = `${p.initial_score}/100`;
        document.getElementById('kpiPostureGrade').textContent = `Grade ${p.initial_grade}`;
        document.getElementById('kpiPostureMeta').textContent = `${p.initial_label} · ${p.open_findings} open`;
        document.getElementById('kpiIntel').textContent = String(appState.comprehensiveReport.findings.length);
        document.getElementById('kpiIntelMeta').textContent = `${sc.critical} crit · ${sc.high} high · ${sc.medium} med`;
    }
}

function focusPipelineStage(stageNum) {
    appState.activeStage = stageNum;
    for (let i = 1; i <= 4; i++) {
        document.getElementById(`stepBtn${i}`)?.classList.toggle('active', i === stageNum);
        document.getElementById(`stagePane${i}`)?.classList.toggle('active', i === stageNum);
    }
}
function runPipelineEnvCheck() { const b = document.getElementById('btnP1Audit'); if (b) { b.disabled = true; b.textContent = 'Auditing...'; } socket.emit('run_env_check'); }
function directToStage4() { if (!appState.selectedIface) { showToast('Adapter Required', 'Select a network interface first.', 'warning'); return; } socket.emit('select_interface', { iface: appState.selectedIface }); focusPipelineStage(4); }
function scanPipelineNetworks() { if (!appState.selectedIface) { showToast('Adapter Required', 'Lock an interface in Stage 1 first.', 'warning'); return; } document.getElementById('p2Networks').innerHTML = '<div class="vx-empty">Scanning spectrum...</div>'; socket.emit('scan_networks'); }
function runPipelineWifite() { if (!appState.selectedIface) { showToast('Adapter Required', 'Lock a wireless adapter first.', 'warning'); return; } clearMiniTerm('p2Terminal'); const b = document.getElementById('btnP2Wifite'); if (b) { b.disabled = true; b.textContent = 'Running...'; } appState.runningFlags.pipeline = true; updateSidebarPulse(); socket.emit('run_wifite'); }
function sendPipelineInput(id) { const el = document.getElementById(id); const t = el?.value.trim(); if (!t) return; socket.emit('send_input', { text: t }); el.value = ''; }
function connectPipelineNetwork() {
    const ssid = document.getElementById('p3InputSsid').value.trim();
    const password = document.getElementById('p3InputPass').value.trim();
    if (!ssid || !password) { showToast('Missing Credentials', 'Provide SSID and passphrase.', 'warning'); return; }
    clearMiniTerm('p3Terminal');
    document.getElementById('p3ConnState').textContent = 'Connecting...';
    document.getElementById('p3ConnSsid').textContent = ssid;
    socket.emit('set_credentials', { ssid, password });
    socket.emit('connect_network');
}
function selectPipelineStrategy(num) {
    appState.pipelineStrategy = num;
    document.getElementById('p4Strat1').classList.toggle('selected', num === 1);
    document.getElementById('p4Strat2').classList.toggle('selected', num === 2);
    document.getElementById('btnP4Bettercap').disabled = false;
}
function runPipelineBettercap() { if (!appState.pipelineStrategy) return; clearMiniTerm('p4Terminal'); const b = document.getElementById('btnP4Bettercap'); if (b) { b.disabled = true; b.textContent = 'Active...'; } appState.runningFlags.pipeline = true; updateSidebarPulse(); socket.emit('run_bettercap', { strategy: appState.pipelineStrategy }); }
function stopPipelineProcess() { socket.emit('stop_process'); appState.runningFlags.pipeline = false; resetPipelineButtons(); updateSidebarPulse(); }
function resetPipelineState() {
    socket.emit('full_reset');
    appState.runningFlags.pipeline = false;
    resetPipelineButtons();
    focusPipelineStage(1);
    for (let i = 1; i <= 4; i++) document.getElementById(`stepBtn${i}`)?.classList.remove('complete', 'error');
    clearMiniTerm('p2Terminal'); clearMiniTerm('p3Terminal'); clearMiniTerm('p4Terminal');
    document.getElementById('p3ConnState').textContent = 'Inactive';
    document.getElementById('p3ConnSsid').textContent = '—';
    document.getElementById('p3ConnIp').textContent = '—';
    updateSidebarPulse();
    showToast('State Reset', 'Pipeline state cleared.', 'info', 2200);
}
function resetPipelineButtons() {
    const p1 = document.getElementById('btnP1Audit'); if (p1) { p1.disabled = false; p1.textContent = 'Run Audit'; }
    const p2 = document.getElementById('btnP2Wifite'); if (p2) { p2.disabled = false; p2.textContent = 'Deploy Wifite'; }
    const p4 = document.getElementById('btnP4Bettercap'); if (p4) { p4.disabled = !appState.pipelineStrategy; p4.textContent = 'Launch Bettercap Core'; }
}

socket.on('dep_check_result', (results) => {
    Object.assign(appState.tools, results || {});
    renderToolsMatrix();
    const entries = Object.entries(results || {});
    const okCount = entries.filter(([, ok]) => ok).length;
    const summary = document.getElementById('p1DepsSummary');
    if (summary) { summary.textContent = `${okCount}/${entries.length} Ready`; summary.className = `vx-pill ${okCount === entries.length ? 'vx-pill--ok' : 'vx-pill--warn'}`; }
    const p1 = document.getElementById('p1DepsList');
    if (p1) p1.innerHTML = entries.map(([name, ok]) => `<div class="vx-kv"><span class="vx-kv__k vx-mono">${escapeHtml(name)}</span><span class="vx-pill ${ok ? 'vx-pill--ok' : 'vx-pill--danger'}">${ok ? 'Installed' : 'Missing'}</span></div>`).join('');
    const b = document.getElementById('btnP1Audit'); if (b) { b.disabled = false; b.textContent = 'Run Audit'; }
});
socket.on('stage_start', (d) => { const n = { env_check: 1, scan: 2, wifite: 2, connect: 3, bettercap: 4 }[d.stage]; if (n) focusPipelineStage(n); });
socket.on('stage_complete', (d) => {
    const n = { env_check: 1, scan: 2, wifite: 2, connect: 3, bettercap: 4 }[d.stage];
    if (n) { const btn = document.getElementById(`stepBtn${n}`); btn?.classList.remove('complete', 'error'); btn?.classList.add(d.exit_code === 0 ? 'complete' : 'error'); }
    appState.runningFlags.pipeline = false; resetPipelineButtons(); updateSidebarPulse();
});
socket.on('networks_found', (data) => {
    const nets = data.networks || [];
    document.getElementById('p2NetCount').textContent = `${nets.length} network${nets.length === 1 ? '' : 's'}`;
    document.getElementById('p2Networks').innerHTML = nets.length
        ? `<div class="vx-table-wrap"><table class="vx-table"><thead><tr><th>#</th><th>SSID</th><th>BSSID</th><th>CH</th><th>Signal</th><th>Security</th></tr></thead><tbody>` +
          nets.map((n, i) => `<tr><td class="vx-mono">${i}</td><td><strong>${escapeHtml(n.ssid || '<hidden>')}</strong></td><td class="vx-mono">${escapeHtml(n.bssid)}</td><td class="vx-mono">${escapeHtml(n.channel)}</td><td>${renderSignalHtml(n.signal)}</td><td>${renderSecurityBadge(n.security)}</td></tr>`).join('') +
          `</tbody></table></div>`
        : '<div class="vx-empty">No networks detected.</div>';
});
socket.on('credentials_found', (d) => {
    document.getElementById('p3InputSsid').value = d.ssid || '';
    document.getElementById('p3InputPass').value = d.password || '';
    document.getElementById('p3AutoBadge').style.display = 'inline-flex';
    focusPipelineStage(3);
    showToast('WPA Key Recovered', `${d.ssid} populated in Stage 3.`, 'success', 5500);
});
socket.on('connection_established', (d) => {
    document.getElementById('p3ConnState').textContent = 'Connected';
    document.getElementById('p3ConnState').style.color = 'var(--ok)';
    document.getElementById('p3ConnSsid').textContent = d.ssid || '—';
    document.getElementById('p3ConnIp').textContent = d.ip || '—';
    focusPipelineStage(4);
    showToast('Subnet Connected', `Assigned IP ${d.ip}`, 'success', 3500);
});
socket.on('state_update', (st) => {
    if (!st) return;
    if (st.selected_iface) setGlobalSelectedInterface(st.selected_iface, false);
    if (st.target_ssid) document.getElementById('p3InputSsid').value = st.target_ssid;
    if (st.target_pass) document.getElementById('p3InputPass').value = st.target_pass;
    if (st.connected_ip) { document.getElementById('p3ConnIp').textContent = st.connected_ip; document.getElementById('p3ConnState').textContent = 'Connected'; }
    if (!st.running) { appState.runningFlags.pipeline = false; resetPipelineButtons(); updateSidebarPulse(); }
});
socket.on('terminal_output', (data) => {
    const clean = data.clean || data.line || '';
    const miniId = { wifite: 'p2Terminal', scan: 'p2Terminal', connect: 'p3Terminal', bettercap: 'p4Terminal' }[data.stage];
    if (miniId) appendConsoleNode(document.getElementById(miniId), clean, classifyLog(clean));
    pushConsoleLog(data.stage === 'plugin' ? 'plugin' : 'pipeline', clean);
});

// ─── RF & Cracking (Module A) ───────────────────────────────────────
function renderSignalHtml(rawSignal) {
    const sigNum = parseInt(rawSignal, 10) || 0;
    let level = 1;
    if (sigNum < 0) { if (sigNum > -60) level = 4; else if (sigNum > -70) level = 3; else if (sigNum > -80) level = 2; }
    else { if (sigNum >= 75) level = 4; else if (sigNum >= 50) level = 3; else if (sigNum >= 30) level = 2; }
    return `<span class="vx-sig"><span class="vx-sig-bars s${level}">${[1,2,3,4].map((b) => `<span class="${level >= b ? 'on' : ''}"></span>`).join('')}</span><span class="vx-mono" style="color:var(--text-2);font-size:0.72rem;">${escapeHtml(sigNum < 0 ? `${sigNum} dBm` : `${sigNum}%`)}</span></span>`;
}
function renderSecurityBadge(sec) {
    const raw = sec || 'OPEN';
    const low = raw.toLowerCase();
    const cls = low.includes('wpa3') ? 'wpa3' : (low.includes('wpa2') || low.includes('rsn')) ? 'wpa2' : low.includes('wpa') ? 'wpa' : low.includes('wep') ? 'wep' : 'open';
    return `<span class="vx-sec-pill ${cls}">${escapeHtml(raw)}</span>`;
}
function rfScanAps() {
    if (!appState.selectedIface) { showToast('Adapter Required', 'Select a wireless adapter first.', 'warning'); return; }
    const b = document.getElementById('btnRfScan'); if (b) { b.disabled = true; b.textContent = 'Scanning...'; }
    document.getElementById('rfApContainer').innerHTML = '<div class="vx-empty">Scanning 2.4 / 5 GHz spectrum...</div>';
    socket.emit('bc_wifi_scan', { interface: appState.selectedIface });
}
socket.on('bc_wifi_aps', (data) => {
    const b = document.getElementById('btnRfScan'); if (b) { b.disabled = false; b.textContent = 'Scan APs'; }
    appState.accessPoints = data.access_points || [];
    const badge = document.getElementById('navRfBadge');
    if (badge) { badge.textContent = String(appState.accessPoints.length); badge.style.display = appState.accessPoints.length ? 'inline-block' : 'none'; }
    filterRfAccessPoints();
    showToast('Scan Complete', `Found ${appState.accessPoints.length} access point(s).`, 'info', 2200);
});
function filterRfAccessPoints() {
    const q = (document.getElementById('rfApSearch')?.value || '').trim().toLowerCase();
    appState.filteredAps = q ? appState.accessPoints.filter((ap) => `${ap.ssid} ${ap.bssid}`.toLowerCase().includes(q)) : appState.accessPoints;
    const container = document.getElementById('rfApContainer');
    if (!container) return;
    container.innerHTML = appState.filteredAps.length
        ? `<div class="vx-table-wrap"><table class="vx-table"><thead><tr><th>SSID</th><th>BSSID</th><th>CH</th><th>Signal</th><th>Security</th><th style="text-align:right;">Target</th></tr></thead><tbody>` +
          appState.filteredAps.map((ap, i) => {
              const sel = appState.armedTarget && appState.armedTarget.bssid === ap.bssid;
              return `<tr class="${sel ? 'selected' : ''}"><td><strong>${escapeHtml(ap.ssid || '<hidden>')}</strong></td><td class="vx-mono">${escapeHtml(ap.bssid)}</td><td class="vx-mono">${escapeHtml(ap.channel)}</td><td>${renderSignalHtml(ap.signal)}</td><td>${renderSecurityBadge(ap.security)}</td><td style="text-align:right;"><button class="vx-btn ${sel ? 'vx-btn--primary' : 'vx-btn--ghost'} vx-btn--xs" onclick="armRfTarget(${i})">${sel ? 'Armed' : 'Arm'}</button></td></tr>`;
          }).join('') + `</tbody></table></div>`
        : '<div class="vx-empty">No matching access points.</div>';
}
function armRfTarget(index) {
    const ap = appState.filteredAps[index]; if (!ap) return;
    appState.armedTarget = ap;
    document.getElementById('rfNoTarget').style.display = 'none';
    document.getElementById('rfArmedPanel').style.display = 'block';
    document.getElementById('rfTargetSsid').textContent = ap.ssid || '<hidden>';
    document.getElementById('rfTargetBssid').textContent = ap.bssid;
    document.getElementById('rfTargetCh').textContent = ap.channel || '?';
    const secEl = document.getElementById('rfTargetSec');
    if (secEl) {
        const low = (ap.security || 'open').toLowerCase();
        const cls = low.includes('wpa3') ? 'wpa3' : (low.includes('wpa2') || low.includes('rsn')) ? 'wpa2' : low.includes('wpa') ? 'wpa' : low.includes('wep') ? 'wep' : 'open';
        secEl.className = `vx-sec-pill ${cls}`;
        secEl.textContent = ap.security || 'OPEN';
    }
    const cb = document.getElementById('rfCrackBssid'); if (cb) cb.value = ap.bssid;
    filterRfAccessPoints();
}
function rfStartCapture() {
    if (!appState.armedTarget || !appState.selectedIface) { showToast('Target & Adapter Required', 'Arm an AP and choose an adapter.', 'warning'); return; }
    socket.emit('bc_wifi_capture', { interface: appState.selectedIface, bssid: appState.armedTarget.bssid, channel: appState.armedTarget.channel, ssid: appState.armedTarget.ssid, deauth: document.getElementById('rfDeauthToggle').checked });
}
function rfStopCapture() { socket.emit('bc_wifi_stop_capture'); }
socket.on('bc_wifi_capture_status', (d) => {
    const pill = document.getElementById('rfCapturePill');
    const btn = document.getElementById('btnRfStartCapture');
    const st = d.status || 'idle';
    appState.runningFlags.wifiCapture = st === 'listening';
    updateSidebarPulse();
    if (pill) { pill.className = `vx-pill ${st === 'listening' ? 'vx-pill--warn' : st === 'captured' ? 'vx-pill--ok' : ''}`; pill.textContent = st === 'listening' ? 'Capture: Listening' : st === 'captured' ? 'Capture: Handshake Ready' : 'Capture: Idle'; }
    if (btn) { btn.disabled = st === 'listening'; btn.textContent = st === 'listening' ? 'Listening...' : 'Start Capture'; }
});
socket.on('bc_wifi_handshake_captured', (hs) => { showToast('Handshake Captured', `${hs.type} from ${hs.ssid || hs.bssid}`, 'success', 5000); socket.emit('bc_wifi_list_handshakes'); refreshWorkspaceInventory(); });
function refreshHandshakes() { socket.emit('bc_wifi_list_handshakes'); }
socket.on('bc_wifi_handshake_list', (data) => {
    const files = data.files || [];
    window._v2VaultFiles = files;
    const sel = document.getElementById('rfCrackFile');
    if (sel) {
        const prev = sel.value;
        sel.innerHTML = files.length ? `<option value="">Select capture file...</option>` + files.map((f) => `<option value="${escapeHtml(f.file)}">${escapeHtml(f.name)} (${formatBytes(f.size)})</option>`).join('') : '<option value="">No captures found</option>';
        if (prev && files.some((f) => f.file === prev)) sel.value = prev;
    }
    const c = document.getElementById('rfVaultContainer');
    if (c) c.innerHTML = files.length ? files.map((f, i) => `
        <div class="vx-vault-item">
            <div><div class="vx-vault-item__name">${escapeHtml(f.name)}</div><div class="vx-vault-item__meta">${formatBytes(f.size)} · ${escapeHtml(f.modified)}</div></div>
            <div class="vx-btn-group">
                <button class="vx-btn vx-btn--ghost vx-btn--xs" onclick="loadVaultIntoCracker(${i})">Crack</button>
                <button class="vx-btn vx-btn--ghost vx-btn--xs" onclick="replayVaultFile('${escapeHtml(f.file)}')">Replay</button>
            </div>
        </div>`).join('') : '<div class="vx-empty vx-empty--compact">No handshakes in workspace.</div>';
});
function loadVaultIntoCracker(idx) {
    const f = (window._v2VaultFiles || [])[idx]; if (!f) return;
    document.getElementById('rfCrackFile').value = f.file;
    const m = f.name.match(/([0-9A-Fa-f]{12})/);
    const b = document.getElementById('rfCrackBssid');
    if (b && m && !b.value) b.value = m[1].match(/.{2}/g).join(':').toUpperCase();
    showToast('Loaded in Cracker', f.name, 'info', 2000);
}
function replayVaultFile(filePath) {
    switchView('mitm');
    setSnifferSourceMode('replay');
    const sel = document.getElementById('mitmReplayFile');
    if (sel) {
        if (!Array.from(sel.options).some((o) => o.value === filePath)) {
            const o = document.createElement('option'); o.value = filePath; o.textContent = filePath.split('/').pop(); sel.appendChild(o);
        }
        sel.value = filePath;
    }
    startCaptureReplay();
}
function setRfWordlist(p) { document.getElementById('rfCrackWordlist').value = p; }
function selectCrackEngine(engine) { appState.crackEngine = engine; document.getElementById('segAircrack').classList.toggle('active', engine === 'aircrack'); document.getElementById('segHashcat').classList.toggle('active', engine === 'hashcat'); }
function rfStartCrack() {
    const file = document.getElementById('rfCrackFile').value;
    const wordlist = document.getElementById('rfCrackWordlist').value.trim();
    if (!file || !wordlist) { showToast('Missing Input', 'Select a capture file and wordlist.', 'warning'); return; }
    clearMiniTerm('rfCrackTerminal'); document.getElementById('rfCrackResult').style.display = 'none';
    socket.emit('bc_wifi_crack', { file, wordlist, bssid: document.getElementById('rfCrackBssid').value.trim(), method: appState.crackEngine });
}
function rfStopCrack() { socket.emit('bc_wifi_stop_crack'); }
socket.on('bc_wifi_crack_status', (d) => {
    const st = d.status || 'idle';
    appState.runningFlags.wifiCrack = st === 'running';
    updateSidebarPulse();
    const pill = document.getElementById('rfCrackPill');
    if (pill) { pill.className = `vx-pill ${st === 'running' ? 'vx-pill--accent' : st === 'found' ? 'vx-pill--ok' : st === 'exhausted' ? 'vx-pill--warn' : ''}`; pill.textContent = st === 'running' ? `Cracker: ${d.method || 'Running'}` : st === 'found' ? 'Cracker: Key Found' : st === 'exhausted' ? 'Cracker: Exhausted' : 'Cracker: Idle'; }
    const btn = document.getElementById('btnRfStartCrack'); if (btn) { btn.disabled = st === 'running'; btn.textContent = st === 'running' ? 'Cracking...' : 'Start Crack'; }
});
socket.on('bc_wifi_crack_output', (d) => appendConsoleNode(document.getElementById('rfCrackTerminal'), d.line || '', classifyLog(d.line)));
socket.on('bc_wifi_crack_result', (d) => {
    const box = document.getElementById('rfCrackResult'); if (!box) return; box.style.display = 'block';
    if (d.status === 'found') {
        window._v2CrackedKey = d.password;
        box.innerHTML = `<div class="vx-key-found"><div class="vx-key-found__top"><span>Key Recovered</span><button class="vx-btn vx-btn--ghost vx-btn--xs" onclick="navigator.clipboard.writeText(window._v2CrackedKey);showToast('Copied','Key copied','success',1800)">Copy</button></div><div class="vx-key-found__val">${escapeHtml(d.password)}</div></div>`;
        showToast('Password Recovered', d.password, 'success', 7000);
    } else box.innerHTML = '<div class="vx-pill vx-pill--warn">Wordlist exhausted — no match found.</div>';
});

// ─── MITM & Live Packet Dissector (Module B) ────────────────────────
function discoverSubnetHosts() {
    if (!appState.selectedIface) { showToast('Adapter Required', 'Select an interface first.', 'warning'); return; }
    const b = document.getElementById('btnDiscoverHosts'); if (b) { b.disabled = true; b.textContent = 'Scanning...'; }
    socket.emit('bc_discover_hosts', { interface: appState.selectedIface });
}
socket.on('bc_hosts_discovered', (d) => {
    const b = document.getElementById('btnDiscoverHosts'); if (b) { b.disabled = false; b.textContent = 'Discover Hosts'; }
    appState.discoveredHosts = d.hosts || [];
    const card = document.getElementById('mitmHostsCard');
    const body = document.getElementById('mitmHostsTable');
    card.style.display = 'block';
    body.innerHTML = appState.discoveredHosts.length
        ? `<div class="vx-table-wrap" style="max-height:220px;"><table class="vx-table"><thead><tr><th>IP</th><th>MAC</th><th>Vendor</th><th style="text-align:right;">Target</th></tr></thead><tbody>` +
          appState.discoveredHosts.map((h) => `<tr><td class="vx-mono">${escapeHtml(h.ip)}</td><td class="vx-mono">${escapeHtml(h.mac)}</td><td>${escapeHtml(h.vendor || 'Unknown')}</td><td style="text-align:right;"><button class="vx-btn vx-btn--ghost vx-btn--xs" onclick="addTargetIp('${escapeHtml(h.ip)}')">+ Target</button></td></tr>`).join('') +
          `</tbody></table></div>`
        : '<div class="vx-empty vx-empty--compact">No hosts found.</div>';
});
function addTargetIp(ip) {
    const inp = document.getElementById('mitmTargets');
    const arr = inp.value.split(',').map((s) => s.trim()).filter(Boolean);
    if (!arr.includes(ip)) { arr.push(ip); inp.value = arr.join(', '); showToast('Target Added', ip, 'info', 1500); }
}
function targetAllDiscoveredHosts() { document.getElementById('mitmTargets').value = appState.discoveredHosts.map((h) => h.ip).join(', '); }
function startMitmArp() {
    if (!appState.selectedIface) { showToast('Adapter Required', 'Select an interface first.', 'warning'); return; }
    socket.emit('bc_arp_start', { interface: appState.selectedIface, targets: document.getElementById('mitmTargets').value.trim(), fullduplex: document.getElementById('mitmFullDuplex').checked, sslstrip: document.getElementById('mitmSslStrip').checked, gateway: appState.gateway });
}
function stopMitmArp() { socket.emit('bc_arp_stop'); }
socket.on('bc_arp_status', (d) => {
    const active = Boolean(d.spoof_active);
    appState.runningFlags.arpSpoof = active;
    updateSidebarPulse();
    const pill = document.getElementById('mitmArpPill');
    if (pill) { pill.className = `vx-pill ${active ? 'vx-pill--ok' : ''}`; pill.textContent = active ? 'ARP Spoof: Active' : 'ARP Spoof: Inactive'; }
    const btn = document.getElementById('btnMitmArpStart'); if (btn) { btn.disabled = active; btn.textContent = active ? 'Spoofing Active' : 'Start ARP Spoof'; }
});
function setSnifferSourceMode(mode) {
    appState.snifferMode = mode;
    document.getElementById('srcModeLive').classList.toggle('active', mode === 'live');
    document.getElementById('srcModeReplay').classList.toggle('active', mode === 'replay');
    document.getElementById('snifferLiveControls').style.display = mode === 'live' ? 'block' : 'none';
    document.getElementById('snifferReplayControls').style.display = mode === 'replay' ? 'block' : 'none';
    if (mode === 'replay') refreshWorkspaceInventory();
}
function applyLiveFilterPreset(expr) {
    const inp = document.getElementById('mitmBpfFilter');
    if (inp) inp.value = expr;
    showToast('Filter Ready', expr ? `Filter set to "${expr}". Click Start Live Stream to apply.` : 'Cleared capture filter.', 'info', 2000);
}
function startPacketSniffer() {
    if (!appState.selectedIface) { showToast('Adapter Required', 'Select an interface first.', 'warning'); return; }
    clearPacketView();
    const rawFilter = document.getElementById('mitmBpfFilter').value.trim();
    socket.emit('bc_sniffer_start', { interface: appState.selectedIface, filter: rawFilter });
}
function startCaptureReplay() {
    const file = document.getElementById('mitmReplayFile').value;
    if (!file) { showToast('Capture Required', 'Select a capture file to replay.', 'warning'); return; }
    clearPacketView();
    socket.emit('bc_sniffer_start', { pcap_file: file, display_filter: document.getElementById('mitmReplayFilter').value.trim() });
}
function stopPacketSniffer() { socket.emit('bc_sniffer_stop'); }
socket.on('bc_sniffer_status', (d) => {
    const active = Boolean(d.active);
    appState.runningFlags.sniffer = active;
    updateSidebarPulse();
    const pill = document.getElementById('mitmSnifferPill'); if (pill) { pill.className = `vx-pill ${active ? 'vx-pill--accent' : ''}`; pill.textContent = active ? 'Stream: Live' : 'Stream: Idle'; }
    const nb = document.getElementById('navMitmBadge'); if (nb) nb.style.display = active ? 'inline-block' : 'none';
    const sb = document.getElementById('btnSnifferStart'); if (sb) { sb.disabled = active; sb.textContent = active ? 'Streaming...' : 'Start Live Stream'; }
    const rb = document.getElementById('btnReplayStart'); if (rb) { rb.disabled = active; rb.textContent = active ? 'Replaying...' : 'Replay Capture'; }
});
function getProtoBucket(proto) {
    const p = (proto || '').toUpperCase();
    if (p.includes('DNS')) return 'DNS';
    if (p.includes('HTTP') && !p.includes('TLS') && !p.includes('SSL')) return 'HTTP';
    if (p.includes('TLS') || p.includes('SSL')) return 'TLS';
    if (p.includes('ARP')) return 'ARP';
    if (p.includes('TCP')) return 'TCP';
    if (p.includes('UDP')) return 'UDP';
    return 'OTHER';
}
function renderStatsBar() {
    const s = appState.liveStats;
    ['Total','DNS','HTTP','TLS','ARP','TCP','UDP','Creds'].forEach((k) => {
        const val = k === 'Total' ? s.total : k === 'Creds' ? s.creds : s[k];
        document.getElementById(`st${k}`).textContent = Number(val || 0).toLocaleString();
    });
    const bar = document.getElementById('protoDistBar');
    if (!bar) return;
    if (!s.total) { bar.innerHTML = ''; return; }
    const keys = ['DNS','HTTP','TLS','ARP','TCP','UDP','OTHER'];
    const sum = keys.reduce((a, k) => a + (s[k] || 0), 0) || s.total;
    bar.innerHTML = keys.filter((k) => s[k] > 0).map((k) => `<div class="vx-proto-seg ${k}" style="width:${((s[k] / sum) * 100).toFixed(2)}%" title="${k}: ${s[k]}"></div>`).join('');
}
socket.on('bc_packet', (pkt) => {
    appState.packets.push(pkt);
    if (appState.packets.length > MAX_PACKETS) appState.packets.shift();

    const cat = getProtoBucket(pkt.proto);
    // Preserve all credential hits and HTTP packets so busy traffic never evicts them from filter views
    if (pkt.credential || cat === 'HTTP') {
        appState.retainedPackets.set(String(pkt.num), pkt);
        if (appState.retainedPackets.size > 600) {
            const firstNonCred = Array.from(appState.retainedPackets.entries()).find(([, p]) => !p.credential);
            if (firstNonCred) appState.retainedPackets.delete(firstNonCred[0]);
        }
    }

    appState.liveStats.total += 1;
    appState.liveStats[cat] = (appState.liveStats[cat] || 0) + 1;
    if (pkt.credential) appState.liveStats.creds += 1;
    renderStatsBar(); updateSidebarPulse();
    if (packetMatchesFilter(pkt)) appendPacketRow(pkt);
});
socket.on('bc_sniffer_stats', (d) => {
    const ps = d.proto_stats || {};
    appState.liveStats = { total: d.packet_count || 0, DNS: ps.DNS || 0, HTTP: ps.HTTP || 0, TLS: ps.TLS || 0, ARP: ps.ARP || 0, TCP: ps.TCP || 0, UDP: ps.UDP || 0, OTHER: (ps.ICMP || 0) + (ps.DHCP || 0) + (ps.OTHER || 0), creds: d.credentials_count || 0 };
    renderStatsBar();
});
function getPacketPool() {
    if (appState.packetProtoFilter === 'HTTP' || appState.packetProtoFilter === 'CRED') {
        const merged = new Map();
        appState.retainedPackets.forEach((p, k) => merged.set(k, p));
        appState.packets.forEach((p) => merged.set(String(p.num), p));
        return Array.from(merged.values()).sort((a, b) => (parseInt(a.num, 10) || 0) - (parseInt(b.num, 10) || 0));
    }
    return appState.packets;
}
function packetMatchesFilter(pkt) {
    if (appState.packetProtoFilter !== 'ALL') {
        if (appState.packetProtoFilter === 'CRED') {
            if (!pkt.credential) return false;
        } else if (appState.packetProtoFilter === 'HTTP') {
            const pUp = String(pkt.proto || '').toUpperCase();
            if (!((pUp.includes('HTTP') && !pUp.includes('TLS') && !pUp.includes('SSL')) || Boolean(pkt.http && (pkt.http.method || pkt.http.host)))) return false;
        } else if (!String(pkt.proto || '').toUpperCase().includes(appState.packetProtoFilter)) {
            return false;
        }
    }
    if (appState.packetSearch) {
        const extraHttp = pkt.http ? `${pkt.http.host || ''} ${pkt.http.method || ''} ${pkt.http.uri || ''} ${pkt.http.body_preview_masked || ''}` : '';
        if (!`${pkt.num} ${pkt.src} ${pkt.dst} ${pkt.proto} ${pkt.info} ${extraHttp}`.toLowerCase().includes(appState.packetSearch)) return false;
    }
    return true;
}
function appendPacketRow(pkt) {
    const body = document.getElementById('packetBody'); if (!body) return;
    body.querySelector('.vx-empty')?.remove();
    const row = document.createElement('div');
    row.className = `vx-pkt-row ${pkt.credential ? 'cred-hit' : ''} ${String(appState.inspectedPacketNum) === String(pkt.num) ? 'selected' : ''}`;
    row.dataset.proto = getProtoBucket(pkt.proto);
    row.dataset.num = pkt.num;
    row.onclick = () => inspectPacket(pkt.num);
    const infoDisplay = pkt.http && pkt.http.method ? `${pkt.http.method} ${pkt.http.host || ''}${pkt.http.uri || ''}` : pkt.info;
    row.innerHTML = `<span class="num">${escapeHtml(pkt.num)}</span><span class="time">${escapeHtml(pkt.time)}</span><span title="${escapeHtml(pkt.src)}">${escapeHtml(pkt.src)}</span><span title="${escapeHtml(pkt.dst)}">${escapeHtml(pkt.dst)}</span><span class="proto">${escapeHtml(pkt.proto)}</span><span>${escapeHtml(pkt.length)}</span><span title="${escapeHtml(infoDisplay)}">${pkt.credential ? '⚑ ' : ''}${escapeHtml(infoDisplay)}</span>`;
    body.appendChild(row);
    while (body.children.length > MAX_DOM_PACKETS) body.removeChild(body.firstChild);
    if (appState.autoScrollPackets) body.scrollTop = body.scrollHeight;
}
function rebuildPacketTable() {
    const body = document.getElementById('packetBody'); if (!body) return; body.innerHTML = '';
    const list = getPacketPool().filter(packetMatchesFilter).slice(-MAX_DOM_PACKETS);
    if (!list.length) { body.innerHTML = '<div class="vx-empty">No packets match current filter.</div>'; return; }
    list.forEach(appendPacketRow);
}
function setPacketProtoFilter(proto, btnEl) { appState.packetProtoFilter = proto; document.querySelectorAll('.vx-filter-pill').forEach((b) => b.classList.remove('active')); btnEl?.classList.add('active'); rebuildPacketTable(); }
function onPacketSearchChange() { appState.packetSearch = (document.getElementById('pktSearchInput')?.value || '').trim().toLowerCase(); rebuildPacketTable(); }
function togglePacketAutoScroll() { appState.autoScrollPackets = !appState.autoScrollPackets; document.getElementById('btnPacketScroll')?.classList.toggle('active', appState.autoScrollPackets); }
function clearPacketView() {
    appState.packets = [];
    appState.retainedPackets = new Map();
    appState.liveStats = { total:0,DNS:0,HTTP:0,TLS:0,ARP:0,TCP:0,UDP:0,OTHER:0,creds:0 };
    renderStatsBar();
    closePacketInspector();
    document.getElementById('packetBody').innerHTML = '<div class="vx-empty">Start a live stream or replay a workspace capture.</div>';
}
function exportStreamJson() { if (!appState.packets.length) return; const b = new Blob([JSON.stringify(appState.packets, null, 2)], { type: 'application/json' }); const u = URL.createObjectURL(b); const a = document.createElement('a'); a.href = u; a.download = `vortex_stream_${Date.now()}.json`; a.click(); URL.revokeObjectURL(u); }
function findPacketByNum(pktNum) {
    const key = String(pktNum);
    return appState.retainedPackets.get(key) || appState.packets.find((p) => String(p.num) === key) || null;
}
function renderInspectorHttpSection(pkt) {
    const sec = document.getElementById('inspHttpSection');
    if (!sec) return;
    const h = pkt.http;
    const fields = pkt.exposed_fields || [];
    if (!h && !fields.length) { sec.style.display = 'none'; return; }
    sec.style.display = 'block';
    const rev = appState.inspectorRevealSecrets;
    const revBtn = document.getElementById('btnInspReveal');
    if (revBtn) revBtn.textContent = rev ? 'Mask Values' : 'Reveal Values';

    const meta = document.getElementById('inspHttpMeta');
    if (meta && h) {
        const rows = [];
        if (h.host) rows.push(['Host', h.host]);
        if (h.method) rows.push(['Method', h.method]);
        if (h.uri) rows.push(['URI', h.uri]);
        if (h.content_type) rows.push(['Content-Type', h.content_type]);
        if (h.authorization_raw) rows.push(['Authorization', rev ? h.authorization_raw : h.authorization_masked]);
        if (h.cookie_present) rows.push(['Cookie', rev ? h.cookie_raw : h.cookie_masked]);
        meta.innerHTML = rows.map(([k, v]) => `<div class="vx-kv"><span class="vx-kv__k">${escapeHtml(k)}</span><span class="vx-kv__v" style="font-size:0.72rem;word-break:break-all;text-align:right;">${escapeHtml(v)}</span></div>`).join('');
    } else if (meta) meta.innerHTML = '';

    const fWrap = document.getElementById('inspExposedFieldsWrap');
    const fList = document.getElementById('inspExposedFieldsList');
    if (fWrap && fList) {
        if (fields.length) {
            fWrap.style.display = 'block';
            fList.innerHTML = fields.map((f) => `
                <div class="vx-exposed-item">
                    <span><strong>${escapeHtml(f.name)}</strong> <span class="vx-label-muted">(${escapeHtml(f.location)})</span></span>
                    <code style="color:var(--danger);word-break:break-all;">${escapeHtml(rev ? (f.value || f.masked) : f.masked)}</code>
                </div>`).join('');
        } else {
            fWrap.style.display = 'none';
        }
    }

    const bWrap = document.getElementById('inspHttpBodyWrap');
    const bVal = document.getElementById('inspHttpBodyVal');
    if (bWrap && bVal) {
        const text = h ? (rev ? (h.body_preview_raw || '') : (h.body_preview_masked || '')) : '';
        if (text) { bWrap.style.display = 'block'; bVal.textContent = text; }
        else bWrap.style.display = 'none';
    }
}
function toggleInspectorReveal() {
    appState.inspectorRevealSecrets = !appState.inspectorRevealSecrets;
    if (window._v2InspectedPkt) renderInspectorHttpSection(window._v2InspectedPkt);
}
function inspectPacket(pktNum) {
    const pkt = findPacketByNum(pktNum); if (!pkt) return;
    appState.inspectedPacketNum = pktNum;
    appState.inspectorRevealSecrets = false;
    window._v2InspectedPkt = pkt;
    document.querySelectorAll('.vx-pkt-row').forEach((r) => r.classList.toggle('selected', r.dataset.num === String(pktNum)));
    document.getElementById('inspProtoTag').textContent = pkt.proto || 'FRAME';
    document.getElementById('inspPktNum').textContent = pkt.num;
    document.getElementById('inspTimestamp').textContent = `Timestamp ${pkt.time}s`;
    document.getElementById('inspSrcVal').textContent = pkt.src || '—';
    document.getElementById('inspDstVal').textContent = pkt.dst || '—';
    document.getElementById('inspLenVal').textContent = `${pkt.length || 0} B`;
    document.getElementById('inspInfoVal').textContent = pkt.info || '—';
    renderInspectorHttpSection(pkt);
    document.getElementById('packetInspector').style.display = 'block';
    document.getElementById('streamSplit').classList.add('has-inspector');
}
async function flagInspectedPacketInReport() {
    const pkt = window._v2InspectedPkt; if (!pkt) return;
    try {
        const res = await fetch('/api/v2/reports/flag-credential', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(pkt),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        appState.comprehensiveReport = data.report;
        updateOverviewKPIs();
        if (appState.currentView === 'reports') renderReportStudio(data.report);
        showToast('Flagged in Report', `Frame #${pkt.num} recorded in Report Studio findings & exposure log.`, 'success', 3800);
    } catch (err) {
        showToast('Flag Failed', err.message, 'error');
    }
}
function closePacketInspector() { appState.inspectedPacketNum = null; document.getElementById('packetInspector').style.display = 'none'; document.getElementById('streamSplit').classList.remove('has-inspector'); document.querySelectorAll('.vx-pkt-row').forEach((r) => r.classList.remove('selected')); }
function filterByInspected(field) { const p = window._v2InspectedPkt; if (!p) return; document.getElementById('pktSearchInput').value = String((field === 'src' ? p.src : p.dst) || '').split(':')[0]; onPacketSearchChange(); }
function targetInspected(field) { const p = window._v2InspectedPkt; if (!p) return; addTargetIp(String((field === 'src' ? p.src : p.dst) || '').split(':')[0]); }
function copyInspectedPacket() { const p = window._v2InspectedPkt; if (!p) return; navigator.clipboard.writeText(JSON.stringify(p, null, 2)); showToast('Copied Frame', `Packet #${p.num}`, 'success', 1600); }
socket.on('bc_credential_detected', (c) => {
    // Ensure we can jump to the exact frame even if clicked from the alerts panel
    if (c.frame_num) {
        appState.retainedPackets.set(String(c.frame_num), {
            num: c.frame_num, time: c.time, src: c.src, dst: c.dst, proto: c.proto,
            length: '', info: c.info, credential: true,
            exposed_fields: c.exposed_fields_full || c.exposed_fields || [],
            http: c.http || null,
        });
    }
    appState.liveCredentials.unshift(c);
    renderLiveCredentials();
    loadComprehensiveReport(true);
    const fNames = (c.exposed_fields || []).map((f) => f.name).join(', ');
    showToast('Unencrypted Credential Detected', `${c.proto} ${c.src} → ${c.host || c.dst}${fNames ? ` (${fNames})` : ''}`, 'warning', 7000);
});
function renderLiveCredentials() {
    document.getElementById('credentialsCard').style.display = 'block';
    document.getElementById('credSourceTag').textContent = `Live Session (${appState.liveCredentials.length})`;
    document.getElementById('credentialsList').innerHTML = appState.liveCredentials.map((c) => {
        const target = c.method ? `${c.method} ${c.host || c.dst}${c.uri || ''}` : c.info;
        const fieldsHtml = (c.exposed_fields || []).length
            ? `<div class="vx-cred-fields">${c.exposed_fields.map((f) => `<span class="vx-pill vx-pill--danger">${escapeHtml(f.name)}=${escapeHtml(f.masked || '***')}</span>`).join('')}</div>`
            : '';
        return `
            <div class="vx-cred-row">
                <div class="vx-cred-row__main">
                    <div class="vx-cred-row__top">
                        <span style="color:var(--text-3);">${escapeHtml(c.time)}</span>
                        <span class="vx-pill vx-pill--danger">${escapeHtml(c.proto)}</span>
                        ${c.frame_num ? `<span class="vx-pill">Frame #${escapeHtml(c.frame_num)}</span>` : ''}
                        <span>${escapeHtml(c.src)} → ${escapeHtml(c.dst)}</span>
                    </div>
                    <div style="color:var(--text-1);">${escapeHtml(target)}</div>
                    ${fieldsHtml}
                </div>
                <div class="vx-btn-group">
                    ${c.frame_num ? `<button class="vx-btn vx-btn--ghost vx-btn--xs" onclick="inspectPacket('${escapeHtml(c.frame_num)}')">Inspect</button>` : ''}
                </div>
            </div>`;
    }).join('');
}
function renderWorkspaceCredentialsHistory() {
    if (!appState.workspaceCreds.length) return;
    document.getElementById('credentialsCard').style.display = 'block';
    document.getElementById('credSourceTag').textContent = `Workspace Log (${appState.workspaceCreds.length})`;
    document.getElementById('credentialsList').innerHTML = appState.workspaceCreds.slice(0, 10).map((ln) => `<div class="vx-cred-row"><div class="vx-cred-row__main"><span>${escapeHtml(ln)}</span></div></div>`).join('');
}
function clearLiveCredentials() { appState.liveCredentials = []; document.getElementById('credentialsCard').style.display = 'none'; }
function scrollToCredentialsPanel() { const c = document.getElementById('credentialsCard'); if (c && c.style.display !== 'none') c.scrollIntoView({ behavior: 'smooth', block: 'center' }); }

// ─── EXTENSIVE REPORT STUDIO ────────────────────────────────────────
async function loadComprehensiveReport(forceRefresh = false) {
    try {
        const res = await fetch(`/api/v2/reports/latest${forceRefresh ? '?refresh=1' : ''}`);
        if (!res.ok) return;
        const data = await res.json();
        appState.comprehensiveReport = data.report;
        appState.reportFiles = data.files || [];
        renderReportStudio(data.report);
        renderSavedReportFiles();
        updateOverviewKPIs();
        const badge = document.getElementById('navReportsBadge');
        if (badge) { badge.textContent = String(data.report.findings.length); badge.style.display = data.report.findings.length ? 'inline-block' : 'none'; }
        if (forceRefresh) showToast('Evidence Refreshed', 'Posture score and findings recalculated from workspace.', 'success', 2400);
    } catch (err) {
        showToast('Report Load Error', err.message, 'error');
    }
}

function toggleEngagementPanel() {
    const card = document.getElementById('engagementCard');
    if (!card) return;
    const open = card.style.display === 'none';
    card.style.display = open ? 'block' : 'none';
    document.getElementById('btnToggleEngagement')?.classList.toggle('active', open);
}

function setPostureMode(mode) {
    appState.postureMode = mode === 'residual' ? 'residual' : 'initial';
    document.getElementById('modeInitial')?.classList.toggle('active', appState.postureMode === 'initial');
    document.getElementById('modeResidual')?.classList.toggle('active', appState.postureMode === 'residual');
    if (appState.comprehensiveReport) renderPostureHeroAndDomains(appState.comprehensiveReport);
}

function quickGenerateReport() {
    switchView('reports');
    generateExecutiveBundle();
}

async function generateExecutiveBundle() {
    const btn = document.getElementById('btnGenerateBundle');
    if (btn) { btn.disabled = true; btn.textContent = 'Generating Package...'; }

    const payload = {
        title: document.getElementById('metaTitle')?.value.trim() || undefined,
        client: document.getElementById('metaClient')?.value.trim() || undefined,
        auditor: document.getElementById('metaAuditor')?.value.trim() || undefined,
        assessment_type: document.getElementById('metaType')?.value.trim() || undefined,
        scope: document.getElementById('metaScope')?.value.trim() || undefined,
        executive_note: document.getElementById('metaExecNote')?.value.trim() || '',
        mask_keys: document.getElementById('metaMaskKeys')?.checked ?? true,
        include_pdf: document.getElementById('metaIncludePdf')?.checked ?? true,
    };

    try {
        const res = await fetch('/api/v2/reports/generate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        appState.comprehensiveReport = data.report;
        appState.reportFiles = data.files || [];
        renderReportStudio(data.report);
        renderSavedReportFiles();
        updateOverviewKPIs();
        const formats = (data.export?.artifacts || []).map((a) => a.format).join(', ');
        showToast('Audit Package Ready', `Exported: ${formats}`, 'success', 4500);
        if (data.export?.pdf_error) {
            showToast('PDF Export Warning', data.export.pdf_error, 'warning', 5500);
        }
        scrollToReportSection('rpt-exports');
    } catch (err) {
        showToast('Export Failed', err.message, 'error', 5000);
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Export Full Package (PDF/HTML/JSON)'; }
    }
}

function renderReportStudio(rpt) {
    if (!rpt) return;
    const m = rpt.metadata || {};
    const fields = { metaTitle: m.title, metaClient: m.client, metaAuditor: m.auditor, metaType: m.assessment_type, metaScope: m.scope, metaExecNote: m.executive_note };
    Object.entries(fields).forEach(([id, val]) => {
        const el = document.getElementById(id);
        if (el && document.activeElement !== el) el.value = val || '';
    });
    const maskEl = document.getElementById('metaMaskKeys');
    if (maskEl) maskEl.checked = Boolean(m.mask_keys);

    document.getElementById('rptIdPill').textContent = rpt.report_id || 'LIVE';
    document.getElementById('rptFreshness').textContent = `Analyzed ${rpt.generated_human || 'now'}`;

    renderPostureHeroAndDomains(rpt);
    renderRiskHeatmap(rpt);
    renderProtocolDonut(rpt);
    renderFindingsTable();
    renderEvidenceLocker(rpt);
}

function renderPostureHeroAndDomains(rpt) {
    const p = rpt.posture;
    const isRes = appState.postureMode === 'residual';
    const score = isRes ? p.residual_score : p.initial_score;
    const grade = isRes ? p.residual_grade : p.initial_grade;
    const label = isRes ? p.residual_label : p.initial_label;
    const color = score >= 80 ? 'var(--ok)' : score >= 55 ? 'var(--warn)' : 'var(--danger)';

    const r = 56, circ = 2 * Math.PI * r, dash = (score / 100) * circ;
    document.getElementById('rptScoreRing').innerHTML = `
        <svg width="144" height="144" viewBox="0 0 144 144">
            <circle cx="72" cy="72" r="${r}" fill="none" stroke="var(--ring-track)" stroke-width="11"/>
            <circle cx="72" cy="72" r="${r}" fill="none" stroke="${color}" stroke-width="11" stroke-linecap="round"
                    stroke-dasharray="${dash.toFixed(1)} ${circ.toFixed(1)}" transform="rotate(-90 72 72)"
                    style="transition:stroke-dasharray 500ms cubic-bezier(0.22,1,0.36,1), stroke 300ms ease;"/>
            <text x="72" y="68" text-anchor="middle" fill="var(--text-1)" font-family="var(--font-display)" font-size="34" font-weight="700">${score}</text>
            <text x="72" y="90" text-anchor="middle" fill="var(--text-3)" font-family="var(--font-mono)" font-size="11" font-weight="600">GRADE ${escapeHtml(grade)}</text>
        </svg>`;
    document.getElementById('rptScoreLabel').textContent = isRes ? `Projected: ${label} (+${Math.max(0, p.residual_score - p.initial_score)})` : `Current: ${label}`;

    const sc = p.severity_counts;
    document.getElementById('rptSevStrip').innerHTML = ['critical','high','medium','low','info'].map((k) => `
        <button type="button" class="vx-sev-tile ${k}" onclick="filterFindingsBySeverity('${k}')">
            <div class="vx-sev-tile__v">${sc[k] || 0}</div>
            <div class="vx-sev-tile__k">${k}</div>
        </button>`).join('');

    document.getElementById('rptNarrativeList').innerHTML = (rpt.executive_narrative || []).map((b) => `<li>${escapeHtml(b)}</li>`).join('');

    // Quick download pills for newest generated executive bundle
    const execFiles = (appState.reportFiles || []).filter((f) => f.is_executive).slice(0, 5);
    const qe = document.getElementById('rptQuickExports');
    if (qe) {
        qe.innerHTML = execFiles.length
            ? `<span class="vx-label-muted" style="font-size:0.74rem;">Latest export:</span>` +
              execFiles.map((f) => `<a class="vx-chip" href="${escapeHtml(f.url)}" target="_blank">${escapeHtml(f.format)}</a>`).join('')
            : `<span class="vx-label-muted" style="font-size:0.74rem;">Click "Export Full Package" to create downloadable HTML, PDF, JSON, Markdown &amp; CSV files.</span>`;
    }

    // Domain Health Bars
    document.getElementById('rptDomainBars').innerHTML = (p.domain_scores || []).map((d) => {
        const val = isRes ? d.residual : d.initial;
        const barCol = val >= 80 ? 'var(--ok)' : val >= 55 ? 'var(--warn)' : 'var(--danger)';
        return `
            <div class="vx-domain-row">
                <div class="vx-domain-top">
                    <span class="vx-domain-name">${escapeHtml(d.name)}</span>
                    <span class="vx-domain-val">${val}/100</span>
                </div>
                <div class="vx-domain-track"><div class="vx-domain-fill" style="width:${val}%;background:${barCol};"></div></div>
            </div>`;
    }).join('');
}

function renderRiskHeatmap(rpt) {
    const mx = rpt.posture.risk_matrix || {};
    let html = '';
    for (let imp = 5; imp >= 1; imp--) {
        html += `<span class="vx-hm-axis" title="Impact ${imp}">${imp}</span>`;
        for (let lik = 1; lik <= 5; lik++) {
            const key = `${lik}x${imp}`;
            const ids = mx[key] || [];
            const prod = lik * imp;
            const lv = prod >= 20 ? 'lv-crit' : prod >= 12 ? 'lv-high' : prod >= 6 ? 'lv-med' : '';
            const selected = appState.matrixFilterCell === key;
            html += `<button type="button" class="vx-hm-cell ${lv} ${ids.length ? 'occupied' : ''} ${selected ? 'selected' : ''}" onclick="${ids.length ? `toggleMatrixCell('${key}')` : ''}" title="Likelihood ${lik}, Impact ${imp}${ids.length ? `: ${ids.join(', ')}` : ''}">${ids.length || ''}</button>`;
        }
    }
    html += `<span></span>` + [1,2,3,4,5].map((l) => `<span class="vx-hm-axis">L${l}</span>`).join('');
    document.getElementById('rptRiskMatrix').innerHTML = html;
}

function toggleMatrixCell(key) {
    appState.matrixFilterCell = appState.matrixFilterCell === key ? null : key;
    document.getElementById('clearMatrixFilterBtn').style.display = appState.matrixFilterCell ? 'inline-block' : 'none';
    const pill = document.getElementById('rptMatrixCellPill');
    if (appState.matrixFilterCell) { pill.textContent = `Cell ${appState.matrixFilterCell}`; pill.style.display = 'inline-flex'; }
    else pill.style.display = 'none';
    if (appState.comprehensiveReport) renderRiskHeatmap(appState.comprehensiveReport);
    renderFindingsTable();
    scrollToReportSection('rpt-findings');
}

function clearMatrixFilter() {
    appState.matrixFilterCell = null;
    document.getElementById('clearMatrixFilterBtn').style.display = 'none';
    document.getElementById('rptMatrixCellPill').style.display = 'none';
    if (appState.comprehensiveReport) renderRiskHeatmap(appState.comprehensiveReport);
    renderFindingsTable();
}

function filterFindingsBySeverity(sev) {
    const el = document.getElementById('rptSevFilter');
    if (el) el.value = sev;
    renderFindingsTable();
    scrollToReportSection('rpt-findings');
}

function renderProtocolDonut(rpt) {
    const entries = Object.entries(rpt.protocols || {}).slice(0, 6);
    const box = document.getElementById('rptProtoDonut');
    if (!entries.length) { box.innerHTML = '<div class="vx-empty vx-empty--compact">No packet protocol telemetry yet.</div>'; return; }

    const palette = ['var(--accent)', 'var(--ok)', 'var(--warn)', 'var(--info)', 'var(--high)', 'var(--text-3)'];
    const total = entries.reduce((a, [, v]) => a + v, 0) || 1;
    const r = 46, circ = 2 * Math.PI * r;
    let offset = 0;

    const segs = entries.map(([name, val], i) => {
        const len = (val / total) * circ;
        const svg = `<circle cx="60" cy="60" r="${r}" fill="none" stroke="${palette[i % palette.length]}" stroke-width="16" stroke-dasharray="${len.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="-${offset.toFixed(2)}" transform="rotate(-90 60 60)"/>`;
        offset += len;
        return svg;
    }).join('');

    const legend = entries.map(([name, val], i) => `
        <div class="vx-legend-row">
            <span class="vx-legend-lbl"><span class="vx-legend-dot" style="background:${palette[i % palette.length]};"></span><span>${escapeHtml(name)}</span></span>
            <span class="vx-legend-val">${val.toLocaleString()}</span>
        </div>`).join('');

    box.innerHTML = `
        <div class="vx-donut-layout">
            <svg width="120" height="120" viewBox="0 0 120 120">
                <circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--ring-track)" stroke-width="16"/>
                ${segs}
                <text x="60" y="57" text-anchor="middle" fill="var(--text-1)" font-family="var(--font-mono)" font-size="13" font-weight="700">${total >= 1000 ? `${(total/1000).toFixed(1)}k` : total}</text>
                <text x="60" y="72" text-anchor="middle" fill="var(--text-3)" font-size="9" font-weight="600">FRAMES</text>
            </svg>
            <div class="vx-donut-legend">${legend}</div>
        </div>`;
}

function renderFindingsTable() {
    const rpt = appState.comprehensiveReport;
    if (!rpt) return;
    const q = (document.getElementById('rptFindingSearch')?.value || '').trim().toLowerCase();
    const sev = document.getElementById('rptSevFilter')?.value || 'all';
    const mxFilter = appState.matrixFilterCell;

    const list = (rpt.findings || []).filter((f) => {
        if (sev !== 'all' && f.severity !== sev) return false;
        if (mxFilter && `${f.likelihood}x${f.impact}` !== mxFilter) return false;
        if (q && !`${f.id} ${f.title} ${f.asset} ${f.domain} ${f.cwe}`.toLowerCase().includes(q)) return false;
        return true;
    });

    document.getElementById('rptFindingCount').textContent = `${list.length} finding${list.length === 1 ? '' : 's'}`;
    const wrap = document.getElementById('rptFindingsWrap');
    if (!list.length) { wrap.innerHTML = '<div class="vx-empty">No findings match current filter criteria.</div>'; return; }

    wrap.innerHTML = `
        <div class="vx-table-wrap" style="max-height:460px;">
            <table class="vx-table">
                <thead><tr><th>ID</th><th>Severity</th><th>Finding &amp; Asset</th><th>Domain</th><th>CVSS</th><th>SLA</th><th>Status</th></tr></thead>
                <tbody>
                    ${list.map((f) => `
                        <tr class="clickable" onclick="openFindingDrawer('${escapeHtml(f.id)}')">
                            <td class="vx-mono" style="color:var(--text-3);">${escapeHtml(f.id)}</td>
                            <td>${renderSevBadge(f.severity)}</td>
                            <td><strong>${escapeHtml(f.title)}</strong><div class="vx-label-muted vx-mono" style="font-size:0.7rem;">${escapeHtml(f.asset)}</div></td>
                            <td style="font-size:0.76rem;color:var(--text-2);">${escapeHtml(f.domain)}</td>
                            <td class="vx-mono"><strong>${f.cvss.toFixed(1)}</strong></td>
                            <td style="font-size:0.75rem;white-space:nowrap;">${escapeHtml(f.sla)}</td>
                            <td onclick="event.stopPropagation()">
                                <select class="vx-status-select" onchange="updateFindingStatus('${escapeHtml(f.id)}', this.value)">
                                    <option value="open" ${f.status === 'open' ? 'selected' : ''}>Open</option>
                                    <option value="in_progress" ${f.status === 'in_progress' ? 'selected' : ''}>In Progress</option>
                                    <option value="fixed" ${f.status === 'fixed' ? 'selected' : ''}>Verified Fixed</option>
                                    <option value="accepted" ${f.status === 'accepted' ? 'selected' : ''}>Risk Accepted</option>
                                </select>
                            </td>
                        </tr>`).join('')}
                </tbody>
            </table>
        </div>`;
}

function openFindingDrawer(fid) {
    const f = (appState.comprehensiveReport?.findings || []).find((x) => x.id === fid);
    if (!f) return;
    appState.activeFindingId = fid;
    document.getElementById('fdId').textContent = `${f.id} · ${f.cwe} · ${f.reference}`;
    document.getElementById('fdSevBadge').innerHTML = renderSevBadge(f.severity);
    document.getElementById('fdCvss').textContent = `CVSS ${f.cvss.toFixed(1)}`;
    document.getElementById('fdTitle').textContent = f.title;

    const evidenceText = (f.evidence || []).join('\n');
    window._activeFindingEvidence = evidenceText;

    document.getElementById('findingDrawerBody').innerHTML = `
        <div class="vx-row-between">
            <div class="vx-btn-group">
                <span class="vx-pill">${escapeHtml(f.domain)}</span>
                <span class="vx-pill">Effort: ${escapeHtml(f.effort)}</span>
                <span class="vx-pill">SLA: ${escapeHtml(f.sla)}</span>
            </div>
            <select class="vx-status-select" onchange="updateFindingStatus('${escapeHtml(f.id)}', this.value)">
                <option value="open" ${f.status === 'open' ? 'selected' : ''}>Open</option>
                <option value="in_progress" ${f.status === 'in_progress' ? 'selected' : ''}>In Progress</option>
                <option value="fixed" ${f.status === 'fixed' ? 'selected' : ''}>Verified Fixed</option>
                <option value="accepted" ${f.status === 'accepted' ? 'selected' : ''}>Risk Accepted</option>
            </select>
        </div>
        <div class="vx-drawer-section">
            <h4>Summary</h4>
            <p style="font-size:0.86rem;color:var(--text-1);line-height:1.6;">${escapeHtml(f.summary)}</p>
        </div>
        <div class="vx-drawer-section">
            <h4>Business Impact</h4>
            <div class="vx-narrative-card" style="font-size:0.84rem;">${escapeHtml(f.business_impact)}</div>
        </div>
        <div class="vx-drawer-section">
            <div class="vx-row-between" style="margin-bottom:6px;">
                <h4 style="margin:0;">Captured Evidence (${(f.evidence || []).length})</h4>
                <button class="vx-text-btn" onclick="navigator.clipboard.writeText(window._activeFindingEvidence||'');showToast('Copied','Evidence copied','success',1600)">Copy all</button>
            </div>
            <div class="vx-ev-box">${escapeHtml(evidenceText || 'No raw evidence lines attached.')}</div>
        </div>
        <div class="vx-drawer-section">
            <h4>Remediation Playbook</h4>
            <ol class="vx-drawer-list">${(f.remediation_steps || []).map((st) => `<li>${escapeHtml(st)}</li>`).join('')}</ol>
        </div>
        <div class="vx-drawer-section">
            <h4>Verification Step</h4>
            <p style="font-size:0.83rem;color:var(--text-2);">${escapeHtml(f.verification)}</p>
        </div>
        <div class="vx-drawer-section">
            <h4>Analyst Remediation Note</h4>
            <textarea id="fdNoteInput" class="vx-input vx-textarea" rows="3" placeholder="Record ticket ID, owner, or retest verification notes...">${escapeHtml(f.analyst_note || '')}</textarea>
            <button class="vx-btn vx-btn--primary vx-btn--sm" style="margin-top:8px;" onclick="saveFindingNote('${escapeHtml(f.id)}')">Save Note</button>
        </div>
    `;
    document.getElementById('findingDrawerBackdrop').classList.add('open');
}
function closeFindingDrawer() { document.getElementById('findingDrawerBackdrop').classList.remove('open'); }

async function updateFindingStatus(fid, status) {
    try {
        const res = await fetch('/api/v2/reports/finding-status', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: fid, status }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        appState.comprehensiveReport.findings = data.findings;
        appState.comprehensiveReport.posture = data.posture;
        renderPostureHeroAndDomains(appState.comprehensiveReport);
        renderRiskHeatmap(appState.comprehensiveReport);
        renderFindingsTable();
        updateOverviewKPIs();
        showToast('Status Updated', `${fid} → ${status.replace('_', ' ')}`, 'success', 2000);
    } catch (err) {
        showToast('Update Failed', err.message, 'error');
    }
}

async function saveFindingNote(fid) {
    const f = (appState.comprehensiveReport?.findings || []).find((x) => x.id === fid);
    const note = document.getElementById('fdNoteInput')?.value || '';
    if (!f) return;
    try {
        const res = await fetch('/api/v2/reports/finding-status', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: fid, status: f.status, note }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        appState.comprehensiveReport.findings = data.findings;
        showToast('Note Saved', `Persisted note for ${fid}.`, 'success', 2000);
    } catch (err) {
        showToast('Save Failed', err.message, 'error');
    }
}

function renderEvidenceLocker(rpt) {
    const caps = rpt.captures || [];
    document.getElementById('rptCapturesMeta').textContent = `${caps.length} file(s) · ${rpt.summary.total_size_human}`;
    document.getElementById('rptCapturesWrap').innerHTML = caps.length
        ? `<div class="vx-table-wrap"><table class="vx-table"><thead><tr><th>Archive</th><th>Size</th><th>Frames</th><th>EAPOL / Deauth</th><th>Duration</th><th style="text-align:right;">Inspect</th></tr></thead><tbody>` +
          caps.map((c) => `
            <tr>
                <td><strong class="vx-mono" style="font-size:0.74rem;">${escapeHtml(c.name)}</strong><div class="vx-label-muted" style="font-size:0.68rem;">${escapeHtml(c.source)}${c.sampled ? ' · sampled' : ''}</div></td>
                <td class="vx-mono">${escapeHtml(c.size_human)}</td>
                <td class="vx-mono">${c.packet_count.toLocaleString()}</td>
                <td class="vx-mono">${c.eapol_frames} / ${c.deauth_frames}</td>
                <td class="vx-mono">${c.duration_sec.toFixed(1)}s</td>
                <td style="text-align:right;">${c.size_bytes > 0 ? `<button class="vx-btn vx-btn--ghost vx-btn--xs" onclick="replayVaultFile('${escapeHtml(c.path)}')">Replay</button>` : '<span class="vx-label-muted">Empty</span>'}</td>
            </tr>`).join('') + `</tbody></table></div>`
        : '<div class="vx-empty vx-empty--compact">No captures found.</div>';

    const aps = rpt.access_points || [];
    document.getElementById('rptApsCount').textContent = String(aps.length);
    document.getElementById('rptApsWrap').innerHTML = aps.length
        ? `<div class="vx-table-wrap" style="max-height:200px;"><table class="vx-table"><thead><tr><th>SSID</th><th>BSSID</th><th>Beacons</th></tr></thead><tbody>` +
          aps.map((ap) => `<tr><td><strong>${escapeHtml(ap.ssid)}</strong></td><td class="vx-mono">${escapeHtml(ap.bssid)}</td><td class="vx-mono">${ap.beacons}</td></tr>`).join('') +
          `</tbody></table></div>`
        : '<div class="vx-empty vx-empty--compact">No beacon frames decoded.</div>';

    const creds = rpt.credentials || [];
    document.getElementById('rptCredsCount').textContent = String(creds.length);
    document.getElementById('rptCredsWrap').innerHTML = creds.length
        ? creds.slice(0, 18).map((c) => {
            const target = c.method ? `${c.method} ${c.host || c.dst}${c.path || ''}` : (c.detail || c.raw);
            const fHtml = (c.exposed_fields || []).length
                ? `<div class="vx-cred-fields">${c.exposed_fields.map((f) => `<span class="vx-pill vx-pill--danger">${escapeHtml(f.name)}=${escapeHtml(f.display_value || f.masked || '***')}</span>`).join('')}</div>`
                : '';
            return `
                <div class="vx-cred-row">
                    <div class="vx-cred-row__main">
                        <div class="vx-cred-row__top">
                            <span style="color:var(--text-3);">${escapeHtml(c.time || '—')}</span>
                            <span class="vx-pill vx-pill--danger">${escapeHtml(c.protocol || 'HTTP')}</span>
                            ${c.frame_num ? `<span class="vx-pill">Frame #${escapeHtml(c.frame_num)}</span>` : ''}
                            ${c.flagged_manually ? '<span class="vx-pill vx-pill--accent">Flagged</span>' : ''}
                            <span>${escapeHtml(c.src)} → ${escapeHtml(c.dst)}</span>
                        </div>
                        <div style="color:var(--text-1);">${escapeHtml(target)}</div>
                        ${fHtml}
                    </div>
                </div>`;
        }).join('')
        : '<div class="vx-empty vx-empty--compact">No intercepted credential events logged.</div>';
}

function renderSavedReportFiles() {
    const files = appState.reportFiles || [];
    document.getElementById('v2ReportCount').textContent = `${files.length} file${files.length === 1 ? '' : 's'}`;
    const wrap = document.getElementById('v2ReportsTable');
    if (!wrap) return;
    if (!files.length) { wrap.innerHTML = '<div class="vx-empty">No saved report files yet.</div>'; return; }
    wrap.innerHTML = `
        <div class="vx-table-wrap">
            <table class="vx-table">
                <thead><tr><th>Filename</th><th>Format</th><th>Size</th><th>Modified</th><th style="text-align:right;">Actions</th></tr></thead>
                <tbody>
                    ${files.map((r) => `
                        <tr>
                            <td class="vx-mono" style="font-size:0.75rem;">${escapeHtml(r.name)} ${r.is_executive ? '<span class="vx-pill vx-pill--accent" style="margin-left:6px;">Executive</span>' : ''}</td>
                            <td><span class="vx-pill ${r.format === 'PDF' ? 'vx-pill--danger' : r.format === 'HTML' ? 'vx-pill--ok' : 'vx-pill--accent'}">${escapeHtml(r.format)}</span></td>
                            <td class="vx-mono">${formatBytes(r.size)}</td>
                            <td class="vx-mono" style="color:var(--text-3);">${escapeHtml(r.modified || '—')}</td>
                            <td style="text-align:right;">
                                <div class="vx-btn-group" style="justify-content:flex-end;">
                                    ${['HTML','PDF','JSON','MD','CSV'].includes(r.format) ? `<button class="vx-btn vx-btn--ghost vx-btn--xs" onclick="openReportModal('${escapeHtml(r.url)}','${escapeHtml(r.name)}','${escapeHtml(r.format)}')">Preview</button>` : ''}
                                    <a class="vx-btn vx-btn--ghost vx-btn--xs" href="${escapeHtml(r.url)}" target="_blank">Download</a>
                                </div>
                            </td>
                        </tr>`).join('')}
                </tbody>
            </table>
        </div>`;
}

// ─── Extensions (Plugins) ───────────────────────────────────────────
function refreshPluginsAndReports() { socket.emit('list_plugins'); refreshWorkspaceInventory(); }
function runPluginById(id) {
    socket.emit('run_plugin', { plugin_id: id, iface: appState.selectedIface });
    toggleConsoleDrawer(true);
    setConsoleChannel('plugin', document.querySelector('.vx-console-tab[data-channel="plugin"]'));
    showToast('Plugin Started', `Running ${id}...`, 'info', 2200);
}
function getPluginSvg(id) {
    if (id.includes('rogue')) return '<svg class="vx-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="2" y1="2" x2="22" y2="22"/></svg>';
    if (id.includes('portal')) return '<svg class="vx-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><rect x="3" y="11" width="18" height="10" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>';
    if (id.includes('ble')) return '<svg class="vx-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="m7 7 10 10-5 5V2l5 5L7 17"/></svg>';
    return '<svg class="vx-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>';
}
function renderPluginsGrid() {
    const grid = document.getElementById('v2PluginGrid'); if (!grid) return;
    grid.innerHTML = appState.plugins.length
        ? appState.plugins.map((p) => `
            <div class="vx-plugin-card">
                <div>
                    <div class="vx-plugin-card__top">
                        <div class="vx-plugin-card__icon">${getPluginSvg(p.id)}</div>
                        <span class="vx-pill vx-pill--accent">${escapeHtml(p.stage)}</span>
                    </div>
                    <div class="vx-plugin-card__name">${escapeHtml(p.name)}</div>
                    <div class="vx-plugin-card__desc">${escapeHtml(p.desc)}</div>
                </div>
                <div class="vx-plugin-card__foot">
                    <span class="vx-mono" style="font-size:0.71rem;color:var(--text-3);">${escapeHtml(p.id)}.${escapeHtml(p.type)}</span>
                    <button class="vx-btn vx-btn--primary vx-btn--xs" onclick="runPluginById('${escapeHtml(p.id)}')">Run Plugin</button>
                </div>
            </div>`).join('')
        : '<div class="vx-empty">No plugins registered.</div>';
}
socket.on('plugins_list', (d) => { appState.plugins = d.plugins || []; renderPluginsGrid(); });
socket.on('plugin_complete', (d) => {
    showToast(d.exit_code === 0 ? 'Plugin Complete' : 'Plugin Error', `${d.plugin_id} (code ${d.exit_code})`, d.exit_code === 0 ? 'success' : 'error', 3000);
    loadComprehensiveReport(true);
});

// ─── Diagnostics ────────────────────────────────────────────────────
function runFullDiagnostics() { socket.emit('run_env_check'); socket.emit('bc_check_system'); socket.emit('bc_detect_interfaces'); socket.emit('bc_detect_gateway'); showToast('Diagnostics Running', 'Checking host privileges and tools...', 'info', 2000); }
function updatePrivilegeBanner() {
    const b = document.getElementById('v2PrivBanner'); if (!b) return;
    const ok = appState.isRoot || appState.canSudo;
    b.className = `vx-priv-banner ${ok ? 'ok' : 'warn'}`;
    document.getElementById('v2PrivTitle').textContent = appState.isRoot ? 'Root Execution Active' : appState.canSudo ? 'Passwordless Sudo Available' : 'Inspection Mode (Non-Root)';
    document.getElementById('v2PrivSub').textContent = ok ? 'Full access for monitor mode, Wifite, Bettercap ARP spoofing, and live TShark.' : 'PCAP replay, diagnostics, and full Report Studio work normally. Launch with sudo for active RF/MITM:';
    document.getElementById('v2PrivCmd').style.display = ok ? 'none' : 'inline-block';
}
function renderToolsMatrix() {
    const grid = document.getElementById('v2ToolsGrid'); if (!grid) return;
    const entries = Object.entries(appState.tools);
    const okCount = entries.filter(([, ok]) => ok).length;
    const score = document.getElementById('v2ToolsScore');
    if (score) { score.textContent = `${okCount}/${entries.length} Available`; score.className = `vx-pill ${okCount === entries.length ? 'vx-pill--ok' : 'vx-pill--warn'}`; }
    grid.innerHTML = entries.map(([n, ok]) => `<div class="vx-tool-tile ${ok ? 'ready' : 'missing'}"><span class="vx-tool-tile__name">${escapeHtml(n)}</span><span class="vx-pill ${ok ? 'vx-pill--ok' : 'vx-pill--danger'}">${ok ? 'Ready' : 'Missing'}</span></div>`).join('');
}
socket.on('bc_system_status', (d) => {
    const norm = {}; Object.entries(d.tools || {}).forEach(([k, v]) => { norm[k.replace(/_/g, '-')] = v; });
    Object.assign(appState.tools, norm);
    appState.isRoot = Boolean(d.is_root);
    appState.canSudo = Boolean(d.can_sudo);
    updateConnectionChip(socket.connected); updatePrivilegeBanner(); renderToolsMatrix();
});
socket.on('bc_terminal', (d) => pushConsoleLog(d.module === 'wifi' ? 'wifi' : 'arp', d.clean || d.line || ''));
socket.on('bc_error', (d) => {
    showToast(d.message || 'Error', d.detail || '', 'error', 5500);
    [['btnRfScan','Scan APs'],['btnRfStartCapture','Start Capture'],['btnRfStartCrack','Start Crack'],['btnMitmArpStart','Start ARP Spoof'],['btnSnifferStart','Start Live Stream'],['btnReplayStart','Replay Capture'],['btnDiscoverHosts','Discover Hosts']].forEach(([id, lbl]) => {
        const el = document.getElementById(id); if (el) { el.disabled = false; el.textContent = lbl; }
    });
});
socket.on('bc_success', (d) => showToast(d.message || 'Success', '', 'success', 2600));
socket.on('bc_state_update', (st) => {
    if (!st) return;
    if (st.arp) { appState.runningFlags.arpSpoof = Boolean(st.arp.spoof_active); appState.runningFlags.sniffer = Boolean(st.arp.sniffer_active); socket.emit('bc_sniffer_get_stats'); }
    updateSidebarPulse();
});
function haltAllOperations() {
    socket.emit('stop_process'); socket.emit('bc_full_stop');
    Object.keys(appState.runningFlags).forEach((k) => { appState.runningFlags[k] = false; });
    resetPipelineButtons(); updateSidebarPulse();
    showToast('All Operations Halted', 'Processes stopped and interfaces restored.', 'warning', 3200);
}

// ─── Global Listeners & Keyboard Shortcuts ──────────────────────────
document.addEventListener('click', (e) => {
    const pop = document.getElementById('themePopover');
    if (pop?.classList.contains('open') && !pop.contains(e.target) && !e.target.closest('#btnThemeMenu')) {
        closeThemePopover();
    }
});

document.addEventListener('keydown', (e) => {
    const isCmd = document.getElementById('cmdPaletteBackdrop')?.classList.contains('open');
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); isCmd ? closeCmdPalette() : openCmdPalette(); return; }
    if (e.key === 'Escape') { closeCmdPalette(); closeBriefModal(); closeReportModal(); closeFindingDrawer(); closeThemePopover(); return; }
    if (isCmd) {
        const m = window._cmdMatches || [];
        if (e.key === 'ArrowDown' && m.length) { e.preventDefault(); appState.cmdActiveIdx = (appState.cmdActiveIdx + 1) % m.length; renderCmdList(document.getElementById('cmdPaletteInput').value); }
        else if (e.key === 'ArrowUp' && m.length) { e.preventDefault(); appState.cmdActiveIdx = (appState.cmdActiveIdx - 1 + m.length) % m.length; renderCmdList(document.getElementById('cmdPaletteInput').value); }
        else if (e.key === 'Enter' && m.length) { e.preventDefault(); execCmdAt(appState.cmdActiveIdx); }
        return;
    }
    if (['input','textarea','select'].includes((e.target?.tagName || '').toLowerCase())) return;
    const map = { '1':'pipeline','2':'rf','3':'mitm','4':'reports','5':'plugins','6':'system' };
    if (map[e.key]) switchView(map[e.key]);
    else if (e.key === '`') { e.preventDefault(); toggleConsoleDrawer(); }
});

document.getElementById('cmdPaletteInput')?.addEventListener('input', (e) => { appState.cmdActiveIdx = 0; renderCmdList(e.target.value); });
['cmdPaletteBackdrop','briefBackdrop','reportBackdrop'].forEach((id) => {
    document.getElementById(id)?.addEventListener('click', (e) => { if (e.target.id === id) e.target.classList.remove('open'); });
});

// Boot
applyThemeUI();
setDensity(appState.density);
initScrollEffects();
(() => {
    const hash = window.location.hash.replace('#', '');
    if (hash && VIEW_META[hash]) switchView(hash);
    else if (window.location.pathname.endsWith('/bettercap')) switchView('mitm');
})();
