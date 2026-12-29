/**
 * Vortex Studio — UI v2 Controller
 * Semantic Themes · Scroll Choreography · Extensive Executive Report Studio
 * Full Socket.IO binding to Vortex Pipeline (server.py) and Bettercap API (bettercap_api.py)
 */

const socket = io();

const THEME_META = {
    'abyss':        { label: 'Obsidian Abyss', isLight: false, env: 'Dark Room' },
    'oled-stage':   { label: 'OLED Stage',     isLight: false, env: 'Pitch Dark' },
    'emerald-ops':  { label: 'Signal Noir',    isLight: false, env: 'Dark Room' },
    'sunset-synth': { label: 'Vapor Dusk',     isLight: false, env: 'Dim Room' },
    'titanium':     { label: 'Flight Deck',    isLight: false, env: 'Dim Room' },
    'aurora-light': { label: 'Prism Daylight', isLight: true,  env: 'Bright Room' },
    'lecture-hall': { label: 'Lecture Hall',   isLight: true,  env: 'Projector' },
    'paper':        { label: 'Warm Parchment', isLight: true,  env: 'Warm Light' },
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
    theme: document.documentElement.getAttribute('data-theme') || 'abyss',
    lastDarkTheme: 'abyss',
    lastLightTheme: 'aurora-light',
    density: document.documentElement.getAttribute('data-density') || 'comfortable',
    scale: document.documentElement.getAttribute('data-scale') || 'normal',
    displayEnv: document.documentElement.getAttribute('data-env') || 'standard',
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
    packetViewMode: 'feed',
    packetCollapseNoise: true,
    packetPaused: false,
    packetBurstBins: new Array(28).fill(0),
    packetTotalBytes: 0,
    packetUniqueHosts: new Set(),
    visitedWebsites: new Map(),
    packetRecentTimes: [],
    packetRenderTimer: null,
    activePcapFile: '',
    deepPacketData: null,
    deepTab: 'dissect',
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

const MAX_PACKETS = 10000;
const MAX_DOM_PACKETS = 1000;
const MAX_LOGS = 2000;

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
    const meta = THEME_META[t] || THEME_META.abyss;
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
    document.querySelectorAll('[data-env-theme]').forEach((el) => {
        el.classList.toggle('active', el.getAttribute('data-env-theme') === t);
    });
}

function setPresentationScale(mode) {
    const s = mode === 'projector' ? 'projector' : 'normal';
    appState.scale = s;
    if (s === 'projector') document.documentElement.setAttribute('data-scale', 'projector');
    else document.documentElement.removeAttribute('data-scale');
    try { localStorage.setItem('vortex_beta_scale', s); } catch (_) {}
    document.getElementById('scaleNormalBtn')?.classList.toggle('active', s === 'normal');
    document.getElementById('scaleProjBtn')?.classList.toggle('active', s === 'projector');
    document.getElementById('popoverScaleBtn')?.classList.toggle('active', s === 'projector');
    document.getElementById('hudScaleBtn')?.classList.toggle('active', s === 'projector');
    const popBtn = document.getElementById('popoverScaleBtn');
    if (popBtn) popBtn.textContent = s === 'projector' ? 'Standard text' : 'A+ Projector';
}

const ENV_META = {
    'standard':  { label: 'Studio' },
    'projector': { label: 'Low-Q Projector' },
    'lowlight':  { label: 'Low-Light' },
    'bright':    { label: 'High-Glare' },
};

function setDisplayEnv(envMode) {
    const mode = ENV_META[envMode] ? envMode : 'standard';
    appState.displayEnv = mode;
    if (mode === 'standard') document.documentElement.removeAttribute('data-env');
    else document.documentElement.setAttribute('data-env', mode);
    try { localStorage.setItem('vortex_beta_env', mode); } catch (_) {}
    document.querySelectorAll('[data-env-opt]').forEach((b) => {
        b.classList.toggle('active', b.getAttribute('data-env-opt') === mode);
    });
    const hudEnv = document.getElementById('hudEnvBtn');
    if (hudEnv) hudEnv.textContent = mode === 'standard' ? 'Optics' : ENV_META[mode].label;
    const summary = document.getElementById('bePreviewSummary');
    if (summary) {
        const tm = THEME_META[appState.theme] || THEME_META.abyss;
        summary.textContent = `${tm.label} · ${ENV_META[mode].label}${appState.scale === 'projector' ? ' · A+' : ''}`;
    }
}

function cycleDisplayEnv() {
    const order = ['standard', 'projector', 'lowlight', 'bright'];
    const next = order[(order.indexOf(appState.displayEnv) + 1) % order.length];
    setDisplayEnv(next);
}

function applyRoomPreset(themeId, envMode, scaleMode) {
    setTheme(themeId);
    setDisplayEnv(envMode);
    setPresentationScale(scaleMode || 'normal');
}

function toggleProjectorScale() {
    setPresentationScale(appState.scale === 'projector' ? 'normal' : 'projector');
    setDisplayEnv(appState.displayEnv);
}

function setTheme(themeId) {
    if (!THEME_META[themeId]) return;
    const apply = () => {
        appState.theme = themeId;
        if (THEME_META[themeId].isLight) appState.lastLightTheme = themeId;
        else appState.lastDarkTheme = themeId;
        try { localStorage.setItem('vortex_beta_theme', themeId); } catch (_) {}
        applyThemeUI();
        setDisplayEnv(appState.displayEnv);
        closeThemePopover();
        window.dispatchEvent(new Event('bx-theme-changed'));
        if (appState.comprehensiveReport) {
            renderReportStudio(appState.comprehensiveReport);
        }
    };
    const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (document.startViewTransition && !reduced) {
        const ptr = window.__bxLastPtr || { x: window.innerWidth * 0.72, y: 40 };
        document.documentElement.style.setProperty('--rx', `${ptr.x}px`);
        document.documentElement.style.setProperty('--ry', `${ptr.y}px`);
        document.documentElement.classList.add('bx-theme-wave');
        const vt = document.startViewTransition(apply);
        vt.ready?.catch(() => {});
        vt.finished.catch(() => {}).finally(() => document.documentElement.classList.remove('bx-theme-wave'));
    } else {
        apply();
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
    try { localStorage.setItem('vortex_beta_density', d); } catch (_) {}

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
    if (window.BetaFX) window.BetaFX.positionAnchorSlider(false);
}

function scrollToReportSection(id) {
    const el = document.getElementById(id);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ─── Navigation & Shell Controls ────────────────────────────────────
function switchView(viewId) {
    if (!VIEW_META[viewId]) viewId = 'pipeline';
    const commit = () => {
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
        if (window.BetaFX) {
            window.BetaFX.positionNavSlider(false);
            window.BetaFX.syncMobileDock(viewId);
            if (viewId === 'reports') setTimeout(() => window.BetaFX.positionAnchorSlider(true), 120);
        }

        if (viewId === 'mitm') refreshWorkspaceInventory();
        if (viewId === 'plugins') refreshPluginsAndReports();
        if (viewId === 'reports') loadComprehensiveReport(false);
    };
    const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (document.startViewTransition && !reduced && appState.currentView !== viewId) {
        const vt = document.startViewTransition(commit);
        vt.ready?.catch(() => {});
        vt.finished?.catch(() => {});
    } else {
        commit();
    }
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
    if (window.BetaFX) setTimeout(() => window.BetaFX.positionNavSlider(true), 340);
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
    { label: 'Theme: Obsidian Abyss (Cosmic Dark)', cat: 'Appearance', run: () => setTheme('abyss') },
    { label: 'Theme: OLED Stage (Pitch-Dark Auditorium)', cat: 'Appearance', run: () => setTheme('oled-stage') },
    { label: 'Theme: Signal Noir (Emerald Dark)', cat: 'Appearance', run: () => setTheme('emerald-ops') },
    { label: 'Theme: Vapor Dusk (Violet Dark)', cat: 'Appearance', run: () => setTheme('sunset-synth') },
    { label: 'Theme: Flight Deck (Cyan Dark)', cat: 'Appearance', run: () => setTheme('titanium') },
    { label: 'Theme: Prism Daylight (Frosted Light)', cat: 'Appearance', run: () => setTheme('aurora-light') },
    { label: 'Theme: Lecture Hall (High-Contrast Projector)', cat: 'Appearance', run: () => setTheme('lecture-hall') },
    { label: 'Theme: Warm Parchment (Editorial Light)', cat: 'Appearance', run: () => setTheme('paper') },
    { label: 'Toggle Projector Text Scale (A+ Back-Row)', cat: 'Appearance', run: () => toggleProjectorScale() },
    { label: 'Optics: Low-Quality Projector Mode', cat: 'Appearance', run: () => applyRoomPreset('lecture-hall', 'projector', 'projector') },
    { label: 'Optics: Dark Room / Low-Light Mode', cat: 'Appearance', run: () => applyRoomPreset('oled-stage', 'lowlight', 'normal') },
    { label: 'Optics: High-Glare / Sunlit Room Mode', cat: 'Appearance', run: () => applyRoomPreset('aurora-light', 'bright', 'normal') },
    { label: 'Optics: Standard Studio Glass', cat: 'Appearance', run: () => setDisplayEnv('standard') },
    { label: 'Switch to Stable Studio v2 (/v2)', cat: 'View', run: () => { window.location.href = '/v2'; } },
    { label: 'Toggle Table Density (Compact / Comfortable)', cat: 'Appearance', run: () => toggleTableDensity() },
    { label: 'Export Full Audit Package (PDF/HTML/JSON/MD/CSV)', cat: 'Reports', run: () => quickGenerateReport() },
    { label: 'Launch Wifite Terminal (sudo wifite)', cat: 'RF', run: () => openWifiteModal(false) },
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
function runPipelineWifite() { openWifiteModal(true); }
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
                <button class="vx-btn vx-btn--ghost vx-btn--xs" onclick="peekVaultFile(${i})">Peek</button>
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
    if (appState.runningFlags.sniffer && appState.snifferMode === 'live' && appState.selectedIface) {
        showToast('Filter Applied', expr ? `Restarting live stream with "${expr}"…` : 'Restarting live stream (all traffic)…', 'info', 2200);
        startPacketSniffer();
    } else {
        showToast('Filter Ready', expr ? `Filter set to "${expr}". Click Start Live Stream to apply.` : 'Cleared capture filter.', 'info', 2000);
    }
}
function applyReplayFilterPreset(expr) {
    const inp = document.getElementById('mitmReplayFilter');
    if (inp) inp.value = expr;
    const file = document.getElementById('mitmReplayFile')?.value;
    if (file && appState.snifferMode === 'replay') {
        startCaptureReplay();
    }
}
function resetAllPacketFilters() {
    appState.packetProtoFilter = 'ALL';
    appState.packetSearch = '';
    const inp = document.getElementById('pktSearchInput');
    if (inp) inp.value = '';
    document.querySelectorAll('.vx-filter-pill').forEach((b) => b.classList.toggle('active', b.dataset.proto === 'ALL'));
    updateFilterResetButton();
    rebuildActivePacketView();
}
function updateFilterResetButton() {
    const btn = document.getElementById('btnClearPktFilter');
    if (btn) btn.style.display = (appState.packetProtoFilter !== 'ALL' || Boolean(appState.packetSearch)) ? 'inline-flex' : 'none';
}
function startPacketSniffer() {
    if (!appState.selectedIface) { showToast('Adapter Required', 'Select an interface first.', 'warning'); return; }
    appState.activePcapFile = '';
    clearPacketView();
    const rawFilter = document.getElementById('mitmBpfFilter').value.trim();
    socket.emit('bc_sniffer_start', { interface: appState.selectedIface, filter: rawFilter });
}
function startCaptureReplay() {
    const file = document.getElementById('mitmReplayFile').value;
    if (!file) { showToast('Capture Required', 'Select a capture file to replay.', 'warning'); return; }
    appState.activePcapFile = file;
    clearPacketView();
    socket.emit('bc_sniffer_start', { pcap_file: file, display_filter: document.getElementById('mitmReplayFilter').value.trim() });
}
function stopPacketSniffer() { socket.emit('bc_sniffer_stop'); }
socket.on('bc_sniffer_status', (d) => {
    const active = Boolean(d.active);
    if (d.source_file) appState.activePcapFile = d.source_file;
    appState.runningFlags.sniffer = active;
    updateSidebarPulse();
    updateCaptureDigest();
    const pill = document.getElementById('mitmSnifferPill'); if (pill) { pill.className = `vx-pill ${active ? 'vx-pill--accent' : ''}`; pill.textContent = active ? 'Stream: Live' : 'Stream: Idle'; }
    const nb = document.getElementById('navMitmBadge'); if (nb) nb.style.display = active ? 'inline-block' : 'none';
    const sb = document.getElementById('btnSnifferStart'); if (sb) { sb.disabled = active; sb.textContent = active ? 'Streaming...' : 'Start Live Stream'; }
    const rb = document.getElementById('btnReplayStart'); if (rb) { rb.disabled = active; rb.textContent = active ? 'Replaying...' : 'Replay Capture'; }
});
function getProtoBucket(proto) {
    const p = (proto || '').toUpperCase();
    if (p.includes('EAPOL')) return 'EAPOL';
    if (p.includes('DNS') || p.includes('MDNS') || p.includes('LLMNR')) return 'DNS';
    if (p.includes('HTTP') && !p.includes('TLS') && !p.includes('SSL')) return 'HTTP';
    if (p.includes('TLS') || p.includes('SSL') || p.includes('QUIC')) return 'TLS';
    if (p.includes('ARP')) return 'ARP';
    if (p.includes('802.11') || p.includes('WIFI')) return 'WIFI';
    if (p.includes('ICMP')) return 'ICMP';
    if (p.includes('TCP')) return 'TCP';
    if (p.includes('UDP')) return 'UDP';
    return 'OTHER';
}
const PROTO_ICONS = {
    DNS:   '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a13 13 0 0 1 0 18M12 3a13 13 0 0 0 0 18"/></svg>',
    HTTP:  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 7h16M4 12h16M4 17h10"/><circle cx="18" cy="17" r="2.2"/></svg>',
    TLS:   '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
    ARP:   '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 9h13l-3-3M20 15H7l3 3"/></svg>',
    WIFI:  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1.3" fill="currentColor"/></svg>',
    EAPOL: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3l8 3.5v5.5c0 4.8-3.4 8-8 9.5-4.6-1.5-8-4.7-8-9.5V6.5L12 3z"/><path d="m9.2 12.2 2 2 3.8-4"/></svg>',
    TCP:   '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 8h10l3 4-3 4H4z"/><path d="M17 12h3"/></svg>',
    UDP:   '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="m3 12 4-4v3h10V8l4 4-4 4v-3H7v3z"/></svg>',
    ICMP:  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 12h4l2.5-6 4 12 2.5-6H21"/></svg>',
    CRED:  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9 2.4 17.6A2 2 0 0 0 4.1 20.6h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg>',
    OTHER: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="4" y="6" width="16" height="12" rx="2"/><path d="M8 10h8M8 14h5"/></svg>',
};
const PROTO_HEX = {
    DNS: 'var(--info)', HTTP: 'var(--ok)', TLS: 'var(--accent)', ARP: 'var(--warn)',
    WIFI: '#A78BFA', EAPOL: '#34D399', TCP: '#64748B', UDP: '#94A3B8', ICMP: '#F472B6', OTHER: 'var(--accent)',
};

function decodePacketHuman(pkt) {
    const info = String(pkt.info || '');
    const proto = String(pkt.proto || 'FRAME');
    const bucket = getProtoBucket(proto);
    const meta = pkt.meta || {};
    const h = pkt.http || null;
    const len = parseInt(pkt.length, 10) || 0;
    const src = pkt.src || 'Unknown';
    const dst = pkt.dst || 'Unknown';

    let headline = info || `${proto} frame`;
    let detail = '';
    let explanation = `Captured ${proto} frame (${len} bytes) moving from ${src} to ${dst}.`;
    let badges = [];
    let noiseKey = null;
    let layers = [];

    if (bucket === 'EAPOL') {
        const msgM = info.match(/Message\s*(\d)\s*of\s*4/i);
        const msgLabel = msgM ? `Message ${msgM[1]}/4` : 'Key Exchange';
        headline = `WPA 4-Way Handshake · ${msgLabel}`;
        detail = 'EAPOL authentication key negotiation frame';
        explanation = `Critical wireless security frame: part of the WPA/WPA2 4-way handshake (${msgLabel}) used to derive encryption keys between client and access point.`;
        badges.push({ text: 'HANDSHAKE', cls: 'vx-feed-badge--ok' });
        layers = ['L2 · 802.11 Wireless', 'L2.5 · EAPOL Key'];
    } else if (bucket === 'WIFI') {
        const ssid = meta.wlan_ssid || (info.match(/SSID="([^"]*)"/) || [])[1] || '';
        const biM = info.match(/BI=(\d+)/);
        if (/beacon frame/i.test(info)) {
            headline = ssid ? `Wi-Fi Beacon · "${ssid}"` : 'Wi-Fi Beacon (Hidden SSID)';
            detail = biM ? `Announcing network every ${biM[1]} ms` : 'Access point broadcast advertisement';
            explanation = ssid
                ? `Access point ${src} is broadcasting the Wi-Fi network "${ssid}" so nearby devices can discover and connect to it.`
                : `Access point ${src} is broadcasting a hidden-SSID beacon frame advertising its presence without a visible network name.`;
            noiseKey = `beacon|${src}|${ssid}`;
            badges.push({ text: 'BEACON', cls: '' });
        } else if (/probe request/i.test(info)) {
            headline = ssid ? `Probe Request looking for "${ssid}"` : 'Wildcard Probe Request';
            detail = 'Client actively scanning nearby access points';
            explanation = `Device ${src} is actively asking nearby Wi-Fi networks ${ssid ? `if "${ssid}" is in range` : 'to announce themselves'}.`;
            noiseKey = `probereq|${src}|${ssid}`;
        } else if (/probe response/i.test(info)) {
            headline = ssid ? `Probe Response · "${ssid}"` : 'Probe Response';
            detail = 'Access point replied to client scan';
            explanation = `Access point ${src} answered ${dst}'s scan with supported rates and capabilities.`;
            noiseKey = `proberesp|${src}|${ssid}`;
        } else if (/deauth/i.test(info)) {
            headline = 'Deauthentication Frame';
            detail = 'Forced disconnect signal on wireless link';
            explanation = `An 802.11 deauthentication management frame was transmitted from ${src} to ${dst}. Repeated bursts indicate client eviction or handshake capture attempts.`;
            badges.push({ text: 'DEAUTH', cls: 'vx-feed-badge--danger' });
        } else if (/block ack req/i.test(info)) {
            headline = 'Block Ack Request';
            detail = '802.11n/ac bulk delivery check';
            explanation = `Wireless sender ${src} asked ${dst} to confirm which aggregated frames were received cleanly.`;
            noiseKey = `bar|${src}|${dst}`;
        } else if (/block ack/i.test(info)) {
            headline = 'Block Acknowledgement';
            detail = 'Confirming aggregated Wi-Fi frames';
            explanation = `${src} confirmed receipt of a batch of Wi-Fi frames from ${dst}.`;
            noiseKey = `ba|${src}|${dst}`;
        } else if (/request-to-send/i.test(info)) {
            headline = 'RTS · Reserving airtime';
            detail = 'Collision avoidance handshake';
            explanation = `Device ${src} asked ${dst} for clear airtime before transmitting data.`;
            noiseKey = `rts|${src}|${dst}`;
        } else if (/clear-to-send/i.test(info)) {
            headline = 'CTS · Airtime granted';
            detail = 'Ready to receive wireless frame';
            explanation = `Clear-to-send signal granting permission for the next wireless transmission.`;
            noiseKey = `cts|${dst}`;
        } else if (/acknowledgement/i.test(info)) {
            headline = 'Wi-Fi ACK';
            detail = 'Single frame delivery confirmed';
            explanation = `Low-level radio confirmation that the previous frame arrived intact.`;
            noiseKey = `ack|${dst}`;
        } else if (/qos null/i.test(info)) {
            headline = 'QoS Null (Power Save)';
            detail = 'Client keep-alive / sleep state toggle';
            explanation = `Lightweight Wi-Fi control frame telling the access point whether ${src} is awake or entering power-save mode.`;
            noiseKey = `qosnull|${src}|${dst}`;
        } else if (/authentication/i.test(info)) {
            headline = '802.11 Authentication Frame';
            detail = 'Initial wireless join handshake';
            explanation = `Device ${src} is beginning wireless authentication with ${dst}.`;
            badges.push({ text: 'AUTH', cls: 'vx-feed-badge--warn' });
        } else if (/association/i.test(info)) {
            headline = '802.11 Association Frame';
            detail = 'Negotiating link with access point';
            explanation = `Device is associating to the access point and agreeing on channel/encryption parameters.`;
            badges.push({ text: 'ASSOC', cls: 'vx-feed-badge--ok' });
        } else if (/data/i.test(info)) {
            headline = 'Encrypted 802.11 Data Frame';
            detail = `${len} B wireless payload`;
            explanation = `Layer-2 Wi-Fi data payload between ${src} and ${dst}. Content is link-encrypted unless decrypted with the network PSK.`;
            noiseKey = `wdata|${src}|${dst}`;
        }
        layers = ['L1 · Radio', 'L2 · IEEE 802.11'];
    } else if (bucket === 'DNS') {
        const q = meta.dns_query || (info.match(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)+\.?)\b/i) || [])[1] || '';
        const isResp = /response/i.test(info);
        const typeM = info.match(/\b(A|AAAA|PTR|TXT|MX|CNAME|SRV|HTTPS|SVCB|SOA)\b/);
        if (q) {
            headline = isResp ? `DNS reply for ${q}` : `Looking up ${q}`;
            const ipMatch = isResp ? info.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/) : null;
            detail = ipMatch ? `Resolved to ${ipMatch[1]}` : (typeM ? `${typeM[1]} record ${isResp ? 'response' : 'query'}` : (isResp ? 'Name resolution reply' : 'Name resolution query'));
            explanation = isResp
                ? `DNS server ${src} returned a ${typeM ? typeM[1] + ' ' : ''}record answer for "${q}" to ${dst}${ipMatch ? ` (pointing to ${ipMatch[1]})` : ''}.`
                : `Host ${src} asked DNS resolver ${dst} for the ${typeM ? typeM[1] + ' ' : ''}address of "${q}".`;
        } else {
            headline = isResp ? 'DNS Response' : 'DNS Query';
        }
        if (typeM) badges.push({ text: typeM[1], cls: '' });
        layers = ['L2 · Link', 'L3 · IP', 'L4 · UDP/53', 'L7 · DNS'];
    } else if (bucket === 'HTTP') {
        const method = (h && h.method) || (info.match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b/) || [])[1] || '';
        const host = (h && h.host) || '';
        const uri = (h && h.uri) || '';
        const status = meta.http_status || (info.match(/HTTP\/[\d.]+\s+(\d{3})/) || [])[1] || '';
        if (method) {
            headline = `${method} ${host}${uri || '/'}`;
            detail = pkt.credential ? 'Unencrypted auth / sensitive fields detected' : `Cleartext HTTP request to ${host || dst}`;
            explanation = pkt.credential
                ? `Security alert: cleartext HTTP ${method} request from ${src} to ${host || dst}${uri} transmits sensitive fields without TLS encryption.`
                : `Unencrypted HTTP ${method} request from ${src} targeting ${host || dst}${uri || '/'}. Anyone on the path can read headers and body.`;
            badges.push({ text: method, cls: 'vx-feed-badge--method' });
        } else if (status) {
            headline = `HTTP ${status} Response`;
            detail = info.replace(/^HTTP\/[\d.]+\s*/, '') || 'Server reply over cleartext HTTP';
            explanation = `Server ${src} answered ${dst} with status code ${status} over an unencrypted HTTP channel.`;
            badges.push({ text: status, cls: Number(status) >= 400 ? 'vx-feed-badge--warn' : 'vx-feed-badge--ok' });
        }
        if (pkt.credential) badges.push({ text: 'CLEARTEXT AUTH', cls: 'vx-feed-badge--danger' });
        layers = ['L2 · Link', 'L3 · IP', 'L4 · TCP/80', 'L7 · HTTP'];
    } else if (bucket === 'TLS') {
        const wSite = (pkt.web && pkt.web.website) || meta.tls_sni || meta.cert_san || '';
        const sni = meta.tls_sni || '';
        const pLabel = String(proto || '').toUpperCase().includes('QUIC') ? 'QUIC/HTTP3' : 'TLS';
        if (/client hello/i.test(info)) {
            headline = wSite ? `${pLabel} Client Hello → ${wSite}` : `${pLabel} Client Hello`;
            detail = 'Negotiating encrypted HTTPS session';
            explanation = wSite
                ? `Host ${src} initiated an encrypted HTTPS session to "${wSite}" (${dst}). The server name is visible during the handshake before encryption begins.`
                : `Host ${src} started a TLS handshake with ${dst} to agree on cipher suites and keys.`;
            badges.push({ text: 'HELLO', cls: '' });
        } else if (/server hello/i.test(info)) {
            headline = wSite ? `${pLabel} Server Hello ← ${wSite}` : `${pLabel} Server Hello`;
            detail = 'Selected cipher suite & certificate';
            explanation = `Server ${src}${wSite ? ` (${wSite})` : ''} replied to ${dst} with its chosen TLS cipher suite and encryption parameters.`;
        } else if (/certificate/i.test(info) && wSite) {
            headline = `${pLabel} Certificate · ${wSite}`;
            detail = 'Server identity certificate observed in handshake';
            explanation = `TLS server certificate identifies ${src} as "${wSite}".`;
            badges.push({ text: 'CERT', cls: 'vx-feed-badge--ok' });
        } else if (/application data/i.test(info) || pLabel === 'QUIC/HTTP3') {
            headline = wSite ? `HTTPS traffic · ${wSite}` : `Encrypted ${pLabel} Data`;
            detail = `${len} B encrypted payload${pkt.web && pkt.web.resolved_from ? ` · via ${pkt.web.resolved_from}` : ''}`;
            explanation = `Encrypted HTTPS traffic between ${src} and ${dst}${wSite ? ` (${wSite})` : ''}. Hostname resolved via ${pkt.web?.resolved_from || 'handshake'}.`;
            noiseKey = `tlsdata|${src}|${dst}|${wSite}`;
        } else if (wSite) {
            headline = `${pLabel} · ${wSite}`;
            detail = info || `${len} B encrypted session`;
        }
        layers = ['L2 · Link', 'L3 · IP', pLabel === 'QUIC/HTTP3' ? 'L4 · UDP/443' : 'L4 · TCP/443', `L6/7 · ${pLabel}`];
    } else if (bucket === 'ARP') {
        const whoM = info.match(/Who has\s+([\d.]+)\?\s*Tell\s+([\d.]+)/i);
        const isAtM = info.match(/([\d.]+)\s+is at\s+([0-9a-f:]+)/i);
        if (whoM || meta.arp_opcode === '1') {
            headline = whoM ? `Who has ${whoM[1]}? Tell ${whoM[2]}` : 'ARP Request';
            detail = 'Resolving IP address to MAC on LAN';
            explanation = `Broadcast Layer-2 question asking which device owns ${whoM ? whoM[1] : 'an IP address'}.`;
            badges.push({ text: 'WHO-HAS', cls: 'vx-feed-badge--warn' });
            noiseKey = whoM ? `arpq|${whoM[1]}|${whoM[2]}` : null;
        } else if (isAtM || meta.arp_opcode === '2') {
            headline = isAtM ? `${isAtM[1]} is at ${isAtM[2]}` : 'ARP Reply';
            detail = 'Announcing IP-to-MAC mapping';
            explanation = `Device ${src} announced an IP-to-MAC ownership record. Unexpected unsolicited replies can indicate ARP spoofing.`;
            badges.push({ text: 'IS-AT', cls: 'vx-feed-badge--ok' });
        }
        layers = ['L2 · Ethernet', 'L2.5 · ARP'];
    } else if (bucket === 'ICMP') {
        if (/echo \(ping\) request/i.test(info)) {
            headline = `Ping request → ${dst}`;
            detail = 'Testing host reachability';
        } else if (/echo \(ping\) reply/i.test(info)) {
            headline = `Ping reply ← ${src}`;
            detail = 'Host responded as reachable';
        } else {
            headline = `ICMP · ${info}`;
        }
        layers = ['L2 · Link', 'L3 · IP', 'L3 · ICMP'];
    } else if (bucket === 'TCP') {
        const portM = info.match(/(\d+)\s*[→>]\s*(\d+)/);
        const flagsM = info.match(/\[([^\]]+)\]/);
        const flags = flagsM ? flagsM[1] : '';
        const dstPort = portM ? portM[2] : '';
        if (flags.includes('SYN') && !flags.includes('ACK')) {
            headline = `Opening TCP connection to port ${dstPort || dst}`;
            detail = 'Three-way handshake initiated (SYN)';
            badges.push({ text: 'SYN', cls: '' });
        } else if (flags.includes('SYN') && flags.includes('ACK')) {
            headline = 'TCP connection accepted (SYN-ACK)';
            detail = portM ? `Port ${portM[1]} → ${portM[2]}` : 'Handshake step 2/3';
            badges.push({ text: 'SYN-ACK', cls: 'vx-feed-badge--ok' });
        } else if (flags.includes('RST')) {
            headline = 'TCP connection reset (RST)';
            detail = 'Stream abruptly closed or port refused';
            badges.push({ text: 'RST', cls: 'vx-feed-badge--danger' });
        } else if (flags.includes('FIN')) {
            headline = 'Closing TCP connection (FIN)';
            detail = 'Graceful stream teardown';
            badges.push({ text: 'FIN', cls: 'vx-feed-badge--warn' });
        } else {
            headline = portM ? `TCP stream · ${portM[1]} → ${portM[2]}` : 'TCP data / ACK';
            detail = flags ? `Flags [${flags}] · ${len} B` : `${len} B segment`;
            if (len <= 66) noiseKey = `tcpack|${src}|${dst}|${dstPort}`;
        }
        layers = ['L2 · Link', 'L3 · IP', 'L4 · TCP'];
    } else if (bucket === 'UDP') {
        const portM = info.match(/(\d+)\s*[→>]\s*(\d+)/);
        headline = portM ? `UDP datagram · ${portM[1]} → ${portM[2]}` : 'UDP datagram';
        detail = `${len} B connectionless payload`;
        layers = ['L2 · Link', 'L3 · IP', 'L4 · UDP'];
    }

    if (!layers.length) layers = ['L2 · Frame', proto];
    return { bucket, headline, detail, explanation, badges, noiseKey, layers, len };
}

function renderSparkline() {
    const svg = document.getElementById('pktSparkline');
    if (!svg) return;
    const bins = appState.packetBurstBins;
    const max = Math.max(4, ...bins);
    const w = 260, h = 28, pad = 2;
    const step = w / (bins.length - 1);
    const pts = bins.map((v, i) => `${(i * step).toFixed(1)},${(h - pad - (v / max) * (h - pad * 2)).toFixed(1)}`);
    const area = `M0,${h} L${pts.join(' L')} L${w},${h} Z`;
    const line = `M${pts.join(' L')}`;
    svg.innerHTML = `
        <defs><linearGradient id="vxSparkGrad" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.34"/>
            <stop offset="100%" stop-color="var(--accent)" stop-opacity="0.02"/>
        </linearGradient></defs>
        <path d="${area}" fill="url(#vxSparkGrad)"></path>
        <path d="${line}" fill="none" stroke="var(--accent)" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"></path>
    `;
}

function renderStatsBar() {
    const s = appState.liveStats;
    ['Total','DNS','HTTP','TLS','ARP','TCP','UDP','Creds'].forEach((k) => {
        const el = document.getElementById(`st${k}`);
        if (!el) return;
        const val = k === 'Total' ? s.total : k === 'Creds' ? s.creds : s[k];
        el.textContent = Number(val || 0).toLocaleString();
    });
    const now = Date.now();
    appState.packetRecentTimes = appState.packetRecentTimes.filter((t) => now - t < 2000);
    const rateEl = document.getElementById('stRate');
    if (rateEl) rateEl.textContent = (appState.packetRecentTimes.length / 2).toFixed(0);
    const avgEl = document.getElementById('stAvgLen');
    if (avgEl) avgEl.textContent = s.total ? `${Math.round(appState.packetTotalBytes / s.total)} B` : '0 B';
    const hostEl = document.getElementById('stHosts');
    if (hostEl) hostEl.textContent = appState.packetUniqueHosts.size.toLocaleString();
    const siteEl = document.getElementById('stWebsites');
    if (siteEl) siteEl.textContent = appState.visitedWebsites.size.toLocaleString();
    const byteEl = document.getElementById('stBytes');
    if (byteEl) byteEl.textContent = formatBytes(appState.packetTotalBytes);
    renderSparkline();

    const bar = document.getElementById('protoDistBar');
    if (!bar) return;
    if (!s.total) { bar.innerHTML = ''; return; }
    const keys = ['DNS','HTTP','TLS','ARP','WIFI','EAPOL','TCP','UDP','OTHER'];
    const sum = keys.reduce((a, k) => a + (s[k] || 0), 0) || s.total;
    bar.innerHTML = keys.filter((k) => s[k] > 0).map((k) => `<div class="vx-proto-seg ${k}" style="width:${((s[k] / sum) * 100).toFixed(2)}%" title="${k}: ${s[k]}"></div>`).join('');
}

// Tick burst sparkline bin every 1s
setInterval(() => {
    if (appState.packetPaused) return;
    appState.packetBurstBins.shift();
    appState.packetBurstBins.push(0);
    if (appState.currentView === 'mitm') {
        renderSparkline();
        const now = Date.now();
        appState.packetRecentTimes = appState.packetRecentTimes.filter((t) => now - t < 2000);
        const rateEl = document.getElementById('stRate');
        if (rateEl) rateEl.textContent = (appState.packetRecentTimes.length / 2).toFixed(0);
    }
}, 1000);

function schedulePacketViewRefresh() {
    if (appState.packetRenderTimer) return;
    appState.packetRenderTimer = setTimeout(() => {
        appState.packetRenderTimer = null;
        if (!appState.packetPaused) {
            renderStatsBar();
            updateCaptureDigest();
            if (appState.packetViewMode === 'flow') renderFlowMap();
            else if (appState.packetViewMode === 'web') renderWebTrafficView();
            else if (appState.packetViewMode === 'feed' && appState.packetCollapseNoise) rebuildPacketFeed();
        }
    }, 200);
}

function getPacketWebInfo(pkt) {
    if (pkt && pkt.web && typeof pkt.web === 'object') return pkt.web;
    const m = (pkt && pkt.meta) || {};
    const h = (pkt && pkt.http) || {};
    const pUp = String((pkt && pkt.proto) || '').toUpperCase();
    const info = String((pkt && pkt.info) || '');
    const isHttp = (pUp.includes('HTTP') && !pUp.includes('TLS') && !pUp.includes('SSL')) || Boolean(h.method || h.host);
    const isTlsSni = Boolean(m.tls_sni) || (pUp.includes('TLS') && /client hello/i.test(info));
    const isDns = Boolean(m.dns_query) || pUp.includes('DNS');
    const isBrowser = Boolean(isHttp || isTlsSni || isDns);
    let kind = '';
    if (pkt && pkt.credential) kind = 'login';
    else if (isHttp) kind = 'http';
    else if (isTlsSni) kind = 'https';
    else if (isDns) kind = 'dns';
    const website = h.host || m.tls_sni || m.dns_query || '';
    const url = m.full_uri || (h.host ? `http://${h.host}${h.uri || '/'}` : (m.tls_sni ? `https://${m.tls_sni}/` : ''));
    return {
        is_browser: isBrowser, kind, website, url,
        browser: '', method: h.method || '', status: m.http_status || '',
        referer: m.referer || '', dns_answer: m.dns_answer || '',
        is_login: Boolean(pkt && pkt.credential),
    };
}

socket.on('bc_packet', (pkt) => {
    appState.packets.push(pkt);
    if (appState.packets.length > MAX_PACKETS) appState.packets.shift();

    const cat = getProtoBucket(pkt.proto);
    const w = getPacketWebInfo(pkt);
    // Preserve all credential hits, HTTP, browser/web, and EAPOL handshake packets so busy traffic never evicts them
    if (pkt.credential || cat === 'HTTP' || cat === 'EAPOL' || w.is_browser) {
        appState.retainedPackets.set(String(pkt.num), pkt);
        if (appState.retainedPackets.size > 2500) {
            const firstNonCred = Array.from(appState.retainedPackets.entries()).find(([, p]) => !p.credential);
            if (firstNonCred) appState.retainedPackets.delete(firstNonCred[0]);
        }
    }

    if (w.is_browser && w.website) {
        const key = w.website.toLowerCase();
        const prev = appState.visitedWebsites.get(key) || {
            domain: w.website, count: 0, kind: w.kind || 'dns', lastUrl: w.url || '', hasLogin: false,
        };
        prev.count += 1;
        if (w.is_login) { prev.hasLogin = true; prev.kind = 'login'; }
        else if (!prev.hasLogin && (w.kind === 'http' || (w.kind === 'https' && prev.kind === 'dns'))) prev.kind = w.kind;
        if (w.url) prev.lastUrl = w.url;
        appState.visitedWebsites.set(key, prev);
    }

    appState.liveStats.total += 1;
    appState.liveStats[cat] = (appState.liveStats[cat] || 0) + 1;
    if (pkt.credential) appState.liveStats.creds += 1;
    appState.packetTotalBytes += parseInt(pkt.length, 10) || 0;
    if (pkt.src) appState.packetUniqueHosts.add(pkt.src);
    if (pkt.dst) appState.packetUniqueHosts.add(pkt.dst);
    appState.packetRecentTimes.push(Date.now());
    appState.packetBurstBins[appState.packetBurstBins.length - 1] += 1;

    updateSidebarPulse();
    if (!appState.packetPaused && packetMatchesFilter(pkt)) {
        if (appState.packetViewMode === 'table') appendPacketRow(pkt);
        else if (appState.packetViewMode === 'feed' && !appState.packetCollapseNoise) appendFeedCard(pkt, 1);
    }
    schedulePacketViewRefresh();
});
socket.on('bc_host_resolved', (d) => {
    const ip = (d && d.ip) || '';
    const hostname = (d && d.hostname) || '';
    const srcTag = (d && d.source) || 'PTR';
    if (!ip || !hostname) return;
    let updated = 0;
    const patchPkt = (p) => {
        if (!p || (p.src !== ip && p.dst !== ip)) return;
        if (!p.web) p.web = {};
        if (p.web.website) return;
        const pUp = String(p.proto || '').toUpperCase();
        const isHttps = pUp.includes('TLS') || pUp.includes('SSL') || pUp.includes('QUIC') || /443/.test(p.info || '');
        p.web.website = hostname;
        p.web.resolved_from = srcTag;
        p.web.is_browser = true;
        if (!p.web.kind) p.web.kind = isHttps ? 'https' : 'http';
        if (!p.web.url) p.web.url = `${isHttps ? 'https' : 'http'}://${hostname}/`;
        appState.retainedPackets.set(String(p.num), p);
        updated += 1;
    };
    appState.packets.forEach(patchPkt);
    appState.retainedPackets.forEach(patchPkt);
    if (updated > 0) {
        const key = hostname.toLowerCase();
        const prev = appState.visitedWebsites.get(key) || {
            domain: hostname, count: 0, kind: 'https', lastUrl: `https://${hostname}/`, hasLogin: false,
        };
        prev.count += updated;
        appState.visitedWebsites.set(key, prev);
        schedulePacketViewRefresh();
    }
});

socket.on('bc_sniffer_stats', (d) => {
    const ps = d.proto_stats || {};
    appState.liveStats = {
        ...appState.liveStats,
        total: d.packet_count || 0,
        DNS: ps.DNS || 0, HTTP: ps.HTTP || 0, TLS: ps.TLS || 0, ARP: ps.ARP || 0,
        TCP: ps.TCP || 0, UDP: ps.UDP || 0,
        OTHER: (ps.ICMP || 0) + (ps.DHCP || 0) + (ps.OTHER || 0),
        creds: d.credentials_count || 0,
    };
    renderStatsBar();
});
function getPacketPool() {
    if (appState.packetViewMode === 'web' || ['WEB', 'HTTP', 'CRED', 'EAPOL', 'DNS', 'TLS'].includes(appState.packetProtoFilter)) {
        const merged = new Map();
        appState.retainedPackets.forEach((p, k) => merged.set(k, p));
        appState.packets.forEach((p) => merged.set(String(p.num), p));
        return Array.from(merged.values()).sort((a, b) => (parseInt(a.num, 10) || 0) - (parseInt(b.num, 10) || 0));
    }
    return appState.packets;
}
function packetMatchesFilter(pkt) {
    if (appState.packetProtoFilter !== 'ALL') {
        const f = appState.packetProtoFilter;
        const pUp = String(pkt.proto || '').toUpperCase();
        const b = getProtoBucket(pkt.proto);
        const w = getPacketWebInfo(pkt);
        if (f === 'WEB') {
            if (!w.is_browser) return false;
        } else if (f === 'CRED') {
            if (!pkt.credential) return false;
        } else if (f === 'HTTP') {
            const isHttp = (pUp.includes('HTTP') && !pUp.includes('TLS') && !pUp.includes('SSL'))
                || Boolean(pkt.http && (pkt.http.method || pkt.http.host))
                || w.kind === 'http' || w.kind === 'login';
            if (!isHttp) return false;
        } else if (f === 'TLS') {
            const isTls = pUp.includes('TLS') || pUp.includes('SSL') || pUp.includes('QUIC') || w.kind === 'https';
            if (!isTls) return false;
        } else if (f === 'DNS') {
            const isDns = pUp.includes('DNS') || pUp.includes('MDNS') || pUp.includes('LLMNR') || Boolean(pkt.meta && pkt.meta.dns_query);
            if (!isDns) return false;
        } else if (f === 'UDP') {
            if (!(pUp.includes('UDP') || pUp.includes('QUIC'))) return false;
        } else if (f === '802.11') {
            if (b !== 'WIFI') return false;
        } else if (f === 'EAPOL') {
            if (b !== 'EAPOL') return false;
        } else if (!pUp.includes(f)) {
            return false;
        }
    }
    if (appState.packetSearch) {
        const m = pkt.meta || {};
        const w = getPacketWebInfo(pkt);
        const extra = `${w.website || ''} ${w.url || ''} ${w.browser || ''} ${w.resolved_from || ''} ${w.location || ''} ${m.dns_query || ''} ${m.dns_answer || ''} ${m.tls_sni || ''} ${m.cert_san || ''} ${m.location || ''} ${m.wlan_ssid || ''} ${pkt.http ? `${pkt.http.host || ''} ${pkt.http.method || ''} ${pkt.http.uri || ''} ${pkt.http.body_preview_masked || ''}` : ''}`;
        if (!`${pkt.num} ${pkt.src} ${pkt.dst} ${pkt.proto} ${pkt.info} ${extra}`.toLowerCase().includes(appState.packetSearch)) return false;
    }
    return true;
}

function setPacketViewMode(mode) {
    appState.packetViewMode = mode;
    ['feed', 'web', 'flow', 'table'].forEach((m) => {
        const btn = document.getElementById(`viewMode${m.charAt(0).toUpperCase() + m.slice(1)}`);
        if (btn) {
            btn.classList.toggle('active', m === mode);
            btn.setAttribute('aria-selected', String(m === mode));
        }
    });
    const feedEl = document.getElementById('packetFeed');
    const webEl  = document.getElementById('packetWebWrap');
    const flowEl = document.getElementById('packetFlowMap');
    const tblEl  = document.getElementById('packetTableWrap');
    if (feedEl) feedEl.style.display = mode === 'feed' ? 'flex' : 'none';
    if (webEl)  webEl.style.display  = mode === 'web'  ? 'flex' : 'none';
    if (flowEl) flowEl.style.display = mode === 'flow' ? 'block' : 'none';
    if (tblEl)  tblEl.style.display  = mode === 'table' ? 'block' : 'none';
    const grpBtn = document.getElementById('btnPacketCollapse');
    if (grpBtn) grpBtn.style.display = mode === 'feed' ? 'inline-flex' : 'none';
    rebuildActivePacketView();
}

function renderWebTrafficView() {
    const sitesBar = document.getElementById('webSitesBar');
    const feed = document.getElementById('packetWebFeed');
    const caption = document.getElementById('streamViewCaption');
    if (!sitesBar || !feed) return;

    // 1. Visited Websites Strip
    const sites = Array.from(appState.visitedWebsites.values())
        .sort((a, b) => (b.hasLogin - a.hasLogin) || (b.count - a.count));
    if (sites.length) {
        sitesBar.innerHTML = `<span class="vx-web-sites-label">Visited Websites (${sites.length})</span>` +
            sites.slice(0, 40).map((s) => `
                <button type="button" class="vx-site-chip is-${s.kind || 'dns'}" data-site="${escapeHtml(s.domain)}" title="${escapeHtml(s.lastUrl || s.domain)} — click to filter">
                    <span>${s.hasLogin ? '⚑ ' : ''}${escapeHtml(s.domain)}</span>
                    <span class="vx-site-chip__n">${s.count}</span>
                </button>`).join('');
        sitesBar.querySelectorAll('[data-site]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const dom = (btn.getAttribute('data-site') || '').trim();
                const isSame = appState.packetSearch === dom.toLowerCase();
                const next = isSame ? '' : dom;
                const inp = document.getElementById('pktSearchInput');
                if (inp) inp.value = next;
                appState.packetSearch = next.toLowerCase();
                updateFilterResetButton();
                renderWebTrafficView();
            });
        });
    } else {
        sitesBar.innerHTML = '<span class="vx-web-sites-label">Visited Websites</span><span class="vx-label-muted">Waiting for HTTP, HTTPS (SNI), or DNS browser activity…</span>';
    }

    // 2. Browser-Only Cards (HTTP URLs, HTTPS SNI websites, DNS lookups, Login Alerts)
    const list = getPacketPool().filter((p) => getPacketWebInfo(p).is_browser && packetMatchesFilter(p));
    if (caption) caption.textContent = `${list.length} browser/web events · ${sites.length} site(s)`;
    if (!list.length) {
        feed.innerHTML = '<div class="vx-empty">No browser/web requests match yet. Browse a site or click the <strong>Browser / Web</strong> filter preset on Live Stream.</div>';
        return;
    }

    const kindMeta = {
        login: { label: 'LOGIN / AUTH DETECTED', cls: 'vx-feed-badge--danger' },
        http:  { label: 'HTTP', cls: 'vx-feed-badge--ok' },
        https: { label: 'HTTPS / TLS', cls: 'vx-feed-badge--method' },
        dns:   { label: 'DNS REQUEST', cls: '' },
    };
    feed.innerHTML = list.slice(-260).reverse().map((pkt) => {
        const w = getPacketWebInfo(pkt);
        const k = w.is_login ? 'login' : (w.kind || 'dns');
        const km = kindMeta[k] || kindMeta.dns;
        const siteTitle = w.website || pkt.dst || 'Unknown host';
        const selCls = String(appState.inspectedPacketNum) === String(pkt.num) ? 'selected' : '';
        const urlBlock = w.url
            ? `<div class="vx-web-url"><span>${escapeHtml(w.url)}</span><button type="button" class="vx-chip" data-copy-url="${escapeHtml(w.url)}" onclick="event.stopPropagation()">Copy URL</button></div>`
            : '';
        const methodPill = w.method ? `<span class="vx-feed-badge vx-feed-badge--method">${escapeHtml(w.method)}</span>` : '';
        const statusPill = w.status ? `<span class="vx-feed-badge ${Number(w.status) >= 400 ? 'vx-feed-badge--warn' : 'vx-feed-badge--ok'}">${escapeHtml(w.status)}</span>` : '';
        const srcPill = w.resolved_from ? `<span class="vx-feed-badge" title="Hostname resolved via ${escapeHtml(w.resolved_from)}">${escapeHtml(w.resolved_from)}</span>` : '';
        const browserTag = w.browser ? `<span>Browser: <strong>${escapeHtml(w.browser)}</strong></span>` : '';
        const dnsAnsTag = w.dns_answer ? `<span>→ <strong>${escapeHtml(w.dns_answer)}</strong></span>` : '';
        const locTag = w.location ? `<span title="${escapeHtml(w.location)}">↳ ${escapeHtml(w.location.slice(0, 56))}</span>` : '';
        const refTag = w.referer ? `<span title="${escapeHtml(w.referer)}">Ref: ${escapeHtml(w.referer.slice(0, 48))}</span>` : '';
        const expFields = (pkt.exposed_fields || []).slice(0, 4).map((f) => `<span class="vx-feed-badge vx-feed-badge--danger">${escapeHtml(f.name)}=${escapeHtml(f.masked || '***')}</span>`).join('');
        return `
            <div class="vx-web-card is-${k} ${selCls}" data-num="${escapeHtml(pkt.num)}">
                <div class="vx-web-card__top">
                    <span class="vx-feed-badge ${km.cls}">${km.label}</span>
                    ${methodPill}${statusPill}${srcPill}
                    <span class="vx-web-site">${escapeHtml(siteTitle)}</span>
                    ${expFields}
                    <span class="vx-mono" style="margin-left:auto;font-size:0.65rem;color:var(--text-3);">#${escapeHtml(pkt.num)} · ${escapeHtml(pkt.time)}s</span>
                </div>
                ${urlBlock}
                <div class="vx-web-card__meta">
                    <span>${escapeHtml(pkt.src || '—')} → ${escapeHtml(pkt.dst || '—')}</span>
                    ${dnsAnsTag}
                    ${locTag}
                    ${browserTag}
                    ${refTag}
                    <span>${escapeHtml(pkt.length || 0)} B</span>
                </div>
            </div>`;
    }).join('');

    feed.querySelectorAll('.vx-web-card').forEach((card) => {
        const n = card.getAttribute('data-num');
        card.addEventListener('click', () => inspectPacket(n));
        card.addEventListener('dblclick', () => { inspectPacket(n); openDeepPacketModal('dissect'); });
    });
    feed.querySelectorAll('[data-copy-url]').forEach((btn) => {
        btn.addEventListener('click', (e) => {
            e.stopPropagation();
            navigator.clipboard.writeText(btn.getAttribute('data-copy-url') || '');
            showToast('Copied URL', 'Website address copied to clipboard', 'success', 1600);
        });
    });
}
function togglePacketCollapse() {
    appState.packetCollapseNoise = !appState.packetCollapseNoise;
    document.getElementById('btnPacketCollapse')?.classList.toggle('active', appState.packetCollapseNoise);
    rebuildActivePacketView();
}
function togglePacketPause() {
    appState.packetPaused = !appState.packetPaused;
    const btn = document.getElementById('btnPacketPause');
    if (btn) {
        btn.classList.toggle('active', appState.packetPaused);
        btn.textContent = appState.packetPaused ? 'Resume' : 'Pause';
    }
    if (!appState.packetPaused) rebuildActivePacketView();
}

function appendFeedCard(pkt, groupCount = 1) {
    const feed = document.getElementById('packetFeed'); if (!feed) return;
    feed.querySelector('.vx-empty')?.remove();
    const d = decodePacketHuman(pkt);
    const iconKey = pkt.credential ? 'CRED' : d.bucket;
    const lenPct = Math.min(100, Math.max(8, Math.round((d.len / 1500) * 100)));
    const card = document.createElement('div');
    card.className = `vx-feed-card ${pkt.credential ? 'cred-hit' : ''} ${String(appState.inspectedPacketNum) === String(pkt.num) ? 'selected' : ''}`;
    card.dataset.proto = d.bucket;
    card.dataset.num = pkt.num;
    card.onclick = () => inspectPacket(pkt.num);
    card.ondblclick = () => { inspectPacket(pkt.num); openDeepPacketModal('dissect'); };
    const badgesHtml = d.badges.map((b) => `<span class="vx-feed-badge ${b.cls}">${escapeHtml(b.text)}</span>`).join('');
    card.innerHTML = `
        <div class="vx-feed-icon">${PROTO_ICONS[iconKey] || PROTO_ICONS.OTHER}</div>
        <div class="vx-feed-main">
            <div class="vx-feed-top">
                <span class="vx-feed-badge">${escapeHtml(pkt.proto || d.bucket)}</span>
                ${badgesHtml}
                <span class="vx-feed-headline" title="${escapeHtml(d.headline)}">${escapeHtml(d.headline)}</span>
                ${groupCount > 1 ? `<span class="vx-count-pill" title="Collapsed ${groupCount} repetitive frames">×${groupCount}</span>` : ''}
            </div>
            <div class="vx-feed-sub">
                <span class="vx-feed-route">
                    <span class="vx-feed-host" title="${escapeHtml(pkt.src)}">${escapeHtml(pkt.src || '—')}</span>
                    <span class="vx-feed-arrow">→</span>
                    <span class="vx-feed-host" title="${escapeHtml(pkt.dst)}">${escapeHtml(pkt.dst || '—')}</span>
                </span>
                ${d.detail ? `<span class="vx-feed-detail">· ${escapeHtml(d.detail)}</span>` : ''}
            </div>
        </div>
        <div class="vx-feed-right">
            <div class="vx-feed-meta-row"><span>#${escapeHtml(pkt.num)}</span><span>·</span><span>${escapeHtml(pkt.time)}s</span></div>
            <div class="vx-len-meter" title="${d.len} bytes">
                <span class="vx-len-track"><span class="vx-len-fill" style="width:${lenPct}%"></span></span>
                <span>${d.len} B</span>
            </div>
        </div>
    `;
    feed.appendChild(card);
    while (feed.children.length > 400) feed.removeChild(feed.firstChild);
    if (appState.autoScrollPackets) feed.scrollTop = feed.scrollHeight;
}

function rebuildPacketFeed() {
    const feed = document.getElementById('packetFeed'); if (!feed) return;
    feed.innerHTML = '';
    const filtered = getPacketPool().filter(packetMatchesFilter);
    const caption = document.getElementById('streamViewCaption');
    if (!filtered.length) {
        feed.innerHTML = '<div class="vx-empty">No packets match current filter.</div>';
        if (caption) caption.textContent = '0 frames displayed';
        return;
    }
    let items;
    if (appState.packetCollapseNoise) {
        items = [];
        for (const pkt of filtered) {
            const d = decodePacketHuman(pkt);
            const prev = items[items.length - 1];
            if (d.noiseKey && prev && prev.noiseKey === d.noiseKey && !pkt.credential) {
                prev.count += 1;
                prev.pkt = pkt;
            } else {
                items.push({ pkt, count: 1, noiseKey: d.noiseKey });
            }
        }
        const sliced = items.slice(-400);
        sliced.forEach((it) => appendFeedCard(it.pkt, it.count));
        if (caption) caption.textContent = `${filtered.length} frames → ${items.length} readable events`;
    } else {
        const sliced = filtered.slice(-400);
        sliced.forEach((pkt) => appendFeedCard(pkt, 1));
        if (caption) caption.textContent = `${sliced.length} of ${filtered.length} frames`;
    }
}

function renderFlowMap() {
    const svg = document.getElementById('flowTopologySvg');
    const convList = document.getElementById('flowConvList');
    const convCount = document.getElementById('flowConvCount');
    const caption = document.getElementById('streamViewCaption');
    if (!svg || !convList) return;

    const filtered = getPacketPool().filter(packetMatchesFilter);
    if (caption) caption.textContent = `${filtered.length} frames mapped`;
    if (!filtered.length) {
        svg.innerHTML = '<text x="320" y="190" text-anchor="middle" fill="var(--text-3)" font-size="13" font-family="var(--font-mono)">No traffic to visualize yet</text>';
        convList.innerHTML = '<div class="vx-empty">Waiting for packets to map conversations…</div>';
        if (convCount) convCount.textContent = '0 pairs';
        return;
    }

    const hostWeight = new Map();
    const pairMap = new Map();
    for (const pkt of filtered) {
        const isNoTa = !pkt.src && /acknowledgement|clear-to-send|ack|cts/i.test(pkt.info || '');
        const a = pkt.src || (isNoTa ? 'Radio ACK/CTS' : '(broadcast)');
        const b = pkt.dst || '(broadcast)';
        const bytes = parseInt(pkt.length, 10) || 0;
        const bucket = getProtoBucket(pkt.proto);
        hostWeight.set(a, (hostWeight.get(a) || 0) + 1);
        hostWeight.set(b, (hostWeight.get(b) || 0) + 1);
        const key = a < b ? `${a}|${b}` : `${b}|${a}`;
        let p = pairMap.get(key);
        if (!p) {
            p = { a: a < b ? a : b, b: a < b ? b : a, count: 0, bytes: 0, protos: {} };
            pairMap.set(key, p);
        }
        p.count += 1;
        p.bytes += bytes;
        p.protos[bucket] = (p.protos[bucket] || 0) + 1;
    }

    const pairs = Array.from(pairMap.values()).sort((x, y) => y.count - x.count);
    const maxPair = pairs[0]?.count || 1;
    if (convCount) convCount.textContent = `${pairs.length} pairs`;

    // Top 10 talkers arranged around an ellipse
    const topHosts = Array.from(hostWeight.entries()).sort((x, y) => y[1] - x[1]).slice(0, 10).map(([h]) => h);
    const hostPos = new Map();
    const cx = 320, cy = 190, rx = 225, ry = 132;
    topHosts.forEach((h, idx) => {
        const ang = (idx / Math.max(1, topHosts.length)) * Math.PI * 2 - Math.PI / 2;
        hostPos.set(h, { x: cx + Math.cos(ang) * rx, y: cy + Math.sin(ang) * ry, w: hostWeight.get(h) || 1 });
    });
    const maxHostW = Math.max(1, ...topHosts.map((h) => hostWeight.get(h) || 1));

    const dominantProto = (p) => Object.entries(p.protos).sort((x, y) => y[1] - x[1])[0]?.[0] || 'OTHER';
    const shortHost = (h) => h.length > 18 ? `${h.slice(0, 16)}…` : h;

    let edgesSvg = '';
    pairs.slice(0, 22).forEach((p) => {
        const pa = hostPos.get(p.a), pb = hostPos.get(p.b);
        if (!pa || !pb) return;
        const dom = dominantProto(p);
        const col = PROTO_HEX[dom] || 'var(--accent)';
        const sw = (1.2 + (p.count / maxPair) * 4.5).toFixed(2);
        const op = (0.35 + (p.count / maxPair) * 0.6).toFixed(2);
        // Slight quadratic curve toward center for clean separation
        const mx = (pa.x + pb.x) / 2 + (cx - (pa.x + pb.x) / 2) * 0.18;
        const my = (pa.y + pb.y) / 2 + (cy - (pa.y + pb.y) / 2) * 0.18;
        edgesSvg += `<path class="vx-topo-edge" data-host="${escapeHtml(p.a)}" d="M${pa.x.toFixed(1)},${pa.y.toFixed(1)} Q${mx.toFixed(1)},${my.toFixed(1)} ${pb.x.toFixed(1)},${pb.y.toFixed(1)}" stroke="${col}" stroke-width="${sw}" fill="none" opacity="${op}"><title>${escapeHtml(p.a)} ⇄ ${escapeHtml(p.b)} · ${p.count} pkts (${formatBytes(p.bytes)})</title></path>`;
    });

    let nodesSvg = '';
    topHosts.forEach((h) => {
        const pos = hostPos.get(h);
        const r = 10 + (pos.w / maxHostW) * 10;
        const isBroadcast = /broadcast|ff:ff:ff|multicast/i.test(h);
        const fill = isBroadcast ? 'var(--warn-soft)' : 'var(--bg-elevated)';
        const stroke = isBroadcast ? 'var(--warn)' : 'var(--accent)';
        const ly = pos.y < cy ? pos.y - r - 8 : pos.y + r + 14;
        nodesSvg += `
            <g class="vx-topo-node" data-host="${escapeHtml(h)}">
                <title>${escapeHtml(h)} (${pos.w} packets) — click to filter</title>
                <circle class="node-ring" cx="${pos.x.toFixed(1)}" cy="${pos.y.toFixed(1)}" r="${r.toFixed(1)}" fill="${fill}" stroke="${stroke}" stroke-width="2"/>
                <text x="${pos.x.toFixed(1)}" y="${(pos.y + 3).toFixed(1)}" text-anchor="middle" fill="var(--text-1)" font-size="8.5" font-weight="700" font-family="var(--font-mono)">${pos.w}</text>
                <text x="${pos.x.toFixed(1)}" y="${ly.toFixed(1)}" text-anchor="middle" fill="var(--text-2)" font-size="10" font-family="var(--font-mono)">${escapeHtml(shortHost(h))}</text>
            </g>`;
    });
    svg.innerHTML = edgesSvg + nodesSvg;
    svg.querySelectorAll('[data-host]').forEach((el) => {
        el.addEventListener('click', () => filterByHost(el.getAttribute('data-host') || ''));
    });

    convList.innerHTML = pairs.slice(0, 14).map((p) => {
        const dom = dominantProto(p);
        const col = PROTO_HEX[dom] || 'var(--accent)';
        const pct = Math.max(6, Math.round((p.count / maxPair) * 100));
        const pBadges = Object.keys(p.protos).slice(0, 3).map((k) => `<span class="vx-feed-badge">${escapeHtml(k)}</span>`).join('');
        return `
            <div class="vx-conv-item" data-host="${escapeHtml(p.a)}">
                <div class="vx-conv-pair">
                    <span class="hosts" title="${escapeHtml(p.a)} ⇄ ${escapeHtml(p.b)}">${escapeHtml(shortHost(p.a))} ⇄ ${escapeHtml(shortHost(p.b))}</span>
                    <span style="color:var(--text-3);flex-shrink:0;">${p.count} pkts</span>
                </div>
                <div class="vx-conv-bar"><div class="vx-conv-bar__fill" style="width:${pct}%;background:${col}"></div></div>
                <div class="vx-conv-meta">
                    <div class="vx-conv-protos">${pBadges}</div>
                    <span>${formatBytes(p.bytes)}</span>
                </div>
            </div>`;
    }).join('');
    convList.querySelectorAll('[data-host]').forEach((el) => {
        el.addEventListener('click', () => filterByHost(el.getAttribute('data-host') || ''));
    });
}

function filterByHost(host) {
    const inp = document.getElementById('pktSearchInput');
    if (inp) inp.value = host;
    appState.packetSearch = String(host || '').toLowerCase();
    setPacketViewMode('feed');
    showToast('Filtered by Host', `Showing frames matching ${host}`, 'info', 2000);
}

function appendPacketRow(pkt) {
    const body = document.getElementById('packetBody'); if (!body) return;
    body.querySelector('.vx-empty')?.remove();
    const d = decodePacketHuman(pkt);
    const row = document.createElement('div');
    row.className = `vx-pkt-row ${pkt.credential ? 'cred-hit' : ''} ${String(appState.inspectedPacketNum) === String(pkt.num) ? 'selected' : ''}`;
    row.dataset.proto = d.bucket;
    row.dataset.num = pkt.num;
    row.onclick = () => inspectPacket(pkt.num);
    row.ondblclick = () => { inspectPacket(pkt.num); openDeepPacketModal('dissect'); };
    const infoDisplay = d.headline || pkt.info;
    row.innerHTML = `<span class="num">${escapeHtml(pkt.num)}</span><span class="time">${escapeHtml(pkt.time)}</span><span title="${escapeHtml(pkt.src)}">${escapeHtml(pkt.src)}</span><span title="${escapeHtml(pkt.dst)}">${escapeHtml(pkt.dst)}</span><span class="proto">${escapeHtml(pkt.proto)}</span><span>${escapeHtml(pkt.length)}</span><span title="${escapeHtml(pkt.info)}">${pkt.credential ? '⚑ ' : ''}${escapeHtml(infoDisplay)}</span>`;
    body.appendChild(row);
    while (body.children.length > MAX_DOM_PACKETS) body.removeChild(body.firstChild);
    if (appState.autoScrollPackets) body.scrollTop = body.scrollHeight;
}
function rebuildPacketTable() {
    const body = document.getElementById('packetBody'); if (!body) return; body.innerHTML = '';
    const filtered = getPacketPool().filter(packetMatchesFilter);
    const list = filtered.slice(-MAX_DOM_PACKETS);
    const caption = document.getElementById('streamViewCaption');
    if (caption) caption.textContent = `${list.length} of ${filtered.length} frames`;
    if (!list.length) { body.innerHTML = '<div class="vx-empty">No packets match current filter.</div>'; return; }
    list.forEach(appendPacketRow);
}
function rebuildActivePacketView() {
    if (appState.packetViewMode === 'web') renderWebTrafficView();
    else if (appState.packetViewMode === 'flow') renderFlowMap();
    else if (appState.packetViewMode === 'table') rebuildPacketTable();
    else rebuildPacketFeed();
}
function setPacketProtoFilter(proto, btnEl) { appState.packetProtoFilter = proto; document.querySelectorAll('.vx-filter-pill').forEach((b) => b.classList.remove('active')); btnEl?.classList.add('active'); updateFilterResetButton(); rebuildActivePacketView(); }
function onPacketSearchChange() { appState.packetSearch = (document.getElementById('pktSearchInput')?.value || '').trim().toLowerCase(); updateFilterResetButton(); rebuildActivePacketView(); }
function togglePacketAutoScroll() { appState.autoScrollPackets = !appState.autoScrollPackets; document.getElementById('btnPacketScroll')?.classList.toggle('active', appState.autoScrollPackets); }
function clearPacketView() {
    appState.packets = [];
    appState.retainedPackets = new Map();
    appState.liveStats = { total:0,DNS:0,HTTP:0,TLS:0,ARP:0,WIFI:0,EAPOL:0,ICMP:0,TCP:0,UDP:0,OTHER:0,creds:0 };
    appState.packetBurstBins = new Array(28).fill(0);
    appState.packetTotalBytes = 0;
    appState.packetUniqueHosts = new Set();
    appState.visitedWebsites = new Map();
    appState.packetRecentTimes = [];
    renderStatsBar();
    updateCaptureDigest();
    closePacketInspector();
    const feed = document.getElementById('packetFeed');
    if (feed) feed.innerHTML = '<div class="vx-empty">Start a live stream or replay a workspace capture to see a human-readable packet story.</div>';
    const webFeed = document.getElementById('packetWebFeed');
    if (webFeed) webFeed.innerHTML = '<div class="vx-empty">Browser-only mode filters out raw TCP/UDP/ARP/802.11 noise and highlights visited websites, HTTP URLs, DNS lookups, and login attempts.</div>';
    const sitesBar = document.getElementById('webSitesBar');
    if (sitesBar) sitesBar.innerHTML = '<span class="vx-web-sites-label">Visited Websites</span><span class="vx-label-muted">Waiting for HTTP, HTTPS (SNI), or DNS browser activity…</span>';
    const body = document.getElementById('packetBody');
    if (body) body.innerHTML = '<div class="vx-empty">Start a live stream or replay a workspace capture.</div>';
    const caption = document.getElementById('streamViewCaption');
    if (caption) caption.textContent = '0 frames displayed';
    if (appState.packetViewMode === 'flow') renderFlowMap();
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
    const d = decodePacketHuman(pkt);
    appState.inspectedPacketNum = pktNum;
    appState.inspectorRevealSecrets = false;
    window._v2InspectedPkt = pkt;
    document.querySelectorAll('.vx-pkt-row, .vx-feed-card').forEach((r) => r.classList.toggle('selected', r.dataset.num === String(pktNum)));
    document.getElementById('inspProtoTag').textContent = pkt.proto || 'FRAME';
    document.getElementById('inspPktNum').textContent = pkt.num;
    document.getElementById('inspTimestamp').textContent = `Timestamp ${pkt.time}s · ${d.len} bytes`;
    document.getElementById('inspSrcVal').textContent = pkt.src || '—';
    document.getElementById('inspDstVal').textContent = pkt.dst || '—';
    document.getElementById('inspLenVal').textContent = `${pkt.length || 0} B`;
    document.getElementById('inspInfoVal').textContent = pkt.info || '—';

    const sBox = document.getElementById('inspStoryBox');
    const sTitle = document.getElementById('inspStoryTitle');
    const sDesc = document.getElementById('inspStoryDesc');
    if (sBox && sTitle && sDesc) {
        sBox.classList.toggle('is-cred', Boolean(pkt.credential));
        sTitle.textContent = d.headline;
        sDesc.textContent = d.explanation;
    }
    const layersEl = document.getElementById('inspLayers');
    if (layersEl) {
        layersEl.innerHTML = d.layers.map((ly, i) => {
            const parts = ly.split(' · ');
            const chip = parts.length === 2
                ? `<span class="vx-layer-chip"><strong>${escapeHtml(parts[0])}</strong> ${escapeHtml(parts[1])}</span>`
                : `<span class="vx-layer-chip"><strong>${escapeHtml(ly)}</strong></span>`;
            return i === 0 ? chip : `<span class="vx-layer-sep">›</span>${chip}`;
        }).join('');
    }
    renderInspectorHttpSection(pkt);
    document.getElementById('packetInspector').style.display = 'block';
    document.getElementById('streamSplit').classList.add('has-inspector');
}
function stepInspectedPacket(delta) {
    const pool = getPacketPool().filter(packetMatchesFilter);
    if (!pool.length) return;
    const idx = pool.findIndex((p) => String(p.num) === String(appState.inspectedPacketNum));
    if (idx === -1) return;
    const nextIdx = Math.max(0, Math.min(pool.length - 1, idx + delta));
    inspectPacket(pool[nextIdx].num);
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
function closePacketInspector() { appState.inspectedPacketNum = null; document.getElementById('packetInspector').style.display = 'none'; document.getElementById('streamSplit').classList.remove('has-inspector'); document.querySelectorAll('.vx-pkt-row, .vx-feed-card').forEach((r) => r.classList.remove('selected')); }
function filterByInspected(field) { const p = window._v2InspectedPkt; if (!p) return; document.getElementById('pktSearchInput').value = String((field === 'src' ? p.src : p.dst) || '').split(':')[0]; onPacketSearchChange(); }
function targetInspected(field) { const p = window._v2InspectedPkt; if (!p) return; addTargetIp(String((field === 'src' ? p.src : p.dst) || '').split(':')[0]); }
function copyInspectedPacket() { const p = window._v2InspectedPkt; if (!p) return; navigator.clipboard.writeText(JSON.stringify(p, null, 2)); showToast('Copied Frame', `Packet #${p.num}`, 'success', 1600); }

// ─── Capture Digest Ribbon & Vault Quick Peek ────────────────────────
function updateCaptureDigest() {
    const el = document.getElementById('mitmCaptureDigest');
    if (!el) return;
    if (!appState.packets.length || !appState.activePcapFile) {
        el.style.display = 'none';
        return;
    }
    const baseName = appState.activePcapFile.split('/').pop();
    const ssids = [];
    const seen = new Set();
    for (const p of appState.packets) {
        const s = p.meta && p.meta.wlan_ssid;
        if (s && !seen.has(s) && ssids.length < 5) { seen.add(s); ssids.push(s); }
    }
    const firstNum = appState.packets[0]?.num || 1;
    el.style.display = 'flex';
    el.innerHTML = `
        <span class="vx-capture-digest__name">${escapeHtml(baseName)}</span>
        <span>${appState.liveStats.total.toLocaleString()} frames · ${appState.packetUniqueHosts.size} hosts</span>
        ${ssids.map((s) => `<span class="vx-capture-digest__ssid">SSID: ${escapeHtml(s)}</span>`).join('')}
        <button type="button" class="vx-btn vx-btn--ghost vx-btn--xs" style="margin-left:auto;" onclick="inspectPacket('${escapeHtml(firstNum)}');openDeepPacketModal('dissect')">Inspect Frame #${escapeHtml(firstNum)}</button>
    `;
}

async function peekVaultFile(idx) {
    const f = (window._v2VaultFiles || [])[idx];
    if (!f) return;
    const bd = document.getElementById('capPeekBackdrop');
    const title = document.getElementById('capPeekTitle');
    const body = document.getElementById('capPeekBody');
    if (!bd || !body) return;
    title.textContent = f.name;
    body.innerHTML = '<div class="vx-empty">Scanning capture metadata via TShark…</div>';
    bd.classList.add('open');
    bd.setAttribute('aria-hidden', 'false');
    try {
        const res = await fetch(`/api/v2/captures/peek?source=${encodeURIComponent(f.file)}`);
        const d = await res.json();
        if (!res.ok) throw new Error(d.error || `HTTP ${res.status}`);
        const maxP = d.protocols?.[0]?.count || 1;
        const protosHtml = (d.protocols || []).map((p) => `
            <div class="vx-peek-proto-row">
                <span>${escapeHtml(p.name)}</span>
                <div class="vx-peek-proto-bar"><span style="width:${Math.max(4, Math.round((p.count / maxP) * 100))}%"></span></div>
                <span style="text-align:right;color:var(--text-3);">${p.count}</span>
            </div>`).join('');
        const ssidsHtml = (d.ssids || []).length
            ? `<div style="margin-top:12px;"><span class="vx-label" style="display:block;margin-bottom:5px;">Observed Wi-Fi SSIDs</span><div class="vx-chip-row">${d.ssids.map((s) => `<span class="vx-pill vx-pill--accent">${escapeHtml(s)}</span>`).join('')}</div></div>`
            : '';
        body.innerHTML = `
            <div class="vx-peek-stats">
                <div class="vx-peek-stat"><span class="vx-peek-stat__k">Frames</span><span class="vx-peek-stat__v">${d.sampled_frames}${d.capped ? '+' : ''}</span></div>
                <div class="vx-peek-stat"><span class="vx-peek-stat__k">Duration</span><span class="vx-peek-stat__v">${d.duration_sec}s</span></div>
                <div class="vx-peek-stat"><span class="vx-peek-stat__k">Size</span><span class="vx-peek-stat__v">${formatBytes(d.size_bytes)}</span></div>
            </div>
            <div><span class="vx-label" style="display:block;margin-bottom:7px;">Top Protocols</span>${protosHtml || '<div class="vx-label-muted">No frames decoded.</div>'}</div>
            ${ssidsHtml}
            <div class="vx-btn-group" style="margin-top:16px;justify-content:flex-end;">
                <button type="button" class="vx-btn vx-btn--ghost vx-btn--sm" onclick="closeCapturePeekModal();loadVaultIntoCracker(${idx})">Send to Cracker</button>
                <button type="button" class="vx-btn vx-btn--primary vx-btn--sm" id="btnPeekReplay">Open in Dissector →</button>
            </div>`;
        document.getElementById('btnPeekReplay')?.addEventListener('click', () => {
            closeCapturePeekModal();
            replayVaultFile(f.file);
        });
    } catch (err) {
        body.innerHTML = `<div class="vx-empty">Could not inspect capture: ${escapeHtml(err.message)}</div>`;
    }
}
function closeCapturePeekModal() {
    const bd = document.getElementById('capPeekBackdrop');
    if (bd) { bd.classList.remove('open'); bd.setAttribute('aria-hidden', 'true'); }
}

// ─── Deep Packet Content Inspector Modal ─────────────────────────────
function switchDeepTab(tab) {
    appState.deepTab = tab;
    document.querySelectorAll('.vx-deep-tab').forEach((b) => b.classList.toggle('active', b.dataset.dtab === tab));
    const map = { dissect: 'deepPanelDissect', strings: 'deepPanelStrings', conv: 'deepPanelConv', raw: 'deepPanelRaw' };
    Object.entries(map).forEach(([k, id]) => document.getElementById(id)?.classList.toggle('active', k === tab));
    if (tab === 'conv') renderDeepConversation();
}

async function openDeepPacketModal(defaultTab = 'dissect') {
    const pkt = window._v2InspectedPkt;
    if (!pkt) { showToast('No Frame Selected', 'Click any packet row or card first.', 'warning', 2200); return; }
    const bd = document.getElementById('deepInspectBackdrop');
    if (!bd) return;
    const d = decodePacketHuman(pkt);

    document.getElementById('deepProtoTag').textContent = pkt.proto || 'FRAME';
    document.getElementById('deepModalTitle').textContent = `Frame #${pkt.num}`;
    document.getElementById('deepSizePill').textContent = `${pkt.length || 0} B`;
    document.getElementById('deepHeadline').textContent = d.headline;
    document.getElementById('deepSourceLabel').textContent = appState.activePcapFile ? appState.activePcapFile.split('/').pop() : 'Live buffer';
    document.getElementById('btnDeepCopyCurl').style.display = (pkt.http && pkt.http.method) ? 'inline-flex' : 'none';
    document.getElementById('deepTreeBody').innerHTML = '<div class="vx-empty">Dissecting frame layers via TShark…</div>';
    document.getElementById('deepHexBody').innerHTML = '<div class="vx-empty">Loading raw bytes…</div>';
    document.getElementById('deepByteStatus').textContent = 'Click any field to highlight bytes';
    document.getElementById('deepHexRange').textContent = '—';
    bd.classList.add('open');
    bd.setAttribute('aria-hidden', 'false');
    switchDeepTab(defaultTab);
    renderDeepConversation();

    try {
        const qs = new URLSearchParams({ frame: String(pkt.num) });
        if (appState.activePcapFile) qs.set('source', appState.activePcapFile);
        const res = await fetch(`/api/v2/packets/inspect?${qs.toString()}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        appState.deepPacketData = data;
        document.getElementById('deepSizePill').textContent = `${data.length} B`;
        document.getElementById('deepSourceLabel').textContent = data.source_name || '';
        document.getElementById('deepStringsCount').textContent = String((data.strings || []).length);
        document.getElementById('deepRawBody').textContent = data.utf8_preview || '(no printable bytes)';
        renderDeepTree();
        renderDeepHex();
        renderDeepStrings();
    } catch (err) {
        appState.deepPacketData = null;
        document.getElementById('deepTreeBody').innerHTML = `<div class="vx-empty">Deep dissection unavailable: ${escapeHtml(err.message)}</div>`;
        document.getElementById('deepHexBody').innerHTML = '<div class="vx-empty">No raw byte dump available for this frame.</div>';
        document.getElementById('deepRawBody').textContent = pkt.info || '';
    }
}

function closeDeepPacketModal() {
    const bd = document.getElementById('deepInspectBackdrop');
    if (bd) { bd.classList.remove('open'); bd.setAttribute('aria-hidden', 'true'); }
}

function stepDeepPacket(delta) {
    const prev = appState.inspectedPacketNum;
    stepInspectedPacket(delta);
    if (String(appState.inspectedPacketNum) !== String(prev)) {
        openDeepPacketModal(appState.deepTab || 'dissect');
    }
}

function _nodeMatchesFilter(node, q) {
    if (!q) return true;
    if (`${node.label} ${node.name} ${node.show}`.toLowerCase().includes(q)) return true;
    return (node.children || []).some((ch) => _nodeMatchesFilter(ch, q));
}

function renderDeepTree() {
    const box = document.getElementById('deepTreeBody');
    const data = appState.deepPacketData;
    if (!box || !data) return;
    const q = (document.getElementById('deepTreeFilter')?.value || '').trim().toLowerCase();
    const layers = (data.layers || []).filter((l) => _nodeMatchesFilter(l, q));
    if (!layers.length) {
        box.innerHTML = '<div class="vx-empty">No fields match filter.</div>';
        return;
    }

    const buildHtml = (node, isLayer, depth) => {
        if (!_nodeMatchesFilter(node, q)) return '';
        const hasKids = (node.children || []).length > 0;
        const autoOpen = Boolean(q) || (isLayer && (node.name !== 'frame' && layers.length <= 5));
        const posLabel = node.size > 0 ? `${node.pos}:${node.size}` : '';
        return `
            <div class="vx-tree-node">
                <div class="vx-tree-row ${isLayer ? 'is-layer' : ''}" data-pos="${node.pos}" data-size="${node.size}" data-label="${escapeHtml(node.label)}">
                    <span class="vx-tree-caret ${autoOpen ? 'open' : ''}">${hasKids ? '▸' : '·'}</span>
                    <span class="vx-tree-label">${escapeHtml(node.label)}</span>
                    ${posLabel ? `<span class="vx-tree-pos">${posLabel}</span>` : ''}
                </div>
                ${hasKids ? `<div class="vx-tree-children ${autoOpen ? 'open' : ''}">${node.children.map((c) => buildHtml(c, false, depth + 1)).join('')}</div>` : ''}
            </div>`;
    };

    box.innerHTML = layers.map((l) => buildHtml(l, true, 0)).join('');
    box.querySelectorAll('.vx-tree-row').forEach((row) => {
        row.addEventListener('click', (ev) => {
            ev.stopPropagation();
            box.querySelectorAll('.vx-tree-row.is-selected').forEach((r) => r.classList.remove('is-selected'));
            row.classList.add('is-selected');
            const kids = row.nextElementSibling;
            if (kids && kids.classList.contains('vx-tree-children')) {
                const open = kids.classList.toggle('open');
                row.querySelector('.vx-tree-caret')?.classList.toggle('open', open);
            }
            const pos = parseInt(row.dataset.pos || '0', 10);
            const size = parseInt(row.dataset.size || '0', 10);
            highlightHexRange(pos, size, row.dataset.label || '');
        });
    });
}

function renderDeepHex() {
    const box = document.getElementById('deepHexBody');
    const data = appState.deepPacketData;
    if (!box || !data) return;
    const hex = data.raw_hex || '';
    const bytes = [];
    for (let i = 0; i < hex.length; i += 2) bytes.push(parseInt(hex.slice(i, i + 2), 16));
    if (!bytes.length) {
        box.innerHTML = '<div class="vx-empty">No raw bytes in frame.</div>';
        return;
    }

    let html = '';
    for (let off = 0; off < bytes.length; off += 16) {
        const slice = bytes.slice(off, off + 16);
        let hexCells = '';
        let ascCells = '';
        for (let j = 0; j < 16; j++) {
            if (j === 8) hexCells += '<span class="gap"></span>';
            if (j < slice.length) {
                const b = slice[j];
                const idx = off + j;
                const hx = b.toString(16).padStart(2, '0');
                const isP = b >= 32 && b <= 126;
                const ch = isP ? escapeHtml(String.fromCharCode(b)) : '·';
                hexCells += `<span class="vx-hx" data-b="${idx}">${hx}</span>`;
                ascCells += `<span class="vx-ac ${isP ? 'is-print' : ''}" data-b="${idx}">${ch}</span>`;
            } else {
                hexCells += '<span class="vx-hx" style="visibility:hidden;">00</span>';
                ascCells += '<span class="vx-ac" style="visibility:hidden;">·</span>';
            }
        }
        html += `<div class="vx-hex-row"><span class="vx-hex-off">${off.toString(16).padStart(4, '0')}</span><span class="vx-hex-bytes">${hexCells}</span><span class="vx-hex-ascii">${ascCells}</span></div>`;
    }
    box.innerHTML = html;

    const inspectByte = (idx, focus) => {
        const b = bytes[idx];
        if (b === undefined) return;
        const bin = b.toString(2).padStart(8, '0');
        const ch = (b >= 32 && b <= 126) ? `'${String.fromCharCode(b)}'` : 'non-print';
        const st = document.getElementById('deepByteStatus');
        if (st) st.textContent = `Byte ${idx} (0x${idx.toString(16).padStart(4,'0')}) · 0x${b.toString(16).padStart(2,'0')} · dec ${b} · ${bin} · ${ch}`;
        if (focus) {
            box.querySelectorAll('.hl-focus').forEach((el) => el.classList.remove('hl-focus'));
            box.querySelectorAll(`[data-b="${idx}"]`).forEach((el) => el.classList.add('hl-focus'));
        }
    };
    box.querySelectorAll('[data-b]').forEach((el) => {
        const idx = parseInt(el.dataset.b, 10);
        el.addEventListener('mouseenter', () => inspectByte(idx, false));
        el.addEventListener('click', () => inspectByte(idx, true));
    });
}

function highlightHexRange(pos, size, label) {
    const box = document.getElementById('deepHexBody');
    if (!box) return;
    box.querySelectorAll('.hl').forEach((el) => el.classList.remove('hl'));
    const rangeEl = document.getElementById('deepHexRange');
    if (!size || size <= 0) {
        if (rangeEl) rangeEl.textContent = 'Metadata field';
        return;
    }
    const end = pos + size - 1;
    if (rangeEl) rangeEl.textContent = `Bytes ${pos}–${end} (${size} B)`;
    let firstEl = null;
    for (let i = pos; i <= end; i++) {
        box.querySelectorAll(`[data-b="${i}"]`).forEach((el) => {
            el.classList.add('hl');
            if (!firstEl) firstEl = el;
        });
    }
    if (firstEl) firstEl.scrollIntoView({ block: 'center', behavior: 'smooth' });
    const st = document.getElementById('deepByteStatus');
    if (st && label) st.textContent = `${label.slice(0, 58)}${label.length > 58 ? '…' : ''}`;
}

function renderDeepStrings() {
    const box = document.getElementById('deepStringsBody');
    const data = appState.deepPacketData;
    if (!box || !data) return;
    const q = (document.getElementById('deepStringsFilter')?.value || '').trim().toLowerCase();
    const list = (data.strings || []).filter((s) => !q || s.text.toLowerCase().includes(q));
    if (!list.length) {
        box.innerHTML = '<div class="vx-empty">No printable strings found.</div>';
        return;
    }
    box.innerHTML = list.map((s) => `
        <div class="vx-str-row">
            <span class="vx-str-off">0x${s.offset.toString(16).padStart(4, '0')}</span>
            <span class="vx-str-text">${escapeHtml(s.text)}</span>
            <button type="button" class="vx-btn vx-btn--ghost vx-btn--xs" data-copy="${escapeHtml(s.text)}">Copy</button>
        </div>`).join('');
    box.querySelectorAll('[data-copy]').forEach((btn) => {
        btn.addEventListener('click', () => {
            navigator.clipboard.writeText(btn.getAttribute('data-copy') || '');
            showToast('Copied String', 'Added to clipboard', 'success', 1400);
        });
    });
}

function renderDeepConversation() {
    const pkt = window._v2InspectedPkt;
    const box = document.getElementById('deepConvBody');
    const hdr = document.getElementById('deepConvHeader');
    const cnt = document.getElementById('deepConvCount');
    if (!pkt || !box) return;
    const a = pkt.src || '';
    const b = pkt.dst || '';
    const conv = appState.packets.filter((p) => (p.src === a && p.dst === b) || (p.src === b && p.dst === a));
    if (cnt) cnt.textContent = String(conv.length);
    if (hdr) hdr.textContent = `${a || 'Unknown'} ⇄ ${b || 'Unknown'}`;
    if (!conv.length) {
        box.innerHTML = '<div class="vx-empty">No other packets for this pair in the current buffer.</div>';
        return;
    }
    box.innerHTML = conv.slice(-500).map((p) => {
        const d = decodePacketHuman(p);
        const isA = p.src === a;
        const isCur = String(p.num) === String(pkt.num);
        return `
            <div class="vx-bubble ${isA ? 'dir-a' : 'dir-b'} ${isCur ? 'is-current' : ''} ${p.credential ? 'is-cred' : ''}" data-num="${escapeHtml(p.num)}">
                <div class="vx-bubble__meta">
                    <span>#${escapeHtml(p.num)}</span>
                    <span>${escapeHtml(p.time)}s</span>
                    <span class="vx-feed-badge">${escapeHtml(p.proto || d.bucket)}</span>
                    <span>${d.len} B</span>
                    <span>${isA ? `${escapeHtml(a)} →` : `← ${escapeHtml(b)}`}</span>
                </div>
                <div class="vx-bubble__title">${escapeHtml(d.headline)}</div>
                <div class="vx-bubble__raw">${escapeHtml(p.info)}</div>
            </div>`;
    }).join('');
    box.querySelectorAll('.vx-bubble').forEach((el) => {
        el.addEventListener('click', () => {
            inspectPacket(el.getAttribute('data-num'));
            openDeepPacketModal('dissect');
        });
    });
    box.querySelector('.is-current')?.scrollIntoView({ block: 'center' });
}

function copyDeepPacketHex() {
    const hex = appState.deepPacketData?.raw_hex;
    if (!hex) return;
    navigator.clipboard.writeText(hex);
    showToast('Copied Raw Hex', `${hex.length / 2} bytes`, 'success', 1600);
}
function copyDeepStrings() {
    const txt = (appState.deepPacketData?.strings || []).map((s) => s.text).join('\n');
    if (!txt) return;
    navigator.clipboard.writeText(txt);
    showToast('Copied Strings', 'All printable strings copied', 'success', 1600);
}
function copyDeepUtf8() {
    const txt = appState.deepPacketData?.utf8_preview || '';
    if (!txt) return;
    navigator.clipboard.writeText(txt);
    showToast('Copied UTF-8', 'Decoded preview copied', 'success', 1600);
}
function copyDeepPacketCurl() {
    const p = window._v2InspectedPkt;
    const h = p && p.http;
    if (!h || !h.method) return;
    const url = `http://${h.host || p.dst}${h.uri || '/'}`;
    let cmd = `curl -i -X ${h.method} '${url}'`;
    if (h.content_type) cmd += ` -H 'Content-Type: ${h.content_type}'`;
    if (h.authorization_raw) cmd += ` -H 'Authorization: ${h.authorization_raw}'`;
    if (h.cookie_raw) cmd += ` -H 'Cookie: ${h.cookie_raw}'`;
    if (h.body_preview_raw) cmd += ` --data-raw '${h.body_preview_raw.replace(/'/g, "'\\''")}'`;
    navigator.clipboard.writeText(cmd);
    showToast('Copied as cURL', `${h.method} ${url}`, 'success', 2000);
}

document.addEventListener('keydown', (e) => {
    const bd = document.getElementById('deepInspectBackdrop');
    if (!bd || !bd.classList.contains('open')) return;
    if (['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName)) return;
    if (e.key === 'Escape') { e.preventDefault(); closeDeepPacketModal(); }
    else if (e.key === 'ArrowLeft' || e.key === '[') { e.preventDefault(); stepDeepPacket(-1); }
    else if (e.key === 'ArrowRight' || e.key === ']') { e.preventDefault(); stepDeepPacket(1); }
});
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

// ─── Real Interactive Wifite PTY Terminal (xterm.js) ────────────────
let _wifiteTerm = null;
let _wifiteFit = null;
let _wifiteResizeObs = null;
let _wifiteRunning = false;

function _ensureWifiteTerm() {
    if (_wifiteTerm) return _wifiteTerm;
    const container = document.getElementById('wifiteXtermContainer');
    if (!container || typeof Terminal === 'undefined') {
        showToast('Terminal Unavailable', 'xterm.js assets did not load.', 'error');
        return null;
    }
    const term = new Terminal({
        cursorBlink: true,
        fontFamily: '"JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, monospace',
        fontSize: 13,
        lineHeight: 1.24,
        scrollback: 5000,
        convertEol: false,
        theme: {
            background: '#0B0D12',
            foreground: '#E5E7EB',
            cursor: '#4F8CFF',
            cursorAccent: '#0B0D12',
            selectionBackground: 'rgba(79, 140, 255, 0.35)',
            black: '#111317',
            red: '#F87171',
            green: '#34D399',
            yellow: '#FBBF24',
            blue: '#60A5FA',
            magenta: '#C084FC',
            cyan: '#38BDF8',
            white: '#E5E7EB',
            brightBlack: '#6B7280',
            brightRed: '#FCA5A5',
            brightGreen: '#6EE7B7',
            brightYellow: '#FDE68A',
            brightBlue: '#93C5FD',
            brightMagenta: '#D8B4FE',
            brightCyan: '#7DD3FC',
            brightWhite: '#F9FAFB',
        },
    });
    const fitAddon = (window.FitAddon && window.FitAddon.FitAddon) ? new window.FitAddon.FitAddon() : null;
    if (fitAddon) term.loadAddon(fitAddon);
    term.open(container);
    if (fitAddon) {
        try { fitAddon.fit(); } catch (_) {}
    }

    // Forward every keystroke directly into the real Linux PTY
    term.onData((data) => {
        if (_wifiteRunning) socket.emit('wifite_pty_input', { data });
    });

    // Native Ctrl+C behavior: copy if selection exists, else send SIGINT (\x03) to wifite
    term.attachCustomKeyEventHandler((ev) => {
        if (ev.type === 'keydown' && (ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'c') {
            if (term.hasSelection()) return true; // allow copy
            if (_wifiteRunning) {
                ev.preventDefault();
                socket.emit('wifite_pty_signal', { sig: 'INT' });
                return false;
            }
        }
        return true;
    });

    // Auto-resize PTY whenever modal/window resizes
    if (typeof ResizeObserver !== 'undefined') {
        _wifiteResizeObs = new ResizeObserver(() => {
            if (!document.getElementById('wifiteTermBackdrop')?.classList.contains('open')) return;
            if (fitAddon) {
                try {
                    fitAddon.fit();
                    if (_wifiteRunning) socket.emit('wifite_pty_resize', { cols: term.cols, rows: term.rows });
                } catch (_) {}
            }
        });
        _wifiteResizeObs.observe(container);
    }

    term.writeln('\x1b[36m  Vortex Studio · Interactive Wifite PTY Console\x1b[0m');
    term.writeln('\x1b[90m  Ready. Click "Launch Wifite" to run native interactive `sudo wifite`.\x1b[0m');
    term.writeln('');

    _wifiteTerm = term;
    _wifiteFit = fitAddon;
    return term;
}

function openWifiteModal(autoStart = false) {
    const bd = document.getElementById('wifiteTermBackdrop');
    if (!bd) return;
    bd.classList.add('open');
    bd.setAttribute('aria-hidden', 'false');
    const term = _ensureWifiteTerm();
    setTimeout(() => {
        if (_wifiteFit) { try { _wifiteFit.fit(); } catch (_) {} }
        if (term) term.focus();
        socket.emit('wifite_pty_status');
        if (autoStart && !_wifiteRunning) startWifitePty();
    }, 60);
}

function minimizeWifiteModal() {
    const bd = document.getElementById('wifiteTermBackdrop');
    if (bd) { bd.classList.remove('open'); bd.setAttribute('aria-hidden', 'true'); }
}

function clearWifiteTerminal() {
    if (_wifiteTerm) _wifiteTerm.clear();
}

function startWifitePty() {
    const term = _ensureWifiteTerm();
    if (!term) return;
    if (_wifiteFit) { try { _wifiteFit.fit(); } catch (_) {} }
    const mode = document.getElementById('wifiteMode')?.value || 'default';
    const payload = {
        mode,
        iface: appState.selectedIface || '',
        use_hs_dir: Boolean(document.getElementById('wifiteOptHsDir')?.checked),
        kill_conflicts: Boolean(document.getElementById('wifiteOptKill')?.checked),
        use_dict: Boolean(document.getElementById('wifiteOptDict')?.checked),
        extra_args: (document.getElementById('wifiteExtraArgs')?.value || '').trim(),
        cols: term.cols || 110,
        rows: term.rows || 32,
    };
    term.clear();
    term.focus();
    socket.emit('wifite_pty_start', payload);
}

function sendWifiteSignal(sig) {
    socket.emit('wifite_pty_signal', { sig });
    if (_wifiteTerm) _wifiteTerm.focus();
}

function restoreWifiteWifi() {
    socket.emit('wifite_restore_wifi', { iface: appState.selectedIface || '' });
    showToast('Restoring Wi-Fi', 'Stopping monitor interfaces & restarting NetworkManager…', 'info', 3000);
}

socket.on('wifite_pty_output', (d) => {
    const term = _ensureWifiteTerm();
    if (term && d && d.data) term.write(d.data);
});

socket.on('wifite_pty_status', (d) => {
    const running = Boolean(d && d.running);
    _wifiteRunning = running;
    appState.runningFlags.wifiCapture = running;
    updateSidebarPulse();
    const dot = document.getElementById('wifiteTermDot');
    if (dot) dot.classList.toggle('running', running);
    const st = document.getElementById('wifiteTermStatus');
    if (st) {
        st.className = `vx-pill ${running ? 'vx-pill--ok' : ''}`;
        st.textContent = running ? 'Running' : 'Idle';
    }
    const cmdEl = document.getElementById('wifiteTermCmd');
    if (cmdEl && d && d.cmd) cmdEl.textContent = `$ ${d.cmd}`;
    const btn = document.getElementById('btnWifiteLaunch');
    if (btn) btn.textContent = running ? 'Restart Wifite' : 'Launch Wifite';
});

socket.on('wifite_pty_exit', (d) => {
    _wifiteRunning = false;
    const code = (d && typeof d.code === 'number') ? d.code : 0;
    const st = document.getElementById('wifiteTermStatus');
    if (st) {
        st.className = `vx-pill ${code === 0 ? 'vx-pill--ok' : 'vx-pill--warn'}`;
        st.textContent = `Exited (${code})`;
    }
    if (_wifiteTerm) _wifiteTerm.writeln(`\r\n\x1b[90m[Session exited with code ${code}]\x1b[0m\r\n`);
    socket.emit('bc_wifi_list_handshakes');
    refreshWorkspaceInventory();
});

socket.on('wifite_wifi_restored', () => {
    showToast('Wi-Fi Restored', 'Managed mode & NetworkManager restored.', 'success', 2800);
});

// Boot
applyThemeUI();
setDensity(appState.density);
setPresentationScale(appState.scale);
setDisplayEnv(appState.displayEnv);
initScrollEffects();
(() => {
    const hash = window.location.hash.replace('#', '');
    if (hash && VIEW_META[hash]) switchView(hash);
    else if (window.location.pathname.endsWith('/bettercap')) switchView('mitm');
})();
