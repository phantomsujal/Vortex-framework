/**
 * Vortex Studio Beta — Clean Screen-Recording Demo Player & Annotated Feature Atlas
 *   - Plays real rendered 1280x720 VP9 WebM (/docs-videos/vortex_full_demo.webm)
 *     or Original Recording (/docs-videos/demostration.mp4) with zero overlays
 *   - Seamless clean fallback to sequential full-bleed frames if /docs-videos/
 *     is not yet mounted (before restarting server)
 *   - Complete 12-view Annotated Feature Atlas (including Real Generated PDF)
 */
(function () {
    // Matches exact timestamps & order inside documentation/videos/vortex_full_demo.webm
    const DEMO_CHAPTERS = [
        { short: '01 Env',      dur: 3.2, title: 'Stage 01 · Environment Checks & Adapter Lock (8/8 Ready)', img: '/docs-assets/01_vortex_ui_overview.png' },
        { short: '02 Stage 2',  dur: 2.6, title: 'Stage 02 · RF Target Acquisition & Wi-Fi Scan',            img: '/docs-assets/13_pipeline_stage2_rf.png' },
        { short: '03 Wifite',   dur: 3.6, title: 'Interactive sudo wifite PTY Terminal (xterm.js)',          img: '/docs-assets/03_wifite_pty_terminal.png' },
        { short: '04 Vault',    dur: 3.2, title: 'RF & Cracking · Capture Vault, Aircrack-ng & Hashcat',     img: '/docs-assets/02_module_wpa_capture_crack.png' },
        { short: '05 Join',     dur: 2.6, title: 'Stage 03 · Auto-Filled Key & DHCP Interconnect',           img: '/docs-assets/14_pipeline_stage3_connect.png' },
        { short: '06 MITM Core',dur: 2.6, title: 'Stage 04 · Bettercap Full-Duplex MITM Profile',            img: '/docs-assets/15_pipeline_stage4_mitm.png' },
        { short: '07 Feed',     dur: 3.2, title: 'MITM Stream · Color-Coded Feed & Cleartext Auth Alert',    img: '/docs-assets/09_mitm_feed_view.png' },
        { short: '08 Web',      dur: 3.5, title: 'MITM Stream · Web Traffic, HTTPS SNI & Login Detection',   img: '/docs-assets/04_mitm_web_traffic_live.png' },
        { short: '09 Flow Map', dur: 3.5, title: 'MITM Stream · Interactive SVG Flow Map Topology',          img: '/docs-assets/05_mitm_flow_map.png' },
        { short: '10 Table',    dur: 3.2, title: 'MITM Stream · Wireshark-Style Packet Table Grid',          img: '/docs-assets/08_mitm_table_view.png' },
        { short: '11 Inspect',  dur: 3.8, title: 'Deep Packet Inspector · PDML Tree & Synced Hex/ASCII',     img: '/docs-assets/06_deep_packet_inspector.png' },
        { short: '12 Report',   dur: 3.8, title: 'Executive Report Studio · 5×5 Heatmap & Exports',          img: '/docs-assets/07_executive_report_studio.png' },
        { short: '13 PDF',      dur: 4.2, title: 'Generated PDF Report · Pages 1–2 (WeasyPrint Export)',     img: '/docs-assets/12_generated_pdf_report.png' },
        { short: '14 Plugins',  dur: 2.8, title: 'Extension Plugins · BLE, Captive Portal, Report & Rogue',  img: '/docs-assets/10_extensions_plugins.png' },
        { short: '15 Themes',   dur: 2.8, title: 'System Diagnostics · 6 Signature Themes (11/11 Ready)',    img: '/docs-assets/11_diagnostics_themes.png' },
    ];

    let acc = 0;
    DEMO_CHAPTERS.forEach((c) => { c.start = acc; acc += c.dur; });
    const TOTAL_DUR = acc;

    // ── COMPLETE 12-VIEW ANNOTATED FEATURE ATLAS ───────────────────────────
    const ATLAS_ITEMS = [
        {
            id: 'overview', cat: 'pipeline', title: 'Overview & 4-Stage Pipeline', sub: 'Stage 01 · Env Check & Hardware Lock',
            src: '/docs-assets/01_vortex_ui_overview.png', actionLabel: 'Open Stage 01',
            action: () => { switchView?.('pipeline'); focusPipelineStage?.(1); window.BetaStory?.jumpToEl('bs-live-ops'); },
            markers: [
                { n: 1, x: 50, y: 5, text: 'Global Adapter Lock (shared across all modules)' },
                { n: 2, x: 50, y: 34, text: 'Guided 4-Stage Stepper (Env → RF → Join → MITM)' },
                { n: 3, x: 40, y: 66, text: 'Core Toolchain Check (8/8 binaries verified)' },
                { n: 4, x: 76, y: 62, text: 'Hardware Adapter Profiling (wireless vs ethernet)' },
            ],
        },
        {
            id: 'rf', cat: 'pipeline', title: 'RF & Cracking Capture Vault', sub: 'Module A · AP Scan, Handshake & Dual Engines',
            src: '/docs-assets/02_module_wpa_capture_crack.png', actionLabel: 'Open RF Module',
            action: () => switchView?.('rf'),
            markers: [
                { n: 1, x: 45, y: 20, text: 'Wifite Terminal launcher & Spectrum AP Scan' },
                { n: 2, x: 36, y: 65, text: 'Capture Vault (Quick Peek, Crack, Replay)' },
                { n: 3, x: 80, y: 40, text: 'Channel-locked EAPOL/PMKID capture panel' },
                { n: 4, x: 80, y: 74, text: 'Aircrack-ng (CPU) & Hashcat 22000 (GPU)' },
            ],
        },
        {
            id: 'wifite', cat: 'pipeline', title: 'Interactive Wifite PTY Terminal', sub: 'Real Linux TTY · xterm.js + auto recovery',
            src: '/docs-assets/03_wifite_pty_terminal.png', actionLabel: 'Launch Wifite',
            action: () => openWifiteModal?.(false),
            markers: [
                { n: 1, x: 34, y: 18, text: 'Modes & flags (--hs-dir, --kill, --dict, extra)' },
                { n: 2, x: 48, y: 52, text: 'Native xterm.js PTY (zero buffering, ANSI colors)' },
                { n: 3, x: 74, y: 18, text: 'Send Ctrl+C to stop scan & pick target index', danger: true },
                { n: 4, x: 86, y: 18, text: 'Restore Wi-Fi (airmon-ng stop + NetworkManager)' },
            ],
        },
        {
            id: 'feed', cat: 'mitm', title: 'MITM Stream · Feed Mode', sub: 'Plain-English Story Cards + Smart Noise Grouping',
            src: '/docs-assets/09_mitm_feed_view.png', actionLabel: 'Open Feed',
            action: () => { switchView?.('mitm'); setPacketViewMode?.('feed'); },
            markers: [
                { n: 1, x: 87, y: 11, text: 'Live burst sparkline, pkt/s rate & volume' },
                { n: 2, x: 75, y: 20, text: 'Group noise toggle + Pause / Auto-scroll' },
                { n: 3, x: 42, y: 47, text: 'Crimson CLEARTEXT AUTH / login alert card', danger: true },
                { n: 4, x: 42, y: 69, text: 'Mint EAPOL 4-Way Handshake detection' },
            ],
        },
        {
            id: 'web', cat: 'mitm', title: 'MITM Stream · Web Traffic Mode', sub: 'Browser-Only · 5-Layer HTTPS Hostname Tracker',
            src: '/docs-assets/04_mitm_web_traffic_live.png', actionLabel: 'Open Web Traffic',
            action: () => { switchView?.('mitm'); setPacketViewMode?.('web'); },
            markers: [
                { n: 1, x: 40, y: 29, text: 'Visited Websites summary chips (click to filter)' },
                { n: 2, x: 35, y: 36, text: 'HTTPS SNI domain resolved without decryption' },
                { n: 3, x: 42, y: 47, text: 'LOGIN / AUTH POST alert with masked fields', danger: true },
                { n: 4, x: 92, y: 48, text: 'One-click Copy URL & browser detection' },
            ],
        },
        {
            id: 'flow', cat: 'mitm', title: 'MITM Stream · Flow Map Topology', sub: 'Interactive SVG Talker Graph & Conversations',
            src: '/docs-assets/05_mitm_flow_map.png', actionLabel: 'Open Flow Map',
            action: () => { switchView?.('mitm'); setPacketViewMode?.('flow'); },
            markers: [
                { n: 1, x: 40, y: 21, text: 'Capture Digest Ribbon (frames, hosts, duration)' },
                { n: 2, x: 40, y: 51, text: 'Volume-weighted SVG host graph (click node)' },
                { n: 3, x: 82, y: 46, text: 'Top Conversations ranked bar breakdown' },
                { n: 4, x: 40, y: 88, text: 'Captured credentials live workspace strip', danger: true },
            ],
        },
        {
            id: 'table', cat: 'mitm', title: 'MITM Stream · Table Grid Mode', sub: 'Wireshark-Style Sortable Packet Table',
            src: '/docs-assets/08_mitm_table_view.png', actionLabel: 'Open Table',
            action: () => { switchView?.('mitm'); setPacketViewMode?.('table'); },
            markers: [
                { n: 1, x: 30, y: 20, text: '4-Mode Switcher (Feed / Web / Flow / Table)' },
                { n: 2, x: 35, y: 24, text: 'Protocol pills (Browser, DNS, HTTP, TLS, EAPOL)' },
                { n: 3, x: 45, y: 46, text: 'Color-coded POST auth row flagged inline', danger: true },
                { n: 4, x: 91, y: 20, text: 'Export JSON snapshot & Clear stream' },
            ],
        },
        {
            id: 'inspect', cat: 'report', title: 'Deep Packet Content Inspector', sub: 'tshark -T pdml + Synchronized Hex/ASCII Dump',
            src: '/docs-assets/06_deep_packet_inspector.png', actionLabel: 'Replay & Inspect',
            action: () => { switchView?.('mitm'); replayFirstAvailableCapture?.(); },
            markers: [
                { n: 1, x: 35, y: 29, text: '4 Tabs: Dissection, Strings, Conversation, UTF-8' },
                { n: 2, x: 30, y: 58, text: 'Searchable PDML protocol field tree' },
                { n: 3, x: 70, y: 52, text: 'Byte-synced Hex & ASCII highlighting' },
                { n: 4, x: 79, y: 23.5, text: '←/→ step, Copy Hex, Copy cURL, Flag in Report', danger: true },
            ],
        },
        {
            id: 'reports', cat: 'report', title: 'Executive Report Studio', sub: 'Posture Scoring · 5×5 Risk Matrix · 5 Exports',
            src: '/docs-assets/07_executive_report_studio.png', actionLabel: 'Open Reports',
            action: () => switchView?.('reports'),
            markers: [
                { n: 1, x: 40, y: 18, text: '5 Sections: Summary, Risk, Remediation, Evidence, Saved' },
                { n: 2, x: 27, y: 36, text: 'Posture Score Ring (Current vs Residual toggle)', danger: true },
                { n: 3, x: 30, y: 74, text: '5×5 Risk Heatmap + Domain Health + Protocol Mix' },
                { n: 4, x: 90, y: 13, text: 'One-click JSON / PDF / CSV / MD / HTML package' },
            ],
        },
        {
            id: 'pdf', cat: 'report', title: 'Generated PDF Report (Real Export)', sub: 'WeasyPrint A4 · Pages 1–2 of 12',
            src: '/docs-assets/12_generated_pdf_report.png', actionLabel: 'Open Reports',
            action: () => switchView?.('reports'),
            markers: [
                { n: 1, x: 27, y: 40, text: 'Executive Summary & Grade F (29/100) ring', danger: true },
                { n: 2, x: 31, y: 75, text: 'Domain Scorecard & 5×5 Risk Heatmap' },
                { n: 3, x: 67, y: 26, text: 'Prioritized Remediation Matrix (VTX-001..009)', danger: true },
                { n: 4, x: 79, y: 50, text: 'CVSS score, target SLA & status column' },
            ],
        },
        {
            id: 'plugins', cat: 'global', title: 'Extensions & Plugin Engine', sub: 'Dynamic Discovery from plugins/ Directory',
            src: '/docs-assets/10_extensions_plugins.png', actionLabel: 'Open Extensions',
            action: () => switchView?.('plugins'),
            markers: [
                { n: 1, x: 36, y: 32, text: 'ble_scanner.py — BLE peripheral & RSSI recon' },
                { n: 2, x: 76, y: 32, text: 'captive_portal_audit.sh — Redirect & form probe' },
                { n: 3, x: 36, y: 66, text: 'report_generator.py — Automated audit bundle' },
                { n: 4, x: 76, y: 66, text: 'rogue_ap_detector.sh — Evil Twin detection' },
            ],
        },
        {
            id: 'diag', cat: 'global', title: 'Diagnostics & 6 Signature Themes', sub: 'Root Readiness · 11/11 Toolchain · Palette Switch',
            src: '/docs-assets/11_diagnostics_themes.png', actionLabel: 'Open Diagnostics',
            action: () => switchView?.('system'),
            markers: [
                { n: 1, x: 36, y: 24, text: 'Live Root Execution privilege banner' },
                { n: 2, x: 52, y: 46, text: '6 themes (Abyss, Signal, Vapor, Flight, Prism, Parchment)' },
                { n: 3, x: 90, y: 58, text: 'Comfortable / Compact data table density' },
                { n: 4, x: 48, y: 78, text: 'Full 11/11 security toolchain readiness matrix' },
            ],
        },
    ];

    // ── CLEAN PLAYER RUNTIME (Native <video> with clean slideshow fallback) ──
    let videoAvailable = false;
    let sourceMode = 'new'; // 'new' | 'orig'
    let curIdx = 0;
    let elapsed = 0;
    let playing = false;
    let timer = null;

    function fmt(sec) {
        const s = Math.max(0, Math.floor(sec));
        return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
    }

    function updateMeta() {
        const ch = DEMO_CHAPTERS[curIdx];
        const titleEl = document.getElementById('btTitle');
        const timeEl = document.getElementById('btTime');
        const scrub = document.getElementById('btScrub');
        const num = `${String(curIdx + 1).padStart(2, '0')} / ${DEMO_CHAPTERS.length}`;
        if (titleEl) titleEl.textContent = `${num} · ${ch.title}`;
        if (timeEl) timeEl.textContent = `${fmt(elapsed)} / ${fmt(TOTAL_DUR)}`;
        if (scrub) scrub.value = ((elapsed / TOTAL_DUR) * 100).toFixed(2);
        document.querySelectorAll('.bt-ch-btn').forEach((b) => {
            b.classList.toggle('active', Number(b.dataset.ch) === curIdx);
        });
    }

    function showSlideFrame(idx) {
        curIdx = Math.max(0, Math.min(DEMO_CHAPTERS.length - 1, idx));
        const img = document.getElementById('btSlideImg');
        if (img) {
            img.classList.remove('active');
            requestAnimationFrame(() => {
                img.src = DEMO_CHAPTERS[curIdx].img;
                img.alt = DEMO_CHAPTERS[curIdx].title;
                img.classList.add('active');
            });
        }
        updateMeta();
    }

    function setFallbackPlaying(on) {
        playing = on;
        const btn = document.getElementById('btPlayBtn');
        if (btn) btn.textContent = playing ? 'Pause' : 'Play';
        if (timer) { clearInterval(timer); timer = null; }
        if (playing) {
            timer = setInterval(() => {
                elapsed += 0.25;
                if (elapsed >= TOTAL_DUR) elapsed = 0;
                const found = DEMO_CHAPTERS.findIndex((c) => elapsed >= c.start && elapsed < c.start + c.dur);
                if (found !== -1 && found !== curIdx) showSlideFrame(found);
                else updateMeta();
            }, 250);
        }
    }

    function useVideoMode(url) {
        const vid = document.getElementById('btVideo');
        const img = document.getElementById('btSlideImg');
        const fbBar = document.getElementById('btFallbackControls');
        const scrub = document.getElementById('btScrub');
        const note = document.getElementById('btNoteLine');
        if (!vid) return;
        setFallbackPlaying(false);
        vid.style.display = 'block';
        if (vid.getAttribute('src') !== url) vid.src = url;
        if (img) img.style.display = 'none';
        if (fbBar) fbBar.style.display = 'none';
        if (scrub) scrub.style.display = 'none';
        if (note) note.style.display = 'none';
    }

    function useFallbackMode(showRestartHint) {
        const vid = document.getElementById('btVideo');
        const img = document.getElementById('btSlideImg');
        const fbBar = document.getElementById('btFallbackControls');
        const scrub = document.getElementById('btScrub');
        const note = document.getElementById('btNoteLine');
        if (vid) { vid.pause(); vid.style.display = 'none'; }
        if (img) img.style.display = 'block';
        if (fbBar) fbBar.style.display = 'flex';
        if (scrub) scrub.style.display = 'block';
        if (note) note.style.display = showRestartHint ? 'flex' : 'none';
        showSlideFrame(curIdx);
    }

    function switchSource(mode) {
        sourceMode = mode;
        document.getElementById('btSrcNew')?.classList.toggle('active', mode === 'new');
        document.getElementById('btSrcOrig')?.classList.toggle('active', mode === 'orig');
        const strip = document.getElementById('btChapterStrip');
        if (mode === 'orig') {
            if (strip) strip.style.display = 'none';
            if (videoAvailable) useVideoMode('/docs-videos/demostration.mp4');
            else useFallbackMode(true);
        } else {
            if (strip) strip.style.display = 'flex';
            if (videoAvailable) useVideoMode('/docs-videos/vortex_full_demo.webm');
            else useFallbackMode(true);
        }
    }

    function jumpChapter(idx) {
        const ch = DEMO_CHAPTERS[idx];
        if (!ch) return;
        curIdx = idx;
        elapsed = ch.start;
        if (videoAvailable && sourceMode === 'new') {
            const vid = document.getElementById('btVideo');
            if (vid) {
                vid.currentTime = ch.start;
                vid.play?.().catch(() => {});
            }
            updateMeta();
        } else {
            showSlideFrame(idx);
        }
    }

    function togglePlay() {
        if (videoAvailable) {
            const vid = document.getElementById('btVideo');
            if (!vid) return;
            if (vid.paused) vid.play?.().catch(() => {});
            else vid.pause?.();
        } else {
            setFallbackPlaying(!playing);
        }
    }

    function stepChapter(d) {
        jumpChapter((curIdx + d + DEMO_CHAPTERS.length) % DEMO_CHAPTERS.length);
    }

    function scrubTo(pct) {
        elapsed = (Math.max(0, Math.min(100, Number(pct))) / 100) * TOTAL_DUR;
        const found = DEMO_CHAPTERS.findIndex((c) => elapsed >= c.start && elapsed < c.start + c.dur);
        showSlideFrame(found >= 0 ? found : DEMO_CHAPTERS.length - 1);
    }

    // Probe /docs-videos/vortex_full_demo.webm cleanly
    function probeVideoRoute() {
        fetch('/docs-videos/vortex_full_demo.webm', { method: 'HEAD' })
            .then((r) => {
                if (r.ok) {
                    videoAvailable = true;
                    switchSource(sourceMode);
                } else {
                    videoAvailable = false;
                    useFallbackMode(false);
                }
            })
            .catch(() => {
                videoAvailable = false;
                useFallbackMode(false);
            });
    }

    function initStripAndVideoSync() {
        const strip = document.getElementById('btChapterStrip');
        if (strip) {
            strip.innerHTML = DEMO_CHAPTERS.map((c, i) =>
                `<button type="button" class="bt-ch-btn ${i === 0 ? 'active' : ''}" data-ch="${i}">${c.short}</button>`
            ).join('');
            strip.querySelectorAll('.bt-ch-btn').forEach((b) => {
                b.addEventListener('click', () => jumpChapter(Number(b.dataset.ch)));
            });
        }
        const vid = document.getElementById('btVideo');
        if (vid) {
            vid.addEventListener('timeupdate', () => {
                if (sourceMode !== 'new') return;
                const t = vid.currentTime || 0;
                const idx = DEMO_CHAPTERS.findIndex((c) => t >= c.start && t < c.start + c.dur);
                if (idx !== -1 && idx !== curIdx) {
                    curIdx = idx;
                    document.querySelectorAll('.bt-ch-btn').forEach((b) => {
                        b.classList.toggle('active', Number(b.dataset.ch) === curIdx);
                    });
                }
            });
        }
    }

    // ── FEATURE ATLAS ──────────────────────────────────────────────────────
    function renderAtlas() {
        const grid = document.getElementById('btAtlasGrid');
        if (!grid) return;
        grid.innerHTML = ATLAS_ITEMS.map((item, idx) => `
            <article class="bt-atlas-card" data-cat="${item.cat}">
                <div class="bt-atlas-card__head">
                    <div>
                        <div class="bt-atlas-card__title">${String(idx + 1).padStart(2, '0')} · ${item.title}</div>
                        <div class="bt-atlas-card__sub">${item.sub}</div>
                    </div>
                    <button type="button" class="vx-btn vx-btn--ghost vx-btn--xs" data-atlas-act="${item.id}">${item.actionLabel} →</button>
                </div>
                <div class="bt-atlas-media" data-atlas-zoom="${item.id}" title="Click to inspect full annotated screenshot">
                    <img src="${item.src}" alt="${item.title}" loading="lazy">
                    ${item.markers.map((m) => `<span class="bt-marker ${m.danger ? 'bt-marker--danger' : ''}" style="left:${m.x}%;top:${m.y}%;">${m.n}</span>`).join('')}
                </div>
                <div class="bt-atlas-legend">
                    ${item.markers.map((m) => `<div class="bt-leg-item"><b>${m.n}</b><span>${m.text}</span></div>`).join('')}
                </div>
            </article>
        `).join('');
        grid.querySelectorAll('[data-atlas-act]').forEach((btn) => {
            const found = ATLAS_ITEMS.find((x) => x.id === btn.dataset.atlasAct);
            if (found) btn.addEventListener('click', found.action);
        });
        grid.querySelectorAll('[data-atlas-zoom]').forEach((el) => {
            el.addEventListener('click', () => openLightbox(el.dataset.atlasZoom));
        });
    }

    function filterAtlas(cat, btn) {
        document.querySelectorAll('[data-atlas-filter]').forEach((b) => b.classList.remove('active'));
        if (btn) btn.classList.add('active');
        document.querySelectorAll('.bt-atlas-card').forEach((card) => {
            card.classList.toggle('hidden', cat !== 'all' && card.dataset.cat !== cat);
        });
    }

    function openLightbox(id) {
        const item = ATLAS_ITEMS.find((x) => x.id === id);
        const lb = document.getElementById('btLightbox');
        if (!item || !lb) return;
        document.getElementById('btLbTitle').textContent = `${item.title} — ${item.sub}`;
        document.getElementById('btLbMedia').innerHTML =
            `<div class="bt-lightbox__img-wrap"><img src="${item.src}" alt="${item.title}">` +
            item.markers.map((m) => `<span class="bt-marker ${m.danger ? 'bt-marker--danger' : ''}" style="left:${m.x}%;top:${m.y}%;">${m.n}</span>`).join('') +
            `</div>`;
        document.getElementById('btLbLegend').innerHTML = item.markers
            .map((m) => `<div class="bt-leg-item"><b>${m.n}</b><span>${m.text}</span></div>`).join('');
        const openBtn = document.getElementById('btLbAction');
        openBtn.textContent = `${item.actionLabel} →`;
        openBtn.onclick = () => { closeLightbox(); item.action(); };
        lb.classList.add('open');
    }

    function closeLightbox() {
        document.getElementById('btLightbox')?.classList.remove('open');
    }

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') closeLightbox();
    });

    window.BetaTheater = {
        togglePlay,
        jumpChapter,
        stepChapter,
        scrubTo,
        switchSource,
        filterAtlas,
        openLightbox,
        closeLightbox,
    };

    document.addEventListener('DOMContentLoaded', () => {
        initStripAndVideoSync();
        showSlideFrame(0);
        renderAtlas();
        probeVideoRoute();
    });
})();
