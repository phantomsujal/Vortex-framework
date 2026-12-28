/**
 * Vortex Studio Beta — 12-Act Full Story & Execution Keynote Engine
 *   - Sticky Story Jump Rail + IntersectionObserver scroll reveals
 *   - Interactive Toolchain Filter Matrix
 *   - Simulated Wifite PTY Session Playback (sanitized lab walkthrough)
 *   - Interactive ARP Spoof SVG Topology + Clickable Target Host Table
 *   - Interactive Color-Coded Web Traffic Filter Demo
 *   - Interactive Dissection-to-Hex Sync Mini-Inspector
 *   - Interactive VPN Encryption Simulator (Plaintext vs WireGuard/AES Tunnel)
 *   - 12-Slide Guided Keynote Deck Mode + Speaker Notes (N) + Auto-Play Progress
 */
(function () {
    const prefersReduced = () => window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    // ── 14-SLIDE KEYNOTE DECK (Full Story + Execution Demo + Atlas + MIT) ──
    const KEYNOTE_DECK = [
        {
            id: 'hero',
            label: '1 / 14 · Vortex Intro',
            target: () => { if (typeof switchView === 'function') switchView('pipeline'); document.getElementById('mainViewport')?.scrollTo({ top: 0, behavior: 'smooth' }); },
            note: 'Welcome to The Vortex Framework — an open-source wireless auditing, live MITM dissection, and executive reporting suite built to turn complex terminal security labs into clear, visual, repeatable demonstrations.'
        },
        {
            id: 'bs-theater',
            label: '2 / 14 · Execution Demo',
            target: () => jumpToEl('bs-theater'),
            note: 'A clean, calm screen-recording-style walkthrough of every Vortex stage from start to finish — Stages 01–04, Wifite PTY, Feed, Web Traffic, Flow Map, Table, Deep Inspector, Report Studio, Real PDF export, Plugins, and 6 Themes — with zero clutter over the UI.'
        },
        {
            id: 'bs-why',
            label: '3 / 14 · Why Vortex?',
            target: () => jumpToEl('bs-why'),
            note: 'Without Vortex, students and testers juggle 6 fragile terminals — airmon-ng kills Wi-Fi and forgets to recover it, cracked keys never hand off to nmcli, and raw sniffers drown logins in mDNS noise. We unified it into one safe, state-managed orchestrator.'
        },
        {
            id: 'bs-tools',
            label: '4 / 14 · Stack & How',
            target: () => jumpToEl('bs-tools'),
            note: 'Vortex wraps industry-standard Linux engines — aircrack-ng, wifite, hashcat, bettercap, tshark, and NetworkManager — behind a Flask + Socket.IO backend, real Linux PTY, and extensible plugin hooks across 5 CLI workflows and Web UI.'
        },
        {
            id: 'bs-checks',
            label: '5 / 14 · Preflight Checks',
            target: () => jumpToEl('bs-checks'),
            note: 'Stage 01 verifies root/sudo privileges, audits all 8 required binaries, and profiles wireless/wired adapters via iw, ip, and /sys/class/net before touching any interface. Operators can lock an adapter once and share it across every module.'
        },
        {
            id: 'bs-attack',
            label: '6 / 14 · Recon & Wifite',
            target: () => jumpToEl('bs-attack'),
            note: 'Stage 02 scans nearby APs and launches real `sudo wifite` inside a true Linux PTY rendered by xterm.js — full colors, direct keyboard input, and native Ctrl+C target selection. Hit Replay Session to walk through capture and automatic airmon-ng stop recovery.'
        },
        {
            id: 'bs-crack',
            label: '7 / 14 · Crack & Connect',
            target: () => jumpToEl('bs-crack'),
            note: 'Captured EAPOL handshakes and PMKIDs land in the Capture Vault with Quick Peek metadata. Operators test passphrases via Aircrack-ng (CPU) or Hashcat 22000 (GPU), parse cracked.json automatically, and reconnect cleanly via nmcli and DHCP.'
        },
        {
            id: 'bs-arp',
            label: '8 / 14 · Hosts & ARP Spoof',
            target: () => jumpToEl('bs-arp'),
            note: 'Once on the lab subnet, Bettercap discovers connected hosts and gateways. Toggle Full-Duplex ARP Spoof to animate how forged ARP replies route victim traffic through Vortex with ip_forward=1 — and click any host row to target it.'
        },
        {
            id: 'bs-mitm',
            label: '9 / 14 · Web & Credentials',
            target: () => jumpToEl('bs-mitm'),
            note: 'Color-coded Web Traffic isolates browser events from broadcast noise. Five correlation layers (HTTP, SNI, CERT, DNS, PTR) reveal visited domains even on HTTPS, while crimson cards flag unencrypted HTTP logins and cookies immediately.'
        },
        {
            id: 'bs-hex',
            label: '10 / 14 · Deep Hex Inspector',
            target: () => jumpToEl('bs-hex'),
            note: 'Click any packet to open the Wireshark-fidelity Deep Packet Inspector powered by tshark -T pdml and -x. Try clicking the protocol layers in our live mini-demo to watch the exact corresponding bytes illuminate in Hex and ASCII.'
        },
        {
            id: 'bs-vpn',
            label: '11 / 14 · VPN Protection',
            target: () => jumpToEl('bs-vpn'),
            note: 'Here is the aha moment for classrooms: toggle VPN Active. Without a VPN, the ARP spoofer sees DNS, HTTPS SNI domains, HTTP URLs, and login payloads. With WireGuard/OpenVPN active, the attacker sees only opaque encrypted UDP ciphertext.'
        },
        {
            id: 'bs-report',
            label: '12 / 14 · Report Studio',
            target: () => jumpToEl('bs-report'),
            note: 'Evidence becomes action inside Report Studio. Vortex computes a 0-100 posture score, 5x5 risk matrix, CWE/OWASP/NIST mappings, and exports ready-to-share JSON, PDF, CSV, Markdown, and HTML bundles automatically.'
        },
        {
            id: 'bs-atlas',
            label: '13 / 14 · Feature Atlas',
            target: () => jumpToEl('bs-atlas'),
            note: 'Every single view in Vortex — Feed, Web Traffic, Flow Map, Table, Deep Inspector, Report Studio, Plugins, and Diagnostics with 6 Themes — is shown here with numbered feature markers. Click any card to zoom full-screen or jump live.'
        },
        {
            id: 'bs-mit',
            label: '14 / 14 · MIT & Awareness',
            target: () => jumpToEl('bs-mit'),
            note: 'Released under the MIT License for authorized education, Vortex ships 3 ready-to-run lab worksheets so schools, colleges, and cyber clubs can demonstrate real wireless & MITM risks visually — and teach students how to defend against them.'
        },
    ];

    let deckIdx = 0;
    let presenting = false;
    let notesOpen = false;
    let autoTimer = null;
    let progressTimer = null;
    let autoElapsed = 0;
    const AUTO_DURATION = 7500;

    function jumpToEl(id) {
        const pipeView = document.getElementById('view-pipeline');
        if (typeof switchView === 'function' && pipeView && !pipeView.classList.contains('active')) {
            switchView('pipeline');
        }
        setTimeout(() => {
            const el = document.getElementById(id);
            const vp = document.getElementById('mainViewport');
            if (el) {
                el.classList.add('in-view');
                if (vp) {
                    const topDelta = el.getBoundingClientRect().top - vp.getBoundingClientRect().top;
                    const mode = Math.abs(topDelta) > 2200 ? 'instant' : 'smooth';
                    vp.scrollTo({ top: Math.max(0, vp.scrollTop + topDelta - 58), behavior: mode });
                } else {
                    el.scrollIntoView({ behavior: 'auto', block: 'start' });
                }
            }
        }, 40);
    }

    function updateHud() {
        const slide = KEYNOTE_DECK[deckIdx];
        const lbl = document.getElementById('bxHudSlide');
        if (lbl) lbl.textContent = slide.label;
        const dots = document.getElementById('bxHudDots');
        if (dots) {
            dots.innerHTML = KEYNOTE_DECK.map((s, i) =>
                `<i class="${i === deckIdx ? 'active' : ''}" data-slide="${i}" title="${s.label}"></i>`
            ).join('');
            dots.querySelectorAll('i').forEach((d) => {
                d.addEventListener('click', () => goSlide(Number(d.dataset.slide)));
            });
        }
        const noteText = document.getElementById('bsNotesText');
        const noteTag = document.getElementById('bsNotesTag');
        if (noteText) noteText.textContent = slide.note;
        if (noteTag) noteTag.textContent = `Speaker Notes · ${slide.label}`;
        const playBtn = document.getElementById('bxHudAuto');
        if (playBtn) playBtn.textContent = autoTimer ? 'Pause' : 'Auto-play';
        const notesBtn = document.getElementById('bsHudNotes');
        if (notesBtn) notesBtn.classList.toggle('active', notesOpen);
        document.body.classList.toggle('bs-notes-open', presenting && notesOpen);
    }

    function resetProgress() {
        autoElapsed = 0;
        const bar = document.getElementById('bsHudProgressBar');
        if (bar) bar.style.width = '0%';
    }

    function stopAuto() {
        if (autoTimer) { clearInterval(autoTimer); autoTimer = null; }
        if (progressTimer) { clearInterval(progressTimer); progressTimer = null; }
        resetProgress();
    }

    function goSlide(i) {
        deckIdx = (i + KEYNOTE_DECK.length) % KEYNOTE_DECK.length;
        KEYNOTE_DECK[deckIdx].target();
        resetProgress();
        updateHud();
    }

    function togglePresenterMode(force) {
        presenting = typeof force === 'boolean' ? force : !presenting;
        document.body.classList.toggle('bx-presenting', presenting);
        if (presenting) {
            notesOpen = true;
            deckIdx = 0;
            goSlide(0);
        } else {
            stopAuto();
            notesOpen = false;
            document.body.classList.remove('bs-notes-open');
            setTimeout(() => window.BetaFX?.positionNavSlider?.(true), 320);
        }
        updateHud();
    }

    function togglePresenterAuto() {
        if (autoTimer) {
            stopAuto();
        } else {
            autoElapsed = 0;
            progressTimer = setInterval(() => {
                autoElapsed += 150;
                const pct = Math.min(100, (autoElapsed / AUTO_DURATION) * 100);
                const bar = document.getElementById('bsHudProgressBar');
                if (bar) bar.style.width = `${pct.toFixed(1)}%`;
            }, 150);
            autoTimer = setInterval(() => goSlide(deckIdx + 1), AUTO_DURATION);
        }
        updateHud();
    }

    function toggleNotes(force) {
        notesOpen = typeof force === 'boolean' ? force : !notesOpen;
        updateHud();
    }

    // Override BetaFX presenter hooks cleanly
    function bindBetaFXOverrides() {
        if (!window.BetaFX) window.BetaFX = {};
        window.BetaFX.togglePresenterMode = togglePresenterMode;
        window.BetaFX.togglePresenterAuto = togglePresenterAuto;
        window.BetaFX.nextSlide = () => goSlide(deckIdx + 1);
        window.BetaFX.prevSlide = () => goSlide(deckIdx - 1);
        window.BetaFX.scrollToStory = () => jumpToEl('bs-why');
        window.BetaFX.toggleNotes = toggleNotes;
    }

    // ── SCROLL REVEALS & STICKY JUMP RAIL ─────────────────────────────────
    function initScrollSystem() {
        const reveals = document.querySelectorAll('.bs-reveal');
        const railPills = document.querySelectorAll('.bs-nav-pill[data-target]');
        const acts = Array.from(document.querySelectorAll('.bs-act'));

        if ('IntersectionObserver' in window) {
            const io = new IntersectionObserver((entries) => {
                entries.forEach((e) => {
                    if (e.isIntersecting) {
                        e.target.classList.add('in-view');
                        io.unobserve(e.target);
                    }
                });
            }, { root: document.getElementById('mainViewport'), threshold: 0.01 });
            reveals.forEach((el) => io.observe(el));

            const actIo = new IntersectionObserver((entries) => {
                let topMost = null;
                entries.forEach((e) => {
                    if (e.isIntersecting) {
                        if (!topMost || e.boundingClientRect.top < topMost.boundingClientRect.top) {
                            topMost = e.target;
                        }
                    }
                });
                if (topMost) {
                    railPills.forEach((p) => p.classList.toggle('active', p.dataset.target === topMost.id));
                }
            }, { root: document.getElementById('mainViewport'), rootMargin: '-18% 0px -60% 0px', threshold: 0 });
            acts.forEach((a) => actIo.observe(a));
        } else {
            reveals.forEach((el) => el.classList.add('in-view'));
        }
    }

    // ── ACT 03: TOOLCHAIN FILTER ──────────────────────────────────────────
    function filterTools(cat, btn) {
        document.querySelectorAll('.bs-filter-btn').forEach((b) => b.classList.remove('active'));
        if (btn) btn.classList.add('active');
        document.querySelectorAll('.bs-tool-card').forEach((card) => {
            const match = cat === 'all' || card.dataset.cat === cat;
            card.classList.toggle('hidden', !match);
        });
    }

    // ── ACT 05: INTERACTIVE WIFITE PTY SESSION PLAYBACK ───────────────────
    const PTY_LINES = [
        { cls: 'bs-t-acc', text: '$ sudo wifite --hs-dir workspace/handshakes' },
        { cls: 'bs-t-dim', text: '  .               .' },
        { cls: 'bs-t-ok',  text: '  wifite2 v2.7.0  —  real Linux PTY (xterm-256color)' },
        { cls: 'bs-t-dim', text: '  [+] enabling monitor mode on wlan0 → wlan0mon' },
        { cls: 'bs-t-acc', text: '  NUM  ESSID              CH  ENCR  POWER  WPS  CLIENT' },
        { cls: 'bs-t-dim', text: '  ---  -----------------  --  ----  -----  ---  ------' },
        { cls: 'bs-t-warn',text: '   1   Campus-Lab-AP       6  WPA2   68db   no    2' },
        { cls: 'bs-t-dim', text: '   2   Guest-Sandbox      11  WPA2   51db  yes    0' },
        { cls: 'bs-t-acc', text: '  [Ctrl+C sent via PTY] Select target(s) (1-2): 1' },
        { cls: 'bs-t-ok',  text: '  [+] Captured PMKID / 4-way EAPOL handshake!' },
        { cls: 'bs-t-dim', text: '  [+] Saved → workspace/handshakes/handshake_Campus-Lab-AP.cap' },
        { cls: 'bs-t-ok',  text: '  [Recovery] airmon-ng stop wlan0mon && airmon-ng stop wlan0' },
        { cls: 'bs-t-ok',  text: '  [Recovery] wlan0 → managed mode · UP · NetworkManager restarted ✓' },
    ];
    let ptyTimer = null;

    function renderStaticPty() {
        const el = document.getElementById('bsPtyBody');
        if (!el) return;
        el.innerHTML = PTY_LINES.map((l) => `<span class="${l.cls}">${l.text}</span>`).join('\n') + '\n<span class="bs-t-dim">root@lab:~/vortex#</span><span class="bs-cursor"></span>';
    }

    function playPtyDemo() {
        const el = document.getElementById('bsPtyBody');
        if (!el) return;
        if (ptyTimer) { clearInterval(ptyTimer); ptyTimer = null; }
        if (prefersReduced()) { renderStaticPty(); return; }
        let idx = 0;
        el.innerHTML = '';
        ptyTimer = setInterval(() => {
            if (idx >= PTY_LINES.length) {
                clearInterval(ptyTimer);
                ptyTimer = null;
                el.innerHTML += '<span class="bs-t-dim">root@lab:~/vortex#</span><span class="bs-cursor"></span>';
                return;
            }
            const l = PTY_LINES[idx++];
            el.innerHTML += `<span class="${l.cls}">${l.text}</span>\n`;
            el.scrollTop = el.scrollHeight;
        }, 380);
    }

    function resetPtyDemo() {
        if (ptyTimer) { clearInterval(ptyTimer); ptyTimer = null; }
        renderStaticPty();
    }

    // ── ACT 07: INTERACTIVE ARP SPOOF SVG + HOST TARGETING ────────────────
    let currentTargetIp = '192.168.10.42';

    function setArpMode(mode) {
        const stage = document.getElementById('bsArpStage');
        const btnN = document.getElementById('bsArpBtnNormal');
        const btnS = document.getElementById('bsArpBtnSpoof');
        const cmd = document.getElementById('bsArpCmdPreview');
        const badge = document.getElementById('bsArpStatusBadge');
        const isSpoof = mode === 'spoof';
        if (stage) stage.classList.toggle('spoofed', isSpoof);
        if (btnN) btnN.classList.toggle('active', !isSpoof);
        if (btnS) btnS.classList.toggle('active', isSpoof);
        if (badge) {
            badge.textContent = isSpoof ? 'FULL-DUPLEX MITM ACTIVE' : 'DIRECT L2 ROUTING';
            badge.className = `bs-badge ${isSpoof ? 'bs-badge--danger' : 'bs-badge--ok'}`;
        }
        if (cmd) {
            cmd.textContent = isSpoof
                ? `bettercap> set arp.spoof.fullduplex true; set arp.spoof.targets ${currentTargetIp}; arp.spoof on; net.sniff on`
                : `# Normal switch forwarding: ${currentTargetIp} ↔ 192.168.10.1 (Vortex sees broadcast only)`;
        }
    }

    function selectArpTarget(ip, label, row) {
        currentTargetIp = ip;
        document.querySelectorAll('.bs-hosts-tbl tbody tr').forEach((r) => r.classList.remove('targeted'));
        if (row) row.classList.add('targeted');
        const lbl = document.getElementById('bsVictimLabel');
        if (lbl) lbl.textContent = `${label} (${ip})`;
        setArpMode('spoof');
    }

    // ── ACT 08: COLOR-CODED WEB TRAFFIC FILTER DEMO ───────────────────────
    function filterDemoStream(proto, btn) {
        document.querySelectorAll('[data-stream-filter]').forEach((b) => b.classList.remove('active'));
        if (btn) btn.classList.add('active');
        document.querySelectorAll('.bs-pkt-card').forEach((c) => {
            const match = proto === 'all' || c.dataset.proto === proto;
            c.classList.toggle('hidden', !match);
        });
    }

    // ── ACT 09: DEEP DISSECTION -> SYNCED HEX MINI-DEMO ───────────────────
    const HEX_BYTES = [
        // 0-13 Ethernet II (14B)
        'f8','0d','a9','11','22','33','aa','bb','cc','44','55','66','08','00',
        // 14-33 IPv4 (20B)
        '45','00','00','68','1c','46','40','00','40','06','a2','9b','c0','a8','0a','2a','41','3d','89','75',
        // 34-53 TCP Port 80 (20B)
        'c4','18','00','50','1a','2b','3c','4d','5e','6f','70','81','50','18','ff','ff','8e','21','00','00',
        // 54-85 HTTP POST payload snippet (32B: "POST /doLogin ...uid=jsmith&passw=demo")
        '50','4f','53','54','20','2f','64','6f','4c','6f','67','69','6e','20','48','54','54','50','0a','75','69','64','3d','6a','73','6d','69','74','68','26','70','77',
    ];
    const HEX_LAYERS = {
        eth:  { range: [0, 13],  cred: false, info: 'Bytes 0x00–0x0D (14 B) · Dst/Src MAC + EtherType 0x0800 (IPv4)' },
        ip:   { range: [14, 33], cred: false, info: 'Bytes 0x0E–0x21 (20 B) · 192.168.10.42 → 65.61.137.117 (demo.testfire.net)' },
        tcp:  { range: [34, 53], cred: false, info: 'Bytes 0x22–0x35 (20 B) · Src 50200 → Dst Port 80 (Cleartext HTTP!)' },
        http: { range: [54, 85], cred: true,  info: 'Bytes 0x36–0x55 (32 B) · POST /doLogin · uid=jsmith&pw=•••• (EXPOSED)' },
    };

    function renderHexDemo(activeKey) {
        const box = document.getElementById('bsHexBox');
        const status = document.getElementById('bsHexStatus');
        if (!box) return;
        const meta = HEX_LAYERS[activeKey] || HEX_LAYERS.http;
        const [lo, hi] = meta.range;
        let out = '';
        for (let row = 0; row < HEX_BYTES.length; row += 16) {
            const addr = row.toString(16).padStart(4, '0');
            const hexSeg = [];
            const ascSeg = [];
            for (let c = 0; c < 16; c++) {
                const i = row + c;
                if (i >= HEX_BYTES.length) { hexSeg.push('  '); ascSeg.push(' '); continue; }
                const h = HEX_BYTES[i];
                const code = parseInt(h, 16);
                const ch = code >= 32 && code <= 126 ? String.fromCharCode(code) : '.';
                const cls = i >= lo && i <= hi ? (meta.cred ? 'bs-hb lit-cred' : 'bs-hb lit') : 'bs-hb';
                hexSeg.push(`<span class="${cls}">${h}</span>`);
                ascSeg.push(`<span class="${cls}">${ch}</span>`);
            }
            out += `<span class="bs-t-dim">${addr}:</span> ${hexSeg.slice(0,8).join(' ')}  ${hexSeg.slice(8).join(' ')}  <span class="bs-t-dim">|</span>${ascSeg.join('')}<span class="bs-t-dim">|</span>\n`;
        }
        box.innerHTML = out;
        if (status) status.textContent = meta.info;
    }

    function selectHexLayer(key, btn) {
        document.querySelectorAll('.bs-hex-layer').forEach((b) => b.classList.remove('active'));
        if (btn) btn.classList.add('active');
        renderHexDemo(key);
    }

    // ── ACT 10: VPN BEFORE VS AFTER SIMULATOR ─────────────────────────────
    const VPN_VIEWS = {
        off: {
            bannerClass: 'bs-vpn-banner',
            bannerHtml: '<span><strong style="color:var(--danger);">EXPOSED · NO VPN:</strong> An ARP spoofer between the student laptop and Wi-Fi router sees DNS, HTTPS domain names, and plaintext HTTP credentials live.</span><span class="bs-badge bs-badge--danger">0% Tunnel Encryption</span>',
            lockText: '🔓',
            arrowLabel: 'Cleartext / Unwrapped',
            rows: [
                { k: 'Transport', v: 'TCP 192.168.10.42:50200 → 65.61.137.117:80', cls: 'exposed' },
                { k: 'DNS Query', v: 'A demo.testfire.net → 65.61.137.117 (Visible)', cls: 'exposed' },
                { k: 'TLS SNI',   v: 'www.youtube.com, github.com (Domains Visible)', cls: 'exposed' },
                { k: 'HTTP POST', v: 'POST /doLogin  uid=jsmith&passw=demo1234', cls: 'exposed' },
                { k: 'Cookie',    v: 'JSESSIONID=FD••••••••5  (Session Hijack Risk)', cls: 'exposed' },
            ],
        },
        on: {
            bannerClass: 'bs-vpn-banner encrypted',
            bannerHtml: '<span><strong style="color:var(--ok);">PROTECTED · VPN ACTIVE:</strong> Every DNS query, SNI domain, HTTP URL, cookie, and login form is wrapped inside an authenticated ChaCha20-Poly1305 / AES-256-GCM UDP tunnel.</span><span class="bs-badge bs-badge--ok">256-bit AEAD Cipher</span>',
            lockText: '🔒',
            arrowLabel: 'WireGuard / OpenVPN',
            rows: [
                { k: 'Transport', v: 'UDP 192.168.10.42:51820 → 198.51.100.24:51820', cls: 'ciphered' },
                { k: 'DNS Query', v: 'a7 f2 9c 41 e0 88 3b 6d 12 fe ... [ENCRYPTED]', cls: 'ciphered' },
                { k: 'TLS SNI',   v: '0e 81 55 d4 29 b7 62 aa 91 3f ... [HIDDEN]', cls: 'ciphered' },
                { k: 'HTTP POST', v: '7f 3a c9 12 e4 b8 0d 55 91 4e ... [OPAQUE]', cls: 'ciphered' },
                { k: 'Cookie',    v: '44 b1 6e 90 f3 2c 7a 18 d5 ... [UNREADABLE]', cls: 'ciphered' },
            ],
        },
    };

    function setVpnMode(mode) {
        const isOn = mode === 'on';
        const data = isOn ? VPN_VIEWS.on : VPN_VIEWS.off;
        document.getElementById('bsVpnBtnOff')?.classList.toggle('active', !isOn);
        document.getElementById('bsVpnBtnOn')?.classList.toggle('active', isOn);
        const banner = document.getElementById('bsVpnBanner');
        if (banner) { banner.className = data.bannerClass; banner.innerHTML = data.bannerHtml; }
        const lock = document.getElementById('bsVpnLock');
        if (lock) { lock.textContent = data.lockText; lock.classList.toggle('locked', isOn); }
        const arrowLbl = document.getElementById('bsVpnArrowLabel');
        if (arrowLbl) arrowLbl.textContent = data.arrowLabel;
        const view = document.getElementById('bsVpnAttackerView');
        if (view) {
            view.innerHTML = data.rows.map((r) =>
                `<div class="bs-vpn-row ${r.cls}"><span class="bs-vpn-row__k">${r.k}</span><span class="bs-vpn-row__v">${r.v}</span></div>`
            ).join('');
        }
    }

    // ── KEYBOARD SHORTCUTS (12-SLIDE DECK + SPEAKER NOTES) ────────────────
    document.addEventListener('keydown', (e) => {
        if (['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName)) return;
        if (presenting) {
            if (e.key === 'ArrowRight' || e.key === ' ') { e.preventDefault(); goSlide(deckIdx + 1); }
            else if (e.key === 'ArrowLeft') { e.preventDefault(); goSlide(deckIdx - 1); }
            else if (e.key.toLowerCase() === 'n') { e.preventDefault(); toggleNotes(); }
            else if (e.key === 'Escape') { e.preventDefault(); togglePresenterMode(false); }
        } else if (e.key.toLowerCase() === 'p' && !e.metaKey && !e.ctrlKey && !e.altKey) {
            if (!document.querySelector('.vx-modal-backdrop.open')) {
                togglePresenterMode(true);
            }
        }
    });

    window.BetaStory = {
        jumpToEl,
        filterTools,
        playPtyDemo,
        resetPtyDemo,
        setArpMode,
        selectArpTarget,
        filterDemoStream,
        selectHexLayer,
        setVpnMode,
        toggleNotes,
        togglePresenterMode,
        togglePresenterAuto,
        goSlide,
    };

    document.addEventListener('DOMContentLoaded', () => {
        bindBetaFXOverrides();
        initScrollSystem();
        renderStaticPty();
        renderHexDemo('http');
        setVpnMode('off');
        setArpMode('spoof');
        updateHud();
    });
})();
