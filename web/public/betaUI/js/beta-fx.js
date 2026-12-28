/**
 * Vortex Studio Beta — Presentation Motion, Morph & Scrollytelling Engine
 *   - Interactive Mouse-Reactive Constellation Network Canvas (live light pulses!)
 *   - Liquid Circular Theme Wave via View Transitions API (clip-path ripple)
 *   - Native View-Transition Morphing on workspace & stage switches
 *   - Sticky Scrollytelling Architecture Breakdown (auto-syncs on scroll!)
 *   - 3D Perspective Tilt on Bento Launch Tiles & Showcase Frame
 *   - Floating Guided Presenter Deck Mode (6 slides, Auto-play, ← / → keys)
 *   - Spring-physics sliding nav & sticky anchor indicators
 */
(function () {
    const prefersReduced = () => window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const STORY_CHAPTERS = [
        {
            id: 0,
            url: 'localhost:1337/betaUI  ·  Wifite PTY',
            title: 'Real Interactive Wifite PTY Console',
            sub: 'Full Linux pseudo-terminal rendered in xterm.js with native Ctrl+C target selection.',
            badgeTL: 'REAL PTY · 153×30',
            badgeBR: 'AUTO airmon-ng stop',
            action: () => { if (typeof openWifiteModal === 'function') openWifiteModal(false); },
            actionLabel: 'Launch Wifite PTY →',
        },
        {
            id: 1,
            url: 'localhost:1337/betaUI#rf  ·  RF & Cracking',
            title: 'WPA Handshake Vault & Dual Cracking Engines',
            sub: 'Quick Peek protocol summary, channel-locked capture, Aircrack-ng CPU & Hashcat 22000 GPU.',
            badgeTL: 'PEEK · CRACK · REPLAY',
            badgeBR: 'UNLIMITED CAPTURE',
            action: () => { if (typeof switchView === 'function') switchView('rf'); },
            actionLabel: 'Open RF & Cracking →',
        },
        {
            id: 2,
            url: 'localhost:1337/betaUI#mitm  ·  Web Traffic',
            title: 'Color-Coded Browser Traffic & 5-Layer HTTPS',
            sub: 'Tracks real hostnames via HTTP, TLS/QUIC SNI, TLS 1.2 Cert SAN, DNS, and background PTR.',
            badgeTL: 'LOGIN ALERTS LIVE',
            badgeBR: '5-LAYER CORRELATION',
            action: () => {
                if (typeof switchView === 'function') switchView('mitm');
                if (typeof setPacketViewMode === 'function') setPacketViewMode('web');
            },
            actionLabel: 'Open Web Traffic →',
        },
        {
            id: 3,
            url: 'localhost:1337/betaUI#mitm  ·  Deep Inspector',
            title: 'PDML Dissection Tree & Synced Hex/ASCII',
            sub: 'Click any protocol field to highlight exact matching bytes, read strings, or copy cURL.',
            badgeTL: 'WIRESHARK FIDELITY',
            badgeBR: 'BYTE-SYNC HIGHLIGHT',
            action: () => {
                if (typeof switchView === 'function') switchView('mitm');
                if (typeof replayFirstAvailableCapture === 'function') replayFirstAvailableCapture();
            },
            actionLabel: 'Replay & Inspect →',
        },
    ];

    let activeChapter = 0;

    // 1. Sliding Active Nav Pill
    function positionNavSlider(instant) {
        const nav = document.querySelector('.vx-nav');
        const slider = document.getElementById('bxNavSlider');
        const active = nav ? nav.querySelector('.vx-nav__item.active') : null;
        if (!nav || !slider || !active) return;

        const navRect = nav.getBoundingClientRect();
        const actRect = active.getBoundingClientRect();
        if (actRect.height === 0) return;
        const top = actRect.top - navRect.top;
        if (instant) slider.style.transition = 'none';
        slider.style.height = `${actRect.height}px`;
        slider.style.transform = `translate3d(0, ${top.toFixed(1)}px, 0)`;
        slider.style.opacity = '1';
        if (instant) {
            void slider.offsetHeight;
            slider.style.transition = '';
        }
    }

    // 2. Sliding Anchor Indicator in Report Studio Sticky Pill Bar
    function positionAnchorSlider(instant) {
        const bar = document.getElementById('reportAnchorBar');
        const slider = document.getElementById('bxAnchorSlider');
        const active = bar ? bar.querySelector('.vx-anchor-pill.active') : null;
        if (!bar || !slider || !active) return;

        const barRect = bar.getBoundingClientRect();
        const actRect = active.getBoundingClientRect();
        if (actRect.width === 0) return;
        const left = actRect.left - barRect.left + bar.scrollLeft;
        if (instant) slider.style.transition = 'none';
        slider.style.width = `${actRect.width.toFixed(1)}px`;
        slider.style.transform = `translate3d(${left.toFixed(1)}px, 0, 0)`;
        slider.style.opacity = '1';
        if (instant) {
            void slider.offsetWidth;
            slider.style.transition = '';
        }
    }

    // 3. Cursor-Tracked Radial Spotlight + Subtle 3D Perspective Tilt
    function initSpotlightAndTilt() {
        if (prefersReduced()) return;
        let rafPending = false;
        let lastCard = null;
        let lx = 0, ly = 0;

        document.addEventListener('pointermove', (e) => {
            const card = e.target && e.target.closest
                ? e.target.closest('.vx-card, .vx-kpi, .bx-launch-tile')
                : null;
            if (!card) return;
            lastCard = card;
            lx = e.clientX;
            ly = e.clientY;
            if (rafPending) return;
            rafPending = true;
            requestAnimationFrame(() => {
                rafPending = false;
                if (!lastCard) return;
                const r = lastCard.getBoundingClientRect();
                const mx = lx - r.left;
                const my = ly - r.top;
                lastCard.style.setProperty('--mx', `${mx.toFixed(1)}px`);
                lastCard.style.setProperty('--my', `${my.toFixed(1)}px`);
                if (lastCard.classList.contains('bx-launch-tile') && r.width > 0 && r.height > 0) {
                    const rx = (((my / r.height) - 0.5) * -8).toFixed(2);
                    const ry = (((mx / r.width) - 0.5) * 8).toFixed(2);
                    lastCard.style.transform = `perspective(700px) rotateX(${rx}deg) rotateY(${ry}deg) translateY(-3px)`;
                }
            });
        }, { passive: true });

        document.addEventListener('pointerout', (e) => {
            const tile = e.target && e.target.closest ? e.target.closest('.bx-launch-tile') : null;
            if (tile && !tile.contains(e.relatedTarget)) {
                tile.style.transform = '';
            }
        });
    }

    // 4. Interactive Constellation Network Canvas (Packets as Glowing Pulses!)
    function initConstellation() {
        const canvas = document.getElementById('bxConstellation');
        if (!canvas || prefersReduced()) return;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;

        let w = 0, h = 0;
        const dpr = Math.min(2, window.devicePixelRatio || 1);
        const nodes = [];
        const pulses = [];
        const mouse = { x: -999, y: -999 };

        function resize() {
            const rect = canvas.parentElement.getBoundingClientRect();
            w = Math.max(300, rect.width);
            h = Math.max(240, rect.height);
            canvas.width = Math.round(w * dpr);
            canvas.height = Math.round(h * dpr);
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        }

        function seed() {
            nodes.length = 0;
            const count = 34;
            for (let i = 0; i < count; i++) {
                nodes.push({
                    x: Math.random() * w,
                    y: Math.random() * h,
                    vx: (Math.random() - 0.5) * 0.34,
                    vy: (Math.random() - 0.5) * 0.34,
                    r: 1.5 + Math.random() * 2.2,
                });
            }
        }

        function readColors() {
            const cs = getComputedStyle(document.documentElement);
            return {
                a: cs.getPropertyValue('--accent').trim() || '#6094FF',
                b: cs.getPropertyValue('--accent-2').trim() || '#2EE6A6',
            };
        }

        let colors = readColors();
        window.addEventListener('bx-theme-changed', () => { colors = readColors(); });

        canvas.parentElement.addEventListener('pointermove', (e) => {
            const r = canvas.parentElement.getBoundingClientRect();
            mouse.x = e.clientX - r.left;
            mouse.y = e.clientY - r.top;
        }, { passive: true });
        canvas.parentElement.addEventListener('pointerleave', () => {
            mouse.x = -999; mouse.y = -999;
        });

        resize();
        seed();
        window.addEventListener('resize', () => { resize(); seed(); }, { passive: true });

        let tick = 0;
        function frame() {
            if (document.hidden || !document.getElementById('view-pipeline')?.classList.contains('active')) {
                requestAnimationFrame(frame);
                return;
            }
            tick += 1;
            ctx.clearRect(0, 0, w, h);

            for (const n of nodes) {
                n.x += n.vx; n.y += n.vy;
                if (n.x < 0 || n.x > w) n.vx *= -1;
                if (n.y < 0 || n.y > h) n.vy *= -1;
                const dx = n.x - mouse.x;
                const dy = n.y - mouse.y;
                const dist = Math.hypot(dx, dy);
                if (dist < 110 && dist > 1) {
                    n.x += (dx / dist) * 0.6;
                    n.y += (dy / dist) * 0.6;
                }
            }

            // Connect nearby nodes
            ctx.lineWidth = 1;
            for (let i = 0; i < nodes.length; i++) {
                for (let j = i + 1; j < nodes.length; j++) {
                    const a = nodes[i], b = nodes[j];
                    const d = Math.hypot(a.x - b.x, a.y - b.y);
                    if (d < 135) {
                        const alpha = (1 - d / 135) * 0.24;
                        ctx.globalAlpha = alpha;
                        ctx.strokeStyle = colors.a;
                        ctx.beginPath();
                        ctx.moveTo(a.x, a.y);
                        ctx.lineTo(b.x, b.y);
                        ctx.stroke();

                        // Spawn glowing packet pulse occasionally along live edges
                        if (pulses.length < 10 && tick % 26 === 0 && Math.random() < 0.045) {
                            pulses.push({ ax: a.x, ay: a.y, bx: b.x, by: b.y, t: 0, col: Math.random() > 0.45 ? colors.a : colors.b });
                        }
                    }
                }
            }

            // Draw traveling packet light pulses
            for (let k = pulses.length - 1; k >= 0; k--) {
                const p = pulses[k];
                p.t += 0.022;
                if (p.t >= 1) { pulses.splice(k, 1); continue; }
                const px = p.ax + (p.bx - p.ax) * p.t;
                const py = p.ay + (p.by - p.ay) * p.t;
                ctx.globalAlpha = Math.sin(p.t * Math.PI) * 0.9;
                ctx.fillStyle = p.col;
                ctx.beginPath();
                ctx.arc(px, py, 2.8, 0, Math.PI * 2);
                ctx.fill();
            }

            // Draw nodes
            for (const n of nodes) {
                ctx.globalAlpha = 0.65;
                ctx.fillStyle = n.r > 2.8 ? colors.b : colors.a;
                ctx.beginPath();
                ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
                ctx.fill();
            }
            ctx.globalAlpha = 1;
            requestAnimationFrame(frame);
        }
        requestAnimationFrame(frame);
    }

    // 5. Sticky Scrollytelling Architecture Breakdown
    function setStoryChapter(idx, doScroll) {
        const clamped = Math.max(0, Math.min(STORY_CHAPTERS.length - 1, idx));
        activeChapter = clamped;
        const meta = STORY_CHAPTERS[clamped];

        document.querySelectorAll('.bx-chapter').forEach((el) => {
            el.classList.toggle('active', Number(el.dataset.chapter) === clamped);
        });
        document.querySelectorAll('.bx-chapter-pill').forEach((el) => {
            el.classList.toggle('active', Number(el.dataset.chapter) === clamped);
        });
        document.querySelectorAll('.bx-shot').forEach((el) => {
            el.classList.toggle('active', Number(el.dataset.chapter) === clamped);
        });

        const urlEl = document.getElementById('bxShowcaseUrl');
        const titleEl = document.getElementById('bxShowcaseTitle');
        const subEl = document.getElementById('bxShowcaseSub');
        const tlEl = document.getElementById('bxFloatTL');
        const brEl = document.getElementById('bxFloatBR');
        const btnEl = document.getElementById('bxShowcaseAction');

        if (urlEl) urlEl.textContent = meta.url;
        if (titleEl) titleEl.textContent = meta.title;
        if (subEl) subEl.textContent = meta.sub;
        if (tlEl) tlEl.innerHTML = `<i></i>${meta.badgeTL}`;
        if (brEl) brEl.innerHTML = `<i></i>${meta.badgeBR}`;
        if (btnEl) {
            btnEl.textContent = meta.actionLabel;
            btnEl.onclick = meta.action;
        }

        if (doScroll) {
            const chEl = document.querySelector(`.bx-chapter[data-chapter="${clamped}"]`);
            if (chEl) chEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }
    }

    function initScrollParallaxAndStory() {
        const vp = document.getElementById('mainViewport');
        const orb1 = document.querySelector('.bx-orb--1');
        const orb2 = document.querySelector('.bx-orb--2');
        const orb3 = document.querySelector('.bx-orb--3');
        if (!vp) return;

        let ticking = false;
        vp.addEventListener('scroll', () => {
            if (ticking) return;
            ticking = true;
            requestAnimationFrame(() => {
                ticking = false;
                const y = vp.scrollTop;

                // Subtle hero parallax & aurora depth
                if (!prefersReduced()) {
                    const hero = document.querySelector('.vx-view.active .bx-hero--cinema');
                    if (hero && y < 600) {
                        const shift = Math.min(34, y * 0.14);
                        const fade = Math.max(0.7, 1 - y / 980);
                        hero.style.transform = `translate3d(0, ${shift.toFixed(1)}px, 0)`;
                        hero.style.opacity = fade.toFixed(3);
                    } else if (hero && y === 0) {
                        hero.style.transform = '';
                        hero.style.opacity = '';
                    }
                    if (orb1) orb1.style.marginTop = `${(-y * 0.055).toFixed(1)}px`;
                    if (orb2) orb2.style.marginBottom = `${(-y * 0.04).toFixed(1)}px`;
                    if (orb3) orb3.style.marginTop = `${(y * 0.045).toFixed(1)}px`;

                    // Dynamic 3D tilt angle shift on sticky showcase frame while scrolling story
                    const frame = document.getElementById('bxShowcaseFrame');
                    const story = document.getElementById('bxStory');
                    if (frame && story) {
                        const sr = story.getBoundingClientRect();
                        if (sr.top < window.innerHeight && sr.bottom > 0) {
                            const prog = Math.max(0, Math.min(1, (window.innerHeight * 0.55 - sr.top) / Math.max(1, sr.height)));
                            const ry = (-3.5 + prog * 7).toFixed(2);
                            const rx = (2.2 - prog * 4.4).toFixed(2);
                            frame.style.transform = `rotateY(${ry}deg) rotateX(${rx}deg)`;
                        }
                    }
                }

                // Auto-update active scrollytelling chapter as user scrolls past it
                if (document.getElementById('view-pipeline')?.classList.contains('active')) {
                    const chapters = document.querySelectorAll('.bx-chapter');
                    let best = activeChapter;
                    let bestDist = Infinity;
                    const pivot = window.innerHeight * 0.44;
                    chapters.forEach((ch) => {
                        const r = ch.getBoundingClientRect();
                        if (r.bottom < 0 || r.top > window.innerHeight) return;
                        const dist = Math.abs((r.top + r.height / 2) - pivot);
                        if (dist < bestDist) {
                            bestDist = dist;
                            best = Number(ch.dataset.chapter);
                        }
                    });
                    if (best !== activeChapter) setStoryChapter(best, false);
                }
            });
        }, { passive: true });
    }

    // 6. Floating Presenter Deck Mode (6 Keynote Slides!)
    const DECK = [
        { label: '1 / 6 · Welcome', run: () => { if (typeof switchView === 'function') switchView('pipeline'); document.getElementById('mainViewport')?.scrollTo({ top: 0, behavior: 'smooth' }); } },
        { label: '2 / 6 · Wifite PTY', run: () => { if (typeof switchView === 'function') switchView('pipeline'); setStoryChapter(0, true); } },
        { label: '3 / 6 · RF Vault', run: () => { if (typeof switchView === 'function') switchView('pipeline'); setStoryChapter(1, true); } },
        { label: '4 / 6 · HTTPS Tracker', run: () => { if (typeof switchView === 'function') switchView('pipeline'); setStoryChapter(2, true); } },
        { label: '5 / 6 · Deep Hex', run: () => { if (typeof switchView === 'function') switchView('pipeline'); setStoryChapter(3, true); } },
        { label: '6 / 6 · Report Studio', run: () => { if (typeof switchView === 'function') switchView('reports'); } },
    ];
    let deckIdx = 0;
    let presenting = false;
    let autoTimer = null;

    function updatePresenterHud() {
        const lbl = document.getElementById('bxHudSlide');
        if (lbl) lbl.textContent = DECK[deckIdx].label;
        const dots = document.getElementById('bxHudDots');
        if (dots) {
            dots.innerHTML = DECK.map((_, i) => `<i class="${i === deckIdx ? 'active' : ''}" data-slide="${i}"></i>`).join('');
            dots.querySelectorAll('i').forEach((d) => {
                d.addEventListener('click', () => goSlide(Number(d.dataset.slide)));
            });
        }
        const playBtn = document.getElementById('bxHudAuto');
        if (playBtn) playBtn.textContent = autoTimer ? 'Pause' : 'Auto-play';
    }

    function goSlide(i) {
        deckIdx = (i + DECK.length) % DECK.length;
        DECK[deckIdx].run();
        updatePresenterHud();
    }

    function togglePresenterMode(force) {
        presenting = typeof force === 'boolean' ? force : !presenting;
        document.body.classList.toggle('bx-presenting', presenting);
        if (presenting) {
            deckIdx = 0;
            goSlide(0);
        } else {
            if (autoTimer) { clearInterval(autoTimer); autoTimer = null; }
            setTimeout(() => positionNavSlider(true), 320);
        }
        updatePresenterHud();
    }

    function togglePresenterAuto() {
        if (autoTimer) {
            clearInterval(autoTimer);
            autoTimer = null;
        } else {
            autoTimer = setInterval(() => goSlide(deckIdx + 1), 4200);
        }
        updatePresenterHud();
    }

    function syncMobileDock(viewId) {
        document.querySelectorAll('.bx-dock-btn').forEach((b) => {
            b.classList.toggle('active', b.dataset.view === viewId);
        });
    }

    function scrollToStory() {
        document.getElementById('bxStory')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    // Track last pointer coordinates for liquid theme ripple origin
    window.__bxLastPtr = { x: window.innerWidth * 0.72, y: 40 };
    document.addEventListener('pointerdown', (e) => {
        window.__bxLastPtr = { x: e.clientX, y: e.clientY };
    }, { passive: true });

    // Keyboard support for Presenter Mode (delegated to BetaStory when loaded)
    document.addEventListener('keydown', (e) => {
        if (window.BetaStory) return;
        if (['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName)) return;
        if (presenting) {
            if (e.key === 'ArrowRight' || e.key === ' ') { e.preventDefault(); goSlide(deckIdx + 1); }
            else if (e.key === 'ArrowLeft') { e.preventDefault(); goSlide(deckIdx - 1); }
            else if (e.key === 'Escape') { e.preventDefault(); togglePresenterMode(false); }
        } else if (e.key.toLowerCase() === 'p' && !e.metaKey && !e.ctrlKey && !e.altKey) {
            if (!document.querySelector('.vx-modal-backdrop.open')) {
                togglePresenterMode(true);
            }
        }
    });

    window.BetaFX = {
        positionNavSlider,
        positionAnchorSlider,
        syncMobileDock,
        setStoryChapter,
        scrollToStory,
        togglePresenterMode,
        togglePresenterAuto,
        nextSlide: () => goSlide(deckIdx + 1),
        prevSlide: () => goSlide(deckIdx - 1),
    };

    window.addEventListener('resize', () => {
        positionNavSlider(true);
        positionAnchorSlider(true);
    }, { passive: true });

    document.addEventListener('DOMContentLoaded', () => {
        initSpotlightAndTilt();
        initConstellation();
        initScrollParallaxAndStory();
        setStoryChapter(0, false);
        updatePresenterHud();
        setTimeout(() => {
            positionNavSlider(true);
            positionAnchorSlider(true);
        }, 120);
    });
})();
