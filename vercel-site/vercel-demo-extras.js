/**
 * Vortex Framework — Educator Hub, Simple Guide (Young/Non-Tech Audiences)
 * & GitHub Download / Requirements Modal (Vercel Demo-Only Edition)
 */
(function () {
    'use strict';

    const GITHUB_URL = 'https://github.com/phantomsujal/vortex-framework';

    const QUIZ = [
        {
            q: 'You are at a café and want to log into your school email. Which website address is safer?',
            opts: [
                { text: 'http://school-mail.example  (No padlock)', ok: false, why: 'Without the padlock (HTTP), passwords travel like an open postcard anyone on the same Wi-Fi could read.' },
                { text: 'https://school-mail.example  (Padlock locked!)', ok: true, why: 'Correct! HTTPS locks your password inside a scrambled digital safe.' },
            ],
        },
        {
            q: 'Which Wi-Fi password is hardest for a computer to guess?',
            opts: [
                { text: 'password123', ok: false, why: 'Computers test common words like password123 in less than a second!' },
                { text: 'Blue-Tiger-Rain-74!', ok: true, why: 'Awesome! Long passphrases with random words, numbers, and symbols can take centuries to guess.' },
                { text: 'myname2012', ok: false, why: 'Short personal info (like a name and birth year) is one of the first things attackers try.' },
            ],
        },
        {
            q: 'What does a VPN do when you connect to public Wi-Fi at an airport or library?',
            opts: [
                { text: 'It puts ALL your internet traffic inside a locked tunnel', ok: true, why: 'Spot on! Even on open Wi-Fi, a VPN scrambles your traffic so snoops cannot read what sites you visit.' },
                { text: 'It makes your phone battery last forever', ok: false, why: 'A VPN protects your privacy by encrypting your traffic — it does not charge your battery.' },
            ],
        },
    ];

    let quizScore = 0;
    const quizAnswered = new Set();

    function copyText(text, btn) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).catch(() => {});
        }
        if (btn) {
            const orig = btn.textContent;
            btn.textContent = 'Copied!';
            btn.classList.add('is-copied');
            setTimeout(() => { btn.textContent = orig; btn.classList.remove('is-copied'); }, 1500);
        }
        if (typeof window.showToast === 'function') {
            window.showToast('Copied', text.length > 52 ? text.slice(0, 52) + '…' : text, 'success', 1800);
        }
    }

    function evalPassword(pw) {
        const out = document.getElementById('sgPwResult');
        const fill = document.getElementById('sgPwFill');
        if (!out || !fill) return;
        const val = String(pw || '');
        if (!val) {
            fill.style.width = '0%';
            fill.className = 'sg-meter__fill';
            out.textContent = 'Type a pretend password above to see how fast a computer could guess it.';
            return;
        }
        const common = /^(1234|password|qwerty|abc|admin|letmein|iloveyou|football|welcome|dragon|monkey|baseball)/i.test(val);
        let pool = 0;
        if (/[a-z]/.test(val)) pool += 26;
        if (/[A-Z]/.test(val)) pool += 26;
        if (/[0-9]/.test(val)) pool += 10;
        if (/[^a-zA-Z0-9]/.test(val)) pool += 32;
        const entropy = common ? Math.min(20, val.length * 2) : val.length * Math.log2(Math.max(10, pool));

        if (entropy < 35) {
            fill.style.width = '20%';
            fill.className = 'sg-meter__fill is-bad';
            out.innerHTML = '<strong>Weak — breaks in under 1 second!</strong> Computers try short words and numbers first.';
        } else if (entropy < 55) {
            fill.style.width = '48%';
            fill.className = 'sg-meter__fill is-warn';
            out.innerHTML = '<strong>Okay — breaks in minutes to days.</strong> Add more words, numbers, and a symbol.';
        } else if (entropy < 75) {
            fill.style.width = '76%';
            fill.className = 'sg-meter__fill is-good';
            out.innerHTML = '<strong>Good — could take months to years!</strong> Make it 16+ characters for rock-solid safety.';
        } else {
            fill.style.width = '100%';
            fill.className = 'sg-meter__fill is-great';
            out.innerHTML = '<strong>Super Strong — centuries to guess!</strong> Random long passphrases beat hackers every time.';
        }
    }

    function sendPostcard(encrypted) {
        const msgBox = document.getElementById('sgSpyResult');
        const wire = document.getElementById('sgWirePacket');
        const btnHttp = document.getElementById('sgBtnHttp');
        const btnHttps = document.getElementById('sgBtnHttps');
        if (!msgBox || !wire) return;

        btnHttp?.classList.toggle('is-active', !encrypted);
        btnHttps?.classList.toggle('is-active', encrypted);

        wire.classList.remove('is-sending');
        void wire.offsetWidth;
        wire.classList.add('is-sending');
        wire.textContent = encrypted ? '🔒 9f#K!2z@8qR$4mP^7w' : '✉ alex / sunny123';
        wire.className = `sg-wire__pkt is-sending ${encrypted ? 'is-safe' : 'is-unsafe'}`;

        if (!encrypted) {
            msgBox.className = 'sg-spy-result is-unsafe';
            msgBox.innerHTML = '<strong>😱 Oh no! The Wi-Fi spy read your message:</strong> <code>user=alex  password=sunny123</code><br>Because HTTP has <b>no padlock</b>, anyone listening nearby sees every single letter.';
        } else {
            msgBox.className = 'sg-spy-result is-safe';
            msgBox.innerHTML = '<strong>🛡️ Safe! The Wi-Fi spy only saw scrambled noise:</strong> <code>9f#K!2z@8qR$4mP^7wLx0!bN</code><br>Because HTTPS / VPN locked your message in a <b>steel safe</b>, only the real website can open it!';
        }
    }

    function renderQuiz() {
        const box = document.getElementById('sgQuizList');
        const scoreEl = document.getElementById('sgQuizScore');
        if (!box) return;
        box.innerHTML = QUIZ.map((item, qi) => `
            <div class="sg-quiz-card" id="sgQuizQ${qi}">
                <div class="sg-quiz-q"><strong>Q${qi + 1}.</strong> ${item.q}</div>
                <div class="sg-quiz-opts">
                    ${item.opts.map((o, oi) => `
                        <button type="button" class="sg-quiz-opt" onclick="window.VortexEdu.answerQuiz(${qi}, ${oi}, this)">${o.text}</button>
                    `).join('')}
                </div>
                <div class="sg-quiz-fb" id="sgQuizFb${qi}"></div>
            </div>
        `).join('');
        if (scoreEl) scoreEl.textContent = `Score: ${quizScore} / ${QUIZ.length}`;
    }

    function answerQuiz(qi, oi, btn) {
        const item = QUIZ[qi];
        if (!item) return;
        const opt = item.opts[oi];
        const card = document.getElementById(`sgQuizQ${qi}`);
        const fb = document.getElementById(`sgQuizFb${qi}`);
        if (!card || !fb) return;

        card.querySelectorAll('.sg-quiz-opt').forEach((b) => b.classList.remove('is-right', 'is-wrong'));
        btn.classList.add(opt.ok ? 'is-right' : 'is-wrong');
        fb.className = `sg-quiz-fb ${opt.ok ? 'is-right' : 'is-wrong'}`;
        fb.textContent = opt.why;

        if (!quizAnswered.has(qi)) {
            if (opt.ok) {
                quizScore += 1;
                quizAnswered.add(qi);
            }
        }
        const scoreEl = document.getElementById('sgQuizScore');
        if (scoreEl) {
            scoreEl.textContent = quizScore === QUIZ.length
                ? `Score: ${quizScore} / ${QUIZ.length} — Cyber Safe Champion!`
                : `Score: ${quizScore} / ${QUIZ.length}`;
        }
    }

    function resetQuiz() {
        quizScore = 0;
        quizAnswered.clear();
        renderQuiz();
    }

    function buildOverlays() {
        if (document.getElementById('vdSimpleOverlay')) return;

        // 1. Simple Guide View (for young students & non-technical audiences)
        const simple = document.createElement('section');
        simple.id = 'vdSimpleOverlay';
        simple.className = 'sg-overlay';
        simple.setAttribute('aria-label', 'Simple visual Wi-Fi safety guide');
        simple.innerHTML = `
            <div class="sg-shell">
                <div class="sg-hero">
                    <span class="sg-badge">🛡️ Safe Pretend Lab · Zero Code · Zero Risk</span>
                    <h2>How Wi-Fi Safety Works — Made Simple for Everyone</h2>
                    <p>Built for classrooms, young students, parents, and beginners. Play with the pretend demos below to see why passwords, padlocks (<code>https://</code>), and VPNs keep your accounts safe!</p>
                    <div class="sg-hero__actions">
                        <button type="button" class="sg-btn sg-btn--primary" onclick="window.VortexEdu.setMode('lab')">Switch to Full Technical Lab →</button>
                        <button type="button" class="sg-btn" onclick="window.VortexEdu.openTeachModal()">Teacher Lesson Plans</button>
                        <button type="button" class="sg-btn sg-btn--gh" onclick="window.VortexEdu.openDownloadModal()">For Actual Usage &amp; Download (GitHub) ↗</button>
                    </div>
                </div>

                <div class="sg-grid">
                    <!-- Card 1: Password Strength -->
                    <article class="sg-card">
                        <div class="sg-card__num">Lesson 1 · Password Lock</div>
                        <h3>🔑 Why Strong Wi-Fi Passwords Matter</h3>
                        <p>Think of a Wi-Fi password like a house key. Short words like <code>123456</code> or <code>cat</code> are like leaving the key under the mat. Try typing a <strong>pretend</strong> password below:</p>
                        <input type="text" class="sg-input" id="sgPwInput" placeholder="Try: 123456  vs  Blue-Tiger-Rain-74!" oninput="window.VortexEdu.evalPassword(this.value)" autocomplete="off">
                        <div class="sg-meter"><div class="sg-meter__fill" id="sgPwFill"></div></div>
                        <div class="sg-meter__note" id="sgPwResult">Type a pretend password above to see how fast a computer could guess it.</div>
                        <div class="sg-quick-pills">
                            <button type="button" onclick="document.getElementById('sgPwInput').value='123456';window.VortexEdu.evalPassword('123456')">Try "123456"</button>
                            <button type="button" onclick="document.getElementById('sgPwInput').value='password123';window.VortexEdu.evalPassword('password123')">Try "password123"</button>
                            <button type="button" onclick="document.getElementById('sgPwInput').value='Blue-Tiger-Rain-74!';window.VortexEdu.evalPassword('Blue-Tiger-Rain-74!')">Try "Blue-Tiger-Rain-74!"</button>
                        </div>
                    </article>

                    <!-- Card 2: Postcard vs Locked Safe (HTTP vs HTTPS/VPN) -->
                    <article class="sg-card">
                        <div class="sg-card__num">Lesson 2 · Open Mail vs Locked Safe</div>
                        <h3>🕵️ How a Café Spy Listens on Wi-Fi</h3>
                        <p>Wi-Fi travels through the air like talking aloud in a café. Without protection (<strong>HTTP</strong>), it is an open postcard. With a padlock (<strong>HTTPS / VPN</strong>), it is locked in a steel safe.</p>
                        <div class="sg-wire">
                            <span>📱 Your Device</span>
                            <div class="sg-wire__track"><span class="sg-wire__pkt" id="sgWirePacket">Click a button below</span></div>
                            <span>🌐 Website</span>
                        </div>
                        <div class="sg-spy-btns">
                            <button type="button" class="sg-btn sg-btn--danger" id="sgBtnHttp" onclick="window.VortexEdu.sendPostcard(false)">Send WITHOUT Padlock (HTTP)</button>
                            <button type="button" class="sg-btn sg-btn--ok" id="sgBtnHttps" onclick="window.VortexEdu.sendPostcard(true)">Send WITH Padlock (HTTPS / VPN)</button>
                        </div>
                        <div class="sg-spy-result" id="sgSpyResult">Tap a button to watch what a pretend spy sitting on the same Wi-Fi sees!</div>
                    </article>
                </div>

                <!-- Card 3: 3 Golden Rules -->
                <article class="sg-card sg-card--wide">
                    <div class="sg-card__num">Lesson 3 · Remember Forever</div>
                    <h3>🛡️ 3 Golden Internet Safety Rules</h3>
                    <div class="sg-rules">
                        <div class="sg-rule">
                            <span class="sg-rule__ico">🔒</span>
                            <strong>1. Check for the Padlock</strong>
                            <span>Only type passwords when the website starts with <code>https://</code> — never on plain <code>http://</code>.</span>
                        </div>
                        <div class="sg-rule">
                            <span class="sg-rule__ico">🧠</span>
                            <strong>2. Use 3+ Random Words</strong>
                            <span>Make passwords long and funny (like <code>Green-Mango-Rocket-9!</code>) instead of names or birthdays.</span>
                        </div>
                        <div class="sg-rule">
                            <span class="sg-rule__ico">🚇</span>
                            <strong>3. Use a VPN on Public Wi-Fi</strong>
                            <span>At airports, cafés, or malls, turn on a trusted VPN to put all your messages in a private tunnel.</span>
                        </div>
                    </div>
                </article>

                <!-- Card 4: Quiz -->
                <article class="sg-card sg-card--wide">
                    <div class="sg-card__head-row">
                        <div>
                            <div class="sg-card__num">Lesson 4 · Class Check-In</div>
                            <h3>🚦 Quick 3-Question Cyber-Safe Quiz</h3>
                        </div>
                        <div class="sg-quiz-head-right">
                            <span class="sg-score-pill" id="sgQuizScore">Score: 0 / 3</span>
                            <button type="button" class="sg-btn sg-btn--sm" onclick="window.VortexEdu.resetQuiz()">Reset Quiz</button>
                        </div>
                    </div>
                    <div class="sg-quiz-grid" id="sgQuizList"></div>
                </article>

                <!-- Footer Bridge to Full Lab + Real GitHub Tool -->
                <div class="sg-footer-cta">
                    <div>
                        <strong>Teaching older students or IT engineers next?</strong>
                        <span>Switch to the interactive <b>Full Lab</b> or download the real open-source Linux suite from GitHub for isolated classroom labs.</span>
                    </div>
                    <div class="sg-hero__actions">
                        <button type="button" class="sg-btn sg-btn--primary" onclick="window.VortexEdu.setMode('lab')">Open Full Lab Demo →</button>
                        <button type="button" class="sg-btn sg-btn--gh" onclick="window.VortexEdu.openDownloadModal()">Download on GitHub ↗</button>
                    </div>
                </div>
            </div>
        `;
        const viewport = document.getElementById('mainViewport');
        if (viewport && viewport.parentNode) {
            viewport.parentNode.insertBefore(simple, viewport);
        } else {
            document.body.appendChild(simple);
        }

        // 2. Real Tool Download & Requirements Modal
        const dl = document.createElement('div');
        dl.id = 'vdDownloadModal';
        dl.className = 'vd-modal-backdrop';
        dl.setAttribute('role', 'dialog');
        dl.setAttribute('aria-modal', 'true');
        dl.setAttribute('aria-label', 'Download Vortex Framework on GitHub');
        dl.innerHTML = `
            <div class="vd-modal">
                <div class="vd-modal__head">
                    <div>
                        <span class="vd-modal__eyebrow">DEMONSTRATION-ONLY WEBSITE</span>
                        <h3>Get the Real Vortex Framework on GitHub</h3>
                    </div>
                    <button type="button" class="vd-modal__close" onclick="window.VortexEdu.closeModals()" aria-label="Close">×</button>
                </div>
                <div class="vd-modal__body">
                    <div class="vd-notice">
                        <strong>You are currently viewing the safe browser-only Demonstration Version.</strong>
                        Nothing on this website scans networks, captures packets, or touches your Wi-Fi. For <strong>actual authorized auditing usage, full source code, manuals, and lab worksheets</strong>, download the project from GitHub below.
                    </div>

                    <div class="vd-gh-banner">
                        <div>
                            <div class="vd-gh-banner__title">phantomsujal / vortex-framework</div>
                            <div class="vd-gh-banner__sub">Open-source (MIT) · Bash + Python + Flask + xterm.js · Docs, Screenshots &amp; 3 Labs included</div>
                        </div>
                        <a class="vd-gh-btn" href="${GITHUB_URL}" target="_blank" rel="noopener noreferrer">Open on GitHub ↗</a>
                    </div>

                    <h4 class="vd-sec-h">System &amp; Hardware Requirements</h4>
                    <div class="vd-req-grid">
                        <div class="vd-req-item"><strong>Operating System</strong><span>Kali Linux, Parrot OS, Ubuntu, or Debian (Arch &amp; Fedora supported)</span></div>
                        <div class="vd-req-item"><strong>Privileges</strong><span>Root / <code>sudo</code> access for live RF monitor mode, ARP &amp; TShark capture</span></div>
                        <div class="vd-req-item"><strong>Network Adapter</strong><span>USB Wi-Fi adapter supporting monitor mode &amp; injection (or Ethernet/VM for traffic analysis)</span></div>
                        <div class="vd-req-item"><strong>Auto-Installed Tools</strong><span><code>wifite</code>, <code>bettercap</code>, <code>tshark</code>, <code>aircrack-ng</code>, <code>nmcli</code>, Python 3.8+ &amp; Flask venv</span></div>
                    </div>

                    <h4 class="vd-sec-h">Quick Install &amp; Run Instructions</h4>
                    <div class="vd-cmd-list">
                        <div class="vd-cmd">
                            <code>git clone https://github.com/phantomsujal/vortex-framework.git && cd vortex-framework</code>
                            <button type="button" onclick="window.VortexEdu.copyCmd(this, 'git clone https://github.com/phantomsujal/vortex-framework.git && cd vortex-framework')">Copy</button>
                        </div>
                        <div class="vd-cmd">
                            <code>sudo ./setup.sh</code>
                            <button type="button" onclick="window.VortexEdu.copyCmd(this, 'sudo ./setup.sh')">Copy</button>
                        </div>
                        <div class="vd-cmd">
                            <code>sudo ./vortex.sh web   # Launches Studio at http://localhost:1337/v2</code>
                            <button type="button" onclick="window.VortexEdu.copyCmd(this, 'sudo ./vortex.sh web')">Copy</button>
                        </div>
                        <div class="vd-cmd">
                            <code>sudo ./vortex.sh cli   # Interactive 5-workflow terminal orchestrator</code>
                            <button type="button" onclick="window.VortexEdu.copyCmd(this, 'sudo ./vortex.sh cli')">Copy</button>
                        </div>
                        <div class="vd-cmd">
                            <code>sudo ./vortex_orchestrator.sh --cleanup   # Safely restore Wi-Fi &amp; ARP</code>
                            <button type="button" onclick="window.VortexEdu.copyCmd(this, 'sudo ./vortex_orchestrator.sh --cleanup')">Copy</button>
                        </div>
                    </div>

                    <div class="vd-res-links">
                        <a href="/handout.pdf" target="_blank" rel="noopener">📄 Printable PDF Handout</a>
                        <a href="/deck" target="_blank" rel="noopener">🖥️ Offline Slide Deck</a>
                        <a href="${GITHUB_URL}/blob/main/documentation/USER_MANUAL.md" target="_blank" rel="noopener noreferrer">📘 Full User Manual</a>
                        <a href="${GITHUB_URL}/tree/main/documentation/labs" target="_blank" rel="noopener noreferrer">🧪 3 Classroom Labs</a>
                    </div>

                    <p class="vd-ethics">⚖️ <strong>Authorized Educational Use Only:</strong> Never scan or intercept networks without explicit written permission from the network owner. Always use an isolated classroom or personal lab access point.</p>
                </div>
            </div>
        `;
        dl.addEventListener('click', (e) => { if (e.target === dl) closeModals(); });
        document.body.appendChild(dl);

        // 3. Teaching Guide / Lesson Plans Modal
        const teach = document.createElement('div');
        teach.id = 'vdTeachModal';
        teach.className = 'vd-modal-backdrop';
        teach.setAttribute('role', 'dialog');
        teach.setAttribute('aria-modal', 'true');
        teach.setAttribute('aria-label', 'Educator Teaching Guide');
        teach.innerHTML = `
            <div class="vd-modal">
                <div class="vd-modal__head">
                    <div>
                        <span class="vd-modal__eyebrow">EDUCATOR &amp; PRESENTER PLAYBOOK</span>
                        <h3>Choose the Right Mode for Your Audience</h3>
                    </div>
                    <button type="button" class="vd-modal__close" onclick="window.VortexEdu.closeModals()" aria-label="Close">×</button>
                </div>
                <div class="vd-modal__body">
                    <div class="vd-track-grid">
                        <div class="vd-track">
                            <div class="vd-track__tag">10 MIN · NO TECH NEEDED</div>
                            <h4>🎒 Young Students &amp; General Public</h4>
                            <p>Uses plain-English analogies, the interactive password meter, the HTTP Postcard vs HTTPS Steel Safe animation, 3 golden rules, and a fun class quiz.</p>
                            <button type="button" class="sg-btn sg-btn--primary" onclick="window.VortexEdu.closeModals();window.VortexEdu.setMode('simple')">Start Simple Guide →</button>
                        </div>
                        <div class="vd-track">
                            <div class="vd-track__tag">25 MIN · BROWSER DEMO</div>
                            <h4>🎓 High School &amp; College Lecture</h4>
                            <p>Switch to <b>Lecture</b> theme + <b>A+ Projector</b>. Run the automated <b>Full Tour</b> across Wifite PTY, ARP spoof stream, Deep Hex Inspector, Plugins &amp; Report Studio.</p>
                            <button type="button" class="sg-btn sg-btn--primary" onclick="window.VortexEdu.closeModals();window.VortexEdu.launchLectureMode()">Launch Lecture Mode →</button>
                        </div>
                        <div class="vd-track">
                            <div class="vd-track__tag">45 MIN · REAL HARDWARE</div>
                            <h4>🔬 Advanced Hands-On Security Lab</h4>
                            <p>When the audience is ready for real packets &amp; RF capture, clone Vortex from GitHub on Kali/Ubuntu, run on an isolated lab AP, and assign Labs 01–03.</p>
                            <button type="button" class="sg-btn sg-btn--gh" onclick="window.VortexEdu.closeModals();window.VortexEdu.openDownloadModal()">View GitHub Setup ↗</button>
                        </div>
                    </div>
                    <div class="vd-res-links">
                        <a href="/handout.pdf" target="_blank" rel="noopener">📄 Download 16-Page Keynote Handout (PDF)</a>
                        <a href="/deck" target="_blank" rel="noopener">🖥️ Open Offline Single-File Slide Deck</a>
                        <a href="${GITHUB_URL}/blob/main/documentation/TEACHING_GUIDE.md" target="_blank" rel="noopener noreferrer">📚 Full Teaching Guide on GitHub ↗</a>
                    </div>
                </div>
            </div>
        `;
        teach.addEventListener('click', (e) => { if (e.target === teach) closeModals(); });
        document.body.appendChild(teach);

        renderQuiz();
    }

    function setMode(mode) {
        buildOverlays();
        const isSimple = mode === 'simple';
        const overlay = document.getElementById('vdSimpleOverlay');
        const vp = document.getElementById('mainViewport');
        const bSimple = document.getElementById('vdModeSimple');
        const bLab = document.getElementById('vdModeLab');
        const chipsWrap = document.getElementById('vdLabChips');

        if (overlay) overlay.classList.toggle('is-open', isSimple);
        if (vp) vp.style.display = isSimple ? 'none' : '';
        if (bSimple) bSimple.classList.toggle('is-active', isSimple);
        if (bLab) bLab.classList.toggle('is-active', !isSimple);
        if (chipsWrap) chipsWrap.style.display = isSimple ? 'none' : 'inline-flex';
        try { localStorage.setItem('vortex_demo_audience', isSimple ? 'simple' : 'lab'); } catch (_) {}
    }

    function openDownloadModal() {
        buildOverlays();
        closeModals();
        document.getElementById('vdDownloadModal')?.classList.add('is-open');
    }

    function openTeachModal() {
        buildOverlays();
        closeModals();
        document.getElementById('vdTeachModal')?.classList.add('is-open');
    }

    function closeModals() {
        document.getElementById('vdDownloadModal')?.classList.remove('is-open');
        document.getElementById('vdTeachModal')?.classList.remove('is-open');
    }

    function launchLectureMode() {
        setMode('lab');
        if (typeof window.applyRoomPreset === 'function') {
            window.applyRoomPreset('lecture-hall', 'projector', 'projector');
        }
        if (window.VortexDemo && typeof window.VortexDemo.runFullTour === 'function') {
            window.VortexDemo.runFullTour();
        }
    }

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') closeModals();
    });

    function init() {
        buildOverlays();
        setMode('lab'); // default to Full Lab with Simple Guide 1 click away at top
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();

    window.VortexEdu = {
        setMode,
        openDownloadModal,
        openTeachModal,
        closeModals,
        launchLectureMode,
        evalPassword,
        sendPostcard,
        answerQuiz,
        resetQuiz,
        copyCmd: (btn, txt) => copyText(txt, btn),
        githubUrl: GITHUB_URL,
    };
})();
