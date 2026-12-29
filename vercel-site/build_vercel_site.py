#!/usr/bin/env python3
"""
Build the self-contained Classroom Demonstration-Only Edition in vercel-site/public/.
Leaves all local Flask /betaUI, /v2, /, and /bettercap files completely untouched.
Excludes workspace/ captures/logs and raw documentation/videos/demostration.mp4.
"""

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE_DIR = Path(__file__).resolve().parent
PUB = SITE_DIR / "public"
GITHUB_URL = "https://github.com/phantomsujal/vortex-framework"

DEMO_BAR_HTML = """
        <!-- Demonstration-Only Ribbon & Audience Switcher (Vercel Demo Edition only) -->
        <div class="vd-bar" id="vortexDemoBar" role="region" aria-label="Demonstration mode controls">
            <span class="vd-bar__label"><span class="vd-bar__dot"></span>Demo-Only</span>
            <div class="vd-mode-switch" role="tablist" aria-label="Audience mode">
                <button type="button" class="vd-mode-btn" id="vdModeSimple" onclick="window.VortexEdu && window.VortexEdu.setMode('simple')" title="Simple visual analogies for young students &amp; non-technical audiences">Simple Guide</button>
                <button type="button" class="vd-mode-btn is-active" id="vdModeLab" onclick="window.VortexEdu && window.VortexEdu.setMode('lab')" title="Full interactive Vortex Studio lab simulation">Full Lab</button>
            </div>
            <div class="vd-lab-chips" id="vdLabChips">
                <button type="button" class="vd-chip vd-chip--primary" id="vdTourBtn" onclick="window.VortexDemo && window.VortexDemo.runFullTour()">▶ Tour</button>
                <button type="button" class="vd-chip" onclick="window.VortexDemo && window.VortexDemo.runEnvDemo()">Pipeline</button>
                <button type="button" class="vd-chip" onclick="window.VortexDemo && window.VortexDemo.runRfDemo()">RF</button>
                <button type="button" class="vd-chip" onclick="window.VortexDemo && window.VortexDemo.runWifiteDemo()">Wifite</button>
                <button type="button" class="vd-chip" onclick="window.VortexDemo && window.VortexDemo.runMitmDemo()">MITM</button>
                <button type="button" class="vd-chip" onclick="window.VortexDemo && window.VortexDemo.runInspectDemo()">Inspect</button>
                <button type="button" class="vd-chip" onclick="window.VortexDemo && window.VortexDemo.runPluginDemo()">Plugins</button>
                <button type="button" class="vd-chip" onclick="window.VortexDemo && window.VortexDemo.runReportDemo()">Reports</button>
                <button type="button" class="vd-chip" onclick="window.VortexDemo && window.VortexDemo.stopAll()">Stop</button>
            </div>
            <span class="vd-bar__spacer"></span>
            <button type="button" class="vd-chip" onclick="window.VortexEdu && window.VortexEdu.openTeachModal()">Teaching Guide</button>
            <button type="button" class="vd-chip vd-chip--gh" onclick="window.VortexEdu && window.VortexEdu.openDownloadModal()">Get Real Tool ↗</button>
        </div>"""

HERO_CALLOUT_HTML = f"""
                <div class="vd-hero-callout" role="note" aria-label="Demonstration notice and download link">
                    <div class="vd-hero-callout__text">
                        <strong>Demonstration-Only Version (100% Safe Browser Simulation)</strong><br>
                        <span>Ideal for teaching young students, classrooms, and awareness talks — zero real network traffic. <b>For actual usage, installation instructions &amp; full download</b>, visit the GitHub repository.</span>
                    </div>
                    <div class="vd-hero-callout__btns">
                        <button type="button" class="sg-btn sg-btn--sm" onclick="window.VortexEdu && window.VortexEdu.setMode('simple')">Simple Guide (Beginners)</button>
                        <button type="button" class="sg-btn sg-btn--sm sg-btn--gh" onclick="window.VortexEdu && window.VortexEdu.openDownloadModal()">Setup &amp; Requirements</button>
                        <a class="sg-btn sg-btn--sm sg-btn--primary" href="{GITHUB_URL}" target="_blank" rel="noopener noreferrer">Download on GitHub ↗</a>
                    </div>
                </div>"""


def main() -> None:
    if PUB.exists():
        shutil.rmtree(PUB)
    PUB.mkdir(parents=True)

    # 1. Copy /betaUI assets + demo shim, educator UI & styles
    shutil.copytree(ROOT / "web" / "public" / "betaUI", PUB / "betaUI")
    shutil.copy2(SITE_DIR / "vercel-demo-shim.js", PUB / "betaUI" / "js" / "vercel-demo-shim.js")
    shutil.copy2(SITE_DIR / "vercel-demo-extras.js", PUB / "betaUI" / "js" / "vercel-demo-extras.js")
    shutil.copy2(SITE_DIR / "vercel-demo-ui.css", PUB / "betaUI" / "css" / "vercel-demo-ui.css")

    # 1b. Public Demo-Only adjustments inside vercel-site/public/betaUI/js/beta.js ONLY
    beta_js_path = PUB / "betaUI" / "js" / "beta.js"
    beta_js = beta_js_path.read_text(encoding="utf-8")
    beta_js = beta_js.replace("'Live · Root'", "'Demo · Safe Sim'")
    beta_js = beta_js.replace("'Live · Sudo'", "'Demo · Safe Sim'")
    beta_js = beta_js.replace("'Live · Inspect'", "'Demo · Safe Sim'")
    beta_js = beta_js.replace(
        "socket.on('wifite_pty_exit', (d) => {\n    _wifiteRunning = false;",
        "socket.on('wifite_pty_exit', (d) => {\n    _wifiteRunning = false;\n    appState.runningFlags.wifiCapture = false;\n    updateSidebarPulse();",
        1,
    )
    beta_js += "\n// Deterministic Vercel demo workspace seed\nif (typeof window.__VORTEX_SEED_WORKSPACE__ === 'function') { setTimeout(() => window.__VORTEX_SEED_WORKSPACE__(appState), 240); }\n"
    beta_js_path.write_text(beta_js, encoding="utf-8")

    # 2. Copy shared local vendor libraries (xterm, socket.io CSS/JS)
    shutil.copytree(ROOT / "web" / "public" / "v2" / "vendor", PUB / "v2" / "vendor")

    # 3. Copy all 15 clean screenshots
    shutil.copytree(ROOT / "documentation" / "screenshots", PUB / "docs-assets")

    # 4. Copy ONLY the clean, privacy-sanitized walkthrough video
    vid_out = PUB / "docs-videos"
    vid_out.mkdir(parents=True)
    shutil.copy2(ROOT / "documentation" / "videos" / "vortex_full_demo.webm", vid_out / "vortex_full_demo.webm")

    # 5. Copy standalone offline keynote PDF handout + single-file HTML deck
    ho_out = PUB / "docs-handouts"
    ho_out.mkdir(parents=True)
    for fn in ("Vortex_Framework_Keynote_Handout.pdf", "Vortex_Framework_Keynote_Deck.html"):
        shutil.copy2(ROOT / "documentation" / fn, ho_out / fn)

    # 6. Build root index.html from betaUI/index.html with Full Demo Engine & Educator Hub injected
    html = (ROOT / "web" / "public" / "betaUI" / "index.html").read_text(encoding="utf-8")

    # Inject demo CSS right after beta-env.css
    html = html.replace(
        '<link rel="stylesheet" href="/betaUI/css/beta-env.css">',
        '<link rel="stylesheet" href="/betaUI/css/beta-env.css">\n    <link rel="stylesheet" href="/betaUI/css/vercel-demo-ui.css">',
        1,
    )

    # Inject demo shim strictly before beta.js, and educator extras right after beta.js
    html = html.replace(
        '<script src="/betaUI/js/beta.js"></script>',
        '<script src="/betaUI/js/vercel-demo-shim.js"></script>\n<script src="/betaUI/js/beta.js"></script>\n<script src="/betaUI/js/vercel-demo-extras.js"></script>',
        1,
    )

    # Update topbar chip & sidebar tag, inject single-row Demo-Only ribbon right after </header>
    html = html.replace(
        '<span class="vx-brand__tag">Beta UI</span>',
        '<span class="vx-brand__tag">Demo-Only</span>',
        1,
    )
    html = html.replace(
        '<span class="bx-beta-chip vx-hide-sm">Spatial Beta</span>',
        '<span class="bx-beta-chip vx-hide-sm">Demonstration Only</span>',
        1,
    )
    html = html.replace(
        '<span id="connChipText">Connecting...</span>',
        '<span id="connChipText">Demo · Safe Sim</span>',
        1,
    )
    html = html.replace(
        '            <div class="vx-scroll-progress" id="scrollProgress"></div>\n        </header>',
        '            <div class="vx-scroll-progress" id="scrollProgress"></div>\n        </header>\n' + DEMO_BAR_HTML,
        1,
    )

    # Inject prominent Demonstration-Only + GitHub Download banner right inside #view-pipeline
    pipeline_marker = '<section class="vx-view active" id="view-pipeline">'
    assert pipeline_marker in html, "Could not find #view-pipeline marker"
    html = html.replace(pipeline_marker, pipeline_marker + "\n" + HERO_CALLOUT_HTML, 1)

    # Replace local-only footer links with working GitHub / PDF / Deck links
    html = html.replace(
        """                <a href="/v2" class="vx-subtle-link" title="Switch to stable Studio v2">Studio v2</a>
                <span class="vx-dot-sep">·</span>
                <a href="/" class="vx-subtle-link" title="Open original UI v1">Classic</a>
                <span class="vx-dot-sep">·</span>
                <a href="/bettercap" class="vx-subtle-link" title="Open Bettercap v1">BC v1</a>""",
        f"""                <a href="{GITHUB_URL}" target="_blank" rel="noopener noreferrer" class="vx-subtle-link" title="Download real tool on GitHub">GitHub ↗</a>
                <span class="vx-dot-sep">·</span>
                <a href="/docs-handouts/Vortex_Framework_Keynote_Deck.html" target="_blank" class="vx-subtle-link" title="Open standalone offline slide deck">Deck</a>
                <span class="vx-dot-sep">·</span>
                <a href="/docs-handouts/Vortex_Framework_Keynote_Handout.pdf" target="_blank" class="vx-subtle-link" title="Download printable PDF handout">PDF</a>""",
    )

    # Hide "Original Recording" button on public Vercel build (demostration.mp4 intentionally excluded)
    html = html.replace(
        '<button type="button" class="bt-src-btn" id="btSrcOrig" onclick="window.BetaTheater.switchSource(\'orig\')">Original Recording</button>',
        '<button type="button" class="bt-src-btn" id="btSrcOrig" style="display:none;" aria-hidden="true"></button>',
    )

    # Update page title & meta description clearly for public demo-only edition
    html = html.replace(
        "<title>Vortex Studio Beta — Next-Gen Security Workbench</title>",
        "<title>The Vortex Framework — Classroom Demo-Only Edition</title>",
    )
    html = html.replace(
        '<meta name="description" content="Vortex Studio Beta — Next-Gen Spatial Security Assessment Workbench.">',
        '<meta name="description" content="Safe browser-only demonstration and teaching edition of The Vortex Framework. Includes Simple Guide for beginners, full simulated lab modules, and GitHub download instructions for authorized real-world lab usage.">',
    )

    # Sanity assertions so template drift never breaks the Vercel build
    assert 'id="vortexDemoBar"' in html, "Failed to inject demo bar"
    assert 'vd-hero-callout' in html, "Failed to inject hero callout"
    assert 'vercel-demo-shim.js' in html, "Failed to inject demo shim"
    assert 'vercel-demo-extras.js' in html, "Failed to inject demo extras"
    assert 'vercel-demo-ui.css' in html, "Failed to inject demo CSS"
    assert GITHUB_URL in html, "Failed to inject GitHub link"

    (PUB / "index.html").write_text(html, encoding="utf-8")

    total = sum(p.stat().st_size for p in PUB.rglob("*") if p.is_file())
    count = sum(1 for p in PUB.rglob("*") if p.is_file())
    print(f"BUILT vercel-site/public ({count} files, {total / (1024 * 1024):.2f} MB)")


if __name__ == "__main__":
    main()
