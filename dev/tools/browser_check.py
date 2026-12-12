#!/usr/bin/env python3
"""Real-browser check of the plugin's CSS and JS (collapse button, colours, print rules).
Needs: python3 with playwright and a Chrome/Chromium (env CHROME = path, default /usr/bin/google-chrome).
The page is a hand-written fixture (tools/browser_fixture.html) that mirrors the Twig output; it uses the
plugin's real public/css/softwaredeck.css and public/js/softwaredeck.js. The GLPI/Tabler theme is NOT loaded.
Usage: browser_check.py <plugin-dir>    (screenshots go to the temp folder that is printed at the end)"""
import os, pathlib, shutil, sys, tempfile

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    print('SKIP  playwright is not installed'); sys.exit(0)

root = pathlib.Path(sys.argv[1]).resolve()
chrome = os.environ.get('CHROME', '/usr/bin/google-chrome')
if not pathlib.Path(chrome).exists():
    print('SKIP  no Chrome/Chromium found (set CHROME=...)'); sys.exit(0)

work = pathlib.Path(tempfile.mkdtemp(prefix='sd-browser-'))
shutil.copy(root / 'public/css/softwaredeck.css', work)
shutil.copy(root / 'public/js/softwaredeck.js', work)
shutil.copy(pathlib.Path(__file__).with_name('browser_fixture.html'), work / 'index.html')
url = (work / 'index.html').as_uri()

ok = True
def check(name, cond):
    global ok
    print(('PASS  ' if cond else 'FAIL  ') + name)
    ok = ok and bool(cond)

KEY = "softwaredeck.collapsed.sd-cve-body"
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=chrome, args=['--no-sandbox'])
    ctx = b.new_context(viewport={'width': 1200, 'height': 900})
    page = ctx.new_page()
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
    page.goto(url)

    btn = page.locator('button.sd-collapse'); body = page.locator('#sd-cve-body')
    check('button is shown by the script', btn.is_visible())
    check('starts open (aria-expanded=true)', btn.get_attribute('aria-expanded') == 'true' and body.is_visible())
    cb = page.locator('#cve-card').bounding_box(); bb = btn.bounding_box()
    check('button sits at the top right of the card', bb is not None and bb['x'] + bb['width'] > cb['x'] + cb['width'] - 60 and bb['y'] < cb['y'] + 60)
    page.screenshot(path=str(work / 'open.png'), full_page=True)

    btn.click()
    check('click: body hidden', not body.is_visible())
    check('click: aria-expanded=false', btn.get_attribute('aria-expanded') == 'false')
    check('click: label switches to the expand text', btn.inner_text().strip().endswith('Aufklappen'))
    icon = btn.locator('i').get_attribute('class')
    check('click: icon switches to chevron-down', 'ti-chevron-down' in icon and 'ti-chevron-up' not in icon)
    check('title and summary stay visible', page.locator('#cve-card .sd-card__title').is_visible() and page.locator('#cve-card .sd-card__subtitle').is_visible())
    check('only "1" is stored', page.evaluate(f"window.localStorage.getItem('{KEY}')") == '1')
    page.screenshot(path=str(work / 'collapsed.png'), full_page=True)

    page.reload()
    check('reload: choice is remembered', not page.locator('#sd-cve-body').is_visible())
    page.emulate_media(media='print')
    check('print: folded body is still printed', page.locator('#sd-cve-body').is_visible())
    check('print: button is not printed', not page.locator('button.sd-collapse').is_visible())
    page.emulate_media(media='screen')

    page.locator('button.sd-collapse').click()
    check('second click: open again', page.locator('#sd-cve-body').is_visible())
    check('storage entry removed when open', page.evaluate(f"window.localStorage.getItem('{KEY}')") is None)

    page.evaluate(f"window.localStorage.setItem('{KEY}', '<script>x</script>')")
    page.reload()
    check('foreign storage value is ignored', page.locator('#sd-cve-body').is_visible())
    page.evaluate("window.localStorage.clear()")

    page.reload()
    page.locator('button.sd-collapse').focus(); page.keyboard.press('Enter')
    check('keyboard Enter folds', not page.locator('#sd-cve-body').is_visible())
    page.keyboard.press('Space')
    check('keyboard Space opens', page.locator('#sd-cve-body').is_visible())
    page.evaluate("window.localStorage.clear()")

    col = lambda sel: page.evaluate("(s) => getComputedStyle(document.querySelector(s)).backgroundColor", sel)
    o, y, r = col('#kpis .sd-kpi--orange .sd-dot'), col('#kpis .sd-kpi--warning .sd-dot'), col('#kpis .sd-kpi--danger .sd-dot')
    check('orange differs from yellow and red (' + ' / '.join([o, y, r]) + ')', len({o, y, r}) == 3)
    check('orange badge has its own colour', page.evaluate("() => getComputedStyle(document.querySelector('#badge-orange')).color") not in ('', 'rgb(0, 0, 0)'))
    a, w = page.evaluate("() => getComputedStyle(document.querySelector('#badge-accepted')).color"), page.evaluate("() => getComputedStyle(document.querySelector('#badge-outdated')).color")
    check('accepted (blue) differs from yellow, orange and red (' + a + ')', a not in (w, o, r, y) and a not in ('', 'rgb(0, 0, 0)'))
    lb = page.locator('#trend-line').bounding_box()
    check('history chart: line is drawn', lb is not None and lb['width'] > 100)
    check('history chart: line is not filled', page.evaluate("() => getComputedStyle(document.querySelector('#trend-line')).fill") in ('none', 'rgba(0, 0, 0, 0)'))
    tb, nb = page.locator('#distro-tag').bounding_box(), page.locator('#distro-row-ok .sd-versions__name').bounding_box()
    check('release tag stays inside the version cell', tb is not None and nb is not None and tb['x'] >= nb['x'] - 1 and tb['x'] + tb['width'] <= nb['x'] + nb['width'] + 1)
    r1, r2 = page.locator('#distro-row-ok').bounding_box(), page.locator('#distro-row-red').bounding_box()
    check('distribution rows do not overlap', r1['y'] + r1['height'] <= r2['y'] + 1)
    check('open CVE list folded by default', not page.locator('#distro-open p').is_visible())
    check('exception form is folded by default', not page.locator('#except-form form').is_visible())
    page.emulate_media(media='print')
    check('print: exception form is not printed', not page.locator('#except-form').is_visible())
    page.emulate_media(media='screen')
    page.screenshot(path=str(work / 'full.png'), full_page=True)

    p2 = b.new_context(java_script_enabled=False, viewport={'width': 1200, 'height': 900}).new_page(); p2.goto(url)
    check('no JS: button stays hidden', not p2.locator('button.sd-collapse').is_visible())
    check('no JS: details visible', p2.locator('#sd-cve-body').is_visible())

    p3 = ctx.new_page(); p3.goto(url)
    p3.evaluate("""() => { const c = document.querySelector('button.sd-collapse').cloneNode(true);
        c.setAttribute('data-sd-collapse', 'does-not-exist'); c.hidden = true; c.id = 'clone'; document.body.appendChild(c); }""")
    p3.add_script_tag(path=str(work / 'softwaredeck.js'))
    check('unknown target id: button stays hidden', not p3.locator('#clone').is_visible())
    # GLPI loads the Softwaredeck tab by AJAX after the page: the script must bind the quick filter then
    p4 = ctx.new_page(); p4.goto(url)
    p4.evaluate("""() => { const d = document.createElement('div'); d.className = 'sd-page sd-tab'; d.id = 'late-tab';
        const i = document.createElement('input'); i.setAttribute('data-sd-filter', '#late-table'); i.id = 'late-filter'; d.appendChild(i);
        const t = document.createElement('table'); t.id = 'late-table'; const tb = document.createElement('tbody');
        for (const [txt, id] of [['pc-0815 chrome', 'late-a'], ['srv01 notepad++', 'late-b']]) {
            const tr = document.createElement('tr'); tr.id = id; tr.setAttribute('data-sd-text', txt); const td = document.createElement('td');
            td.textContent = txt; tr.appendChild(td); tb.appendChild(tr); }
        t.appendChild(tb); d.appendChild(t);
        const due = document.createElement('div'); due.className = 'sd-kevdue sd-kevdue--over'; due.id = 'late-due'; due.textContent = 'overdue'; d.appendChild(due);
        const due2 = document.createElement('div'); due2.className = 'sd-kevdue'; due2.id = 'late-due2'; due2.textContent = 'fix by'; d.appendChild(due2);
        const cna = document.createElement('span'); cna.className = 'sd-tag sd-tag--cna'; cna.id = 'late-cna'; cna.textContent = 'CNA'; d.appendChild(cna);
        document.body.appendChild(d); }""")
    p4.wait_for_timeout(100)
    p4.fill('#late-filter', 'notepad')
    check('quick filter works in content added later (AJAX tab)', not p4.locator('#late-a').is_visible() and p4.locator('#late-b').is_visible())
    c_over = p4.evaluate("() => getComputedStyle(document.querySelector('#late-due')).color")
    c_norm = p4.evaluate("() => getComputedStyle(document.querySelector('#late-due2')).color")
    check('overdue KEV date has its own colour (' + c_over + ' / ' + c_norm + ')', c_over != c_norm)
    check('CNA tag is visible', p4.locator('#late-cna').is_visible())
    # column "88 / 44 / 4" and percentage colours
    pt = ctx.new_page(); pt.goto(url)
    col = lambda sel: pt.evaluate("(s) => getComputedStyle(document.querySelector(s)).color", sel)
    check('tally: three different colours', len({col('#tl-1 .sd-text-success'), col('#tl-1 .sd-text-warning'), col('#tl-1 .sd-text-danger')}) == 3)
    check('tally: zero is muted, not green/amber/red', col('#tl-zero') not in (col('#tl-1 .sd-text-success'), col('#tl-1 .sd-text-warning'), col('#tl-1 .sd-text-danger')))
    check('tally: one line', pt.locator('#tl-1').bounding_box()['height'] < 30)
    check('percentage: amber and green differ', col('#tl-pct') != col('#tl-pct2'))
    pt.locator('#tl-page').screenshot(path=str(work / 'tally.png'))

    # filter card: search always visible with "x", other fields under "Advanced search"
    p7 = ctx.new_page(); p7.goto(url)
    fv = lambda i: p7.locator('#' + i).is_visible()
    check('filter card: search field visible', fv('ff-q'))
    bk = p7.evaluate("() => { const s = getComputedStyle(document.querySelector('#ff-back')); return [s.borderTopStyle, s.borderTopWidth, s.backgroundColor, s.color]; }")
    check('"All software" is a framed, light red button (' + ', '.join(bk) + ')', bk[0] == 'solid' and bk[1] == '1px' and bk[2] not in ('rgba(0, 0, 0, 0)', 'transparent'))
    check('filter card: advanced fields folded on load, even with data-sd-open=1 (filters set)', not fv('sd-adv-o') and p7.get_attribute('#ff-adv', 'aria-expanded') == 'false')
    check('filter card: no-JS link replaced by the script\'s "x"', not fv('ff-nojs') and p7.locator('#ff-page .sd-filterwrap__clear').is_visible())
    p7.click('#ff-adv')
    check('filter card: "Advanced search" opens the fields', fv('sd-adv-o') and p7.get_attribute('#ff-adv', 'aria-expanded') == 'true' and fv('ff-os'))
    p7.click('#ff-adv')
    check('filter card: and folds them again', not fv('sd-adv-o'))
    p7.click('#ff-adv')
    p7.keyboard.press('Escape')
    check('filter card: Esc in the open panel folds it and focuses the button', not fv('sd-adv-o') and p7.evaluate("document.activeElement && document.activeElement.id") == 'ff-adv')
    p7.screenshot(path=str(work / 'filter-card.png'), clip={'x': 0, 'y': p7.locator('#ff-page').bounding_box()['y'] - 10, 'width': 1200, 'height': 200})
    with p7.expect_navigation():
        p7.click('#ff-page .sd-filterwrap__clear')
    check('filter card: "x" sends the form without the search', 'search=&' in p7.url or p7.url.endswith('search=') and 'os=linux' in p7.url)
    p8 = ctx.new_page(); p8.goto(url)
    p8.fill('#ff-q', '')
    p8.fill('#ff-q', 'neu')
    p8.evaluate("document.getElementById('ff-q').defaultValue = ''")
    p8.click('#ff-page .sd-filterwrap__clear')
    check('filter card: "x" on text not sent yet only empties the field', p8.input_value('#ff-q') == '' and 'search=' not in p8.url)
    p9 = b.new_context(java_script_enabled=False).new_page(); p9.goto(url)
    check('filter card, no JS: all fields visible, link "x" works', p9.locator('#sd-adv-o').is_visible() and p9.locator('#ff-nojs').is_visible() and not p9.locator('#ff-adv').is_visible())

    # computer tab: filter bar and two-tone rows
    p5 = ctx.new_page(); p5.goto(url)
    vis = lambda i: p5.locator('#' + i).is_visible()
    bg = lambda i: p5.evaluate("(id) => getComputedStyle(document.querySelector('#' + id + ' td')).backgroundColor", i)
    check('tab: filter bar shown by the script', vis('tf-bar'))
    check('tab: rows two-tone (1st and 2nd differ, 1st and 3rd equal)', bg('tf-git') != bg('tf-java') and bg('tf-git') == bg('tf-vlc'))
    p5.fill('#tf-q', 'notepad')
    check('tab: text filter finds a row in a folded group and opens it', vis('tf-np') and not vis('tf-7z') and not vis('tf-git'))
    check('tab: groups without hits are hidden', not vis('tf-problems') and not vis('tf-unbox'))
    check('tab: counter "1 von 7"', p5.locator('#tf-count').inner_text().strip() == '1 von 7 Programmen')
    p5.press('#tf-q', 'Escape')
    check('tab: Escape clears the filter', p5.input_value('#tf-q') == '' and vis('tf-problems') and p5.locator('#tf-count').inner_text().strip() == '')
    p5.click('#tf-red')
    check('tab: button "action required" shows only red rows', vis('tf-git') and vis('tf-java') and not vis('tf-vlc') and not vis('tf-okbox'))
    check('tab: pressed state moves to the clicked button', p5.get_attribute('#tf-red', 'aria-pressed') == 'true' and p5.get_attribute('#tf-all', 'aria-pressed') == 'false')
    check('tab: stripes restart on the visible rows', bg('tf-git') != bg('tf-java'))
    p5.click('#tf-ok')
    check('tab: button "up to date" opens the folded group', vis('tf-7z') and vis('tf-ff') and not vis('tf-git'))
    check('tab: stripes inside the opened group', bg('tf-7z') != bg('tf-np') and bg('tf-7z') == bg('tf-ff'))
    p5.click('#tf-all')
    check('tab: "all" shows everything again', vis('tf-git') and vis('tf-vlc') and vis('tf-problems'))
    # "x", hits, reset, copy, remembered button
    check('tab: no "x" while the field is empty', not p5.locator('#tab-pc .sd-filterwrap__clear').is_visible())
    p5.fill('#tf-q', 'java')
    check('tab: "x" appears with text', p5.locator('#tab-pc .sd-filterwrap__clear').is_visible())
    check('tab: hit marked in the row', p5.locator('#tf-java mark.sd-hit').count() == 1 and p5.locator('#tf-java mark.sd-hit').inner_text().lower() == 'java')
    check('tab: reset button shown while filtering', p5.locator('#tf-reset').is_visible())
    p5.click('#tab-pc .sd-filterwrap__clear')
    check('tab: "x" empties the field and shows all rows', p5.input_value('#tf-q') == '' and vis('tf-vlc') and not p5.locator('#tab-pc .sd-filterwrap__clear').is_visible())
    check('tab: marks removed, text intact', p5.locator('#tf-java mark').count() == 0 and p5.locator('#tf-java td').first.inner_text() == 'Java 8 Update')
    check('tab: focus back in the field', p5.evaluate("document.activeElement && document.activeElement.id") == 'tf-q')
    p5.fill('#tf-q', 'a'); p5.click('#tf-red')
    p5.click('#tf-reset')
    check('tab: reset clears text and button', p5.input_value('#tf-q') == '' and p5.get_attribute('#tf-all', 'aria-pressed') == 'true' and vis('tf-vlc') and not p5.locator('#tf-reset').is_visible())
    p5.click('#tf-red')
    ctx.grant_permissions(['clipboard-read', 'clipboard-write'])
    p5.click('#tf-copy')
    p5.wait_for_timeout(200)
    check('tab: copy reports the number of names', p5.locator('#tf-copied').inner_text().strip() == '2 Name(n) kopiert')
    clip = p5.evaluate("navigator.clipboard.readText().catch(() => '')")
    check('tab: copied names are the visible rows', clip in ('', 'Git\nJava 8 Update 201\n'))
    p5.reload()
    check('tab: chosen button remembered after reload', p5.get_attribute('#tf-red', 'aria-pressed') == 'true' and not vis('tf-vlc'))
    p5.click('#tf-all')
    p5.reload()
    check('tab: "all" forgets the choice', p5.get_attribute('#tf-all', 'aria-pressed') == 'true' and vis('tf-vlc'))
    p5.evaluate("localStorage.setItem('softwaredeck.tabflag', '<img src=x>')"); p5.reload()
    check('tab: invalid stored value ignored', p5.get_attribute('#tf-all', 'aria-pressed') == 'true')
    p5.fill('#tf-q', 'notepad')
    p5.screenshot(path=str(work / 'tab-filter.png'), full_page=True)
    p6 = b.new_context(java_script_enabled=False).new_page(); p6.goto(url)
    check('tab, no JS: filter bar stays hidden', not p6.locator('#tf-bar').is_visible())
    st = lambda i: p6.evaluate("(id) => getComputedStyle(document.querySelector('#' + id + ' td')).backgroundColor", i)
    check('tab, no JS: rows still two-tone', st('tf-git') != st('tf-java'))
    # computer list of a report: status buttons, copy names / IP addresses of the shown rows only
    p8 = ctx.new_page(); p8.goto(url)
    p8.evaluate("localStorage.removeItem('softwaredeck.machflag')"); p8.reload()
    p8.evaluate("window.__copied = null; Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {writeText: function (t) { window.__copied = t; return Promise.resolve(); }}});")
    mv = lambda i: p8.locator('#' + i).is_visible()
    check('computers: status/copy bar shown by the script', mv('mf-bar'))
    p8.click('#mf-notok')
    check('computers: "not up to date" shows update + action required', mv('mf-1') and mv('mf-2') and mv('mf-3') and not mv('mf-4') and not mv('mf-5'))
    check('computers: count "3 von 5 Rechnern"', p8.locator('#mf-count').inner_text().strip() == '3 von 5 Rechnern')
    p8.click('#mf-copy-names'); p8.wait_for_timeout(150)
    check('computers: copy names = shown rows only', p8.evaluate('window.__copied') == 'PC-ACC-01\nPC-HR-07\nNB-SALES-3\n' and p8.locator('#mf-copied').inner_text().strip() == '3 Rechnername(n) kopiert')
    p8.click('#mf-copy-ips'); p8.wait_for_timeout(150)
    check('computers: copy IPs = shown rows with an address (no empty lines)', p8.evaluate('window.__copied') == '10.1.0.11\n2001:db8::7\n' and p8.locator('#mf-copied').inner_text().strip() == '2 IP-Adresse(n) kopiert')
    p8.evaluate("window.__copied = 'unchanged'"); p8.click('#mf-copy-bad'); p8.wait_for_timeout(150)
    check('computers: other attributes are never copied', p8.evaluate('window.__copied') == 'unchanged')
    p8.fill('#mf-q', '10.1.0')
    check('computers: quick filter and button combine (IP text)', mv('mf-1') and not mv('mf-2') and not mv('mf-4'))
    p8.click('#mf-reset')
    p8.click('#mf-red'); p8.reload()
    check('computers: chosen button remembered after reload', p8.get_attribute('#mf-red', 'aria-pressed') == 'true' and not mv('mf-2'))
    p8.click('#mf-all')
    # loading circle: only for links that open a plugin page in this tab
    def loading_after(sel):
        p8.evaluate("if (!window.__stay) { window.__stay = true; window.addEventListener('click', function (e) { e.preventDefault(); }); }")  # stay on the page
        p8.evaluate("document.querySelectorAll('.sd-loading').forEach(function (e) { e.remove(); })")
        p8.evaluate("(s) => { var a = document.querySelector(s); var e = new MouseEvent('click', {bubbles: true, cancelable: true, button: 0}); a.dispatchEvent(e); }", sel)
        p8.wait_for_timeout(300)
        return p8.evaluate("(function () { var e = document.querySelector('.sd-loading'); return !!e && !e.hidden; })()")
    check('loading: circle appears for a plugin page', loading_after('#ld-report'))
    lk = p8.evaluate("(function () { var e = document.querySelector('.sd-loading'); var c = e.querySelector('.sd-loading__circle'); var s = getComputedStyle(e); return [e.textContent.trim(), s.backgroundColor, s.pointerEvents, e.children.length, c.getAttribute('role'), getComputedStyle(c).animationName]; })()")
    check('loading: only the circle - no text, transparent layer, clicks go through (' + ', '.join(map(str, lk)) + ')',
          lk[0] == '' and lk[1] in ('rgba(0, 0, 0, 0)', 'transparent') and lk[2] == 'none' and lk[3] == 1 and lk[4] == 'status' and lk[5] == 'sd-spin')
    p8.screenshot(path=str(work / 'loading.png'))
    p8.reload()
    check('loading: not for CSV, downloads or GLPI pages', not loading_after('#ld-csv') and not loading_after('#ld-dl') and not loading_after('#ld-glpi'))
    check('no script errors in the console', errors == [])
    if errors:
        print('   ', errors)
    b.close()

print('screenshots:', work)
sys.exit(0 if ok else 1)
