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
    p5.screenshot(path=str(work / 'tab-filter.png'), full_page=True)
    p6 = b.new_context(java_script_enabled=False).new_page(); p6.goto(url)
    check('tab, no JS: filter bar stays hidden', not p6.locator('#tf-bar').is_visible())
    st = lambda i: p6.evaluate("(id) => getComputedStyle(document.querySelector('#' + id + ' td')).backgroundColor", i)
    check('tab, no JS: rows still two-tone', st('tf-git') != st('tf-java'))
    check('no script errors in the console', errors == [])
    if errors:
        print('   ', errors)
    b.close()

print('screenshots:', work)
sys.exit(0 if ok else 1)
