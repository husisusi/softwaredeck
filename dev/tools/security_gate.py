#!/usr/bin/env python3
"""Security gate for the Softwaredeck plugin folder. Exit code 1 on any violation.
Usage: security_gate.py <plugin-dir>"""
import re, sys, pathlib

root = pathlib.Path(sys.argv[1])
bad, notes = [], []
def fail(msg): bad.append(msg)
def rel(f): return str(f.relative_to(root))

php  = sorted(list(root.rglob('*.php')))
twig = sorted(root.rglob('*.twig'))
js   = sorted(root.rglob('*.js'))
allfiles = [f for f in root.rglob('*') if f.is_file()]

def code_of(path):
    """PHP source without comments (so docs may mention forbidden words)."""
    s = path.read_text(encoding='utf-8')
    out, i, n = [], 0, len(s)
    # simple tokenizer-free stripper: handles //, #, /* */, and skips quoted strings
    while i < n:
        c = s[i]
        if c in '"\'':
            q = c; j = i + 1
            while j < n and s[j] != q:
                j += 2 if s[j] == '\\' else 1
            out.append(s[i:j + 1]); i = j + 1
        elif s.startswith('//', i) or (c == '#' and not s.startswith('#[', i)):
            j = s.find('\n', i); i = n if j < 0 else j
        elif s.startswith('/*', i):
            j = s.find('*/', i); i = n if j < 0 else j + 2
        else:
            out.append(c); i += 1
    return ''.join(out)

# 1. guard in every PHP file
for f in php:
    head = f.read_text(encoding='utf-8')
    if not re.search(r"if \(!defined\('GLPI_ROOT'\)\) \{\s*die\(", head):
        fail(f'{rel(f)}: GLPI_ROOT guard missing')

# 2. dangerous functions
BANNED = r'\b(eval|unserialize|exec|shell_exec|system|passthru|proc_open|popen|pcntl_exec|assert|create_function|extract|parse_str|fsockopen|stream_socket_client|mail|move_uploaded_file|ini_set\(\s*.allow_url|highlight_file|show_source|phpinfo|dl)\s*\('
for f in php:
    c = code_of(f)
    for m in re.finditer(BANNED, c):
        if m.group(1) == 'ini_set\\(': continue
        fail(f'{rel(f)}: forbidden function {m.group(1)}()')
    if '`' in re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"", '', c):
        fail(f'{rel(f)}: backtick shell operator')
    for m in re.finditer(r'\b(?:include|require)(?:_once)?\b\s*\(?\s*([^;]*);', c):
        if '$' in m.group(1):
            fail(f'{rel(f)}: include/require with a variable: {m.group(0)[:60]}')

# 3. database: strictly read-only
for f in php:
    c = code_of(f)
    for m in re.finditer(r'\$DB->(\w+)', c):
        if m.group(1) not in ('request', 'quoteName', 'quoteValue'):
            fail(f'{rel(f)}: database call $DB->{m.group(1)} (only request/quoteName/quoteValue allowed)')
    for m in re.finditer(r'->(insert|update|delete|insertOrDie|updateOrDie|deleteOrDie|query|queryOrDie|doQuery|prepare|exec)\s*\(', c):
        fail(f'{rel(f)}: possible database write: ->{m.group(1)}(')
    if re.search(r'\b(INSERT\s+INTO|UPDATE\s+`?\w+`?\s+SET|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE|CREATE\s+TABLE|TRUNCATE|REPLACE\s+INTO|GRANT\s)', c, re.I):
        fail(f'{rel(f)}: SQL write/DDL statement')
    if re.search(r'\bglpi_(profilerights|configs|plugins)\b', c) and f.name != 'setup.php':
        fail(f'{rel(f)}: touches GLPI core tables')
    if re.search(r'\$rightname\s*=', c):
        fail(f'{rel(f)}: redeclares $rightname')

# 3b. source files are plain text: no NUL or other control bytes (they hide code from text tools)
for f in list(root.rglob('*.php')) + list(root.rglob('*.twig')) + list(root.rglob('*.js')) + list(root.rglob('*.css')):
    b = f.read_bytes()
    if re.search(rb'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', b):
        fail(f'{rel(f)}: control/NUL byte in a source file')

# 4. network: only https URL literals to allowed hosts; curl only in HttpFetcher
HOSTS = {'endoflife.date', 'www.cisa.gov', 'raw.githubusercontent.com', 'services.nvd.nist.gov', 'epss.empiricalsecurity.com', 'epss.cyentia.com',
         # approved by the owner: official browser version lists
         'versionhistory.googleapis.com', 'edgeupdates.microsoft.com',
         # approved by the owner: Debian / Ubuntu fix versions (OSV)
         'api.osv.dev',
         # approved by the owner: package lists of the releases (apt) and PHP by Ondřej Surý
         'archive.ubuntu.com', 'security.ubuntu.com', 'deb.debian.org', 'security.debian.org', 'packages.sury.org', 'ppa.launchpadcontent.net'}
APT_HOSTS = {'archive.ubuntu.com', 'security.ubuntu.com', 'deb.debian.org', 'security.debian.org', 'packages.sury.org', 'ppa.launchpadcontent.net'}
# the allow-list in the code must be exactly this list (no host can be added silently)
_fetch_src = (root / 'src/HttpFetcher.php').read_text(encoding='utf-8')
_m = re.search(r'ALLOWED_HOSTS\s*=\s*\[(.*?)\];', _fetch_src, re.S)
_code_hosts = set(re.findall(r"'([a-z0-9.-]+)'", _m.group(1))) if _m else set()
if _code_hosts != HOSTS:
    fail(f'HttpFetcher::ALLOWED_HOSTS differs from the approved list: {sorted(_code_hosts ^ HOSTS)}')
for f in php:
    c = code_of(f)
    for m in re.finditer(r"""['"](https?://[^'"\s]+)['"]""", c):
        u = m.group(1)
        host = re.match(r'https?://([^/:?#]+)', u).group(1)
        # the plugin homepage is only metadata shown by GLPI (never downloaded); exactly this one, only in setup.php
        if rel(f) == 'setup.php' and u == 'https://github.com/husisusi/softwaredeck':
            continue
        if not u.startswith('https://') or host not in HOSTS:
            fail(f'{rel(f)}: URL not on the allowlist: {u}')
        # the package-list hosts only in the fixed catalogue
        if host in APT_HOSTS and rel(f) != 'src/AptCatalog.php':
            fail(f'{rel(f)}: package-list host outside AptCatalog: {u}')
    if f.name not in ('HttpFetcher.php', 'setup.php') and re.search(r'\bcurl_\w+|file_get_contents\(\s*[\'"]https?:|\bfopen\(\s*[\'"]https?:|Toolbox::callCurl', c):
        fail(f'{rel(f)}: network access outside HttpFetcher')
fetch = (root / 'src/HttpFetcher.php').read_text(encoding='utf-8')
for need in ['CURLOPT_FOLLOWLOCATION', 'CURLOPT_PROTOCOLS', 'CURLOPT_SSL_VERIFYPEER', 'CURLOPT_CONNECTTIMEOUT', 'isAllowedUrl']:
    if need not in fetch: fail(f'HttpFetcher: {need} missing')
if re.search(r'CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*=>\s*(?:false|0)', fetch): fail('HttpFetcher: TLS verification switched off')
if re.search(r'CURLOPT_FOLLOWLOCATION\s*=>\s*(?:true|1)', fetch): fail('HttpFetcher: redirects enabled')
# redirects are followed by hand, every hop is checked again
for need in ['MAX_REDIRECTS', 'followRedirects', 'absoluteLocation']:
    if need not in fetch: fail(f'HttpFetcher: {need} missing (manual, checked redirect handling)')
m = re.search(r'function followRedirects\b.*?\n    \}\n', fetch, re.S)
if not m or 'isAllowedUrl($url)' not in m.group(0): fail('HttpFetcher: followRedirects does not check every hop with isAllowedUrl')
if m and 'MAX_REDIRECTS' not in m.group(0): fail('HttpFetcher: followRedirects has no hop limit')
for opt in ['CURLOPT_MAXREDIRS', 'CURLOPT_POSTREDIR', 'CURLOPT_UNRESTRICTED_AUTH', 'CURLOPT_AUTOREFERER', 'CURLOPT_REDIR_PROTOCOLS']:
    if opt in fetch: fail(f'HttpFetcher: {opt} (cURL redirect handling) must not be used')
if 'CURLOPT_FOLLOWLOCATION' in fetch and not re.search(r'CURLOPT_FOLLOWLOCATION\s*=>\s*false', fetch): fail('HttpFetcher: FOLLOWLOCATION is not explicitly false')
if 'CURL_SSLVERSION_TLSv1_2' not in fetch: fail('HttpFetcher: TLS 1.2 minimum missing')
# POST (OSV API) - same host check, size limit, never follows redirects
m = re.search(r'function postJson\b.*?\n    \}\n', fetch, re.S)
if not m or 'isAllowedUrl($url)' not in m.group(0) or 'MAX_POST_BYTES' not in m.group(0): fail('HttpFetcher: postJson without host check or size limit')
if m and 'followRedirects' in m.group(0): fail('HttpFetcher: postJson must not follow redirects')
for f in php:
    if f.name != 'HttpFetcher.php' and re.search(r'CURLOPT_POST|HttpFetcher::postJson', code_of(f)) and f.name != 'OsvFeed.php':
        fail(f'{rel(f)}: POST requests only from OsvFeed')
# OSV requests are built from catalogue constants only: package name + release, optional page token, never a version
osv = (root / 'src/OsvFeed.php').read_text(encoding='utf-8')
m = re.search(r'public static function queryFor\b.*?\n    \}\n', osv, re.S)
if not m: fail('OsvFeed: queryFor missing')
else:
    q = m.group(0)
    if "'version'" in q or "'commit'" in q or 'purl' in q: fail('OsvFeed: queryFor must not send versions')
    if "['package' => ['name' => $src, 'ecosystem' => $eco]]" not in q: fail('OsvFeed: unexpected query shape')
for call in re.findall(r'\$this->request\(([^;]*)\);', osv):
    if not ('queryFor(' in call or "['queries' => $queries]" in call): fail(f'OsvFeed: request with an unexpected body: {call[:80]}')
if re.search(r'\$queries\[\]\s*=(?!\s*self::queryFor\()', osv) or not re.search(r'\$queries\[\]\s*=\s*self::queryFor\(', osv): fail('OsvFeed: batch queries not built by queryFor')

# 5. file writes only through DataDir
for f in php:
    c = code_of(f)
    if f.name != 'DataDir.php' and re.search(r'\b(file_put_contents|fwrite|fputs|rename|copy|tempnam|touch|chmod|mkdir|unlink|rmdir)\s*\(', c):
        # fopen('c') for the lock is the one exception (checked below)
        fail(f'{rel(f)}: file write outside DataDir')
    for m in re.finditer(r"fopen\(([^;]*)\)\s*;", c):
        if 'LOCK_FILE' not in m.group(1) and "'.lock'" not in m.group(1) and 'php://' not in m.group(1) and f.name != 'DataDir.php':
            if "'r'" not in m.group(1): fail(f'{rel(f)}: unexpected fopen({m.group(1)[:50]})')

# 6. user input: superglobals only in controllers; CSRF on the settings form
for f in php:
    c = code_of(f)
    if '/Controller/' not in str(f) and re.search(r'\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER|ENV)\b', c):
        fail(f'{rel(f)}: superglobal used outside a controller')
cfg = (root / 'src/Controller/ConfigController.php').read_text(encoding='utf-8')
if 'checkCSRF' not in cfg and 'Session::validateCSRF' not in cfg and 'CSRF' not in cfg: fail('ConfigController: no CSRF check')
if 'config.html.twig' and 'csrf' not in (root / 'templates/config.html.twig').read_text(encoding='utf-8').lower(): fail('config.html.twig: no CSRF token in the form')
if 'checkConfigRight()' not in cfg: fail('ConfigController: no right check')
if "Session::haveRight('config', UPDATE)" not in (root / 'src/Controller/AbstractPageController.php').read_text(encoding='utf-8'): fail('AbstractPageController: config right check missing')
feed = (root / 'src/Controller/FeedController.php').read_text(encoding='utf-8')
for need in ['X-Softwaredeck-Step', 'Sec-Fetch-Site', 'session_write_close', 'no-store']:
    if need not in feed: fail(f'FeedController: {need} missing')
if 'Route(' not in feed or 'methods' not in feed.lower() and 'GET' not in feed: notes.append('FeedController: check route method')

# 7. templates: no raw output, no autoescape off
for f in twig:
    t = f.read_text(encoding='utf-8')
    for m in re.finditer(r'[^\n]*\|\s*raw\b[^\n]*', t):
        # the only allowed use: the plugin's OWN print stylesheet inlined into the print page
        if m.group(0).strip() == "{{ source('@softwaredeck/partials/print.css')|raw }}":
            continue
        fail(f'{rel(f)}: |raw filter: {m.group(0).strip()[:80]}')
    if re.search(r'\{%-?\s*autoescape\s+(false|\'?html\'?\s*false)', t): fail(f'{rel(f)}: autoescape switched off')
    if re.search(r'<script[^>]*>(?!\s*</script>)', t) and 'print' not in f.name:
        notes.append(f'{rel(f)}: inline <script> block (check CSP)')
    if re.search(r'\bon\w+\s*=\s*"', t) and re.search(r'<[a-z]+[^>]*\son(click|load|error|mouse\w+)\s*=', t, re.I):
        fail(f'{rel(f)}: inline event handler')
    for m in re.finditer(r'href\s*=\s*"\{\{[^}]*\}\}"', t):
        notes.append(f'{rel(f)}: dynamic href {m.group(0)[:70]}')

# 8. JavaScript
for f in js:
    t = re.sub(r'/\*.*?\*/|(?<![:\'"])//[^\n]*', '', f.read_text(encoding='utf-8'), flags=re.S)
    for pat in [r'\binnerHTML\b', r'\bouterHTML\b', r'insertAdjacentHTML', r'\beval\s*\(', r'document\.write', r'new Function', r'\.html\(', r'setTimeout\(\s*[\'"]']:
        if re.search(pat, t): fail(f'{rel(f)}: forbidden JS construct {pat}')

# 9. CVE links only for validated ids to nvd.nist.gov
for f in twig:
    t = f.read_text(encoding='utf-8')
    for m in re.finditer(r'href="([^"]*)"', t):
        if 'nvd.nist.gov' in m.group(1) and 'CVE-' not in m.group(1) and 'cve' not in m.group(1): fail(f'{rel(f)}: odd NVD link {m.group(1)}')
        # distribution trackers, only with an encoded CVE id
        if ('ubuntu.com' in m.group(1) or 'debian.org' in m.group(1)) and not re.fullmatch(r'https://(ubuntu\.com/security/|security-tracker\.debian\.org/tracker/)\{\{ (?:v\.cve|cve_query)\|url_encode \}\}', m.group(1)):
            fail(f'{rel(f)}: odd distribution tracker link {m.group(1)}')

# 10. package hygiene
for f in allfiles:
    if re.search(r'(^|/)(tests?|tools?|\.git|node_modules|vendor)(/|$)', rel(f)) or re.search(r'\.(bak|orig|swp|log|zip|sql|env)$', f.name) or f.name.startswith('.#'):
        fail(f'{rel(f)}: does not belong into the package')
    if f.stat().st_size > 2_000_000: fail(f'{rel(f)}: unexpectedly large')
    if f.suffix == '.php' and b'\r\n' in f.read_bytes(): notes.append(f'{rel(f)}: CRLF line endings')

# 11. setup.php
setup = (root / 'setup.php').read_text(encoding='utf-8')
if "'1.5.0'" not in setup: fail("setup.php: version is not 1.5.0")
if '11.0.0' not in setup or '12.0.99' not in setup: fail('setup.php: GLPI version range changed')
readme = (root / 'README.md').read_text(encoding='utf-8')
if '1.5.0' not in readme: fail('README.md: no 1.5.0')

# 12. CVE records (CNA), tab, inventory cache, Ansible export
cna = code_of(root / 'src/CnaFeed.php')
if len(re.findall(r'\(\$this->fetch\)\(', cna)) != 2: fail('CnaFeed: requests only at the two known places')
if "NvdFeed::BASE . '?keywordSearch=' . rawurlencode($entry['keyword'])" not in cna: fail('CnaFeed: keyword search not built from the catalogue')
if '($this->fetch)(self::RECORD_URL . $path,' not in cna or '$path = CnaParser::recordPath($id);' not in cna: fail('CnaFeed: record URL not built from the CVE id')
if re.search(r'\$(DB|_GET|_POST|_SESSION)\b|SoftwareRepository|getVersionCounts|getInstallations|postJson', cna): fail('CnaFeed: must not touch the inventory or POST')
cnap = code_of(root / 'src/CnaParser.php')
if "preg_match('/^CVE-(\\d{4})-(\\d{4,7})$/', $id, $m)" not in cnap: fail('CnaParser: recordPath without id check')
m = re.search(r"RECORD_URL\s*=\s*'([^']+)'", cna)
if not m or not m.group(1).startswith('https://raw.githubusercontent.com/CVEProject/cvelistV5/'): fail('CnaFeed: unexpected RECORD_URL')
tab = code_of(root / 'src/ItemTab.php')
if 'makeBuilder(false)' not in tab: fail('ItemTab: the tab must never wait for a download')
if "Session::haveRight('computer', READ)" not in tab or 'Menu::canView()' not in tab: fail('ItemTab: right checks missing')
if re.search(r'\$(DB|_GET|_POST|_REQUEST)\b', tab): fail('ItemTab: no direct database or request access')
if "Plugin::registerClass(ItemTab::class, ['addtabon' => ['Software', 'Computer']]);" not in setup: fail('setup.php: tab registration changed')
inv = code_of(root / 'src/InventoryCache.php')
if 'apcu_' in inv: fail('InventoryCache: inventory data must not go to shared memory')
if "'entities' => $entities" not in inv: fail('InventoryCache: the key must contain the active entities')
ctl = code_of(root / 'src/Controller/AbstractPageController.php')
if len(re.findall(r'InventoryCache::remember\(', ctl)) != 2 or re.search(r'remember\([^;]*getInstallations', ctl): fail('InventoryCache: only the two aggregates may be cached')
ans = code_of(root / 'src/AnsibleInventory.php')
if 'if (!self::isHostName($host)) {' not in ans: fail('AnsibleInventory: host names not validated')
cc = code_of(root / 'src/Controller/ComputersController.php')
if "if (!Session::haveRight('computer', READ)) {" not in cc: fail('ComputersController: computer right missing')

# 13. license text and the attribution the NVD terms of use ask for
NOTICE = 'This product uses the NVD API but is not endorsed or certified by the NVD.'
if not (root / 'LICENSE').is_file() or 'GNU GENERAL PUBLIC LICENSE' not in (root / 'LICENSE').read_text(encoding='utf-8')[:200] or 'Version 3, 29 June 2007' not in (root / 'LICENSE').read_text(encoding='utf-8')[:300]:
    fail('LICENSE: GPL-3.0 text missing')
for t in ['templates/partials/eol_status.html.twig', 'templates/config.html.twig', 'README.md', 'THIRD-PARTY-NOTICES.md']:
    if NOTICE not in (root / t).read_text(encoding='utf-8'): fail(f'{t}: NVD notice missing')

# 14. a package of another release is never red and never gets the CVEs of this release
rb = code_of(root / 'src/ReportBuilder.php')
if "DistroRating::FOREIGN => !empty($d['older']) ? VersionEvaluator::OUTDATED : VersionEvaluator::UNKNOWN," not in rb:
    fail('ReportBuilder: a foreign distribution package may turn red')
dr = code_of(root / 'src/DistroRating.php')
if "if ($foreign !== null) {" not in dr or dr.index('$foreign = $this->foreign(') > dr.index('foreach ($entries as $cve => $e)'):
    fail('DistroRating: the foreign check must come before the CVE comparison')
nf = code_of(root / 'src/NvdFeed.php')
if 'public const PARSER_VERSION' not in nf: fail('NvdFeed: parser version missing (old data would never be rebuilt)')
# 15. php8.x extensions of other projects (apcu, redis, ...) never get the PHP fixes
dc = code_of(root / 'src/DistroCatalog.php')
if "'/^(php8\\.[0-9])(?:-[a-z0-9]+)?$/'" in dc: fail('DistroCatalog: php8.x-* catch-all pattern is back (extensions would get PHP CVEs)')
if 'DistroCatalog::fitsSource($src, $version)' not in dr: fail('DistroRating: version-line safety net missing')
# 16. PECL extensions (php8.4-imap/pspell) are no PHP in the NVD catalogue; name-line net before the CVE scan
nc = code_of(root / 'src/NvdCatalog.php')
if 'sqlite3|imap|' in nc or '|enchant|pspell)' in nc: fail('NvdCatalog: imap/pspell for every PHP version (PECL since 8.4)')
if '$findings = $precise && $fits ?' not in rb: fail('ReportBuilder: CVE scan without the name-line safety net')

# 17. package lists - fixed URLs, checksums, nothing from GLPI in a request, never red from a list alone
af = code_of(root / 'src/AptFeed.php')
if len(re.findall(r'\(\$this->fetch\)\(', af)) != 2: fail('AptFeed: requests only at the two known places')
if '$url = AptCatalog::inReleaseUrl($key);' not in af or '$url ??= AptCatalog::listUrl($key, $path);' not in af \
        or "AptCatalog::listUrl($key, dirname($path) . '/by-hash/SHA256/' . $sha)" not in af:
    fail('AptFeed: request URLs not taken from AptCatalog')
if "hash_equals($sha, hash('sha256', $body))" not in af or 'strlen($body) !== $size' not in af:
    fail('AptFeed: list used without the SHA-256 / size check of InRelease')
if re.search(r'\$(DB|_GET|_POST|_SESSION)\b|SoftwareRepository|postJson', af): fail('AptFeed: must not touch the inventory or POST')
if re.search(r'names\)\(\)', af) and af.index('($this->names)()') < af.index('private function jobBuild'):
    fail('AptFeed: GLPI names used before the local build step')
ac = code_of(root / 'src/AptCatalog.php')
if "#D'" not in ac: fail('AptCatalog: list path regex must not accept a trailing newline')
if "'repo_update'         => VersionEvaluator::OUTDATED" not in rb: fail('ReportBuilder: a package-list update may turn red')
if "'no_red'       => true" not in rb: fail('ReportBuilder: a Sury update may turn red by age')
if "$unpublished = $hit !== true && $repoRow !== null" not in dr: fail('DistroRating: "missing" without the archive check')

# 17b. the CVE view - the CVE number is validated (SearchTerms::CVE_RE) before it reaches a link
cc = code_of(root / 'src/Controller/CveController.php')
if '$this->checkReadRight();' not in cc or "SearchTerms::parse($q)->cve" not in cc: fail('CveController: read right / validated CVE number missing')
if "public const CVE_RE    = '/^CVE-\\d{4}-\\d{4,7}$/D';" not in code_of(root / 'src/SearchTerms.php'): fail('SearchTerms: CVE pattern changed')

# 18. downloads without an open page only through the console command; the database stays read-only
for f in php:
    if 'CronTask' in code_of(f): fail(f'{rel(f)}: GLPI automatic actions write to the database (CronTask)')
uc = code_of(root / 'src/Command/UpdateCommand.php')
if 'BackgroundRunner::step()' not in uc: fail('UpdateCommand: must use the shared background step')
if 'posix_geteuid() === 0' not in uc or "PHP_SAPI !== 'cli'" not in uc: fail('UpdateCommand: must refuse root and non-CLI')
if re.search(r'\$(DB|_GET|_POST|_SESSION)\b|->(add|update|delete)\(', uc): fail('UpdateCommand: no database or request access')

# print pages (PDF): stand-alone HTML only through printResponse() with CSP, read right checked first
apc = (root / 'src/Controller/AbstractPageController.php').read_text(encoding='utf-8')
m = re.search(r'protected static function printResponse\(string \$html\): Response\s*\{(.*?)\n    \}', apc, re.S)
if not m or "'Content-Security-Policy', \"default-src 'none';" not in m.group(1) \
        or "frame-ancestors 'self'" not in m.group(1) or "'X-Content-Type-Options', 'nosniff'" not in m.group(1):
    fail('AbstractPageController::printResponse: CSP / nosniff headers missing')
for f in sorted((root / 'src/Controller').glob('*.php')):
    t = f.read_text(encoding='utf-8')
    for rm in re.finditer(r"#\[Route\('([^']*/Print)'[^\n]*\n\s*public function (\w+)\([^)]*\): Response\s*\{(.*?)\n    \}", t, re.S):
        body = rm.group(3)
        if not body.lstrip().startswith('$this->checkReadRight();'):
            fail(f'{rel(f)}: print route {rm.group(1)} must check the read right first')
        if 'return self::printResponse(' not in body or 'new Response(' in body:
            fail(f'{rel(f)}: print route {rm.group(1)} must answer through printResponse() (CSP)')
if not re.search(r"#\[Route\('/Overview/Print'", (root / 'src/Controller/OverviewController.php').read_text(encoding='utf-8')):
    fail('OverviewController: print route missing')

print('\n'.join('NOTE  ' + n for n in notes))
if bad:
    print('\n'.join('FAIL  ' + b for b in bad)); print(f'\n{len(bad)} violation(s)'); sys.exit(1)
print(f'security gate OK ({len(php)} PHP, {len(twig)} Twig, {len(js)} JS files)')
