<?php
// versions from the CVE record (CNA / CISA ADP) for CVEs without NVD version data (Notepad++).
// The NVD answers and CVE records are MODELLED ON the documented formats (NVD API 2.0; CVE JSON 5 as in
// github.com/CVEProject/cvelistV5, GitHub-CNA style "< 8.9.2" and CISA-ADP "lessThan"). They are NOT real answers:
// services.nvd.nist.gov and raw.githubusercontent.com are not reachable from the build environment.
use GlpiPlugin\Softwaredeck\{CnaCatalog, CnaFeed, CnaParser, HttpFetcher, NvdFeed, ReportBuilder, Settings};

const C3_NOW = 1795647600; // 2026-11-25 23:00 UTC

function cna_record(string $id, array $cnaAffected, array $adp = [], string $state = 'PUBLISHED', ?float $score = 7.3): array
{
    $c = ['cveMetadata' => ['cveId' => $id, 'state' => $state, 'assignerShortName' => 'GitHub_M'],
          'containers' => ['cna' => ['providerMetadata' => ['shortName' => 'GitHub_M'], 'affected' => $cnaAffected,
              'descriptions' => [['lang' => 'en', 'value' => 'Notepad++ is a free source code editor ...']],
              'metrics' => $score === null ? [] : [['cvssV3_1' => ['baseScore' => $score, 'vectorString' => 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H']]]]]];
    if ($adp !== []) {
        $c['containers']['adp'] = [['providerMetadata' => ['shortName' => 'CISA-ADP'], 'affected' => $adp]];
    }
    return $c;
}

T::test('CnaParser: version forms of CVE records', function () {
    $r = static fn (array $v): ?array => CnaParser::range($v + ['status' => 'affected']);
    T::eq($r(['version' => '< 8.9.2']), [null, '8.9.2', 0], 'GitHub style');
    T::eq($r(['version' => '<= 8.9.1']), [null, '8.9.1', 2]);
    T::eq($r(['version' => '>= 8.0, < 8.9.2']), ['8.0', '8.9.2', 0]);
    T::eq($r(['version' => '> 8.0 < 8.9.2']), ['8.0', '8.9.2', 1]);
    T::eq($r(['version' => '>= 8.5']), ['8.5', null, 0], 'no fix known');
    T::eq($r(['version' => '= 8.9.1']), ['8.9.1', null, 4]);
    T::eq($r(['version' => '8.9.1']), ['8.9.1', null, 4], 'one version');
    T::eq($r(['version' => '0', 'lessThan' => '8.9.2', 'versionType' => 'custom']), [null, '8.9.2', 0]);
    T::eq($r(['version' => '8.0', 'lessThanOrEqual' => '8.9.1']), ['8.0', '8.9.1', 2]);
    T::eq($r(['version' => '8.0', 'lessThan' => '*']), ['8.0', null, 0]);
    // not used
    T::eq(CnaParser::range(['version' => '< 8.9.2', 'status' => 'unaffected']), null);
    T::eq(CnaParser::range(['version' => '< 8.9.2', 'status' => 'unknown']), null);
    T::eq(CnaParser::range(['version' => '< 8.9.2']), null, 'no status');
    T::eq($r(['version' => '0', 'lessThan' => '8.9.2', 'changes' => [['at' => '8.8', 'status' => 'unaffected']]]), null, 'changes: no verdict');
    T::eq($r(['version' => 'a1b2c3d', 'lessThan' => 'f00ba4', 'versionType' => 'git']), null, 'git commits');
    T::eq($r(['version' => 'n/a']), null);
    T::eq($r(['version' => '*']), null);
    T::eq($r(['version' => '0']), null);
    T::eq($r(['version' => '']), null);
    T::eq($r(['version' => '<script>']), null);
    T::eq($r(['version' => '< 8.9.2; rm -rf']), null);
    T::eq($r(['version' => '0', 'lessThan' => '8.9.2 or later']), null);
    T::eq($r(['version' => str_repeat('9', 100)]), null);
    T::eq($r(['version' => 'unspecified', 'lessThan' => '8.9.2']), null, 'a lower bound must contain a digit');
    T::eq(CnaParser::recordPath('CVE-2026-25926'), 'cves/2026/25xxx/CVE-2026-25926.json');
    T::eq(CnaParser::recordPath('CVE-2026-0042'), 'cves/2026/0xxx/CVE-2026-0042.json');
    T::eq(CnaParser::recordPath('CVE-2026-1234567'), 'cves/2026/1234xxx/CVE-2026-1234567.json');
    T::eq(CnaParser::recordPath('CVE-2026-../../x'), null);
    T::eq(CnaCatalog::norm('Notepad++'), 'notepadplusplus');
    T::eq(CnaCatalog::norm('notepad-plus-plus'), 'notepadplusplus');
    T::ok(CnaCatalog::norm('Notepad') !== 'notepadplusplus', 'Windows Notepad is another product');
});

T::test('CnaParser: CNA first, CISA ADP as fallback, only the catalogue product, id checked', function () {
    $e  = CnaCatalog::forCpe('notepad-plus-plus:notepad++');
    $id = 'CVE-2026-25926';
    $p  = CnaParser::parse(cna_record($id, [['vendor' => 'notepad-plus-plus', 'product' => 'notepad-plus-plus', 'versions' => [['version' => '< 8.9.2', 'status' => 'affected']]]]), $id, $e);
    T::eq($p['state'], 'ok');
    T::eq($p['ranges'], [[null, '8.9.2', 0]]);
    T::eq($p['src'], 'cna');
    T::eq($p['score'], 7.3);
    T::eq($p['cvss'], '3.1');
    // CNA without versions ("n/a"), CISA ADP with versions
    $p = CnaParser::parse(cna_record($id, [['vendor' => 'n/a', 'product' => 'n/a', 'versions' => [['version' => 'n/a', 'status' => 'affected']]]],
        [['vendor' => 'notepad-plus-plus', 'product' => 'notepad++', 'cpes' => ['cpe:2.3:a:notepad-plus-plus:notepad\+\+:*:*:*:*:*:*:*:*'],
          'versions' => [['version' => '0', 'lessThan' => '8.9.2', 'status' => 'affected', 'versionType' => 'custom']], 'defaultStatus' => 'unknown']]), $id, $e);
    T::eq($p['src'], 'adp');
    T::eq($p['ranges'], [[null, '8.9.2', 0]]);
    // another product only: no verdict
    $p = CnaParser::parse(cna_record($id, [['vendor' => 'microsoft', 'product' => 'Notepad', 'versions' => [['version' => '< 11.2', 'status' => 'affected']]]]), $id, $e);
    T::eq($p['state'], 'none');
    T::eq($p['ranges'], []);
    // a record of another id is not accepted
    T::eq(CnaParser::parse(cna_record('CVE-2026-11111', []), $id, $e), null);
    T::eq(CnaParser::parse(['cveMetadata' => []], $id, $e), null);
    T::eq(CnaParser::parse(cna_record($id, [], [], 'REJECTED'), $id, $e)['state'], 'rejected');
    // an ADP of another organisation is not used
    $j = cna_record($id, []);
    $j['containers']['adp'] = [['providerMetadata' => ['shortName' => 'Someone'], 'affected' => [['product' => 'notepad++', 'versions' => [['version' => '< 9', 'status' => 'affected']]]]]];
    T::eq(CnaParser::parse($j, $id, $e)['state'], 'none');
});

/** Fake NVD keyword search + cvelistV5. */
final class FakeCna
{
    public array $urls = [];
    public array $records = [];
    public int $failNvd = 0;
    public array $nvd = [];

    public function __invoke(string $url, int $maxBytes, int $timeout, string &$error, ?int &$status): ?string
    {
        $this->urls[] = $url;
        if (str_starts_with($url, NvdFeed::BASE)) {
            if ($this->failNvd > 0) {
                $this->failNvd--;
                $error = 'HTTP 503';
                $status = 503;
                return null;
            }
            parse_str((string) parse_url($url, PHP_URL_QUERY), $q);
            $items = $this->nvd[$q['keywordSearch'] ?? ''] ?? [];
            $start = (int) ($q['startIndex'] ?? 0);
            $page  = array_slice($items, $start, 2); // tiny pages: paging is tested too
            $status = 200;
            return (string) json_encode(nvd_page($page, count($items), $start));
        }
        if (str_starts_with($url, CnaFeed::RECORD_URL)) {
            $id = basename($url, '.json');
            if (!isset($this->records[$id])) {
                $status = 404;
                $error = 'HTTP 404';
                return null;
            }
            $status = 200;
            return (string) json_encode($this->records[$id]);
        }
        $status = 0;
        $error = 'unexpected host';
        return null;
    }
}

function notepad_nvd(): array
{
    $np = 'notepad-plus-plus:notepad++';
    return [
        // not analysed by the NVD: no configuration -> candidate
        nvd_cve('CVE-2026-25926', 7.3, '2026-02-10', [], ['status' => 'Deferred', 'desc' => 'Notepad++ is a free source code editor. Prior to 8.9.2, an unsafe search path ...']),
        // analysed: the NVD decides, nothing to do
        nvd_cve('CVE-2026-20001', 5.5, '2026-03-01', [nvd_match($np, ['versionEndExcluding' => '8.8.5'])], ['desc' => 'Notepad++ before 8.8.5 has a buffer overflow']),
        // keyword hit for Windows Notepad: not this product
        nvd_cve('CVE-2026-30000', 7.8, '2026-04-01', [], ['status' => 'Received', 'desc' => 'Windows Notepad App remote code execution vulnerability']),
        // too old for the window of 1095 days
        nvd_cve('CVE-2019-16294', 7.8, '2019-09-13', [], ['desc' => 'Notepad++ before 7.7 has a crash']),
        // no CVE record in cvelistV5 yet (404)
        nvd_cve('CVE-2026-41000', null, '2026-10-01', [], ['status' => 'Received', 'desc' => 'Notepad++ through 8.9 allows ...']),
    ];
}

function cna_feed(FakeCna $fake, int &$clock, string $dir): CnaFeed
{
    return new CnaFeed($dir, 1095, $fake, static function () use (&$clock): int { return $clock; });
}

function cna_run(CnaFeed $feed, int &$clock, int $max = 300): int
{
    $n = 0;
    do {
        $r = $feed->step(true);
        $clock += max(1, $r['wait']);
        $n++;
    } while (($r['pending'] || $r['did']) && $n < $max);
    return $n;
}

T::test('CnaFeed: discovery with fixed words, CVE records by id, Notepad++ 8.9.1 affected', function () {
    $dir  = fresh_dir('cna1');
    $fake = new FakeCna();
    $fake->nvd['Notepad'] = notepad_nvd();
    $fake->records['CVE-2026-25926'] = cna_record('CVE-2026-25926', [['vendor' => 'notepad-plus-plus', 'product' => 'notepad-plus-plus',
        'versions' => [['version' => '< 8.9.2', 'status' => 'affected']]]]);
    $clock = C3_NOW;
    $feed  = cna_feed($fake, $clock, $dir);
    T::ok($feed->isDue());
    $steps = cna_run($feed, $clock);
    T::ok($steps < 300, 'finishes');
    $st = $feed->status();
    T::eq($st['phase'], 'idle');
    T::eq($st['cves'], 2, 'two candidates: CVE-2026-25926 and CVE-2026-41000');
    T::eq($st['usable'], 1);
    T::no($st['pending'], 'done for today');
    T::eq($st['last_error'], '');
    // privacy: only fixed catalogue words and CVE ids
    $words = array_map(static fn (array $p): string => $p['keyword'], CnaCatalog::all());
    foreach ($fake->urls as $u) {
        if (str_starts_with($u, NvdFeed::BASE)) {
            parse_str((string) parse_url($u, PHP_URL_QUERY), $q);
            T::ok(in_array($q['keywordSearch'] ?? '', $words, true), "keyword of the catalogue: $u");
            T::eq(array_diff(array_keys($q), ['keywordSearch', 'keywordExactMatch', 'noRejected', 'resultsPerPage', 'startIndex']), [], 'no other parameters');
        } else {
            T::eq(preg_match('#^https://raw\.githubusercontent\.com/CVEProject/cvelistV5/main/cves/\d{4}/\d+xxx/CVE-\d{4}-\d{4,7}\.json$#', $u), 1, "record by id: $u");
        }
        T::ok(HttpFetcher::isAllowedUrl($u), 'approved host');
    }
    T::eq(count(array_filter($fake->urls, static fn (string $u): bool => str_contains($u, 'keywordSearch=Notepad&'))), 3, 'paging: 5 results in pages of 2');
    $snap = $feed->snapshot();
    T::eq(array_keys($snap), ['CVE-2026-25926']);
    T::eq($snap['CVE-2026-25926']['r'], ['notepad-plus-plus:notepad++' => [[null, '8.9.2', 0]]]);
    T::eq($snap['CVE-2026-25926']['s'], 7.3);
    T::eq($snap['CVE-2026-25926']['c'], 1);

    // in the report: 8.9.1 has the CVE (source CNA), 8.9.2 not
    $nvd = snapshot_of([notepad_nvd()[1]], ['notepad-plus-plus:notepad++'], ['notepad-plus-plus:notepad++']);
    $merged = CnaFeed::merge($nvd, $snap);
    $b = new ReportBuilder([], Settings::defaults(), [], C3_NOW, $merged, null);
    $rows = [['software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.1', 'computers' => 4], ['software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.2', 'computers' => 6]];
    $inst = [];
    foreach ($rows as $r) {
        for ($i = 0; $i < $r['computers']; $i++) {
            $inst[] = ['computers_id' => count($inst) + 1, 'computer' => 'PC' . count($inst), 'version' => $r['version'], 'software' => $r['software'],
                       'last_inventory_update' => '2026-11-20 10:00:00', 'state' => '', 'type' => '', 'entity' => 'Root', 'os' => 'Windows', 'osversion' => '11'];
        }
    }
    $d = $b->buildDetail('Notepad++ (64-bit x64)', $inst, null, 30);
    $by = array_column($d['versions'], null, 'version');
    T::eq($by['8.9.1']['cve_count'], 1);
    T::eq($by['8.9.1']['cve_update_to'], '≥ 8.9.2');
    T::eq($by['8.9.2']['cve_count'], 0);
    $ids = array_column($d['vulns'], 'source', 'cve');
    T::eq($ids['CVE-2026-25926'] ?? null, 'cna', 'marked as CNA data');
    T::eq($d['cve_cna'], 1);
    // the second run on the next day only searches again; known records are not fetched again within 7 days
    $fake->urls = [];
    $clock += 86400;
    cna_run($feed, $clock);
    T::eq(count(array_filter($fake->urls, static fn (string $u): bool => str_contains($u, 'CVE-2026-25926.json'))), 0, 'no refetch within 7 days');
    T::eq(count(array_filter($fake->urls, static fn (string $u): bool => str_contains($u, 'CVE-2026-41000.json'))), 0, '404 is retried after 7 days only');
    $clock += 8 * 86400;
    $fake->urls = [];
    cna_run($feed, $clock);
    T::eq(count(array_filter($fake->urls, static fn (string $u): bool => str_contains($u, '.json'))), 2, 'after 7 days: both records again');
});

T::test('CnaFeed: the NVD wins, analysed CVEs disappear, rejected records, failures, manipulated files', function () {
    $np   = 'notepad-plus-plus:notepad++';
    $cna  = ['CVE-2026-25926' => ['s' => 7.3, 'v' => '3.1', 'p' => '2026-02-10', 'd' => 'x', 'k' => 0, 'r' => [$np => [[null, '8.9.2', 0]]], 'c' => 1, 'src' => 'cna']];
    // NVD has analysed it meanwhile: NVD ranges stay, CNA is ignored
    $nvd  = ['records' => ['CVE-2026-25926' => ['s' => 7.8, 'v' => '3.1', 'p' => '2026-02-10', 'd' => 'y', 'k' => 0, 'r' => [$np => [[null, '8.9.3', 0]]]]], 'loaded' => [$np]];
    $m    = CnaFeed::merge($nvd, $cna);
    T::eq($m['records']['CVE-2026-25926']['r'][$np], [[null, '8.9.3', 0]]);
    T::no(isset($m['records']['CVE-2026-25926']['c']));
    // NVD record of another product only: CNA ranges are added for this product
    $nvd2 = ['records' => ['CVE-2026-25926' => ['s' => null, 'v' => null, 'p' => '2026-02-10', 'd' => 'y', 'k' => 1, 'r' => ['other:prod' => [[null, '2', 0]]]]], 'loaded' => [$np]];
    $m2   = CnaFeed::merge($nvd2, $cna);
    T::eq($m2['records']['CVE-2026-25926']['r'][$np], [[null, '8.9.2', 0]]);
    T::eq($m2['records']['CVE-2026-25926']['r']['other:prod'], [[null, '2', 0]]);
    T::eq($m2['records']['CVE-2026-25926']['k'], 1, 'KEV flag of the NVD kept');
    T::eq($m2['records']['CVE-2026-25926']['s'], 7.3, 'score from the CVE record when the NVD has none');
    T::eq(CnaFeed::merge($nvd, []), $nvd);

    $dir  = fresh_dir('cna2');
    $fake = new FakeCna();
    $fake->nvd['Notepad'] = notepad_nvd();
    $fake->records['CVE-2026-25926'] = cna_record('CVE-2026-25926', [['product' => 'Notepad++', 'versions' => [['version' => '< 8.9.2', 'status' => 'affected']]]]);
    $clock = C3_NOW;
    $feed  = cna_feed($fake, $clock, $dir);
    cna_run($feed, $clock);
    T::eq(count($feed->snapshot()), 1);
    // next day: the NVD has analysed CVE-2026-25926 -> it is no longer a candidate
    $fake->nvd['Notepad'][0] = nvd_cve('CVE-2026-25926', 7.3, '2026-02-10', [nvd_match($np, ['versionEndExcluding' => '8.9.2'])], ['desc' => 'Notepad++ prior to 8.9.2 ...']);
    $clock += 86400 + 60;
    cna_run($feed, $clock);
    T::eq($feed->snapshot(), [], 'removed: the NVD has versions now');
    // rejected record
    $fake->nvd['Notepad'][] = nvd_cve('CVE-2026-42000', 6.1, '2026-11-01', [], ['status' => 'Received', 'desc' => 'Notepad++ 8.9 XSS']);
    $fake->records['CVE-2026-42000'] = cna_record('CVE-2026-42000', [], [], 'REJECTED');
    $clock += 86400 + 60;
    cna_run($feed, $clock);
    T::eq($feed->status()['cves'], 1, 'rejected record removed, the 404 one stays');
    // NVD failures: back-off, abort after 4, retry after an hour, old data kept
    $fake->failNvd = 10;
    $clock += 86400 + 60;
    $r = $feed->step(true);
    T::eq($r['wait'], 60);
    for ($i = 0; $i < 3; $i++) {
        $clock += 300;
        $r = $feed->step(true);
    }
    $st = $feed->status();
    T::eq($st['phase'], 'idle', 'aborted');
    T::contains($st['last_error'], '503');
    T::eq($st['wait'], CnaFeed::RETRY_AFTER);
    T::eq($st['cves'], 1, 'old data kept');
    // manipulated files
    file_put_contents($dir . '/' . CnaFeed::DATA_FILE, (string) json_encode(['cves' => [
        'CVE-2026-1111' => ['k' => 'notepad-plus-plus:notepad++', 's' => 99, 'v' => 'x', 'p' => '<b>', 'd' => "a\x01b", 'r' => [[null, '<img>', 0], ['1', '2', 0], ['1', '2', 9]], 'src' => 'evil', 'f' => -1],
        'CVE-2026-2222' => ['k' => 'evil:product', 'r' => [['1', '2', 0]]],
        '../../etc' => ['k' => 'notepad-plus-plus:notepad++', 'r' => [['1', '2', 0]]],
    ]]));
    file_put_contents($dir . '/' . CnaFeed::STATE_FILE, (string) json_encode(['phase' => 'fetch', 'todo' => ['../../x', 'CVE-2026-1111'], 'queue' => ['evil'], 'seen' => ['x' => true]]));
    $snap = $feed->snapshot();
    T::eq(array_keys($snap), ['CVE-2026-1111']);
    T::eq($snap['CVE-2026-1111']['r'], ['notepad-plus-plus:notepad++' => [['1', '2', 0]]], 'only valid ranges');
    T::eq($snap['CVE-2026-1111']['s'], null, 'invalid score dropped');
    T::eq($snap['CVE-2026-1111']['p'], '');
    T::eq($snap['CVE-2026-1111']['d'], 'a b');
    T::eq($snap['CVE-2026-1111']['src'], '');
    $fake->urls = [];
    $fake->failNvd = 0;
    $clock += 7200;
    $feed->step(true);
    T::eq(array_filter($fake->urls, static fn (string $u): bool => str_contains($u, '..')), [], 'manipulated todo entries are never requested');
});

T::test('CnaFeed wiring: only while the NVD is idle, switchable, privacy pinned', function () {
    $root = $GLOBALS['SD_ROOT'];
    $feed = (string) (file_get_contents($root . '/src/Controller/FeedController.php') . file_get_contents($root . '/src/BackgroundRunner.php'));
    T::contains($feed, "if (!\$reply['did'] && !\$reply['busy'] && !\$reply['pending']) {");
    T::contains($feed, '$cnaRep     = $cna->step(true);');
    $ctl = (string) file_get_contents($root . '/src/Controller/AbstractPageController.php');
    T::contains($ctl, 'CnaFeed::merge($nvd->snapshot(), CnaFeed::fromSettings()->snapshot())');
    $src = (string) file_get_contents($root . '/src/CnaFeed.php');
    T::eq(preg_match_all('/\(\$this->fetch\)\(/', $src), 2, 'exactly two request places');
    T::contains($src, "NvdFeed::BASE . '?keywordSearch=' . rawurlencode(\$entry['keyword'])");
    T::contains($src, '($this->fetch)(self::RECORD_URL . $path,');
    foreach (['$DB', 'SoftwareRepository', '$_GET', '$_POST', '$_SESSION', 'getVersionCounts', 'postJson'] as $bad) {
        T::no(str_contains($src, $bad), "CnaFeed does not use $bad");
    }
    T::eq(Settings::defaults()['cna_check'], true);
    T::eq(count(HttpFetcher::ALLOWED_HOSTS), 15, 'no new host (+ 6 package list hosts)');
    T::ok(str_starts_with(CnaFeed::RECORD_URL, 'https://raw.githubusercontent.com/'));
    foreach (CnaCatalog::all() as $id => $p) {
        T::ok(\GlpiPlugin\Softwaredeck\NvdCatalog::isValidCpe($p['cpe']), "$id: valid NVD key");
        T::ok(@preg_match('~' . $p['desc'] . '~iu', '') !== false, "$id: regex compiles");
        T::eq(preg_match('/^[A-Za-z0-9+\- ]{2,30}$/', $p['keyword']), 1, "$id: plain keyword");
    }
});
