<?php
// accepted risks (exceptions), action list "what to do first?", computer view, history.
// Run together with the other test files (helpers: fixtures.php, test_settings_report.php, test_x04_evidence_rules.php).
use GlpiPlugin\Softwaredeck\{Exceptions, History, ReportBuilder, Settings, VersionEvaluator};

function exc_dir(string $name): string
{
    $d = sys_get_temp_dir() . '/sd-exc-' . $name . '-' . bin2hex(random_bytes(3));
    @mkdir($d, 0700, true);
    return $d;
}

function java_products(): array
{
    return ['openjdk' => ['label' => 'OpenJDK', 'aliases' => [], 'releases' => [
        ['name' => '21', 'label' => '21', 'isEol' => false, 'eolFrom' => null, 'latest' => '21.0.9', 'latestDate' => '2026-10-21'],
        ['name' => '8', 'label' => '8', 'isEol' => true, 'eolFrom' => '2026-01-01', 'latest' => '8.0.471', 'latestDate' => '2025-10-21'],
    ]]];
}

function java_report(array $exceptions, array $rows = [], ?array $nvd = null, array $kev = []): array
{
    $settings = ['product_mappings' => [['pattern' => '^Java', 'product' => 'openjdk']]] + Settings::defaults();
    $b = new ReportBuilder(java_products(), $settings, $kev, NOW, $nvd, null, null, $exceptions);
    return $b->buildOverview($rows ?: [
        ['software' => 'Java', 'version' => '21.0.9', 'computers' => 10],
        ['software' => 'Java', 'version' => '21.0.5', 'computers' => 3],
        ['software' => 'Java', 'version' => '8.0.400', 'computers' => 2],
    ], null);
}

function exc(string $software, string $version, string $until = '2027-02-01', ?float $max = null): array
{
    return ['id' => bin2hex(random_bytes(8)), 'software' => $software, 'version' => $version, 'reason' => 'payroll app needs it',
            'until' => $until, 'max_cvss' => $max, 'user' => 'admin', 'created' => '2026-12-01 10:00'];
}

/* ---------------- exceptions: storage ---------------- */

T::test('Exceptions: add, validate, limits, remove', function () {
    $dir = exc_dir('add');
    $now = NOW;
    T::eq(Exceptions::add(['software' => 'Java', 'version' => '8.0.400', 'reason' => 'payroll', 'until' => '2027-03-01'], 'admin', 6.5, $now, $dir), '');
    $list = Exceptions::load($dir);
    T::eq(count($list), 1);
    T::eq($list[0]['software'], 'Java');
    T::eq($list[0]['max_cvss'], 6.5);
    T::eq($list[0]['user'], 'admin');
    T::ok(preg_match('/^[a-f0-9]{16}$/', $list[0]['id']) === 1);
    // invalid input
    T::ok(Exceptions::add(['software' => 'Java', 'version' => '8', 'reason' => 'abc', 'until' => '2027-03-01'], 'a', null, $now, $dir) !== '', 'reason too short');
    T::ok(Exceptions::add(['software' => 'Java', 'version' => '8', 'reason' => 'valid reason', 'until' => '2026-12-31'], 'a', null, $now, $dir) !== '', 'date in the past');
    T::ok(Exceptions::add(['software' => 'Java', 'version' => '8', 'reason' => 'valid reason', 'until' => gmdate('Y-m-d', $now + 181 * 86400)], 'a', null, $now, $dir) !== '', 'more than 180 days');
    T::ok(Exceptions::add(['software' => 'Java', 'version' => '8', 'reason' => 'valid reason', 'until' => '2027-02-30'], 'a', null, $now, $dir) !== '', 'no real date');
    T::ok(Exceptions::add(['software' => '', 'version' => '8', 'reason' => 'valid reason', 'until' => '2027-02-01'], 'a', null, $now, $dir) !== '', 'no software');
    T::ok(Exceptions::add(['software' => ['x'], 'version' => '8', 'reason' => 'valid reason', 'until' => '2027-02-01'], 'a', null, $now, $dir) !== '', 'array instead of text');
    T::eq(Exceptions::add(['software' => 'Java', 'version' => '8', 'reason' => "line\nbreak <b>x</b>", 'until' => '2027-02-01'], 'a', 99.0, $now, $dir), '');
    $list = Exceptions::load($dir);
    T::eq($list[1]['reason'], 'line break <b>x</b>', 'control characters removed (Twig escapes the rest)');
    T::eq($list[1]['max_cvss'], 10.0, 'score limited to 10');
    // remove
    T::ok(Exceptions::remove('not-an-id', $dir) !== '');
    T::ok(Exceptions::remove('0123456789abcdef', $dir) !== '', 'unknown id');
    T::eq(Exceptions::remove($list[0]['id'], $dir), '');
    T::eq(count(Exceptions::load($dir)), 1);
});

T::test('Exceptions: at most 200; expired ones are cleaned up after 90 days', function () {
    $dir = exc_dir('max');
    $old = [];
    for ($i = 0; $i < Exceptions::MAX; $i++) {
        $old[] = exc('S' . $i, '1.0', $i < 50 ? gmdate('Y-m-d', NOW - 100 * 86400) : '2027-02-01');
    }
    file_put_contents($dir . '/' . Exceptions::FILE, json_encode($old));
    T::eq(count(Exceptions::load($dir)), 200);
    T::eq(Exceptions::add(['software' => 'New', 'version' => '1', 'reason' => 'valid reason', 'until' => '2027-02-01'], 'a', null, NOW, $dir), '', 'old expired entries make room');
    T::eq(count(Exceptions::load($dir)), 151);
    $full = [];
    for ($i = 0; $i < Exceptions::MAX; $i++) {
        $full[] = exc('S' . $i, '1.0');
    }
    file_put_contents($dir . '/' . Exceptions::FILE, json_encode($full));
    T::ok(Exceptions::add(['software' => 'New', 'version' => '1', 'reason' => 'valid reason', 'until' => '2027-02-01'], 'a', null, NOW, $dir) !== '', 'limit');
});

T::test('Exceptions: a manipulated file cannot inject anything', function () {
    $dir = exc_dir('bad');
    file_put_contents($dir . '/' . Exceptions::FILE, json_encode([
        ['id' => '../../etc', 'software' => 'X', 'version' => '1', 'until' => '2027-01-01'],
        ['id' => '0123456789abcdef', 'software' => 'X', 'version' => '1', 'until' => 'tomorrow'],
        ['id' => '0123456789abcdef', 'software' => str_repeat('A', 5000), 'version' => '1', 'until' => '2027-01-01', 'max_cvss' => 'x', 'reason' => ['a']],
        'garbage',
    ]));
    $list = Exceptions::load($dir);
    T::eq(count($list), 1);
    T::eq(mb_strlen($list[0]['software']), 255);
    T::eq($list[0]['max_cvss'], null);
    T::eq($list[0]['reason'], '');
    file_put_contents($dir . '/' . Exceptions::FILE, '{not json');
    T::eq(Exceptions::load($dir), []);
});

/* ---------------- exceptions: effect on the rating ---------------- */

T::test('Accepted risk: blue instead of red, counted separately, expired = no effect', function () {
    $base = java_report([]);
    $v = array_column($base['items'][0]['versions'], null, 'version');
    T::eq($v['8.0.400']['status'], VersionEvaluator::EOL);
    $r  = java_report([exc('Java', '8.0.400')]);
    $it = $r['items'][0];
    $v  = array_column($it['versions'], null, 'version');
    T::eq($v['8.0.400']['status'], VersionEvaluator::ACCEPTED);
    T::eq($v['8.0.400']['accepted_from'], VersionEvaluator::EOL);
    T::eq($v['8.0.400']['color'], 'info');
    T::eq($it['counts'][VersionEvaluator::ACCEPTED], 2);
    T::eq($it['counts'][VersionEvaluator::EOL], 0);
    T::eq($it['red'], $base['items'][0]['red'] - 2);
    T::eq($it['accepted'], 2);
    T::eq($r['kpi']['accepted'], 2);
    T::eq($it['compliance'], $base['items'][0]['compliance'], '"up to date %" does not grow: accepted is not up to date');
    T::ok(in_array(VersionEvaluator::ACCEPTED, array_column($it['segments'], 'status'), true));
    // all versions
    $r2 = java_report([exc('Java', '*')]);
    $v2 = array_column($r2['items'][0]['versions'], null, 'version');
    T::eq($v2['21.0.5']['status'], VersionEvaluator::ACCEPTED, '"*" = all versions');
    // the name must match exactly ("Git" from Windows and the Debian package "git" are different software)
    $r2b = java_report([exc('java', '*')]);
    T::eq(array_column($r2b['items'][0]['versions'], null, 'version')['21.0.5']['status'], VersionEvaluator::SECURITY, 'other case = other software');
    T::eq($v2['21.0.9']['status'], VersionEvaluator::CURRENT, 'up to date stays green');
    // expired
    $r3 = java_report([exc('Java', '8.0.400', gmdate('Y-m-d', NOW - 86400))]);
    T::eq(array_column($r3['items'][0]['versions'], null, 'version')['8.0.400']['status'], VersionEvaluator::EOL);
    // the exact version wins over "*"
    T::eq(Exceptions::find([exc('Java', '*'), exc('Java', '8.0.400', '2027-03-03')], 'Java', '8.0.400')['until'], '2027-03-03');
});

T::test('Accepted risk never covers an actively exploited or a new serious vulnerability', function () {
    $items = [nvd_cve('CVE-2026-6001', 7.5, '2026-11-01', [nvd_match('oracle:jdk', ['versionStartIncluding' => '21.0.0', 'versionEndExcluding' => '21.0.9'])])];
    $rows  = [['software' => 'Java 21', 'version' => '21.0.5', 'computers' => 3], ['software' => 'Java 21', 'version' => '21.0.9', 'computers' => 1]];
    $nvd   = snapshot_of($items, ['oracle:jdk', 'oracle:jre', 'oracle:openjdk'], ['oracle:jdk', 'oracle:jre', 'oracle:openjdk']);
    $name  = java_report([], $rows, $nvd)['items'][0]['name'];
    // accepted when the score was already 7.5: stays accepted
    $r = java_report([exc($name, '21.0.5', '2027-02-01', 7.5)], $rows, $nvd);
    $v = array_column($r['items'][0]['versions'], null, 'version')['21.0.5'];
    T::eq($v['status'], VersionEvaluator::ACCEPTED, 'same risk as accepted');
    // accepted at 5.0, now 7.5: void
    $r = java_report([exc($name, '21.0.5', '2027-02-01', 5.0)], $rows, $nvd);
    $v = array_column($r['items'][0]['versions'], null, 'version')['21.0.5'];
    T::ok($v['status'] !== VersionEvaluator::ACCEPTED);
    T::eq($v['exception_void'], 'new_cve');
    // actively exploited: never
    $kevItems = [nvd_cve('CVE-2026-6002', 4.0, '2026-11-01', [nvd_match('oracle:jdk', ['versionStartIncluding' => '21.0.0', 'versionEndExcluding' => '21.0.9'])], ['kev' => true])];
    $nvd2 = snapshot_of($kevItems, ['oracle:jdk', 'oracle:jre', 'oracle:openjdk'], ['oracle:jdk', 'oracle:jre', 'oracle:openjdk']);
    $r = java_report([exc($name, '21.0.5', '2027-02-01', 10.0)], $rows, $nvd2);
    $v = array_column($r['items'][0]['versions'], null, 'version')['21.0.5'];
    T::ok($v['status'] !== VersionEvaluator::ACCEPTED);
    T::eq($v['exception_void'], 'kev');
});

/* ---------------- action list ---------------- */

T::test('Action list: order by risk, grace period and accepted risks do not count', function () {
    $items = [
        ['name' => 'A outdated', 'latest' => '2', 'source' => 'endoflife', 'cve_risk' => 0, 'cve_critical' => 0, 'cve_high' => 0, 'red' => 0, 'rollout' => 0,
         'counts' => [VersionEvaluator::OUTDATED => 40, VersionEvaluator::CURRENT_VULN => 0, VersionEvaluator::EOL => 0, VersionEvaluator::BELOW_MIN => 0]],
        ['name' => 'B exploited', 'latest' => '9', 'source' => 'vendor', 'cve_risk' => 1, 'cve_critical' => 0, 'cve_high' => 0, 'red' => 1, 'rollout' => 0,
         'counts' => [VersionEvaluator::OUTDATED => 0, VersionEvaluator::CURRENT_VULN => 0, VersionEvaluator::EOL => 0, VersionEvaluator::BELOW_MIN => 0]],
        ['name' => 'C critical', 'latest' => '3', 'source' => 'endoflife', 'cve_risk' => 0, 'cve_critical' => 4, 'cve_high' => 0, 'red' => 4, 'rollout' => 0,
         'counts' => [VersionEvaluator::OUTDATED => 0, VersionEvaluator::CURRENT_VULN => 0, VersionEvaluator::EOL => 0, VersionEvaluator::BELOW_MIN => 0]],
        ['name' => 'D rollout only', 'latest' => '5', 'source' => 'vendor', 'cve_risk' => 0, 'cve_critical' => 0, 'cve_high' => 0, 'red' => 0, 'rollout' => 30,
         'counts' => [VersionEvaluator::OUTDATED => 30, VersionEvaluator::CURRENT_VULN => 0, VersionEvaluator::EOL => 0, VersionEvaluator::BELOW_MIN => 0]],
        ['name' => 'E open', 'latest' => '1', 'source' => 'endoflife', 'cve_risk' => 0, 'cve_critical' => 0, 'cve_high' => 2, 'red' => 0, 'rollout' => 0,
         'counts' => [VersionEvaluator::OUTDATED => 0, VersionEvaluator::CURRENT_VULN => 2, VersionEvaluator::EOL => 0, VersionEvaluator::BELOW_MIN => 0]],
    ];
    $a = ReportBuilder::actions($items);
    T::eq(array_column($a, 'name'), ['B exploited', 'C critical', 'E open', 'A outdated'], 'D only in the grace period: no action');
    T::eq($a[0]['score'], 1010);
    T::eq($a[1]['update'], 4);
    T::eq($a[2]['update'], 0, 'open vulnerability: no newer version to install');
    T::eq($a[3]['outdated'], 40);
    T::eq($a[2]['score'], 50, 'high 2 x 20 + open 2 x 5');
    // real report: accepted risk leaves the list
    $r = java_report([exc('Java', '8.0.400'), exc('Java', '21.0.5')]);
    T::eq($r['actions'], [], 'everything accepted or green');
    $r = java_report([]);
    T::eq($r['actions'][0]['name'], 'Java');
    T::eq($r['actions'][0]['eol'], 2);
});

/* ---------------- computer view ---------------- */

T::test('Computer view: most urgent computers first, only problems, no duplicates', function () {
    $r = java_report([]);
    $inst = [
        ['computers_id' => 1, 'computer' => 'pc-ok', 'software' => 'Java', 'version' => '21.0.9', 'entity' => 'E', 'os' => 'Win', 'last_inventory_update' => date('Y-m-d H:i:s', NOW)],
        ['computers_id' => 2, 'computer' => 'pc-old', 'software' => 'Java', 'version' => '8.0.400', 'entity' => 'E', 'os' => 'Win', 'last_inventory_update' => date('Y-m-d H:i:s', NOW)],
        ['computers_id' => 2, 'computer' => 'pc-old', 'software' => 'Java', 'version' => '8.0.400', 'entity' => 'E', 'os' => 'Win', 'last_inventory_update' => date('Y-m-d H:i:s', NOW)],
        ['computers_id' => 3, 'computer' => 'pc-mid', 'software' => 'Java', 'version' => '21.0.5', 'entity' => 'E', 'os' => 'Win', 'last_inventory_update' => ''],
        ['computers_id' => 4, 'computer' => 'pc-x', 'software' => 'Unknown Tool', 'version' => '1', 'entity' => 'E', 'os' => 'Win', 'last_inventory_update' => ''],
    ];
    $view = ReportBuilder::buildComputers($inst, $r['items'], 30, NOW);
    $names = array_column($view['computers'], 'name');
    T::eq($names, ['pc-mid', 'pc-old'], 'green computer and unknown software left out; same priority: by name');
    $by = array_column($view['computers'], null, 'name');
    T::eq(count($by['pc-old']['problems']), 1, 'duplicate row counted once');
    T::eq($by['pc-old']['problems'][0]['latest'], '21.0.9', 'Java 8 is end of life - the target is the newest line, not 8.0.471');
    T::eq($by['pc-old']['problems'][0]['line_ended'], true);
    T::eq($by['pc-old']['red'], 1);
    T::eq($by['pc-mid']['inventory_old'], true, 'no inventory date = old');
    T::eq($by['pc-old']['inventory_old'], false);
    T::eq($view['kpi']['with_problems'], 2);
    T::eq($view['kpi']['red'], 2, '21.0.5 of a security relevant product, release older than 7 days: red as well');
    T::contains($by['pc-old']['text'], 'Java');
    // priority: an exploited vulnerability beats everything
    $items = $r['items'];
    foreach ($items[0]['versions'] as &$vv) {
        if ($vv['version'] === '21.0.5') {
            $vv['cve_risk'] = true;
        }
    }
    unset($vv);
    T::eq(array_column(ReportBuilder::buildComputers($inst, $items, 30, NOW)['computers'], 'name'), ['pc-mid', 'pc-old']);
    T::eq(ReportBuilder::buildComputers($inst, $items, 30, NOW)['computers'][0]['kev'], 1);
    T::eq(ReportBuilder::buildComputers($inst, $items, 30, NOW)['computers'][0]['score'], 1010);
    // accepted: no longer listed
    $r2 = java_report([exc('Java', '8.0.400')]);
    T::eq(array_column(ReportBuilder::buildComputers($inst, $r2['items'], 30, NOW)['computers'], 'name'), ['pc-mid']);
});

/* ---------------- history ---------------- */

T::test('History: one point per day, last value wins, limits', function () {
    $dir   = exc_dir('hist');
    $scope = History::scope([3, 1, 2]);
    T::eq($scope, History::scope([1, 2, 3, 3]), 'order and duplicates do not matter');
    T::ok(preg_match('/^[a-f0-9]{16}$/', $scope) === 1);
    T::no(str_contains($scope, '1,2,3'));
    $kpi = ['installations' => 100, 'current' => 60, 'outdated' => 20, 'current_vuln' => 5, 'red' => 15, 'accepted' => 0, 'unknown' => 0, 'cve_critical' => 3, 'cve_installations' => 2];
    $day = 86400;
    T::ok(History::record($scope, $kpi, NOW, $dir));
    T::ok(History::record($scope, ['current' => 70] + $kpi, NOW + 3600, $dir), 'same day: replaced');
    T::ok(History::record($scope, ['current' => 80] + $kpi, NOW + 2 * $day, $dir));
    T::no(History::record($scope, $kpi, NOW - 5 * $day, $dir), 'clock going backwards never rewrites the past');
    T::no(History::record('bad scope', $kpi, NOW, $dir));
    T::no(History::record($scope, ['installations' => 0] + $kpi, NOW + 3 * $day, $dir), 'empty inventory is not recorded');
    $s = History::series($scope, 90, NOW + 2 * $day, $dir);
    T::eq(count($s), 2);
    T::eq($s[0]['cur'], 70);
    T::eq($s[1]['cur'], 80);
    T::eq(array_keys($s[0]), array_merge(['d'], History::FIELDS), 'only counts, no names');
    T::eq(History::series($scope, 1, NOW + 2 * $day, $dir)[0]['cur'], 80, 'window');
    T::eq(History::series(History::scope([9]), 90, NOW, $dir), [], 'other scope');
    // chart geometry
    $c = History::chart($s, static fn (array $p): float => $p['cur'] * 100 / $p['n'], 100.0);
    T::eq($c['current'], 80.0);
    T::eq($c['delta'], 10.0);
    T::eq($c['ymax'], 100.0);
    T::eq(count($c['dots']), 2);
    T::eq($c['dots'][0]['x'], 34.0);
    T::eq($c['dots'][1]['x'], 294.0);
    T::ok(str_starts_with($c['path'], 'M34 '));
    $c2 = History::chart($s, static fn (array $p): float => (float) $p['red']);
    T::eq($c2['ymax'], 20.0, 'nice maximum above 15');
    T::eq(History::chart([], static fn (array $p): float => 0.0)['path'], '');
});

T::test('History: manipulated file and size limits', function () {
    $dir   = exc_dir('histbad');
    $scope = History::scope([1]);
    file_put_contents($dir . '/' . History::FILE, json_encode([
        $scope => [['d' => '2026-12-01', 'n' => 5, 'cur' => -7, 'red' => 'x'], ['d' => '<script>', 'n' => 1], ['d' => '2026-11-01', 'n' => 3]],
        '../evil' => [['d' => '2026-12-01', 'n' => 1]],
    ]));
    $s = History::series($scope, 3650, NOW, $dir);
    T::eq(count($s), 1, 'invalid date and out of order dropped');
    T::eq($s[0]['cur'], 0, 'negative and text values become 0');
    T::eq($s[0]['red'], 0);
    T::eq(History::series(substr(hash('sha256', 'x'), 0, 16), 3650, NOW, $dir), []);
    // the next write keeps only valid scopes
    History::record($scope, ['installations' => 3], NOW, $dir);
    $keys = array_keys(json_decode((string) file_get_contents($dir . '/' . History::FILE), true));
    T::eq($keys, [$scope], 'invalid scope key removed');
    // many scopes: at most MAX_SCOPES are kept
    $dir2 = exc_dir('histmany');
    $kpi = ['installations' => 1];
    for ($i = 0; $i < History::MAX_SCOPES + 5; $i++) {
        History::record(History::scope([$i]), $kpi, NOW + $i * 86400, $dir2);
    }
    T::eq(count(json_decode((string) file_get_contents($dir2 . '/' . History::FILE), true)), History::MAX_SCOPES);
    T::eq(count(History::series(History::scope([History::MAX_SCOPES + 4]), 3650, NOW + 100 * 86400, $dir2)), 1, 'newest scope kept');
});

/* ---------------- security of the new routes and templates (static checks) ---------------- */

T::test('New routes: rights, POST only, no open redirect, CSRF token in the forms', function () {
    $root = $GLOBALS['SD_ROOT'];
    $exc  = (string) file_get_contents($root . '/src/Controller/ExceptionController.php');
    T::eq(substr_count($exc, "methods: ['POST']"), 2, 'both exception routes accept POST only');
    T::eq(substr_count($exc, '$this->checkConfigRight();'), 2, 'Setup > Change on both');
    T::eq(substr_count($exc, '$this->checkReadRight();'), 2);
    T::no(str_contains($exc, "getString('back_url')") || str_contains($exc, 'HTTP_REFERER') || str_contains($exc, "headers->get('referer')"), 'no redirect to a URL from the request');
    T::contains($exc, 'currentRisk(', 'the CVSS score is computed on the server');
    T::no(str_contains($exc, "getString('max_cvss')"), 'never taken from the form');
    $pcs = (string) file_get_contents($root . '/src/Controller/ComputersController.php');
    T::contains($pcs, "haveRight('computer', READ)");
    T::contains($pcs, "methods: ['GET']");
    $mac = (string) file_get_contents($root . '/templates/partials/macros.html.twig');
    T::eq(substr_count($mac, 'name="_glpi_csrf_token"'), 2, 'both exception forms carry the token');
    T::contains($mac, "admin and admin.can", 'forms only for administrators');
    $body = (string) file_get_contents($root . '/templates/partials/report_body.html.twig');
    T::contains($body, "print_mode|default(false) ? null : sd_admin", 'no forms on the print page');
    $cfg = (string) file_get_contents($root . '/templates/config.html.twig');
    T::contains($cfg, 'sd_urls.exception_delete');
    T::ok(substr_count($cfg, 'name="_glpi_csrf_token"') >= 2);
    $ov = (string) file_get_contents($root . '/src/Controller/OverviewController.php');
    T::contains($ov, "in_array(\$trendQ, ['30', '90', '365'], true)", 'trend parameter strictly validated');
    T::contains($ov, 'if (!$filters->isFiltered())', 'history only for the unfiltered view');
    foreach (['computers.html.twig', 'overview.html.twig', 'config.html.twig'] as $t) {
        T::no(str_contains((string) file_get_contents($root . '/templates/' . $t), '|raw'), "$t: no |raw");
    }
});
