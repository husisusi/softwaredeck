<?php
use GlpiPlugin\Softwaredeck\{Settings, ReportBuilder, VersionEvaluator, Cvss};

T::test('Settings: slow patterns (ReDoS) are rejected, normal ones accepted', function () {
    foreach (['(a+)+b', '(x+x+)+y', '^(a+)+$', '(a|aa)+b', '([a-z]+)*\d', '(.*a){20}', '(\w+\s?)+$', '^(\w+)*z'] as $p) {
        T::no(Settings::isSafePattern($p), "slow: $p");
    }
    foreach (['^Java', '7-Zip', 'Microsoft Visual C\+\+ \d{4}', '^(?:php|python)\d', 'Chrome|Edge'] as $p) {
        T::ok(Settings::isSafePattern($p), "fine: $p");
    }
    T::no(Settings::isSafePattern('('), 'does not compile');
    T::no(Settings::isSafePattern(''), 'empty');
    T::no(Settings::isSafePattern(str_repeat('a', 500)), 'too long');
    foreach (array_merge(Settings::defaultExcludePatterns(), Settings::defaultSecurityPatterns()) as $p) {
        T::ok(Settings::isSafePattern($p), "default pattern is safe: $p");
    }
});

T::test('Settings: save / load, NVD products validated', function () {
    Settings::reset();
    $d = Settings::defaults();
    T::eq($d['nvd_check'], true);
    T::eq($d['epss_check'], true);
    T::eq($d['cve_blink'], true);
    T::eq($d['nvd_window_days'], 1095);

    $bad = Settings::save(['nvd_products' => [['pattern' => '^Foo', 'cpe' => 'no spaces allowed:here']]] + $d);
    T::eq(count($bad), 1);
    T::contains($bad[0], 'Invalid NVD product name');
    $bad = Settings::save(['nvd_products' => [['pattern' => '(a+)+b', 'cpe' => 'foo:bar']]] + $d);
    T::eq(count($bad), 1, 'slow pattern in the NVD list');

    $ok = Settings::save(['nvd_products' => [['pattern' => '^Firefox', 'cpe' => ' Mozilla:Firefox ']], 'nvd_window_days' => 99999, 'cve_blink' => false] + $d);
    T::eq($ok, []);
    Settings::reset();
    $s = Settings::all();
    T::eq($s['nvd_products'], [['pattern' => '^Firefox', 'cpe' => 'mozilla:firefox']], 'lower case, trimmed');
    T::eq($s['nvd_window_days'], 3650, 'limited to 10 years');
    T::eq($s['cve_blink'], false);
    $file = Settings::getDataDir() . '/settings.json';
    T::ok(is_file($file));
    T::ok(is_file(Settings::getDataDir() . '/.htaccess'));
    // reset for the following tests
    Settings::save($d);
    Settings::reset();
});

/** ReportBuilder with test data. */
function build_report(array $rows, array $nvdItems, array $keys, array $opts = []): array
{
    $settings = $opts['settings'] ?? Settings::defaults();
    $nvd  = $nvdItems === null ? null : snapshot_of($nvdItems, $opts['loaded'] ?? $keys, $keys, $opts['skipped'] ?? []);
    $b = new ReportBuilder([], $settings, $opts['kev'] ?? [], NOW, $nvd, $opts['epss'] ?? null);
    return [$b, $b->buildOverview($rows, null, $opts['show'] ?? 'all')];
}

T::test('ReportBuilder: exact mode, critical, security upgrade, KPIs', function () {
    $items = [
        nvd_cve('CVE-2026-1001', 9.8, '2026-08-01', [nvd_match('php:php', ['versionStartIncluding' => '8.2.0', 'versionEndExcluding' => '8.2.20'])]),
        nvd_cve('CVE-2026-1002', 5.0, '2026-08-02', [nvd_match('php:php', ['versionEndExcluding' => '8.2.14'])], ['kev' => true]),
    ];
    $rows = [
        ['software' => 'PHP 8.2.20 (x64)', 'version' => '8.2.20', 'computers' => 5],
        ['software' => 'PHP 8.2.7 (x64)',  'version' => '8.2.7',  'computers' => 3],
        ['software' => 'Mystery Tool',     'version' => '1.0',    'computers' => 2],
    ];
    [$b, $report] = build_report($rows, $items, ['php:php'], ['epss' => ['CVE-2026-1001' => 0.8]]);
    T::ok($b->hasCveCheck());
    T::ok($b->hasNvd());
    T::ok($b->hasEpss());
    $byName = array_column($report['items'], null, 'name');
    $php = $byName['PHP (x64)'] ?? null;
    T::ok($php !== null, 'PHP family found: ' . implode(',', array_keys($byName)));
    T::eq($php['cve_mode'], 'nvd');
    T::eq($php['cve_max'], 9.8);
    T::eq($php['cve_max_sev'], Cvss::CRITICAL);
    T::eq($php['cve_critical'], 3, 'installations with a critical CVE');
    T::eq($php['cve_affected'], 3);
    T::eq($php['cve_total'], 2);
    $old = array_values(array_filter($php['versions'], fn ($v) => $v['version'] === '8.2.7'))[0];
    $new = array_values(array_filter($php['versions'], fn ($v) => $v['version'] === '8.2.20'))[0];
    T::eq($old['cve_count'], 2);
    T::eq($old['cve_sev'], Cvss::CRITICAL);
    T::eq($old['cve_kev'], 1);
    T::eq($old['cve_update_to'], '≥ 8.2.20', 'the highest fixed-in version');
    T::eq($old['status'], VersionEvaluator::SECURITY, 'outdated + CVSS >= 7 = security update missing');
    T::eq($new['cve_count'], 0);
    T::eq($new['cve_assessed'], true);
    T::eq($new['status'], VersionEvaluator::CURRENT);
    T::eq($php['vulns'][0]['cve'], 'CVE-2026-1001', 'worst first');
    T::eq($php['vulns'][0]['epss'], 0.8);
    T::eq($php['cve_risk'], 3, 'exploited installations (KEV)');
    $mystery = $byName['Mystery Tool'];
    T::eq($mystery['cve_mode'], 'none');
    T::eq($report['kpi']['cve_checked'], 1);
    T::eq($report['kpi']['cve_critical'], 3);
    T::eq($report['kpi']['cve_critical_products'], 1);
    T::eq($report['items'][0]['name'], 'PHP (x64)', 'critical software is on top');
});

T::test('ReportBuilder: distribution packages are never "security" by CVE alone', function () {
    // Debian/Ubuntu packages are not compared with NVD upstream ranges at all
    $items = [nvd_cve('CVE-2026-2001', 9.8, '2026-08-01', [nvd_match('php:php', ['versionEndExcluding' => '8.2.30'])])];
    $rows = [
        ['software' => 'php8.2-cli', 'version' => '8.2.7-1ubuntu2', 'computers' => 4],
        ['software' => 'php8.2-cli', 'version' => '8.2.31-1ubuntu1', 'computers' => 1],
    ];
    [, $report] = build_report($rows, $items, ['php:php']);
    $it = $report['items'][0];
    T::eq($it['cve_mode'], 'none', 'no NVD verdict for a distribution package');
    $old = array_values(array_filter($it['versions'], fn ($v) => str_starts_with($v['version'], '8.2.7')))[0];
    T::eq($old['dpkg'], true);
    T::eq($old['cve_count'], 0, 'no upstream finding');
    T::eq($old['status'], VersionEvaluator::UNKNOWN, 'without distribution data: grey');
    T::eq($old['reason'], 'distro_off');
    T::eq($it['red'], 0);
});

T::test('ReportBuilder: incomplete data and unknown products are not "no vulnerabilities"', function () {
    $items = [nvd_cve('CVE-2026-3001', 9.8, '2026-08-01', [nvd_match('php:php', ['versionEndExcluding' => '8.2.30'])])];
    $rows = [['software' => 'PHP 8.2.7 (x64)', 'version' => '8.2.7', 'computers' => 4], ['software' => 'OpenSSL 1.1.1k', 'version' => '1.1.1k', 'computers' => 1]];

    // OpenSSL is in the catalogue but its data is not downloaded yet
    [, $report] = build_report($rows, $items, ['php:php'], ['loaded' => ['php:php']]);
    $by = array_column($report['items'], null, 'name');
    T::eq($by['PHP (x64)']['cve_mode'], 'nvd');
    $ssl = $by['OpenSSL'] ?? array_values(array_filter($report['items'], fn ($i) => str_starts_with($i['name'], 'OpenSSL')))[0];
    T::eq($ssl['cve_mode'], 'none', 'not precise, not "clean"');
    T::eq($ssl['cve_product'], 'OpenSSL');
    T::eq($ssl['cve_skipped'], false);

    // product unknown to the NVD
    [, $report] = build_report($rows, $items, ['php:php'], ['loaded' => ['php:php'], 'skipped' => ['openssl:openssl']]);
    $ssl = array_values(array_filter($report['items'], fn ($i) => str_starts_with($i['name'], 'OpenSSL')))[0];
    T::eq($ssl['cve_skipped'], true);
    T::eq($ssl['cve_mode'], 'none');

    // nothing downloaded at all: NVD mode is off, the report still works
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, ['records' => [], 'loaded' => [], 'skipped' => [], 'kev_ok' => false, 'fetched_at' => 0]);
    T::no($b->hasNvd());
    $r = $b->buildOverview($rows, null);
    T::eq(count($r['items']), 2);

    // switched off in the settings
    $off = Settings::defaults();
    $off['nvd_check'] = false;
    [$b] = build_report($rows, $items, ['php:php'], ['settings' => $off]);
    T::no($b->hasNvd());
});

T::test('ReportBuilder: KEV hint mode for products outside the catalogue', function () {
    $kev = [['cve' => 'CVE-2025-5555', 'vendor' => 'Acme', 'product' => 'Widget', 'name' => 'Acme Widget RCE', 'date_added' => '2026-09-01',
             'due' => '2026-09-22', 'ransomware' => true, 'description' => 'x']];
    $rows = [['software' => 'Acme Widget', 'version' => '1.0', 'computers' => 2], ['software' => 'Acme Widget', 'version' => '2.0', 'computers' => 7]];
    $b = new ReportBuilder([], Settings::defaults(), $kev, NOW);
    T::ok($b->hasCveCheck());
    T::no($b->hasNvd());
    $r = $b->buildOverview($rows, null);
    $it = $r['items'][0];
    T::eq($it['cve_mode'], 'kev', 'name based hint');
    T::eq($it['kev_count'], 1);
    T::eq($it['cve_risk'], 2, 'only the installation that is not on the newest version is "possibly affected"');
});

T::test('ReportBuilder: filter "critical" and detail view', function () {
    $items = [nvd_cve('CVE-2026-4001', 9.8, '2026-08-01', [nvd_match('php:php', ['versionEndExcluding' => '8.2.30'])])];
    $rows = [
        ['software' => 'PHP 8.2.7 (x64)', 'version' => '8.2.7', 'computers' => 4],
        ['software' => '7-Zip 23.01 (x64)', 'version' => '23.01', 'computers' => 9],
    ];
    [, $report] = build_report($rows, $items, ['php:php'], ['show' => 'critical']);
    T::eq(array_column($report['items'], 'name'), ['PHP (x64)'], 'only software with a critical CVE');
});

T::test('ReportBuilder: names with the version inside are recognised after grouping', function () {
    // "PHP 8.2.12 (x64)" becomes the family "PHP (x64)": the catalogue must still find it
    $items = [
        nvd_cve('CVE-2026-5001', 9.8, '2026-08-01', [nvd_match('php:php', ['versionEndExcluding' => '8.2.30'])]),
        nvd_cve('CVE-2026-5002', 8.0, '2026-08-01', [nvd_match('python:python', ['versionEndExcluding' => '3.12.5'])]),
        nvd_cve('CVE-2026-5003', 7.0, '2026-08-01', [nvd_match('openssl:openssl', ['versionEndExcluding' => '1.1.1w'])]),
        nvd_cve('CVE-2026-5004', 9.0, '2026-08-01', [nvd_match('oracle:jdk', [], '1.8.0', 'update_391'), nvd_match('oracle:jre', [], '1.8.0', 'update_391')]),
    ];
    $rows = [
        ['software' => 'PHP 8.2.7 (x64)', 'version' => '', 'computers' => 2],                 // version only in the name
        ['software' => 'Python 3.12.1 (64-bit)', 'version' => '3.12.1150.0', 'computers' => 1],
        ['software' => 'OpenSSL 1.1.1k', 'version' => '', 'computers' => 1],
        ['software' => 'Java(TM) SE Development Kit 17.0.9 (64-bit)', 'version' => '17.0.9', 'computers' => 1],
        ['software' => 'Java 8 Update 381 (64-bit)', 'version' => '8.0.3810', 'computers' => 3],
    ];
    [, $report] = build_report($rows, $items, ['php:php', 'python:python', 'openssl:openssl', 'oracle:jdk', 'oracle:jre']);
    $by = [];
    foreach ($report['items'] as $i) { $by[$i['name']] = $i; }
    T::eq(array_keys($by) === [] ? null : count($by), 5, 'five families: ' . implode(' | ', array_keys($by)));
    foreach ($by as $name => $i) {
        T::eq($i['cve_mode'], 'nvd', "exact mode for $name");
    }
    T::eq($by['PHP (x64)']['cve_critical'], 2);
    T::eq($by['Python (64-bit)']['cve_max'], 8.0, 'Python MSI number 3.12.1150.0 is read as 3.12.1');
    T::eq($by['OpenSSL']['cve_max'], 7.0);
    T::eq($by['Java 8 Update (64-bit)']['cve_max'], 9.0, 'Java 8u381 <= 8u391 (all Java 8 updates are one family)');
    T::eq($by['Java(TM) SE Development Kit (64-bit)']['cve_total'], 0, 'Java 17 is not hit by the Java 8 entries');
});
