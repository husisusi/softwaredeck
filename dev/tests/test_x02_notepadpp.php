<?php
// Notepad++ in the version-exact check ("notepad\+\+" in the NVD) and CPE escaping in the NVD query.
// Run together with the other test files (helpers: test_feed.php, test_settings_report.php).
// The CVE data below is MODELLED on two real recent Notepad++ CVEs (fixed in 8.9.2 and 8.9.6 according to public
// CVE pages); the exact ranges the NVD stores for them could not be fetched, so the ranges are assumptions.
use GlpiPlugin\Softwaredeck\{NvdCatalog, NvdFeed, NvdParser, VersionEvaluator, HttpFetcher};

function npp_items(): array
{
    return [
        nvd_cve('CVE-2026-25926', 7.3, '2026-02-10', [nvd_match('notepad-plus-plus:notepad++', ['versionEndExcluding' => '8.9.2'])]),
        nvd_cve('CVE-2026-46710', 7.5, '2026-05-20', [nvd_match('notepad-plus-plus:notepad++', ['versionEndExcluding' => '8.9.6'])]),
    ];
}

T::test('NvdCatalog::escapeCpe writes names the way the NVD does', function () {
    T::eq(NvdCatalog::escapeCpe('notepad-plus-plus:notepad++'), 'notepad-plus-plus:notepad\\+\\+');
    T::eq(NvdCatalog::escapeCpe('php:php'), 'php:php');
    T::eq(NvdCatalog::escapeCpe('7-zip:7-zip'), '7-zip:7-zip', 'hyphen and digits stay');
    T::eq(NvdCatalog::escapeCpe('nodejs:node.js'), 'nodejs:node.js', 'dot stays');
    T::eq(NvdCatalog::escapeCpe('a_b:c_d'), 'a_b:c_d', 'underscore stays');
    foreach (NvdCatalog::requiredKeys() as $k) {
        T::eq(substr_count(NvdCatalog::escapeCpe($k), ':'), 1, "$k: still exactly one separator");
    }
});

T::test('NvdParser reads the escaped CPE of the NVD ("notepad\\+\\+") as "notepad++"', function () {
    $cpe = NvdParser::splitCpe('cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.4.2:*:*:*:*:*:*:*');
    T::eq($cpe['vendor'] ?? null, 'notepad-plus-plus');
    T::eq($cpe['product'] ?? null, 'notepad++');
    T::eq($cpe['version'] ?? null, '8.4.2');
    // the same through a whole page: the record is stored under the unescaped key
    $page = NvdParser::parsePage(nvd_page(npp_items()), 'cpe', ['notepad-plus-plus:notepad++' => true]);
    T::eq(array_keys($page['upserts']), ['CVE-2026-25926', 'CVE-2026-46710']);
    T::ok(isset($page['upserts']['CVE-2026-46710']['r']['notepad-plus-plus:notepad++']), 'range stored under the plain key');
    T::eq($page['upserts']['CVE-2026-46710']['r']['notepad-plus-plus:notepad++'][0][1], '8.9.6');
});

T::test('NvdFeed asks the NVD with the escaped name and keeps the plain name in its data', function () {
    $o = [];
    $esc = 'notepad-plus-plus:notepad\\+\\+';
    $seen = [];
    $o[$esc] = function (array $q) use (&$seen) {
        $seen[] = $q['virtualMatchString'];
        return [200, json_encode(nvd_page(npp_items()))];
    };
    $nvd  = standard_nvd($o);
    $feed = new NvdFeed(fresh_dir('npp'), [], $nvd->fetcher(), $nvd->clock());
    run_feed($feed, $nvd);
    T::ok($seen !== [], 'Notepad++ was requested');
    T::eq($seen[0], 'cpe:2.3:a:notepad-plus-plus:notepad\\+\\+', 'first try: short form with escaped plus signs');
    $raw = array_values(array_filter($nvd->urls, static fn ($u) => str_contains($u, 'notepad')));
    T::contains($raw[0], 'notepad-plus-plus%3Anotepad%5C%2B%5C%2B', 'URL encoding of backslash and plus');
    T::no(str_contains($raw[0], 'notepad%2B'), 'never the unescaped plus');
    foreach ($nvd->urls as $url) {
        T::ok(HttpFetcher::isAllowedUrl($url), "allowed URL: $url");
    }
    $st = $feed->status(true);
    T::eq($st['skipped'], [], 'nothing skipped');
    $snap = $feed->snapshot();
    T::ok(in_array('notepad-plus-plus:notepad++', $snap['loaded'], true), 'loaded under the plain name');
    T::ok(isset($snap['records']['CVE-2026-25926']['r']['notepad-plus-plus:notepad++']));
});

T::test('NvdFeed: 404 for the short form is retried with the full 13-field form, also escaped', function () {
    $o = [];
    $esc = 'notepad-plus-plus:notepad\\+\\+';
    $calls = [];
    $o[$esc] = function (array $q) use (&$calls) {
        $calls[] = $q['virtualMatchString'];
        return str_ends_with($q['virtualMatchString'], ':*:*:*:*:*:*:*:*') ? [200, json_encode(nvd_page(npp_items()))] : [404, null];
    };
    $nvd  = standard_nvd($o);
    $feed = new NvdFeed(fresh_dir('npp404'), [], $nvd->fetcher(), $nvd->clock());
    run_feed($feed, $nvd);
    T::eq($calls[0], 'cpe:2.3:a:notepad-plus-plus:notepad\\+\\+');
    T::eq($calls[1] ?? null, 'cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:*:*:*:*:*:*:*:*', 'full form, escaped');
    T::ok(in_array('notepad-plus-plus:notepad++', $feed->snapshot()['loaded'], true));
    T::eq($feed->status(true)['skipped'], []);
});

T::test('NvdFeed: if the NVD does not know the name, it is "skipped" (not checked), never "no vulnerabilities"', function () {
    $o = [];
    $o['notepad-plus-plus:notepad\\+\\+'] = [404, null];
    $nvd  = standard_nvd($o);
    $feed = new NvdFeed(fresh_dir('npp-unknown'), [], $nvd->fetcher(), $nvd->clock());
    run_feed($feed, $nvd);
    T::ok(in_array('notepad-plus-plus:notepad++', $feed->status(true)['skipped'], true));
    [, $report] = build_report(
        [['software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.1', 'computers' => 1]],
        [nvd_cve('CVE-2026-3001', 9.8, '2026-08-01', [nvd_match('php:php', ['versionEndExcluding' => '8.2.30'])])],
        ['php:php'], ['loaded' => ['php:php'], 'skipped' => ['notepad-plus-plus:notepad++']]
    );
    $it = $report['items'][0];
    T::eq($it['cve_mode'], 'none', 'no exact claim');
    T::eq($it['cve_product'], 'Notepad++');
    T::eq($it['cve_skipped'], true);
    T::eq($it['versions'][0]['cve_assessed'], false, 'not "0 CVE"');
});

T::test('Notepad++: versions of the real-world case are checked exactly', function () {
    $rows = [
        ['software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.9.1', 'computers' => 111],
        ['software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.8.1', 'computers' => 12],
        ['software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.6.4', 'computers' => 1],
        ['software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.2',   'computers' => 14],
        ['software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.1',   'computers' => 1],
        ['software' => 'Notepad++ (64-bit x64)', 'version' => '8.8.9',   'computers' => 14],
        ['software' => 'Notepad++ (64-bit x64)', 'version' => '8.8',     'computers' => 2],
    ];
    [, $report] = build_report($rows, npp_items(), ['notepad-plus-plus:notepad++']);
    $it = $report['items'][0];
    T::eq($it['cve_mode'], 'nvd', 'exact mode, no more "not part of the check"');
    T::eq($it['cve_product'], 'Notepad++');
    $v = array_column($it['versions'], null, 'version');
    foreach (['8.9.9.1', '8.9.8.1', '8.9.6.4'] as $clean) {
        T::eq($v[$clean]['cve_count'], 0, "$clean: fixed in 8.9.6 or later");
        T::eq($v[$clean]['cve_assessed'], true);
    }
    T::eq($v['8.9.2']['cve_count'], 1, '8.9.2: only the 8.9.6 CVE');
    T::eq($v['8.9.2']['cve_update_to'], '≥ 8.9.6');
    T::eq($v['8.9.1']['cve_count'], 2, '8.9.1: both');
    T::eq($v['8.9.1']['cve_update_to'], '≥ 8.9.6', 'the highest fixed-in version');
    T::eq($v['8.8.9']['cve_count'], 2);
    T::eq($v['8.8']['cve_count'], 2, '"8.8" is a real release (8.8.0), two parts are enough');
    T::eq($v['8.8']['cve_assessed'], true);
    T::eq($v['8.9.2']['cve_max'], 7.5);
    T::eq($v['8.9.2']['cve_sev'], 'high');
    T::eq($v['8.9.9.1']['status'], VersionEvaluator::CURRENT, 'newest: clean, green');
    T::eq($v['8.9.2']['status'], VersionEvaluator::SECURITY, 'older + CVSS >= 7: security update missing');
    T::eq($it['cve_total'], 2);
    T::eq($it['cve_affected'], 14 + 1 + 14 + 2);
    T::eq($report['kpi']['cve_checked'], 1);
    // version without enough parts is not guessed
    [, $r2] = build_report([['software' => 'Notepad++', 'version' => '8', 'computers' => 1]], npp_items(), ['notepad-plus-plus:notepad++']);
    T::eq($r2['items'][0]['versions'][0]['cve_assessed'], false, '"8" is too imprecise');
});
