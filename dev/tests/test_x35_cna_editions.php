<?php
// CVE records that name the vendor separately and one product per edition/platform, with own
// fixes for maintenance lines (modelled on the TeamViewer record of a CVSS 10.0 RCE chain,
// December 2026: vendor "TeamViewer", products "Full Client", "Host", "Quick Support", "Portable",
// fix 15.84.7, line 15.64 fixed in 15.64.12, 14.7 and 13.2 with own builds, later builds for
// other platforms, AR glasses and an Android SDK).

use GlpiPlugin\Softwaredeck\CnaCatalog;
use GlpiPlugin\Softwaredeck\CnaParser;
use GlpiPlugin\Softwaredeck\NvdCatalog;
use GlpiPlugin\Softwaredeck\VulnMatcher;

function tv_row(string $product, array $versions, ?array $platforms = null): array
{
    $r = ['vendor' => 'TeamViewer', 'product' => $product, 'defaultStatus' => 'unaffected', 'versions' => []];
    foreach ($versions as [$from, $lt]) {
        $r['versions'][] = ['version' => $from, 'lessThan' => $lt, 'status' => 'affected', 'versionType' => 'custom'];
    }
    if ($platforms !== null) {
        $r['platforms'] = $platforms;
    }
    return $r;
}

function tv_record(array $rows, string $id = 'CVE-2026-125690'): array
{
    return ['cveMetadata' => ['cveId' => $id, 'state' => 'PUBLISHED', 'assignerShortName' => 'TeamViewer'],
            'containers' => ['cna' => ['providerMetadata' => ['shortName' => 'TeamViewer'], 'affected' => $rows,
                'descriptions' => [['lang' => 'en', 'value' => 'A chain of vulnerabilities in TeamViewer Remote, Tensor and ONE clients could allow an unauthenticated attacker to achieve remote code execution (RCE).']],
                'metrics' => [['cvssV3_1' => ['baseScore' => 10.0, 'vectorString' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H']]]]]];
}

/** Versions the ranges call affected, through the real VulnMatcher. */
function tv_affected(array $ranges, array $versions): array
{
    $id  = 'CVE-2026-125690';
    $rec = ['s' => 10.0, 'v' => '3.1', 'p' => '2026-12-07', 'd' => 'TeamViewer RCE chain', 'k' => 0,
            'r' => ['teamviewer:teamviewer' => $ranges], 'c' => 1, 'src' => 'cna'];
    $m = new VulnMatcher(['records' => [$id => $rec], 'loaded' => ['teamviewer:teamviewer'], 'skipped' => []], [], [], [], 1095, NOW);
    $p = NvdCatalog::resolve('TeamViewer');
    $out = [];
    foreach ($versions as $v) {
        $hits = $m->scan($p, $v);
        $out[$v] = $hits !== null && $hits !== [];
    }
    return $out;
}

/** The rows as in the published record (platforms as the vendor bulletins state them). */
function tv_rows(bool $withPlatforms = true): array
{
    $w = $withPlatforms ? ['Windows'] : null;
    $o = $withPlatforms ? ['macOS', 'Linux'] : null;
    return [
        tv_row('Full Client', [['0', '15.84.7'], ['15.64.0', '15.64.12'], ['14.7.0', '14.7.48850'], ['13.2.0', '13.2.26600']], $w),
        tv_row('Host', [['0', '15.84.7'], ['15.64.0', '15.64.12']], $w),
        tv_row('Host', [['0', '15.84.326']], $o),
        tv_row('Quick Support', [['0', '15.84.7']], $w),
        tv_row('Quick Support', [['0', '15.84.325'], ['0', '15.84.419']], $o),
        tv_row('Portable', [['0', '15.84.7'], ['15.64.0', '15.64.12']], $w),
        tv_row('Assist AR (Pilot)', [['0', '15.84.322']], ['iOS']),
        tv_row('Assist AR Smartglasses', [['0', '15.84.317']]),
        tv_row('Android TeamViewerSDK', [['0', '15.84.316']], ['Android']),
    ];
}

T::test('CnaCatalog: vendor + edition name ("TeamViewer" + "Full Client")', function () {
    $e = CnaCatalog::all()['teamviewer'];
    T::ok(CnaCatalog::matchesProduct($e, 'Full Client', 'TeamViewer'));
    T::ok(CnaCatalog::matchesProduct($e, 'Host', 'TeamViewer'));
    T::ok(CnaCatalog::matchesProduct($e, 'Quick Support', 'TeamViewer'));
    T::ok(CnaCatalog::matchesProduct($e, 'Portable', 'TeamViewer'));
    T::ok(CnaCatalog::matchesProduct($e, 'TeamViewer', 'TeamViewer Germany GmbH'), 'product name alone as before');
    T::no(CnaCatalog::matchesProduct($e, 'Full Client'), 'edition without vendor: not enough');
    T::no(CnaCatalog::matchesProduct($e, 'Full Client', 'SomeoneElse'));
    T::no(CnaCatalog::matchesProduct($e, 'Assist AR (Pilot)', 'TeamViewer'), 'AR app is another product');
    T::no(CnaCatalog::matchesProduct($e, 'Android TeamViewerSDK', 'TeamViewer'));
    T::ok(CnaCatalog::matchesProduct($e, 'TeamViewer Host', 'TeamViewer'), 'vendor already in the product name');
    // other entries keep working
    T::ok(CnaCatalog::matchesProduct(CnaCatalog::all()['notepadpp'], 'notepad-plus-plus', 'notepad-plus-plus'));
    T::no(CnaCatalog::matchesProduct(CnaCatalog::all()['notepadpp'], 'Notepad', 'Microsoft'));
});

T::test('CnaParser: TeamViewer record of December 2026 gives usable ranges', function () {
    $e = CnaCatalog::forCpe('teamviewer:teamviewer');
    $p = CnaParser::parse(tv_record(tv_rows()), 'CVE-2026-125690', $e);
    T::eq($p['state'], 'ok', 'before 1.4.1: "none" (every row was dropped)');
    T::eq($p['src'], 'cna');
    T::eq($p['score'], 10.0);
    $a = tv_affected($p['ranges'], ['15.84.6', '15.84.7', '15.84.8', '15.83.2', '15.70.0', '15.65.0',
        '15.64.11', '15.64.12', '15.63.4', '14.7.48849', '14.7.48850', '14.8.0', '13.2.26599', '13.2.26600', '12.0.1', '16.0.0']);
    T::eq($a, [
        '15.84.6' => true, '15.84.7' => false, '15.84.8' => false, '15.83.2' => true, '15.70.0' => true, '15.65.0' => true,
        '15.64.11' => true, '15.64.12' => false, '15.63.4' => true,
        '14.7.48849' => true, '14.7.48850' => false, '14.8.0' => true,
        '13.2.26599' => true, '13.2.26600' => false, '12.0.1' => true, '16.0.0' => false,
    ]);
});

T::test('CnaParser: later builds of other platforms do not make an up-to-date Windows version vulnerable', function () {
    $e = CnaCatalog::forCpe('teamviewer:teamviewer');
    // platforms stated: macOS/Linux rows are left out because Windows rows exist
    $p = CnaParser::parse(tv_record(tv_rows(true)), 'CVE-2026-125690', $e);
    T::eq(tv_affected($p['ranges'], ['15.84.7', '15.84.100', '15.84.400']), ['15.84.7' => false, '15.84.100' => false, '15.84.400' => false]);
    // a Linux/macOS fix in a NEWER line (15.85.2) must not make Windows 15.84.7 vulnerable either
    $rows = tv_rows(true);
    $rows[] = tv_row('Full Client', [['0', '15.85.2']], ['Linux']);
    $px = CnaParser::parse(tv_record($rows), 'CVE-2026-125690', $e);
    T::eq(tv_affected($px['ranges'], ['15.84.6', '15.84.7', '15.85.0']), ['15.84.6' => true, '15.84.7' => false, '15.85.0' => false]);
    // platforms NOT stated: of the fixes in the same line the lowest counts
    $p2 = CnaParser::parse(tv_record(tv_rows(false)), 'CVE-2026-125690', $e);
    T::eq($p2['state'], 'ok');
    T::eq(tv_affected($p2['ranges'], ['15.84.6', '15.84.7', '15.84.400', '15.64.12']),
        ['15.84.6' => true, '15.84.7' => false, '15.84.400' => false, '15.64.12' => false]);
    // a record for macOS/Linux only still counts (no Windows row to prefer)
    $p3 = CnaParser::parse(tv_record([tv_row('Full Client', [['0', '15.84.3']], ['Linux'])]), 'CVE-2026-125690', $e);
    T::eq($p3['state'], 'ok');
    T::eq(tv_affected($p3['ranges'], ['15.84.2', '15.84.3']), ['15.84.2' => true, '15.84.3' => false]);
    // mobile only rows are still skipped
    $p4 = CnaParser::parse(tv_record([tv_row('Full Client', [['0', '15.84.3']], ['Android', 'iOS'])]), 'CVE-2026-125690', $e);
    T::eq($p4['state'], 'none');
});

T::test('CnaParser: a range inside the line of the fix is not cut out', function () {
    $e = CnaCatalog::forCpe('teamviewer:teamviewer');
    // "from 15.84.0 before 15.84.3" plus "below 15.84.7": 15.84.5 stays affected
    $p = CnaParser::parse(tv_record([tv_row('Full Client', [['0', '15.84.7'], ['15.84.0', '15.84.3']], ['Windows'])]), 'CVE-2026-125690', $e);
    T::eq(tv_affected($p['ranges'], ['15.84.5', '15.84.7', '15.80.1']), ['15.84.5' => true, '15.84.7' => false, '15.80.1' => true]);
    // a range starting above an old line does not get it cut out
    $p2 = CnaParser::parse(tv_record([tv_row('Full Client', [['15.70', '15.84.7'], ['15.64.0', '15.64.12']], ['Windows'])]), 'CVE-2026-125690', $e);
    T::eq(tv_affected($p2['ranges'], ['15.69.9', '15.70.0', '15.64.11', '15.64.12']),
        ['15.69.9' => false, '15.70.0' => true, '15.64.11' => true, '15.64.12' => false]);
});

T::test('CnaFeed: data of an older parser is fetched again at once', function () {
    $dir = sys_get_temp_dir() . '/sd-x35-' . bin2hex(random_bytes(4));
    mkdir($dir);
    $id = 'CVE-2026-125690';
    $old = ['cves' => [$id => ['k' => 'teamviewer:teamviewer', 's' => 10.0, 'v' => '3.1', 'p' => '2026-12-07', 'd' => 'x',
        'r' => [], 'src' => '', 'f' => NOW - 3600]]];
    file_put_contents($dir . '/cna-data.json', json_encode($old));
    $feed = new \GlpiPlugin\Softwaredeck\CnaFeed($dir, 1095, static fn () => null, static fn () => NOW);
    $rf = new ReflectionClass($feed);
    $load = $rf->getMethod('loadData');
    $load->setAccessible(true);
    $data = $load->invoke($feed);
    T::eq($data['pv'], \GlpiPlugin\Softwaredeck\CnaFeed::PARSER_VERSION);
    T::eq($data['cves'][$id]['f'], 0, 'old ranges: fetch again (not after 7 days)');
    $outdated = $rf->getMethod('parserOutdated');
    $outdated->setAccessible(true);
    T::ok($outdated->invoke($feed), 'discovery is due at once');
    $old['pv'] = \GlpiPlugin\Softwaredeck\CnaFeed::PARSER_VERSION;
    file_put_contents($dir . '/cna-data.json', json_encode($old));
    T::no($outdated->invoke($feed));
    T::eq($load->invoke($feed)['cves'][$id]['f'], NOW - 3600, 'current parser: keep the fetch time');
    array_map('unlink', glob($dir . '/*'));
    rmdir($dir);
});
