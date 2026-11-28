<?php
// NVD / CVE-record ranges that only apply on mobile platforms, and the one-time
// rebuild of the NVD data after a parser change. The NVD answers are MODELLED ON the documented NVD API 2.0
// format (configurations with operator AND = "running on"); they are NOT real answers.
use GlpiPlugin\Softwaredeck\{CnaCatalog, CnaParser, NvdFeed, NvdParser};

/** CPE match for an operating system (platform part of an AND configuration). */
function nvd_os(string $key, bool $vulnerable = false): array
{
    [$vendor, $product] = explode(':', $key, 2);
    return ['vulnerable' => $vulnerable, 'criteria' => "cpe:2.3:o:$vendor:$product:-:*:*:*:*:*:*:*",
            'matchCriteriaId' => '00000000-0000-0000-0000-000000000000'];
}

/** CVE with explicit configurations (nvd_cve() builds a single OR node). */
function nvd_cve_conf(string $id, array $configurations, float $score = 8.8): array
{
    $c = nvd_cve($id, $score, '2026-10-01', []);
    $c['cve']['configurations'] = $configurations;
    return $c;
}

/** "chrome < $fix running on one of $platforms" */
function chrome_on(string $fix, array $platforms): array
{
    return ['operator' => 'AND', 'nodes' => [
        ['operator' => 'OR', 'negate' => false, 'cpeMatch' => [nvd_match('google:chrome', ['versionEndExcluding' => $fix])]],
        ['operator' => 'OR', 'negate' => false, 'cpeMatch' => array_map(static fn (string $p): array => nvd_os($p), $platforms)],
    ]];
}

function nvd_ranges(array $cve, string $key = 'google:chrome'): ?array
{
    $page = NvdParser::parsePage(nvd_page([$cve]), NvdParser::MODE_CPE, [$key => true]);
    $id   = $cve['cve']['id'];
    return isset($page['upserts'][$id]) ? $page['upserts'][$id]['r'][$key] : null;
}

T::test('NvdParser: a range that only applies on Android / iOS is not used', function () {
    T::eq(nvd_ranges(nvd_cve_conf('CVE-2026-50001', [chrome_on('142.0.7444.59', ['google:android'])])), null, 'Chrome on Android only');
    T::eq(nvd_ranges(nvd_cve_conf('CVE-2026-50002', [chrome_on('142.0.7444.59', ['apple:iphone_os', 'apple:ipados'])])), null, 'Chrome on iOS / iPadOS only');
    T::eq(nvd_ranges(nvd_cve_conf('CVE-2026-50003', [chrome_on('142.0.7444.59', ['microsoft:windows', 'linux:linux_kernel', 'apple:macos'])])),
        [[null, '142.0.7444.59', 0]], 'desktop platforms: kept');
    T::eq(nvd_ranges(nvd_cve_conf('CVE-2026-50004', [chrome_on('142.0.7444.59', ['google:android', 'microsoft:windows'])])),
        [[null, '142.0.7444.59', 0]], 'mobile AND desktop: kept');
    T::eq(nvd_ranges(nvd_cve_conf('CVE-2026-50005', [chrome_on('142.0.7444.59', [])])), [[null, '142.0.7444.59', 0]], 'AND without platform: kept');
    // the usual OR configuration without platform: unchanged
    T::eq(nvd_ranges(nvd_cve('CVE-2026-50006', 8.8, '2026-10-01', [nvd_match('google:chrome', ['versionEndExcluding' => '142.0.7444.59'])])),
        [[null, '142.0.7444.59', 0]]);
    // two configurations: the Android one is dropped, the desktop one stays
    T::eq(nvd_ranges(nvd_cve_conf('CVE-2026-50007', [chrome_on('141.0.7390.122', ['google:android']), chrome_on('142.0.7444.59', ['microsoft:windows'])])),
        [[null, '142.0.7444.59', 0]]);
    // a vulnerable OS CPE is not a "platform" (e.g. CVE in Android AND in Chrome): the Chrome range stays
    $conf = ['operator' => 'AND', 'nodes' => [
        ['operator' => 'OR', 'cpeMatch' => [nvd_match('google:chrome', ['versionEndExcluding' => '142.0.7444.59'])]],
        ['operator' => 'OR', 'cpeMatch' => [nvd_os('google:android', true)]]]];
    T::eq(nvd_ranges(nvd_cve_conf('CVE-2026-50008', [$conf])), [[null, '142.0.7444.59', 0]]);
    // operator "and" in lower case is the same
    $low = chrome_on('142.0.7444.59', ['google:android']);
    $low['operator'] = 'and';
    T::eq(nvd_ranges(nvd_cve_conf('CVE-2026-50009', [$low])), null);
});

T::test('NvdParser: cpe target_sw of a mobile platform is not used', function () {
    $m = static fn (string $tsw): array => ['vulnerable' => true, 'versionEndExcluding' => '7.4.1',
        'criteria' => "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:$tsw:*:*", 'matchCriteriaId' => '0'];
    $r = static fn (string $tsw) => nvd_ranges(nvd_cve('CVE-2026-50101', 7.5, '2026-10-01', [$m($tsw)]), 'mozilla:firefox');
    T::eq($r('android'), null, 'Firefox for Android');
    T::eq($r('iphone_os'), null, 'Firefox for iOS');
    T::eq($r('*'), [[null, '7.4.1', 0]]);
    T::eq($r('windows'), [[null, '7.4.1', 0]], 'desktop target');
    T::eq($r('-'), [[null, '7.4.1', 0]]);
    $split = NvdParser::splitCpe('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:Android:*:*');
    T::eq($split['target_sw'], 'android', 'lower case');
    T::eq(NvdParser::splitCpe('cpe:2.3:a:mozilla:firefox:1.0:*:*')['target_sw'], '*', 'short CPE: no target');
    // mobile-only and only mobile: a CPE search page keeps nothing, a delta page deletes the CVE
    $cve  = nvd_cve('CVE-2026-50102', 7.5, '2026-10-01', [$m('android')]);
    T::eq(NvdParser::parsePage(nvd_page([$cve]), NvdParser::MODE_CPE, ['mozilla:firefox' => true])['upserts'], []);
    T::eq(NvdParser::parsePage(nvd_page([$cve]), NvdParser::MODE_DELTA, ['mozilla:firefox' => true])['deletes'], ['CVE-2026-50102'],
        'an update that is mobile-only removes the old record');
});

T::test('CnaParser: "platforms" Android / iOS only is not used', function () {
    $e  = CnaCatalog::forCpe('notepad-plus-plus:notepad++');
    $id = 'CVE-2026-25926';
    $p  = static fn (?array $platforms): array => CnaParser::parse(cna_record($id, [['vendor' => 'notepad-plus-plus', 'product' => 'notepad-plus-plus']
        + ($platforms === null ? [] : ['platforms' => $platforms])
        + ['versions' => [['version' => '< 8.9.2', 'status' => 'affected']]]]), $id, $e);
    T::eq($p(['Android'])['ranges'], [], 'Android only');
    T::eq($p(['iOS', 'iPadOS'])['ranges'], [], 'iOS / iPadOS only');
    T::eq($p(['Windows'])['ranges'], [[null, '8.9.2', 0]]);
    T::eq($p(['Android', 'Windows'])['ranges'], [[null, '8.9.2', 0]], 'mixed: kept');
    T::eq($p([])['ranges'], [[null, '8.9.2', 0]], 'empty list = no statement');
    T::eq($p(null)['ranges'], [[null, '8.9.2', 0]]);
    T::eq($p(['Wear OS'])['ranges'], [], 'spaces / case do not matter');
});

/** State file as an older version wrote it (no "pv" / "pv_run"). */
function as_056_state(string $dir, array $set = []): void
{
    $f = $dir . '/' . NvdFeed::STATE_FILE;
    $s = json_decode((string) file_get_contents($f), true);
    unset($s['pv'], $s['pv_run']);
    file_put_contents($f, json_encode($set + $s));
}

T::test('NvdFeed: data of the old parser is rebuilt once in the background', function () {
    $o    = [];
    $nvd  = standard_nvd($o);
    $dir  = fresh_dir('pv');
    $feed = new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock());
    run_feed($feed, $nvd);
    $nvd->now += NvdFeed::PACE + 1;
    T::eq($feed->status(true)['pending'], false, 'current data: nothing to do');

    as_056_state($dir);
    T::eq($feed->status(true)['pending'], true, 'data of the older parser: rebuild');
    $before = count($nvd->urls);
    $feed->step(true);
    T::eq($feed->status(true)['phase'], 'seed');
    $state = json_decode((string) file_get_contents($dir . '/' . NvdFeed::STATE_FILE), true);
    T::eq($state['building'], true, 'built beside the old data');
    $mid = (new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock()))->snapshot();
    T::ok(isset($mid['records']['CVE-2024-0101']), 'the old data is used during the rebuild');
    $nvd->now += NvdFeed::PACE + 1;
    run_feed($feed, $nvd);
    T::ok(count($nvd->urls) - $before > 3, 'everything downloaded again');
    $state = json_decode((string) file_get_contents($dir . '/' . NvdFeed::STATE_FILE), true);
    T::eq($state['pv'], NvdFeed::PARSER_VERSION);
    $nvd->now += 3600;
    T::eq($feed->status(true)['pending'], false, 'only once');
    $n = count($nvd->urls);
    $feed->step(true);
    T::eq(count($nvd->urls), $n, 'no further request');
    T::ok(isset((new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock()))->snapshot()['records']['CVE-2024-0101']));
});

T::test('NvdFeed: parser version and rebuilds started by an older version, waiting time, no data', function () {
    $o    = [];
    $nvd  = standard_nvd($o);
    $dir  = fresh_dir('pv-run');
    $feed = new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock());
    run_feed($feed, $nvd);
    $nvd->now += NvdFeed::PACE + 1;

    // a rebuild of an older version still running at the update: its first records are from the old parser
    $kev = static fn (): int => count(array_filter($nvd->urls, static fn (string $u): bool => str_contains($u, 'hasKev')));
    as_056_state($dir);
    $f  = $dir . '/' . NvdFeed::STATE_FILE;
    $k0 = $kev();
    $feed->step(true);                       // starts the rebuild (as an older version would have)
    as_056_state($dir);                      // ... but the run was started by an older version
    $nvd->now += NvdFeed::PACE + 1;
    run_feed($feed, $nvd);
    T::eq($kev() - $k0, 2, 'a run of the old parser does not count: rebuilt once more, right after it');
    T::eq(json_decode((string) file_get_contents($f), true)['pv'], NvdFeed::PARSER_VERSION);
    $nvd->now += NvdFeed::PACE + 1;
    T::eq($feed->status(true)['pending'], false, 'then nothing more');

    // the rebuild respects the waiting time after errors
    $nvd->now += NvdFeed::PACE + 1;
    as_056_state($dir, ['next_allowed' => $nvd->now + 3600]);
    T::eq($feed->status(true)['pending'], false, 'waits for next_allowed');
    $nvd->now += 3601;
    T::eq($feed->status(true)['pending'], true);

    // nothing stored yet (state file of an older version without data): no rebuild needed after the first download
    $d2 = fresh_dir('pv-empty');
    file_put_contents($d2 . '/' . NvdFeed::STATE_FILE, json_encode(['v' => 1, 'phase' => 'idle', 'loaded' => []]));
    $f2 = new NvdFeed($d2, [], $nvd->fetcher(), $nvd->clock());
    $k0 = $kev();
    run_feed($f2, $nvd);
    T::eq($kev() - $k0, 1, 'downloaded once, not twice');
    T::eq(json_decode((string) file_get_contents($d2 . '/' . NvdFeed::STATE_FILE), true)['pv'], NvdFeed::PARSER_VERSION);
    $nvd->now += NvdFeed::PACE + 1;
    T::eq($f2->status(true)['pending'], false, 'first download is enough');

    // a first download of an older version that stopped half-way: the part already stored is from the old parser
    $d3 = fresh_dir('pv-half');
    $f3 = new NvdFeed($d3, [], $nvd->fetcher(), $nvd->clock());
    run_feed($f3, $nvd);
    $nvd->now += NvdFeed::PACE + 1;
    $s3 = json_decode((string) file_get_contents($d3 . '/' . NvdFeed::STATE_FILE), true);
    as_056_state($d3, ['fetched_at' => 0, 'loaded' => array_values(array_filter($s3['loaded'], static fn (string $k): bool => $k !== 'php:php'))]);
    $k0 = $kev();
    run_feed($f3, $nvd);
    T::eq($kev() - $k0, 1, 'the rest is downloaded, then everything once more with the new parser');
    T::eq(json_decode((string) file_get_contents($d3 . '/' . NvdFeed::STATE_FILE), true)['pv'], NvdFeed::PARSER_VERSION);

    // forged values: pv above the parser version and a negative pv_run are clamped
    $nvd->now += NvdFeed::PACE + 1;
    $s3 = json_decode((string) file_get_contents($d3 . '/' . NvdFeed::STATE_FILE), true);
    file_put_contents($d3 . '/' . NvdFeed::STATE_FILE, json_encode(['pv' => 99, 'pv_run' => -5,
        'loaded' => array_values(array_filter($s3['loaded'], static fn (string $k): bool => $k !== 'php:php'))] + $s3));
    $f3->step(true); // adds the missing product and saves the state
    $s3 = json_decode((string) file_get_contents($d3 . '/' . NvdFeed::STATE_FILE), true);
    T::eq($s3['pv'], NvdFeed::PARSER_VERSION, 'pv clamped');
    T::ok($s3['pv_run'] >= 0 && $s3['pv_run'] <= NvdFeed::PARSER_VERSION, 'pv_run clamped');
});
