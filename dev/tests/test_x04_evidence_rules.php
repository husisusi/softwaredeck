<?php
// "no verdict without evidence", vendor version lists (Chrome, Edge), grace period.
// Data modelled on REAL public facts of November 2026 (Chrome release blog / news):
//   Chrome 158 stable 17 Nov: 158.0.8127.36/.37 (Windows, Mac), .36 (Linux)
//   Chrome 158 stable 23 Nov: 158.0.8127.88/.89 (Windows, Mac), .88 (Linux) - critical fix
//   Chrome Extended Stable:   156.0.8078.114
//   endoflife.date "chrome":  only release lines (158 supported, 157 EOL since 17 Nov), NO exact version
// The exact JSON of the VersionHistory / edgeupdates answers could not be fetched live; the fixtures follow the
// documented field names (releases[].version, serving.startTime, fraction; Product/Releases/ProductVersion/PublishedTime).
// Run together with the other test files (helpers: fixtures.php, test_settings_report.php).
use GlpiPlugin\Softwaredeck\{HttpFetcher, ReportBuilder, Settings, VendorFeed, VendorRating, VersionEvaluator};

const V_NOV17 = 1794938400; // 2026-11-17 18:00 UTC
const V_NOV23 = 1795456800; // 2026-11-23 18:00 UTC
const V_NOW_A = 1795647600; // 2026-11-25 23:00 UTC: 2 days after .88
const V_NOW_B = 1796126400; // 2026-12-01 12:00 UTC: 7 days after .88

function vh(array $rows, string $platform = 'win64', string $channel = 'stable'): string
{
    $rel = [];
    foreach ($rows as $r) {
        $e = ['name' => "chrome/platforms/$platform/channels/$channel/versions/{$r[0]}/releases/" . count($rel),
              'serving' => ['startTime' => $r[1]], 'fraction' => $r[2] ?? 1, 'version' => $r[0]];
        if (isset($r[3])) {
            $e['serving']['endTime'] = $r[3];
        }
        $rel[] = $e;
    }
    return (string) json_encode(['releases' => $rel, 'nextPageToken' => 'abc']);
}

function chrome_snapshot(array $override = []): array
{
    $winMac = [
        ['157.0.8100.60', '2026-11-03T18:00:00Z'],
        ['157.0.8100.75', '2026-11-10T18:00:00Z'],
        ['158.0.8127.36', '2026-11-17T18:00:00Z', 0.25],
        ['158.0.8127.36', '2026-11-18T18:00:00Z', 1],          // rollout step: the FIRST start counts
        ['158.0.8127.37', '2026-11-17T18:00:00Z'],             // twin build of .36
        ['158.0.8127.88', '2026-11-23T18:00:00Z'],
        ['158.0.8127.89', '2026-11-23T18:00:00Z'],             // twin build of .88
    ];
    $linux = [['158.0.8127.36', '2026-11-17T18:00:00Z'], ['158.0.8127.88', '2026-11-23T18:00:00Z']];
    $ext   = [['156.0.8078.100', '2026-11-10T18:00:00Z'], ['156.0.8078.114', '2026-11-23T18:00:00Z']];
    $raw = $override + [
        'chrome-win64-stable'   => vh($winMac),
        'chrome-mac-stable'     => vh($winMac, 'mac'),
        'chrome-linux-stable'   => vh($linux, 'linux'),
        'chrome-win64-extended' => vh($ext, 'win64', 'extended'),
        'chrome-mac-extended'   => vh($ext, 'mac', 'extended'),
    ];
    $snap = [];
    foreach ($raw as $id => $json) {
        if ($json === null) {
            continue;
        }
        $err = '';
        $p = str_starts_with($id, 'edge') ? VendorFeed::parseEdge($json, $err) : VendorFeed::parseChrome($json, $err);
        if ($p !== null) {
            $snap[$id] = $p;
        }
    }
    return $snap;
}

function edge_json(bool $withExtended = false): string
{
    $products = [
        ['Product' => 'Beta', 'Releases' => [['Platform' => 'Windows', 'Architecture' => 'x64', 'ProductVersion' => '159.0.4350.10', 'PublishedTime' => '2026-11-21T10:00:00']]],
        ['Product' => 'Stable', 'Releases' => [
            ['ReleaseId' => 1, 'Platform' => 'Windows', 'Architecture' => 'x64', 'CVEs' => [], 'ProductVersion' => '158.0.4320.70', 'PublishedTime' => '2026-11-20T21:33:00', 'Artifacts' => []],
            ['ReleaseId' => 2, 'Platform' => 'Windows', 'Architecture' => 'x86', 'ProductVersion' => '158.0.4320.70', 'PublishedTime' => '11/20/2026 21:33:00'],
            ['ReleaseId' => 3, 'Platform' => 'MacOS', 'Architecture' => 'universal', 'ProductVersion' => '158.0.4320.70', 'PublishedTime' => '2026-11-20T21:40:00'],
            ['ReleaseId' => 4, 'Platform' => 'Linux', 'Architecture' => 'x64', 'ProductVersion' => '158.0.4320.71', 'PublishedTime' => '2026-11-21T08:00:00'],
            ['ReleaseId' => 5, 'Platform' => 'Windows', 'Architecture' => 'x64', 'ProductVersion' => '158.0.4320.50', 'PublishedTime' => '2026-11-12T20:00:00'],
            ['ReleaseId' => 6, 'Platform' => 'Android', 'Architecture' => 'arm64', 'ProductVersion' => '158.0.4320.99', 'PublishedTime' => '2026-11-22T20:00:00'],
            ['ReleaseId' => 7, 'Platform' => 'Windows', 'Architecture' => 'x64', 'ProductVersion' => '<script>', 'PublishedTime' => '2026-11-22T20:00:00'],
        ]],
        ['Product' => 'EdgeUpdate', 'Releases' => [['Platform' => 'Windows', 'Architecture' => 'x86', 'ProductVersion' => '1.3.200.1', 'PublishedTime' => '2026-11-01T10:00:00']]],
    ];
    if ($withExtended) {
        $products[] = ['Product' => 'Extended Stable', 'Releases' => [
            ['Platform' => 'Windows', 'Architecture' => 'x64', 'ProductVersion' => '156.0.4314.70', 'PublishedTime' => '2026-11-19T20:00:00'],
        ]];
    }
    return (string) json_encode($products);
}

function chrome_eol_products(): array
{
    // endoflife.date "chrome" as the plugin stores it: lines without "latest"
    return ['chrome' => ['label' => 'Chrome', 'aliases' => ['Google Chrome'], 'releases' => [
        ['name' => '158', 'label' => '158', 'isEol' => false, 'eolFrom' => '2026-12-01', 'latest' => null, 'latestDate' => null],
        ['name' => '157', 'label' => '157', 'isEol' => true,  'eolFrom' => '2026-11-17', 'latest' => null, 'latestDate' => null],
        ['name' => '156', 'label' => '156', 'isEol' => true,  'eolFrom' => '2026-11-03', 'latest' => null, 'latestDate' => null],
    ]]];
}

function chrome_case_rows(): array
{
    return [
        ['software' => 'Google Chrome', 'version' => '158.0.8127.88', 'computers' => 40],
        ['software' => 'Google Chrome', 'version' => '158.0.8127.89', 'computers' => 30],
        ['software' => 'Google Chrome', 'version' => '158.0.8127.37', 'computers' => 5],
        ['software' => 'Google Chrome', 'version' => '157.0.8100.75', 'computers' => 2],
        ['software' => 'Google Chrome', 'version' => '156.0.8078.114', 'computers' => 3],
    ];
}

function chrome_report(int $now, ?array $vendor, array $settings = [], array $rows = []): array
{
    $b = new ReportBuilder(chrome_eol_products(), $settings + Settings::defaults(), [], $now, null, null, $vendor);
    $r = $b->buildOverview($rows ?: chrome_case_rows(), null);
    return $r;
}

/* ---------------- the real-world bug ---------------- */

T::test('Real-world bug: endoflife.date knows only the line "158" - the newest version is never "outdated"', function () {
    // without vendor lists (switched off / not loaded yet): weak reference only, NOTHING red because of age
    $r  = chrome_report(V_NOW_A, null);
    $it = $r['items'][0];
    T::eq($it['product'], 'chrome', 'matched to endoflife.date');
    $v = array_column($it['versions'], null, 'version');
    T::eq($v['158.0.8127.89']['status'], VersionEvaluator::CURRENT, 'newest found = green (weak)');
    T::eq($v['158.0.8127.89']['weak'], true);
    T::ok(in_array($v['158.0.8127.88']['status'], [VersionEvaluator::OUTDATED, VersionEvaluator::CURRENT], true), '.88 never red');
    T::eq($v['158.0.8127.88']['status'], VersionEvaluator::OUTDATED, 'without vendor data the twin cannot be recognised: yellow, not red');
    T::eq($v['158.0.8127.37']['status'], VersionEvaluator::OUTDATED, 'yellow, not red: no evidence');
    T::eq($v['157.0.8100.75']['status'], VersionEvaluator::EOL, 'line 157 has ended: that IS evidence');
    T::eq($it['counts'][VersionEvaluator::SECURITY], 0, 'no "security update missing" without evidence');
    T::eq($it['source'], 'inventory');
});

T::test('Real-world case with the Google list: .88 and .89 are up to date (same release)', function () {
    $r  = chrome_report(V_NOW_A, chrome_snapshot());
    $it = $r['items'][0];
    $v  = array_column($it['versions'], null, 'version');
    T::eq($v['158.0.8127.88']['status'], VersionEvaluator::CURRENT);
    T::eq($v['158.0.8127.89']['status'], VersionEvaluator::CURRENT);
    T::eq($v['158.0.8127.88']['source'], 'vendor');
    T::eq($v['158.0.8127.88']['weak'], false);
    T::eq($it['source'], 'vendor');
    T::eq($it['latest'], '158.0.8127.89');
    T::eq($it['ref_vendor'], 'Google');
    T::eq($it['ref_platform'], 'win64');
    T::eq($it['ref_date'], '2026-11-23');
    // .37: newer release since 23 Nov (the twin .36 does not count) -> 2 days, within the grace period
    T::eq($v['158.0.8127.37']['status'], VersionEvaluator::OUTDATED, 'yellow during the rollout');
    T::eq($v['158.0.8127.37']['rollout'], true);
    T::eq($v['158.0.8127.37']['age_days'], 2);
    // 157: successor 158.0.8127.36 since 17 Nov = 8 days: end of life, red
    T::eq($v['157.0.8100.75']['status'], VersionEvaluator::EOL);
    T::eq($v['157.0.8100.75']['age_days'], 8);
    // Extended Stable is a correct installation
    T::eq($v['156.0.8078.114']['status'], VersionEvaluator::CURRENT, 'Extended Stable, newest build');
    T::eq($v['156.0.8078.114']['vendor']['channel'], 'extended');
    T::eq($it['counts'][VersionEvaluator::SECURITY], 0);
    T::eq($it['rollout'], 5);
    T::eq($it['grace_days'], 7);
});

T::test('After the grace period (7 days) the old build becomes "security update missing"', function () {
    $r = chrome_report(V_NOW_B, chrome_snapshot());
    $v = array_column($r['items'][0]['versions'], null, 'version');
    T::eq($v['158.0.8127.37']['age_days'], 7);
    T::eq($v['158.0.8127.37']['status'], VersionEvaluator::SECURITY, 'security relevant + 7 days');
    T::eq($v['158.0.8127.37']['evidence'], 'age');
    T::eq($v['158.0.8127.88']['status'], VersionEvaluator::CURRENT, 'the newest stays green');
    // grace period from the settings
    $r2 = chrome_report(V_NOW_A, chrome_snapshot(), ['grace_days' => 2]);
    $v2 = array_column($r2['items'][0]['versions'], null, 'version');
    T::eq($v2['158.0.8127.37']['status'], VersionEvaluator::SECURITY, 'grace 2 days: red after 2 days');
    $r3 = chrome_report(V_NOW_B, chrome_snapshot(), ['grace_days' => 0]);
    T::eq(array_column($r3['items'][0]['versions'], null, 'version')['158.0.8127.37']['status'], VersionEvaluator::SECURITY);
    // not security relevant: stays yellow forever
    $r4 = chrome_report(V_NOW_B, chrome_snapshot(), ['security_patterns' => []]);
    T::eq(array_column($r4['items'][0]['versions'], null, 'version')['158.0.8127.37']['status'], VersionEvaluator::OUTDATED);
});

/* ---------------- VendorRating details ---------------- */

T::test('VendorRating: twin builds, first newer release, platforms', function () {
    $vr = new VendorRating(chrome_snapshot(), V_NOW_A);
    T::eq(VendorRating::productOf('Google Chrome'), 'chrome');
    T::eq(VendorRating::productOf('google-chrome-stable'), 'chrome');
    T::eq(VendorRating::productOf('Microsoft Edge'), 'edge');
    T::eq(VendorRating::productOf('Microsoft Edge WebView2 Runtime'), null, 'WebView2 has other build numbers');
    T::eq(VendorRating::productOf('Chromium'), null);
    $r = $vr->rate('chrome', 'Google Chrome', '158.0.8127.36');
    T::eq($r['status'], VersionEvaluator::OUTDATED);
    T::eq($r['since'], V_NOV23, 'first newer release = .88 (its twin .37 does not count)');
    $r = $vr->rate('chrome', 'Google Chrome', '158.0.8127.20');
    T::eq($r['since'], V_NOV17, 'unknown build: the first newer release counts (.36 on 17 Nov)');
    $r = $vr->rate('chrome', 'google-chrome-stable', '158.0.8127.88-1');
    T::eq($r['status'], VersionEvaluator::CURRENT, 'Linux package version with "-1"');
    T::eq($r['platform'], 'linux');
    $r = $vr->rate('chrome', 'google-chrome-stable', '158.0.8127.36-1');
    T::eq($r['platform'], 'linux');
    T::eq($r['since'], V_NOV23);
    $r = $vr->rate('chrome', 'Google Chrome', '158.0');
    T::eq($r['status'], VersionEvaluator::UNKNOWN);
    T::eq($r['reason'], 'not_precise');
    $r = $vr->rate('chrome', 'Google Chrome', '159.0.8150.10');
    T::eq($r['status'], VersionEvaluator::CURRENT);
    T::eq($r['reason'], 'newer_than_stable');
    $r = $vr->rate('chrome', 'Google Chrome', '156.0.8078.100');
    T::eq($r['channel'], 'extended');
    T::eq($r['status'], VersionEvaluator::OUTDATED);
    T::eq($r['since'], V_NOV23);
});

T::test('VendorRating: a build that only exists for Mac is compared with the Mac list', function () {
    $mac = vh([['158.0.8127.88', '2026-11-23T18:00:00Z'], ['158.0.8127.95', '2026-11-24T18:00:00Z']], 'mac');
    $vr  = new VendorRating(chrome_snapshot(['chrome-mac-stable' => $mac]), V_NOW_A);
    T::eq($vr->rate('chrome', 'Google Chrome', '158.0.8127.95')['platform'], 'mac');
    T::eq($vr->rate('chrome', 'Google Chrome', '158.0.8127.95')['status'], VersionEvaluator::CURRENT);
    T::eq($vr->rate('chrome', 'Google Chrome', '158.0.8127.89')['platform'], 'win64', 'Windows build: Windows list');
    T::eq($vr->rate('chrome', 'Google Chrome', '158.0.8127.89')['status'], VersionEvaluator::CURRENT, 'a Mac-only fix does not make Windows outdated');
});

T::test('VendorRating: without Extended data an older major is never red by age', function () {
    $snap = chrome_snapshot(['chrome-win64-extended' => null, 'chrome-mac-extended' => null]);
    $vr   = new VendorRating($snap, V_NOW_B);
    $r    = $vr->rate('chrome', 'Google Chrome', '156.0.8078.114');
    T::eq($r['status'], VersionEvaluator::OUTDATED);
    T::eq($r['no_red'], true);
    T::eq($r['reason'], 'extended_unknown');
    $rep = chrome_report(V_NOW_B, $snap, [], [['software' => 'Google Chrome', 'version' => '156.0.8078.114', 'computers' => 1]]);
    $v   = $rep['items'][0]['versions'][0];
    T::ok($v['status'] !== VersionEvaluator::SECURITY, 'not "security update missing"');
});

T::test('VendorRating: stale or broken lists are not used', function () {
    $vr = new VendorRating(chrome_snapshot(), V_NOV23 + 46 * 86400);
    T::no($vr->has('chrome'), 'newest release older than 45 days');
    T::eq($vr->rate('chrome', 'Google Chrome', '158.0.8127.88'), null);
    // manipulated cache file: only valid entries survive
    $bad = ['chrome-win64-stable' => ['format' => VendorFeed::CHROME_FORMAT, 'versions' => [['158.0.8127.88', V_NOV23, V_NOV23, 1000], ['<img src=x>', V_NOV23, V_NOV23, 1000], ['1.2.3.4', -5, -5, 1000], 'x', [null, null]]]];
    $vr2 = new VendorRating($bad, V_NOW_A);
    T::ok($vr2->has('chrome'));
    T::eq($vr2->reference('chrome')['version'], '158.0.8127.88');
    T::eq((new VendorRating(['chrome-win64-stable' => 'garbage'], V_NOW_A))->has('chrome'), false);
    T::eq((new VendorRating([], V_NOW_A))->rate('chrome', 'Google Chrome', '158.0.8127.88'), null);
});

T::test('Edge: official list, platforms, no extended data', function () {
    $err = '';
    $edge = VendorFeed::parseEdge(edge_json(), $err);
    T::ok($edge !== null, $err);
    T::eq($edge['stable']['win'][0], ['158.0.4320.70', gmmktime(21, 33, 0, 11, 20, 2026)], 'x64 and x86 merged, first time');
    T::eq(count($edge['stable']['win']), 2, '.70 and .50, the invalid version is dropped');
    T::eq($edge['stable']['linux'][0][0], '158.0.4320.71');
    T::no(isset($edge['beta']), 'beta ignored');
    T::no(isset($edge['stable']['android']), 'android ignored');
    $snap = chrome_snapshot() + ['edge' => $edge];
    $vr   = new VendorRating($snap, V_NOW_A);
    T::eq($vr->rate('edge', 'Microsoft Edge', '158.0.4320.70')['status'], VersionEvaluator::CURRENT);
    $r = $vr->rate('edge', 'Microsoft Edge', '158.0.4320.50');
    T::eq($r['status'], VersionEvaluator::OUTDATED);
    T::eq($r['days'], 5);
    T::eq($vr->rate('edge', 'microsoft-edge-stable', '158.0.4320.71-1')['status'], VersionEvaluator::CURRENT, 'Linux list');
    // Edge 156 = Chromium extended major: could be Extended Stable -> never red by age
    $r = $vr->rate('edge', 'Microsoft Edge', '156.0.4314.58');
    T::eq($r['no_red'], true);
    // Edge 150: no extended line -> normal rules
    T::eq($vr->rate('edge', 'Microsoft Edge', '150.0.4100.10')['no_red'], false);
    // with an Extended Stable product in the list
    $vr2 = new VendorRating(chrome_snapshot() + ['edge' => VendorFeed::parseEdge(edge_json(true))], V_NOW_A);
    $r = $vr2->rate('edge', 'Microsoft Edge', '156.0.4314.70');
    T::eq($r['status'], VersionEvaluator::CURRENT);
    T::eq($r['channel'], 'extended');
    // broken answers
    T::eq(VendorFeed::parseEdge('{"a":1}', $err), null);
    T::eq(VendorFeed::parseEdge('[{"Product":"Beta","Releases":[]}]', $err), null, 'no Stable for Windows');
    T::eq(VendorFeed::parseEdge('not json', $err), null);
});

T::test('VendorFeed::parseChrome: strict format', function () {
    $err = '';
    $p = VendorFeed::parseChrome(vh([['158.0.8127.88', '2026-11-23T18:00:00Z'], ['158.0.8127.36', '2026-11-17T18:00:00.123456Z'],
        ['158.0.8127.20', '2026-11-10T18:00:00Z', 0], ['abc', '2026-11-23T18:00:00Z'], ['158.0.8127.99', 'yesterday'],
        ['999.0.0.1', '2099-01-01T00:00:00Z']]), $err);
    T::ok($p !== null, $err);
    T::eq(array_column($p['versions'], 0), ['158.0.8127.88', '158.0.8127.36'], 'fraction 0, bad version, bad and future dates dropped');
    T::eq($p['versions'][0][1], V_NOV23);
    T::eq(VendorFeed::parseChrome('{"versions":[]}', $err), null);
    T::eq(VendorFeed::parseChrome('{"releases":[]}', $err), null);
    T::eq(VendorFeed::parseChrome('<html>', $err), null);
    T::eq(VendorFeed::time('2026-11-23T18:00:00+01:00'), V_NOV23 - 3600);
    T::eq(VendorFeed::time('2026-11-23T18:00:00'), V_NOV23, 'no zone = UTC');
    T::eq(VendorFeed::time('11/23/2026 18:00:00'), V_NOV23);
    T::eq(VendorFeed::time('2001-01-01T00:00:00Z'), null, 'before 2008');
    T::eq(VendorFeed::time(12345), null);
    T::eq(VendorFeed::time(str_repeat('9', 50)), null);
});

/* ---------------- general rules without vendor data ---------------- */

T::test('Weak reference (newest in GLPI) never makes a security relevant product red', function () {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW);
    $r = $b->buildOverview([
        ['software' => 'FortiClient VPN', 'version' => '7.4.2', 'computers' => 1],
        ['software' => 'FortiClient VPN', 'version' => '7.2.0', 'computers' => 4],
    ], null);
    $v = array_column($r['items'][0]['versions'], null, 'version');
    T::eq($r['items'][0]['security_relevant'], true);
    T::eq($v['7.2.0']['status'], VersionEvaluator::OUTDATED, 'yellow, not red');
    T::eq($v['7.2.0']['weak'], true);
    T::eq($r['items'][0]['source'], 'inventory');
});

T::test('Grace period with endoflife.date release dates', function () {
    $mk = static fn (?string $date) => ['openjdk' => ['label' => 'OpenJDK', 'aliases' => [], 'releases' => [
        ['name' => '21', 'label' => '21', 'isEol' => false, 'eolFrom' => null, 'latest' => '21.0.9', 'latestDate' => $date],
    ]]];
    $status = static function (?string $date) use ($mk): array {
        $b = new ReportBuilder($mk($date), ['product_mappings' => [['pattern' => '^Java', 'product' => 'openjdk']]] + Settings::defaults(), [], NOW);
        $v = $b->buildOverview([['software' => 'Java 21', 'version' => '21.0.8', 'computers' => 1]], null)['items'][0]['versions'][0];
        return [$v['status'], $v['age_days'], $v['rollout']];
    };
    T::eq($status(gmdate('Y-m-d', NOW - 3 * 86400)), [VersionEvaluator::OUTDATED, 3, true], 'released 3 days ago: yellow (rollout)');
    T::eq($status(gmdate('Y-m-d', NOW - 10 * 86400)), [VersionEvaluator::SECURITY, 10, false], 'after 7 days: red');
    T::eq($status(null), [VersionEvaluator::SECURITY, null, false], 'no date: safe side, red as before');
});

T::test('Evidence overrides the grace period: a serious CVE of this version is red at once', function () {
    $items = [nvd_cve('CVE-2026-8801', 8.8, '2026-11-24', [nvd_match('google:chrome', ['versionEndExcluding' => '158.0.8127.88'])])];
    $nvd   = snapshot_of($items, ['google:chrome'], ['google:chrome']);
    $b     = new ReportBuilder(chrome_eol_products(), Settings::defaults(), [], V_NOW_A, $nvd, null, chrome_snapshot());
    $v     = array_column($b->buildOverview(chrome_case_rows(), null)['items'][0]['versions'], null, 'version');
    T::eq($v['158.0.8127.37']['status'], VersionEvaluator::SECURITY, 'CVE with CVSS 8.8 affects .37');
    T::eq($v['158.0.8127.37']['evidence'], 'cve');
    T::eq($v['158.0.8127.37']['rollout'], false);
    T::eq($v['158.0.8127.88']['status'], VersionEvaluator::CURRENT, 'fixed in .88');
    // an actively exploited (KEV) CVE with a low score is evidence, too
    $kev = [nvd_cve('CVE-2026-8802', 4.3, '2026-11-24', [nvd_match('google:chrome', ['versionEndExcluding' => '158.0.8127.88'])], ['kev' => true])];
    $b2  = new ReportBuilder(chrome_eol_products(), Settings::defaults(), [], V_NOW_A, snapshot_of($kev, ['google:chrome'], ['google:chrome']), null, chrome_snapshot());
    $v2  = array_column($b2->buildOverview(chrome_case_rows(), null)['items'][0]['versions'], null, 'version');
    T::eq($v2['158.0.8127.37']['status'], VersionEvaluator::SECURITY);
});

T::test('Vendor lists switched off: the snapshot is ignored', function () {
    $r = chrome_report(V_NOW_A, chrome_snapshot(), ['vendor_check' => false]);
    T::eq($r['items'][0]['source'], 'inventory');
    T::eq(Settings::defaults()['vendor_check'], true);
    T::eq(Settings::defaults()['grace_days'], 7);
});

/* ---------------- security and privacy ---------------- */

T::test('Vendor lists: fixed URLs on allowed hosts, nothing from the inventory', function () {
    T::eq(count(HttpFetcher::ALLOWED_HOSTS), 15, '+ api.osv.dev, + 6 package list hosts');
    T::ok(in_array('versionhistory.googleapis.com', HttpFetcher::ALLOWED_HOSTS, true));
    T::ok(in_array('edgeupdates.microsoft.com', HttpFetcher::ALLOWED_HOSTS, true));
    $urls = [];
    foreach (VendorFeed::all() as $id => $feed) {
        T::ok(preg_match('/^(chrome-(win64|mac|linux)-(stable|extended)|edge)$/', $id) === 1, $id);
    }
    $ref = new ReflectionClass(VendorFeed::class);
    $prop = $ref->getProperty('urlList');
    foreach (VendorFeed::all() as $feed) {
        foreach ($prop->getValue($feed) as $u) {
            $urls[] = $u;
            T::ok(HttpFetcher::isAllowedUrl($u), "allowed: $u");
            T::ok(preg_match('~^https://(versionhistory\.googleapis\.com/v1/chrome/platforms/(win64|mac|linux)/channels/(stable|extended)/versions/all/releases(\?order_by=starttime%20desc&pageSize=300)?|edgeupdates\.microsoft\.com/api/products\?view=enterprise)$~', $u) === 1, "fixed URL: $u");
        }
    }
    T::eq(count($urls), 11, '5 Chrome lists with fallback + Edge');
    // the source code of the class has no access to GLPI data
    $src = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/VendorFeed.php');
    foreach (['$DB', 'SoftwareRepository', '$_GET', '$_POST', '$_SESSION', 'getVersionCounts'] as $bad) {
        T::no(str_contains($src, $bad), "VendorFeed does not use $bad");
    }
});

T::test('Background step, settings and templates are wired (static checks)', function () {
    $root = $GLOBALS['SD_ROOT'];
    $feed = (string) (file_get_contents($root . '/src/Controller/FeedController.php') . file_get_contents($root . '/src/BackgroundRunner.php'));
    T::contains($feed, 'VendorFeed::refreshOneIfDue()');
    $page = (string) file_get_contents($root . '/src/Controller/AbstractPageController.php');
    T::contains($page, 'VendorFeed::snapshot()', 'pages read the cache only');
    T::no(str_contains($page, 'refreshOneIfDue'), 'page views never download vendor lists');
    $cfg = (string) file_get_contents($root . '/templates/config.html.twig');
    T::contains($cfg, 'name="grace_days"');
    T::contains($cfg, 'name="vendor_check"');
    T::contains($cfg, 'name="refresh_vendor"');
    $ctl = (string) file_get_contents($root . '/src/Controller/ConfigController.php');
    T::contains($ctl, "'grace_days'");
    T::contains($ctl, "'vendor_check'");
    $mac = (string) file_get_contents($root . '/templates/partials/macros.html.twig');
    T::contains($mac, 'macro why(');
    T::contains($mac, 'macro ref_source(');
    $ov = (string) file_get_contents($root . '/templates/overview.html.twig');
    T::contains($ov, 'sd.ref_source(item)');
});

T::test('Settings: grace period is limited to 0-60 days', function () {
    $ref = new ReflectionMethod(Settings::class, 'sanitize');
    T::eq($ref->invoke(null, ['grace_days' => 999] + Settings::defaults())['grace_days'], 60);
    T::eq($ref->invoke(null, ['grace_days' => -3] + Settings::defaults())['grace_days'], 0);
    T::eq($ref->invoke(null, ['grace_days' => '7; rm'] + Settings::defaults())['grace_days'], 7);
    T::eq($ref->invoke(null, ['vendor_check' => 0] + Settings::defaults())['vendor_check'], false);
});

T::test('Vendor list: a machine on the old major stays yellow during the grace period, EOL after it', function () {
    $nov19 = V_NOV17 + 2 * 86400;
    $win   = vh([['157.0.8100.75', '2026-11-10T18:00:00Z'], ['158.0.8127.36', '2026-11-17T18:00:00Z'], ['158.0.8127.37', '2026-11-17T18:00:00Z']]);
    $snap  = chrome_snapshot(['chrome-win64-stable' => $win, 'chrome-mac-stable' => null, 'chrome-linux-stable' => null]);
    $rows  = [['software' => 'Google Chrome', 'version' => '157.0.8100.75', 'computers' => 1]];
    $v = chrome_report($nov19, $snap, [], $rows)['items'][0]['versions'][0];
    T::eq($v['status'], VersionEvaluator::OUTDATED, '2 days after Chrome 158: rollout, not yet EOL red');
    T::eq($v['rollout'], true);
    T::eq($v['age_days'], 2);
    $v = chrome_report(V_NOV17 + 9 * 86400, $snap, [], $rows)['items'][0]['versions'][0];
    T::eq($v['status'], VersionEvaluator::EOL, 'after the grace period: end of life (red)');
    T::eq($v['evidence'], 'eol');
});

T::test('When age and a CVE both apply, the CVE is named as the reason', function () {
    $items = [nvd_cve('CVE-2026-8801', 8.8, '2026-11-24', [nvd_match('google:chrome', ['versionEndExcluding' => '158.0.8127.88'])])];
    $b = new ReportBuilder(chrome_eol_products(), Settings::defaults(), [], V_NOW_B, snapshot_of($items, ['google:chrome'], ['google:chrome']), null, chrome_snapshot());
    $v = array_column($b->buildOverview(chrome_case_rows(), null)['items'][0]['versions'], null, 'version');
    T::eq($v['158.0.8127.37']['status'], VersionEvaluator::SECURITY);
    T::eq($v['158.0.8127.37']['evidence'], 'cve');
});
