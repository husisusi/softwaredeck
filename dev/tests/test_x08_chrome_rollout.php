<?php
// Chrome is compared with the FULLY rolled out version (fraction 1 = what Chrome Enterprise / the MSI
// has), not with an Early Stable or a staged update that only a small share of the users gets.
// The release lists are MODELLED ON the documented VersionHistory fields (releases[].version, serving.startTime/endTime,
// fraction; "fraction=1 means 100 % of users"). They are NOT real answers of versionhistory.googleapis.com.
// Uses helpers of test_x04_evidence_rules.php (vh, chrome_snapshot, chrome_report): run the whole suite.
use GlpiPlugin\Softwaredeck\{ReportBuilder, Settings, VendorFeed, VendorRating, VersionEvaluator};

const V3_NOV17 = 1794938400; // 2026-11-17 18:00 UTC
const V3_NOV18 = 1795024800; // 2026-11-18 18:00 UTC
const V3_NOV23 = 1795456800; // 2026-11-23 18:00 UTC
const V3_NOW   = 1795647600; // 2026-11-25 23:00 UTC

/**
 * Real-world case: Chrome 158 is fully rolled out (Enterprise MSI = 158.0.8127.88/.89), Google gives the new major
 * 159.0.8150.20 as "Early Stable" to 0.5 % of the users one week before the stable day.
 */
function early_stable_snapshot(array $extraWin = [], array $override = []): array
{
    $win = array_merge([
        ['157.0.8100.75', '2026-11-10T18:00:00Z', 1, '2026-11-17T18:00:00Z'],
        ['158.0.8127.36', '2026-11-17T18:00:00Z', 0.25, '2026-11-18T18:00:00Z'],
        ['158.0.8127.36', '2026-11-18T18:00:00Z', 1, '2026-11-23T18:00:00Z'],
        ['158.0.8127.37', '2026-11-17T18:00:00Z', 1],
        ['158.0.8127.88', '2026-11-23T18:00:00Z', 1, '2026-11-24T12:00:00Z'],
        ['158.0.8127.89', '2026-11-23T18:00:00Z', 1],
        ['158.0.8127.88', '2026-11-24T12:00:00Z', 0.995],           // shares the users with the Early Stable now
        ['159.0.8150.20', '2026-11-24T12:00:00Z', 0.005],           // Early Stable: 0.5 %
    ], $extraWin);
    return chrome_snapshot($override + ['chrome-win64-stable' => vh($win)]);
}

T::test('parseChrome: first start, start of the full rollout and the share per version', function () {
    $p = VendorFeed::parseChrome(vh([
        ['158.0.8127.36', '2026-11-17T18:00:00Z', 0.25],
        ['158.0.8127.36', '2026-11-18T18:00:00Z', 1],
        ['159.0.8150.20', '2026-11-24T12:00:00Z', 0.005],
        ['158.0.8127.88', '2026-11-23T18:00:00Z', 1],
        ['158.0.8127.88', '2026-11-24T12:00:00Z', 0.995],
    ]));
    T::eq($p['format'], VendorFeed::CHROME_FORMAT);
    T::eq($p['versions'][0], ['159.0.8150.20', 1795521600, 0, 5], 'Early Stable: never fully rolled out, 5 per mille');
    T::eq($p['versions'][1], ['158.0.8127.88', V3_NOV23, V3_NOV23, 1000]);
    T::eq($p['versions'][2], ['158.0.8127.36', V3_NOV17, V3_NOV18, 1000], 'full rollout one day after the first start');
    // robustness: the field is checked
    $bad = VendorFeed::parseChrome((string) json_encode(['releases' => [
        ['version' => '158.0.8127.1', 'serving' => ['startTime' => '2026-11-20T00:00:00Z'], 'fraction' => 'x'],
        ['version' => '158.0.8127.2', 'serving' => ['startTime' => '2026-11-20T00:00:00Z'], 'fraction' => 7],
        ['version' => '158.0.8127.3', 'serving' => ['startTime' => '2026-11-20T00:00:00Z'], 'fraction' => -1],
        ['version' => '158.0.8127.4', 'serving' => ['startTime' => '2026-11-20T00:00:00Z'], 'fraction' => [1]],
        ['version' => '158.0.8127.5', 'serving' => ['startTime' => '2026-11-20T00:00:00Z'], 'fraction' => null],
        ['version' => '158.0.8127.6', 'serving' => ['startTime' => '2026-11-20T00:00:00Z'], 'fraction' => '1'],
        ['version' => '158.0.8127.7', 'serving' => ['startTime' => '2026-11-20T00:00:00Z']],
        ['version' => '158.0.8127.8', 'serving' => ['startTime' => '2026-11-20T00:00:00Z'], 'fraction' => 1.00000001],
    ]]));
    T::eq(array_column($bad['versions'], 0), ['158.0.8127.8', '158.0.8127.7', '158.0.8127.6'],
        'text, >1, negative, list and null are invalid; "1" as text, a missing field and float noise count as full');
    T::eq(array_column($bad['versions'], 3), [1000, 1000, 1000]);
});

T::test('the user\'s case: Early Stable 159 does NOT make the Enterprise version 158.0.8127.88 outdated', function () {
    $vr = new VendorRating(early_stable_snapshot(), V3_NOW);
    $r  = $vr->rate('chrome', 'Google Chrome', '158.0.8127.88');
    T::eq($r['status'], VersionEvaluator::CURRENT, 'compared with the fully rolled out version');
    T::eq($r['latest'], '158.0.8127.89', 'reference = newest version with fraction 1 (twin .89), not 159');
    T::eq($r['latest_date'], '2026-11-23', 'date = start of the full rollout');
    T::eq($r['full_rollout'], true);
    T::eq($r['staged']['version'], '159.0.8150.20', 'shown as information');
    T::eq($r['staged']['percent'], 0.5);
    T::eq($r['staged']['early'], true);
    T::eq($vr->reference('chrome')['version'], '158.0.8127.89', 'reference of the whole software');
    // the twin .89 is also up to date and also sees the info
    T::eq($vr->rate('chrome', 'Google Chrome', '158.0.8127.89')['status'], VersionEvaluator::CURRENT);
    // a computer that already got the Early Stable is up to date, marked as Early Stable
    $e = $vr->rate('chrome', 'Google Chrome', '159.0.8150.20');
    T::eq($e['status'], VersionEvaluator::CURRENT);
    T::eq($e['reason'], 'early_stable');
    T::eq($e['staged'], null, 'nothing newer is staged');
    // the old build stays outdated - since the FULL rollout of .88, not since 159
    $o = $vr->rate('chrome', 'Google Chrome', '158.0.8127.36');
    T::eq($o['status'], VersionEvaluator::OUTDATED);
    T::eq($o['since'], V3_NOV23);
    T::eq($o['staged'], null, 'no rollout info on an outdated row');
});

T::test('a staged security update counts from its FULL rollout (grace period starts then)', function () {
    $snap = early_stable_snapshot([
        ['158.0.8127.110', '2026-11-25T10:00:00Z', 0.1, '2026-11-25T20:00:00Z'],
        ['158.0.8127.110', '2026-11-25T20:00:00Z', 0.5],
    ]);
    $vr = new VendorRating($snap, V3_NOW);
    $r  = $vr->rate('chrome', 'Google Chrome', '158.0.8127.88');
    T::eq($r['status'], VersionEvaluator::CURRENT, 'only half of the users get .110 yet');
    T::eq($r['staged']['version'], '159.0.8150.20', 'the newest staged version is shown');
    $s = $vr->rate('chrome', 'Google Chrome', '158.0.8127.110');
    T::eq($s['status'], VersionEvaluator::CURRENT);
    T::eq($s['reason'], 'staged', 'same major: staged update, not Early Stable');
    // two days later .110 reaches 100 %: now .88 is outdated since that moment
    $full = early_stable_snapshot([
        ['158.0.8127.110', '2026-11-24T10:00:00Z', 0.1],
        ['158.0.8127.110', '2026-11-25T08:00:00Z', 1],
    ]);
    $later = gmmktime(10, 0, 0, 12, 1, 2026);
    $vr2 = new VendorRating($full, $later);
    $r2  = $vr2->rate('chrome', 'Google Chrome', '158.0.8127.88');
    T::eq($r2['status'], VersionEvaluator::OUTDATED);
    T::eq($r2['since'], gmmktime(8, 0, 0, 11, 25, 2026), 'since = full rollout, not the first 10 % step');
    T::eq($r2['days'], 6);
    T::eq($r2['latest'], '158.0.8127.110');
});

T::test('report: Early Stable is no "security update missing" after the grace period', function () {
    // 9 days after the Early Stable start, grace period 7 days: with the old rule .88 was red here
    $now  = 1796731200; // 2026-12-08 12:00 UTC
    $win  = [
        ['158.0.8127.88', '2026-11-23T18:00:00Z', 1],
        ['159.0.8150.20', '2026-11-24T12:00:00Z', 0.005],
        ['159.0.8150.20', '2026-11-30T12:00:00Z', 0.01],
    ];
    $snap = chrome_snapshot(['chrome-win64-stable' => vh($win)]);
    $rep  = chrome_report($now, $snap, [], [
        ['software' => 'Google Chrome', 'version' => '158.0.8127.88', 'computers' => 50],
        ['software' => 'Google Chrome', 'version' => '159.0.8150.20', 'computers' => 1],
    ]);
    $item = $rep['items'][0];
    $by   = [];
    foreach ($item['versions'] as $v) {
        $by[$v['version']] = $v;
    }
    T::eq($by['158.0.8127.88']['status'], VersionEvaluator::CURRENT, 'not red, not yellow');
    T::eq($by['159.0.8150.20']['status'], VersionEvaluator::CURRENT);
    T::eq($by['159.0.8150.20']['reason'], 'early_stable');
    T::eq($item['latest'], '158.0.8127.88', 'reference of the software = Enterprise version (no twin in this list)');
    T::eq($item['ref_full'], true);
});

T::test('no fully rolled out version in the list: no vendor verdict (fallback rules)', function () {
    $snap = chrome_snapshot([
        'chrome-win64-stable' => vh([['159.0.8150.20', '2026-11-24T12:00:00Z', 0.005]]),
        'chrome-mac-stable'   => vh([['159.0.8150.20', '2026-11-24T12:00:00Z', 0.005]], 'mac'),
    ]);
    $vr = new VendorRating($snap, V3_NOW);
    $r  = $vr->rate('chrome', 'Google Chrome', '158.0.8127.88');
    T::eq($r, null, 'Windows/Mac lists without a full rollout are not usable');
    T::eq($vr->reference('chrome'), null);
    T::ok($vr->rate('chrome', 'google-chrome-stable', '158.0.8127.88-1') !== null, 'the Linux list still works');
});

T::test('old cache files (older format, no rollout data) are not used and are downloaded again', function () {
    $legacy = ['chrome-win64-stable' => ['versions' => [['159.0.8150.20', V3_NOV23], ['158.0.8127.88', V3_NOV23]]]];
    $vr     = new VendorRating($legacy, V3_NOW);
    T::no($vr->has('chrome'), 'no verdict from a list that cannot tell Early Stable apart');
    // manipulated cache file in the new format: only valid entries survive
    $bad = ['chrome-win64-stable' => ['format' => 2, 'versions' => [
        ['158.0.8127.88', V3_NOV23, V3_NOV23, 1000],
        ['159.0.8150.20', V3_NOV23, 0, 5],
        ['159.0.8150.30', V3_NOV23, 0, 5000],          // share > 1000
        ['159.0.8150.40', V3_NOV23, -1, 5],            // bad full time
        ['159.0.8150.50', V3_NOV23, 5, 5],             // full time before 2008
        ['159.0.8150.60', V3_NOV23, '1', 5],           // not an int
        ['158.0.8127.10', V3_NOV18, V3_NOV17, 1000],   // full before first: corrected to the first start
        ['<b>', V3_NOV23, V3_NOV23, 1000],
        'x',
    ]]];
    $vr2 = new VendorRating($bad, V3_NOW);
    T::eq($vr2->reference('chrome')['version'], '158.0.8127.88');
    T::eq($vr2->rate('chrome', 'Google Chrome', '158.0.8127.88')['staged']['version'], '159.0.8150.20');
    T::eq($vr2->rate('chrome', 'Google Chrome', '158.0.8127.5')['since'], V3_NOV18, 'corrected full time of .10');
    // the feed downloads an old-format cache file again (static check of the wiring)
    $src = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/VendorFeed.php');
    T::ok(str_contains($src, 'function needsUpgrade') && str_contains($src, "parent::isDue() || \$this->needsUpgrade()"));
    T::ok(str_contains($src, "\$this->kind !== 'chrome'"), 'only Chrome lists');
});

T::test('Edge lists have no rollout data: every entry counts as full (unchanged)', function () {
    $snap = chrome_snapshot() + ['edge' => VendorFeed::parseEdge(edge_json())];
    $vr   = new VendorRating($snap, V3_NOW);
    $r    = $vr->rate('edge', 'Microsoft Edge', '158.0.4320.50');
    T::eq($r['status'], VersionEvaluator::OUTDATED);
    T::eq($r['full_rollout'], false);
    T::eq($r['staged'], null);
    T::eq($vr->rate('edge', 'Microsoft Edge', '158.0.4320.70')['status'], VersionEvaluator::CURRENT);
});

T::test('the "Why?" text names the Enterprise comparison and the Early Stable', function () {
    $tpl = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig');
    T::ok(str_contains($tpl, "v.vendor.full_rollout|default(false)"));
    T::ok(str_contains($tpl, "v.reason|default('') == 'early_stable'"));
    T::ok(str_contains($tpl, 'v.vendor.staged|default(null)'));
    T::ok(str_contains($tpl, 'item.ref_full|default(false)'));
});

T::test('version, author and homepage', function () {
    T::eq(PLUGIN_SOFTWAREDECK_VERSION, '1.4.0');
    $setup = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/setup.php');
    T::contains($setup, "'1.4.0'");
    T::contains($setup, "'author'       => 'Husisusi',");
    T::contains($setup, "'homepage'     => 'https://github.com/husisusi/softwaredeck',");
});

T::test('a Chrome cache file of the older format is downloaded again at once (not after 24 h), the new format is not', function () {
    Settings::reset();
    Settings::save(['online_lookup' => true, 'vendor_check' => true] + Settings::defaults());
    \GlpiPlugin\Softwaredeck\CachedFeed::forgetDecoded();
    $feed = VendorFeed::all()['chrome-win64-stable'];
    $path = Settings::getDataDir() . '/vendor-chrome-win64-stable.json';
    $now  = time();
    \GlpiPlugin\Softwaredeck\DataDir::write($path, (string) json_encode(['fetched_at' => $now, 'last_error' => '', 'last_attempt' => $now - 3600,
        'items' => ['versions' => [['158.0.8127.88', V3_NOV23]]]]));
    T::ok($feed->isDue(), 'old format: due although fetched 0 seconds ago');
    \GlpiPlugin\Softwaredeck\DataDir::write($path, (string) json_encode(['fetched_at' => $now, 'last_error' => '', 'last_attempt' => $now - 3600,
        'items' => ['format' => VendorFeed::CHROME_FORMAT, 'versions' => [['158.0.8127.88', V3_NOV23, V3_NOV23, 1000]]]]));
    T::no($feed->isDue(), 'new format: normal 24 h rule');
    \GlpiPlugin\Softwaredeck\DataDir::write($path, (string) json_encode(['fetched_at' => $now, 'last_error' => '', 'last_attempt' => $now - 60,
        'items' => ['versions' => [['158.0.8127.88', V3_NOV23]]]]));
    T::no($feed->isDue(), 'old format but tried a minute ago: wait (no download loop)');
    unlink($path);
    Settings::reset();
    Settings::save(Settings::defaults());
    // a list in the new entry shape but without the format mark is not trusted either
    $vr = new VendorRating(['chrome-win64-stable' => ['versions' => [['158.0.8127.88', V3_NOV23, V3_NOV23, 1000]]]], V3_NOW);
    T::no($vr->has('chrome'), 'no format mark: not used');
});
