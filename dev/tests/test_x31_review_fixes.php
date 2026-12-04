<?php
// Fixes of the full code review (search independent of the rating, same release split in
// overview and report, exact exception names, trimmed comparisons, proxy login, CSV source).
use GlpiPlugin\Softwaredeck\{ReportBuilder, SearchTerms, Settings, VersionEvaluator};

$sevenZip = [
    ['software' => '7-Zip 19.00 (x64)', 'version' => '19.00', 'computers' => 1],
    ['software' => '7-Zip 26.06 (x64)', 'version' => '26.06', 'computers' => 4],
    ['software' => '7-Zip 26.06.00.0 (x64 edition)', 'version' => '26.06.00.0', 'computers' => 9],
];

T::test('search picks families but never changes their rating', function () use ($sevenZip) {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW);
    // "19.00" only matches the GLPI name of the old version: before, the SQL search left out 26.06
    // and 19.00 was "up to date" (newest version found)
    $r = $b->buildOverview($sevenZip, null, 'all', null, null, SearchTerms::parse('19.00'));
    T::eq(array_column($r['items'], 'name'), ['7-Zip (x64)']);
    $v = array_column($r['items'][0]['versions'], null, 'version');
    $keys = array_keys($v);
    sort($keys);
    T::eq($keys, ['19.00', '26.06'], 'the whole family');
    T::eq($v['19.00']['status'], VersionEvaluator::OUTDATED);
    T::eq($r['kpi']['software'], 1, 'KPIs of the found software only');
    // "-edition": the MSI family is left out, but it still is the reference of the EXE family
    $r = $b->buildOverview($sevenZip, null, 'all', null, null, SearchTerms::parse('7-zip -edition'));
    T::eq(array_column($r['items'], 'name'), ['7-Zip (x64)']);
    T::eq(array_column($r['items'][0]['versions'], 'status', 'version')['26.06'], VersionEvaluator::CURRENT);
    // no search: everything
    T::eq(count($b->buildOverview($sevenZip, null)['items']), 2);
    $src = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/Controller/AbstractPageController.php');
    T::ok(str_contains($src, '$filters = $filters->withoutSearch();'), 'totals always without search');
    T::ok(!str_contains($src, "'search' => \$f->search"), 'search no longer part of the cache key');
});

T::test('report splits by release exactly like the overview', function () {
    $b = distro_builder(osv_snapshot(openssh_records()));
    $rows = [['software' => 'rclone', 'version' => '1.65.0', 'computers' => 2], ['software' => 'Rclone Browser', 'version' => '2.0', 'computers' => 1]];
    $split = $b->distroNames($rows);
    T::eq($split, ['rclone'], 'plain Debian-like name split in the overview');
    T::ok($b->isSplitName('rclone'), 'rclone');
    T::ok(!$b->isSplitName('Rclone Browser'), 'Rclone Browser');
    $inst = static fn (int $id, string $os, string $osv) => ['computers_id' => $id, 'computer' => 'pc' . $id, 'software' => 'rclone',
        'version' => '1.65.0', 'os' => $os, 'osversion' => $osv, 'last_inventory_update' => date('Y-m-d H:i:s', NOW)];
    $d = $b->buildDetail('rclone', [$inst(1, 'Ubuntu', '22.04.5 LTS (Jammy Jellyfish)'), $inst(2, 'Ubuntu', '24.04.1 LTS (Noble Numbat)')], null, 30, NOW);
    T::eq(count($d['versions']), 2, 'one row per release, like the overview (before: one row for both)');
    T::eq(array_column($d['versions'], 'eco_key'), ['Ubuntu:22.04:LTS', 'Ubuntu:24.04:LTS']);
});

T::test('trailing zero parts in exact comparisons, too', function () {
    $products = ['7-zip' => ['label' => '7-Zip', 'aliases' => [], 'releases' => [
        ['name' => '26', 'label' => '26', 'isEol' => false, 'eolFrom' => null, 'latest' => '26.06.00.0', 'latestDate' => '2026-11-07'],
    ]]];
    $settings = ['product_mappings' => [['pattern' => '^7-Zip', 'product' => '7-zip']]] + Settings::defaults();
    $b = new ReportBuilder($products, $settings, [], NOW);
    $v = $b->buildOverview([['software' => '7-Zip 26.06 (x64)', 'version' => '26.06', 'computers' => 1]], null)['items'][0]['versions'][0];
    T::eq($v['status'], VersionEvaluator::CURRENT, '26.06 = 26.06.00.0');
});

T::test('proxy login: user and password are passed as they are', function () {
    $src = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/HttpFetcher.php');
    T::ok(str_contains($src, 'CURLOPT_PROXYUSERNAME') && str_contains($src, 'CURLOPT_PROXYPASSWORD'));
    T::ok(!str_contains($src, '$opts[CURLOPT_PROXYUSERPWD]') && !str_contains($src, 'rawurlencode'), 'no URL-encoded "user:password"');
});

T::test('computer tab: "old inventory" uses the same setting as the report', function () {
    $src = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/ItemTab.php');
    T::ok(str_contains($src, "Settings::get('inventory_max_age_days')"));
    T::ok(!str_contains($src, 'INVENTORY_OLD_DAYS'));
});
