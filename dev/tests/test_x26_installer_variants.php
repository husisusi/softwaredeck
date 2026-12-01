<?php
// One product, several installers: 7-Zip EXE "7-Zip 19.00 (x64)" (version 19.00) beside MSI
// "7-Zip 26.06 (x64 edition)" (version 26.06.00.0). Real-world case: the EXE family was compared
// only with EXE versions in GLPI (26.02, before 26.05), the MSI family with 26.06.
use GlpiPlugin\Softwaredeck\{ProductMatcher, ReportBuilder, Settings, SoftwareFamily, VersionEvaluator};

T::test('product of a family without installer marks', function () {
    foreach (['7-Zip (x64)', '7-Zip (x64 edition)', '7-Zip', '7-Zip x64 edition'] as $f) {
        T::eq(SoftwareFamily::product($f), '7-zip', $f);
    }
    T::eq(SoftwareFamily::product('OpenVPN amd64'), 'openvpn');
    T::eq(SoftwareFamily::product('Wireshark 64-bit'), 'wireshark');
    T::eq(SoftwareFamily::product('Notepad++ (64-bit x64)'), 'notepad++');
    T::eq(SoftwareFamily::product('Mozilla Firefox (x64 de)'), 'mozilla firefox');
    T::eq(SoftwareFamily::product('Mozilla Firefox ESR (x64 de)'), 'mozilla firefox esr', 'ESR stays apart');
    T::eq(SoftwareFamily::product('Microsoft Visual C++ 2015-2022 Redistributable (x86)'), 'microsoft visual c++ 2015-2022 redistributable');
    T::eq(SoftwareFamily::product('7-Zip Helper'), '7-zip helper', 'other words stay');
    T::eq(SoftwareFamily::product('x64'), 'x64', 'never empty');
});

T::test('trailing zero parts are the same release', function () {
    T::eq(VersionEvaluator::compareTrimmed('26.06', '26.06.00.0'), 0);
    T::eq(VersionEvaluator::compareTrimmed('26.05', '26.06.00.0'), -1);
    T::eq(VersionEvaluator::compareTrimmed('26.10', '26.1'), 1, '.10 is no trailing zero');
    T::eq(VersionEvaluator::compareTrimmed('2.0.1', '2.0'), 1);
});

$rows = [
    ['software' => '7-Zip 19.00 (x64)', 'version' => '19.00', 'computers' => 1],
    ['software' => '7-Zip 26.02 (x64)', 'version' => '26.02', 'computers' => 3],
    ['software' => '7-Zip 26.05 (x64)', 'version' => '26.05', 'computers' => 1],
    ['software' => '7-Zip 26.06 (x64)', 'version' => '26.06', 'computers' => 1],
    ['software' => '7-Zip 26.05.00.0 (x64 edition)', 'version' => '26.05.00.0', 'computers' => 2],
    ['software' => '7-Zip 26.06.00.0 (x64 edition)', 'version' => '26.06.00.0', 'computers' => 152],
];

T::test('EXE and MSI share the reference (7-Zip, real-world)', function () use ($rows) {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW);
    $vs = [];
    foreach ($b->buildOverview($rows, null)['items'] as $it) {
        foreach ($it['versions'] as $v) {
            $vs[$it['name'] . ' ' . $v['version']] = $v;
        }
    }
    T::eq($vs['7-Zip (x64) 19.00']['status'], VersionEvaluator::OUTDATED);
    T::ok(VersionEvaluator::compareTrimmed((string) $vs['7-Zip (x64) 19.00']['latest'], '26.06') === 0, 'update to 26.06, got ' . $vs['7-Zip (x64) 19.00']['latest']);
    T::eq($vs['7-Zip (x64) 26.05']['status'], VersionEvaluator::OUTDATED, 'EXE 26.05 is behind MSI 26.06');
    T::eq($vs['7-Zip (x64) 26.06']['status'], VersionEvaluator::CURRENT, 'EXE 26.06 = MSI 26.06.00.0');
    T::eq($vs['7-Zip (x64 edition) 26.06.00.0']['status'], VersionEvaluator::CURRENT);
    T::eq($vs['7-Zip (x64 edition) 26.05.00.0']['status'], VersionEvaluator::OUTDATED);
});

T::test('the newest EXE gone: reference stays the MSI 26.06', function () use ($rows) {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW);
    $less = array_values(array_filter($rows, static fn ($r) => !in_array($r['version'], ['26.05', '26.06'], true)));
    foreach ($b->buildOverview($less, null)['items'] as $it) {
        if ($it['name'] === '7-Zip (x64)') {
            T::ok(VersionEvaluator::compareTrimmed((string) $it['versions'][0]['latest'], '26.06') === 0, 'not 26.02');
        }
    }
});

T::test('report page of one family knows the other installer', function () use ($rows) {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW);
    $b->useInventory($rows);
    $inst = [['software' => '7-Zip 19.00 (x64)', 'version' => '19.00', 'computers_id' => 7, 'computer' => 'pc7',
              'date_mod' => date('Y-m-d H:i:s', NOW), 'last_inventory_update' => date('Y-m-d H:i:s', NOW)]];
    $d = $b->buildDetail('7-Zip (x64)', $inst, null, 30, NOW);
    $v = $d['versions'][0];
    T::eq($v['status'], VersionEvaluator::OUTDATED);
    T::ok(VersionEvaluator::compareTrimmed((string) $v['latest'], '26.06') === 0, 'update to 26.06, got ' . $v['latest']);
});

T::test('Oracle Java installers use the Oracle JDK lifecycle', function () {
    $m = new ProductMatcher(['oracle-jdk' => ['label' => 'Oracle JDK', 'aliases' => []]], []);
    T::eq($m->match('Java 8 Update'), 'oracle-jdk');
    T::eq($m->match('Java 8 Update (64-bit)'), 'oracle-jdk');
    T::eq($m->match('Java(TM) SE Development Kit 21.0.5 (64-bit)'), 'oracle-jdk');
    T::eq($m->match('JavaScript Engine'), null);
    $products = ['oracle-jdk' => ['label' => 'Oracle JDK', 'aliases' => [], 'releases' => [
        ['name' => '8', 'label' => '8', 'isEol' => false, 'eolFrom' => '2030-12-31', 'latest' => '8u511', 'latestDate' => '2026-10-24'],
    ]]];
    $b = new ReportBuilder($products, Settings::defaults(), [], NOW);
    $v = $b->buildOverview([['software' => 'Java 8 Update 201', 'version' => '8.0.2010.9', 'computers' => 1]], null)['items'][0]['versions'][0];
    T::ok(in_array($v['status'], [VersionEvaluator::OUTDATED, VersionEvaluator::SECURITY], true), 'outdated, got ' . $v['status']);
    T::eq($v['cycle_latest'] ?? $v['latest'], '8u511', 'newest Java 8, not only the smallest fix');
});
