<?php
// Windows Store / system components (MSIX, AppX): two numberings of one package and side-by-side
// framework lines must not be compared with each other (real-world inventory names and versions).
use GlpiPlugin\Softwaredeck\{ReportBuilder, Settings, VersionEvaluator};

function sd_store_items(array $rows): array
{
    $b = new ReportBuilder([], Settings::defaults(), [], NOW);
    $out = [];
    foreach ($b->buildOverview($rows, null)['items'] as $it) {
        foreach ($it['versions'] as $v) {
            $out[$it['name']][$v['version']] = $v;
        }
    }
    return $out;
}

T::test('other numbering: rules', function () {
    foreach ([['16.0.20625.20108', '1000.26100.7171.0', true], ['2.52012.2002.0', '8000.800.1936.100', true],
              ['9.2603.18001.0', '8000.800.1936.100', true], ['8.2501.31001.0', '8000.800.1936.100', true],
              ['9.20', '24.08', false], ['26288.2004.5269.3420', '26304.1207.5384.858', false],
              ['4.0.6105.0', '6.1.4.0', false], ['0.179.8901.0', '2.179.8901.0', false], ['99.0', '158.0.8127.89', false],
              ['1.2.65.0', '1.2.70.0', false], ['10.0', '120.1', true],
              ['0.20.65.0', '10.0.26100.8737', true], ['2.52012.2002.0', '44.19041.1266.0', true],
              ['8.2511.26001.0', '44.22621.1992.0', true], ['14.0.33728.0', '44.22621.1848.0', true],
              ['44.19041.1266.0', '44.22621.1992.0', true], ['44.22621.1848.0', '44.22621.1992.0', false],
              ['10.0.26100.8000', '10.0.26100.8737', false], ['14.34.31931.0', '14.51.36231.0', false],
              ['16.0.20625.20108', '16.0.20625.20142', false]] as [$a, $b, $want]) {
        T::eq(VersionEvaluator::otherNumbering($a, $b), $want, "$a / $b");
        T::eq(VersionEvaluator::otherNumbering($b, $a), $want, "$b / $a (both ways)");
    }
});

T::test('name line: a version in the name that does not start the installed version', function () {
    T::eq(ReportBuilder::nameLine('Microsoft UI Xaml 2.8', '8.2501.31001.0'), '2.8');
    T::eq(ReportBuilder::nameLine('Microsoft UI Xaml 2.5', '2.52012.2002.0'), '2.5', 'by number, not by text');
    T::eq(ReportBuilder::nameLine('7-Zip 23.01 (x64)', '23.01'), '');
    T::eq(ReportBuilder::nameLine('PHP 8.2.7 (x64)', '8.2.7'), '');
    T::eq(ReportBuilder::nameLine('Python 3.12.10 (64-bit)', '3.12.10150.0'), '', 'starts with 3.12');
    T::eq(ReportBuilder::nameLine('Microsoft Teams', '26288.2004.5269.3420'), '');
    T::eq(ReportBuilder::nameLine('Microsoft UI Xaml 2.8', ''), '');
    T::eq(ReportBuilder::nameLine('Foo 1.2.3', '1.2.4'), '', 'same line, other patch');
});

T::test('Store apps: no update to a version of another numbering or line (real-world case)', function () {
    $rows = [
        ['software' => 'Microsoft Office ActionsServer', 'version' => '16.0.20625.20108', 'computers' => 3],
        ['software' => 'Microsoft Office ActionsServer', 'version' => '1000.26100.7171.0', 'computers' => 5],
        ['software' => 'Microsoft UI Xaml 2.5', 'version' => '2.52012.2002.0', 'computers' => 4],
        ['software' => 'Microsoft UI Xaml 2.5', 'version' => '44.19041.1266.0', 'computers' => 2],
        ['software' => 'Microsoft UI Xaml 2.8', 'version' => '44.22621.1992.0', 'computers' => 2],
        ['software' => 'Local AI Manager for Microsoft 365', 'version' => '0.20.65.0', 'computers' => 1],
        ['software' => 'Local AI Manager for Microsoft 365', 'version' => '10.0.26100.8737', 'computers' => 3],
        ['software' => 'Microsoft Visual C++ 2015 UWP Runtime Package', 'version' => '14.0.33519.0', 'computers' => 2],
        ['software' => 'Microsoft Visual C++ 2015 UWP Runtime Package', 'version' => '14.0.33728.0', 'computers' => 2],
        ['software' => 'Microsoft Visual C++ 2015 UWP Runtime Package', 'version' => '44.19041.1266.0', 'computers' => 2],
        ['software' => 'Microsoft UI Xaml 2.8', 'version' => '8.2501.31001.0', 'computers' => 2],
        ['software' => 'Microsoft UI Xaml 2.8', 'version' => '8.2511.26001.0', 'computers' => 6],
        ['software' => 'Microsoft UI Xaml CBS', 'version' => '9.2603.18001.0', 'computers' => 2],
        ['software' => 'Microsoft UI Xaml CBS', 'version' => '8000.800.1936.100', 'computers' => 7],
        ['software' => 'Microsoft UI Xaml CBS', 'version' => '9.2511.1000.0', 'computers' => 1],
        ['software' => 'Microsoft Teams', 'version' => '26288.2004.5269.3420', 'computers' => 1],
        ['software' => 'Microsoft Teams', 'version' => '26304.1207.5384.858', 'computers' => 4],
        ['software' => 'Microsoft HEIFImageExtension', 'version' => '1.2.65.0', 'computers' => 1],
        ['software' => 'Microsoft HEIFImageExtension', 'version' => '1.2.70.0', 'computers' => 9],
        ['software' => '7-Zip 9.20 (x64)', 'version' => '9.20', 'computers' => 1],
        ['software' => '7-Zip 24.08 (x64)', 'version' => '24.08', 'computers' => 1],
    ];
    $v = sd_store_items($rows);
    T::eq($v['Microsoft Office ActionsServer']['16.0.20625.20108']['status'], VersionEvaluator::CURRENT, 'not "update to 1000.26100"');
    T::eq($v['Microsoft Office ActionsServer']['1000.26100.7171.0']['status'], VersionEvaluator::CURRENT);
    foreach ($v['Microsoft UI Xaml'] as $ver => $row) {
        T::eq([$row['status'], $row['reason'] ?? ''], [VersionEvaluator::UNKNOWN, 'win_framework'], "UI Xaml $ver: framework, no verdict");
    }
    T::eq($v['Local AI Manager for Microsoft 365']['0.20.65.0']['status'], VersionEvaluator::CURRENT, 'not "update to 10.0.26100"');
    T::eq($v['Microsoft Visual C++ 2015 UWP Runtime Package']['14.0.33519.0']['reason'] ?? '', 'win_framework');
    T::eq($v['Microsoft Visual C++ 2015 UWP Runtime Package']['14.0.33519.0']['latest'], null, 'no update target');
    T::eq($v['Microsoft UI Xaml CBS']['9.2603.18001.0']['reason'] ?? '', 'win_framework');
    T::eq($v['Microsoft Teams']['26288.2004.5269.3420']['status'], VersionEvaluator::OUTDATED, 'real updates stay');
    T::eq($v['Microsoft Teams']['26288.2004.5269.3420']['latest'], '26304.1207.5384.858');
    T::eq($v['Microsoft HEIFImageExtension']['1.2.65.0']['status'], VersionEvaluator::OUTDATED);
    T::eq($v['7-Zip (x64)']['9.20']['status'], VersionEvaluator::OUTDATED, 'old 7-Zip 9.20 still compared with 24.08');
    T::eq($v['7-Zip (x64)']['9.20']['latest'], '24.08');
});

T::test('Windows frameworks: GLPI files several packages under one name (real-world export)', function () {
    // versions GLPI lists under the single software "Microsoft UI Xaml 2.5": Xaml 2.5, Xaml 2.6, VCLibs, Windows copies
    $rows = [];
    foreach (['2.52012.2002.0', '2.62108.18004.0', '2.62107.6002.0', '14.0.30035.0', '10.0.19041.1023', '1000.19041.1023.0', '44.19041.906.0', '10.0.15063.1418'] as $ver) {
        $rows[] = ['software' => 'Microsoft UI Xaml 2.5', 'version' => $ver, 'computers' => 2];
    }
    $rows[] = ['software' => 'Microsoft.VCLibs.140.00', 'version' => '14.0.30035.0', 'computers' => 1];
    $rows[] = ['software' => 'Microsoft.VCLibs.140.00', 'version' => '14.0.33519.0', 'computers' => 1];
    $rows[] = ['software' => 'Microsoft .NET Native Framework Package 2.2', 'version' => '2.2.27328.0', 'computers' => 1];
    $rows[] = ['software' => 'Microsoft .NET Native Framework Package 2.2', 'version' => '2.2.29512.0', 'computers' => 1];
    $rows[] = ['software' => 'Windows App Runtime 1.6', 'version' => '6000.401.2352.0', 'computers' => 1];
    $rows[] = ['software' => 'Windows App Runtime 1.6', 'version' => '6000.519.329.0', 'computers' => 1];
    $rows[] = ['software' => 'Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.34.31931', 'version' => '14.34.31931.0', 'computers' => 1];
    $rows[] = ['software' => 'Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.51.36231', 'version' => '14.51.36231.0', 'computers' => 1];
    $v = sd_store_items($rows);
    $grey = 0;
    foreach ($v as $name => $vers) {
        if (str_contains($name, 'Redistributable')) {
            continue;
        }
        foreach ($vers as $ver => $row) {
            T::eq($row['status'], VersionEvaluator::UNKNOWN, "$name $ver");
            T::eq($row['reason'] ?? '', 'win_framework', "$name $ver reason");
            $grey++;
        }
    }
    T::ok($grey >= 14, 'all framework rows checked');
    $redist = array_values(array_filter(array_keys($v), static fn ($n) => str_contains($n, 'Redistributable')))[0];
    T::eq($v[$redist]['14.34.31931.0']['status'], VersionEvaluator::OUTDATED, 'the Win32 VC++ redistributable is still rated');
    foreach (['Microsoft UI Xaml 2.8', 'Microsoft.UI.Xaml.2.8', 'Microsoft.VCLibs.140.00.UWPDesktop', 'Microsoft Visual C++ 2015 UWP Desktop Runtime Package',
              'Microsoft .NET Native Runtime Package 2.2', 'Microsoft.WindowsAppRuntime.1.6', 'Windows App Runtime', 'Microsoft Engagement Framework'] as $n) {
        T::ok(ReportBuilder::isWindowsFramework($n), $n);
    }
    foreach (['Microsoft Visual C++ 2015-2022 Redistributable (x64)', 'Microsoft Teams', 'Microsoft Edge WebView2 Runtime', 'Microsoft .NET Runtime - 8.0.11 (x64)',
              'Microsoft Windows Desktop Runtime - 8.0.11 (x64)', 'Microsoft 365 Apps for business - de-de', ''] as $n) {
        T::ok(!ReportBuilder::isWindowsFramework($n), $n === '' ? '(empty)' : $n);
    }
    T::contains((string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig'), "v.reason|default('') == 'win_framework'");
});
