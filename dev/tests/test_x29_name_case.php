<?php
// MySQL compares software names without case: "Git" (Windows agent) and "git" (Debian package)
// are two GLPI records, but DISTINCT / IN / GROUP BY on the name mix them. Real-world case: the
// overview showed "Git" with 11 installations, the report of "Git" none (DISTINCT returned only
// "git", the exact comparison then dropped it).
use GlpiPlugin\Softwaredeck\{ReportBuilder, ReportFilters, Settings, SoftwareRepository};

T::test('report names: "Git" and "git" both come back, the exact one is used', function () {
    $db = new DBmysql();
    $db->answer = [[['id' => 12, 'name' => 'git'], ['id' => 40, 'name' => 'Git'], ['id' => 41, 'name' => 'Git'], ['id' => 13, 'name' => 'git-man']]];
    $names = (new SoftwareRepository($db))->getFamilyNames(new ReportFilters(software: 'Git'));
    T::eq($names, ['Git'], 'only the exact name, once');
    T::eq($db->seen[0]['SELECT'], ['glpi_softwares.id', 'glpi_softwares.name'], 'DISTINCT with the id');
    T::ok(!empty($db->seen[0]['DISTINCT']));
});

T::test('report installations: "Git" does not get the Debian "git" rows', function () {
    $db = new DBmysql();
    $row = static fn (int $id, string $sw, string $v) => ['computers_id' => $id, 'computer' => 'pc' . $id, 'software' => $sw, 'version' => $v];
    $db->answer = [[$row(1, 'Git', '2.38.1'), $row(2, 'git', '1:2.43.0-1ubuntu7.3'), $row(3, 'Git', '2.56.1'), $row(4, 'GIT', '2.0')]];
    $rows = (new SoftwareRepository($db))->getInstallations(new ReportFilters(software: 'Git'), ['Git']);
    T::eq(array_column($rows, 'computers_id'), [1, 3]);
    T::eq(SoftwareRepository::exactNames([['software' => 'git'], ['software' => 'Git'], ['x' => 1]], ['git']), [['software' => 'git']]);
});

T::test('per-OS counts of "git" leave out the Windows "Git" found without case', function () {
    $db = new DBmysql();
    $db->answer = [[
        ['software' => 'git', 'version' => '1:2.43.0-1ubuntu7.3', 'os' => 'Ubuntu', 'osversion' => '24.04.5 LTS', 'computers' => 5],
        ['software' => 'Git', 'version' => '2.38.1', 'os' => 'Microsoft Windows 11 Pro', 'osversion' => '25H2', 'computers' => 1],
    ]];
    $rows = (new SoftwareRepository($db))->getDistroVersionCounts(new ReportFilters(), ['git']);
    T::eq(array_column($rows, 'software'), ['git']);
});

T::test('version counts are grouped by the software record, too', function () {
    $db = new DBmysql();
    $db->answer = [[]];
    (new SoftwareRepository($db))->getVersionCounts(new ReportFilters());
    T::eq($db->seen[0]['GROUPBY'], ['glpi_softwares.id', 'glpi_softwares.name', 'glpi_softwareversions.name']);
});

T::test('overview: Windows "Git" and Debian "git" stay two rows, report of "Git" finds its own', function () {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW);
    $rows = [
        ['software' => 'Git', 'version' => '2.38.1', 'computers' => 1],
        ['software' => 'Git', 'version' => '2.56.1', 'computers' => 10],
        ['software' => 'git', 'version' => '1:2.43.0-1ubuntu7.3', 'computers' => 64],
        ['software' => 'git', 'version' => '1:2.43.0-1ubuntu7.3', 'computers' => 6], // second record (entity 3)
    ];
    $items = $b->buildOverview($rows, null)['items'];
    $by = array_column($items, 'total', 'name');
    T::eq($by['Git'] ?? null, 11);
    T::eq($by['git'] ?? null, 70, 'both records summed');
});

T::test('report without installations names no source', function () {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW);
    $d = $b->buildDetail('Git', [], null, 30, NOW);
    T::eq($d['source'], 'none');
    $tpl = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig');
    T::ok(str_contains($tpl, "report.source|default('') == 'none' %}–"), 'header shows "–"');
});
