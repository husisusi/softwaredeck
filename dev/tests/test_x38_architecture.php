<?php
// Report: column "Architecture" (glpi_softwareversions.arch) in the computer list.
// DBmysql stand-in from test_x07 (records the criteria, returns answers).
namespace {
    use GlpiPlugin\Softwaredeck\{ReportBuilder, SoftwareRepository};

    T::test('SoftwareRepository::getVersionArchitectures: separate read-only query, cleaned values', function () {
        $db = new DBmysql();
        $db->answer = [[
            ['id' => 11, 'arch' => 'x86_64'],
            ['id' => 12, 'arch' => ''],
            ['id' => 13, 'arch' => null],
            ['id' => 14, 'arch' => "amd64\x00<b>"],
        ]];
        $repo = new SoftwareRepository($db);
        T::eq($repo->getVersionArchitectures([11, 12, 13, 14, 11, 0]), [11 => 'x86_64', 14 => 'amd64 <b>']);
        T::eq($db->seen[0], ['SELECT' => ['id', 'arch'], 'FROM' => 'glpi_softwareversions', 'WHERE' => ['id' => [11, 12, 13, 14]]]);
        T::eq(SoftwareRepository::cleanArch(str_repeat('x', 50)), str_repeat('x', 30));
        $db2 = new DBmysql();
        (new SoftwareRepository($db2))->getVersionArchitectures(range(1, 1001));
        T::eq(count($db2->seen), 3, 'chunks of 500');
        $db3 = new DBmysql();
        T::eq((new SoftwareRepository($db3))->getVersionArchitectures([]), []);
        T::eq($db3->seen, [], 'nothing asked: no query');
    });

    T::test('SoftwareRepository::getVersionArchitectures: a failing query only empties the column', function () {
        $db = new class extends DBmysql {
            public function request(array $criteria): array { throw new \RuntimeException("Unknown column 'arch'"); }
        };
        T::eq((new SoftwareRepository($db))->getVersionArchitectures([1, 2]), []);
    });

    T::test('Report: installation list carries the version id, template and CSV show the architecture', function () {
        $root = $GLOBALS['SD_ROOT'];
        $repo = (string) file_get_contents($root . '/src/SoftwareRepository.php');
        T::contains($repo, "'glpi_softwareversions.id AS softwareversions_id',");
        T::no(str_contains($repo, "'glpi_softwareversions.arch"), 'arch is NOT in the main query (it must never break the report)');
        $m = ReportBuilder::withArchitectures([['id' => 1, 'version_id' => 11], ['id' => 2, 'version_id' => 12], ['id' => 3]], [11 => 'x86_64']);
        T::eq(array_column($m, 'arch'), ['x86_64', '', '']);
        $t = (string) file_get_contents($root . '/templates/partials/report_body.html.twig');
        T::contains($t, "<td class=\"sd-nowrap\">{{ m.arch|default('') ?: '–' }}</td>");
        T::contains($t, "{{ __('Architecture', 'softwaredeck') }}</th>");
        // column order: Version, Architecture, Status
        T::ok(strpos($t, "__('Version', 'softwaredeck') }}</th>") < strpos($t, "{{ __('Architecture', 'softwaredeck') }}</th>")
            && strpos($t, "{{ __('Architecture', 'softwaredeck') }}</th>") < strpos($t, "{{ __('Status', 'softwaredeck') }}</th>"));
        $rc = (string) file_get_contents($root . '/src/Controller/ReportController.php');
        T::contains($rc, "(string) (\$m['arch'] ?? ''),");
        T::contains($rc, "__('IP address', 'softwaredeck'), __('Architecture', 'softwaredeck'),");
        foreach ([$rc, (string) file_get_contents($root . '/src/ItemTab.php')] as $c) {
            T::contains($c, "getVersionArchitectures(array_column(\$detail['machines'], 'version_id'))");
        }
        $rb = (string) file_get_contents($root . '/src/ReportBuilder.php');
        T::contains($rb, "'version_id'     => (int) (\$row['softwareversions_id'] ?? 0),");
    });
}

namespace {
    T::test('"Last inventory" with time (report and computer view)', function () {
        $root = $GLOBALS['SD_ROOT'];
        $rb = (string) file_get_contents($root . '/src/ReportBuilder.php');
        T::eq(substr_count($rb, "'last_inventory' => \$ts !== false ? date('Y-m-d H:i', \$ts) : '',"), 2);
        T::eq(substr_count($rb, "date('Y-m-d', \$ts)"), 0);
        $t = (string) file_get_contents($root . '/templates/partials/report_body.html.twig');
        T::contains($t, "<td class=\"sd-nowrap\">\n                     {{ m.last_inventory ?: '–' }}");
    });
}
