<?php
// the new read-only query of SoftwareRepository with stand-ins for GLPI's DB classes
// (no GLPI here: this checks the criteria the plugin builds, not MySQL itself).
namespace {
    if (!class_exists('DBmysql', false)) {
        class DBmysql
        {
            public array $seen = [];
            public array $answer = [];
            public function request(array $criteria): array { $this->seen[] = $criteria; return array_shift($this->answer) ?? []; }
            public function quoteName(string $n): string { return '`' . str_replace('.', '`.`', $n) . '`'; }
        }
    }
    if (!class_exists('DbUtils', false)) {
        class DbUtils
        {
            public function getEntitiesRestrictCriteria(...$a): array { return ['glpi_computers.entities_id' => [0, 3]]; }
            public function getSonsOf(...$a): array { return []; }
        }
    }
}
namespace Glpi\DBAL {
    if (!class_exists(QueryExpression::class, false)) {
        class QueryExpression { public function __construct(public string $expr) {} }
    }
    if (!class_exists(QuerySubQuery::class, false)) {
        class QuerySubQuery { public function __construct(public array $c) {} }
    }
}
namespace {
    use GlpiPlugin\Softwaredeck\{ReportFilters, SoftwareRepository};

    T::test('SoftwareRepository::getDistroVersionCounts: read-only, grouped by OS, chunks, visibility', function () {
        $db = new DBmysql();
        $db->answer = [[
            ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS (Jammy Jellyfish)', 'computers' => '6'],
            ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => null, 'osversion' => null, 'computers' => 1],
        ]];
        $repo = new SoftwareRepository($db);
        $rows = $repo->getDistroVersionCounts(new ReportFilters(), ['openssh-client', 'openssh-client', '']);
        T::eq($rows, [
            ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS (Jammy Jellyfish)', 'computers' => 6],
            ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => '', 'osversion' => '', 'computers' => 1],
        ], 'NULL operating system becomes empty text');
        $c = $db->seen[0];
        T::eq(array_values(array_diff(array_keys($c), ['SELECT', 'FROM', 'INNER JOIN', 'LEFT JOIN', 'WHERE', 'GROUPBY'])), [], 'only SELECT criteria');
        T::eq($c['FROM'], 'glpi_items_softwareversions');
        T::eq($c['WHERE']['glpi_softwares.name'], ['openssh-client'], 'names unique, empty ones dropped');
        T::eq($c['WHERE']['glpi_computers.entities_id'], [0, 3], 'only visible entities');
        T::eq($c['WHERE']['glpi_computers.is_deleted'], 0);
        T::eq($c['GROUPBY'], ['glpi_softwares.id', 'glpi_softwares.name', 'glpi_softwareversions.name', 'glpi_operatingsystems.name', 'glpi_operatingsystemversions.name']);
        T::ok(isset($c['LEFT JOIN']['glpi_operatingsystemversions']), 'OS version joined');
        T::eq($c['LEFT JOIN']['glpi_operatingsystemversions']['ON'], ['glpi_items_operatingsystems' => 'operatingsystemversions_id', 'glpi_operatingsystemversions' => 'id']);
        T::eq($repo->getDistroVersionCounts(new ReportFilters(), []), [], 'no names: no query');
        T::eq(count($db->seen), 1);
        // many names: chunks of 500
        $db->seen = [];
        $repo->getDistroVersionCounts(new ReportFilters(), array_map(static fn (int $i): string => 'lib' . $i, range(1, 1201)));
        T::eq(array_map(static fn (array $q): int => count($q['WHERE']['glpi_softwares.name']), $db->seen), [1000, 201]);
        // detail rows carry the OS version too
        $db->seen = [];
        $repo->getInstallations(new ReportFilters(), ['openssh-client']);
        T::ok(in_array('glpi_operatingsystemversions.name AS osversion', $db->seen[0]['SELECT'], true));
    });
}
