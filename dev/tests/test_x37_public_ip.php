<?php
// Report: column "IP address" = public contact address of the GLPI agent (glpi_agents.remote_addr),
// one address per computer. DBmysql stand-in from test_x07 (records the criteria, returns answers).
namespace {
    use GlpiPlugin\Softwaredeck\{ReportBuilder, SoftwareRepository};

    T::test('SoftwareRepository::firstIp: one valid address', function () {
        T::eq(SoftwareRepository::firstIp('203.0.113.7'), '203.0.113.7');
        T::eq(SoftwareRepository::firstIp(' 203.0.113.7, 10.0.0.2'), '203.0.113.7', 'several values: only the first');
        T::eq(SoftwareRepository::firstIp('unknown, 198.51.100.4'), '198.51.100.4');
        T::eq(SoftwareRepository::firstIp('2001:db8::1'), '2001:db8::1');
        T::eq(SoftwareRepository::firstIp('[2001:db8::2]'), '2001:db8::2');
        T::eq(SoftwareRepository::firstIp(''), '');
        T::eq(SoftwareRepository::firstIp('<script>alert(1)</script>'), '', 'never anything but an IP');
        T::eq(SoftwareRepository::firstIp('999.1.1.1'), '');
        T::eq(SoftwareRepository::firstIp("10.0.0.1\x00evil"), '', 'control bytes: not an IP');
    });

    T::test('SoftwareRepository::getPublicAddresses: read-only, newest agent contact wins, chunks', function () {
        $db = new DBmysql();
        $db->answer = [[
            ['items_id' => 7, 'remote_addr' => '203.0.113.9', 'last_contact' => '2026-12-08 07:00:00'],   // newest agent of pc 7
            ['items_id' => 7, 'remote_addr' => '198.51.100.1', 'last_contact' => '2026-11-01 07:00:00'],  // older agent of pc 7
            ['items_id' => 9, 'remote_addr' => '', 'last_contact' => '2026-12-08 06:00:00'],              // newest agent without address
            ['items_id' => 9, 'remote_addr' => '10.1.2.3', 'last_contact' => '2026-12-01 06:00:00'],
            ['items_id' => 11, 'remote_addr' => 'garbage', 'last_contact' => '2026-12-08 06:00:00'],
        ]];
        $repo = new SoftwareRepository($db);
        $got  = $repo->getPublicAddresses([7, 9, 11, 7, 0, -3]);
        T::eq($got, [7 => '203.0.113.9', 9 => '10.1.2.3']);
        $c = $db->seen[0];
        T::eq($c['FROM'], 'glpi_agents');
        T::eq($c['SELECT'], ['items_id', 'remote_addr', 'last_contact']);
        T::eq($c['WHERE'], ['itemtype' => 'Computer', 'items_id' => [7, 9, 11]], 'only the asked computers, no duplicates/invalid ids');
        T::eq($c['ORDER'], ['last_contact DESC', 'id DESC']);
        // many computers: chunks of 500
        $db2 = new DBmysql();
        (new SoftwareRepository($db2))->getPublicAddresses(range(1, 1201));
        T::eq(count($db2->seen), 3);
        // nothing asked: no query
        $db3 = new DBmysql();
        T::eq((new SoftwareRepository($db3))->getPublicAddresses([]), []);
        T::eq($db3->seen, []);
    });

    T::test('ReportBuilder::withAddresses and the report template', function () {
        $m = ReportBuilder::withAddresses([['id' => 7, 'name' => 'PC-7'], ['id' => 8, 'name' => 'PC-8']], [7 => '203.0.113.9']);
        T::eq(array_column($m, 'ip'), ['203.0.113.9', '']);
        $root = $GLOBALS['SD_ROOT'];
        $t = (string) file_get_contents($root . '/templates/partials/report_body.html.twig');
        T::contains($t, "<td class=\"sd-nowrap sd-ip\">{{ m.ip|default('') ?: '–' }}</td>");
        T::contains($t, "{{ __('IP address', 'softwaredeck') }}</th>");
        T::contains($t, "m.user|default('') ~ ' ' ~ m.ip|default('')", 'searchable in the quick filter');
        // only with the right "Computer: read" (machines are emptied without it), report and software tab
        $rc = (string) file_get_contents($root . '/src/Controller/ReportController.php');
        T::ok(strpos($rc, 'getPublicAddresses') > strpos($rc, "\$detail['machines'] = [];"), 'addresses only in the branch with the right');
        T::contains($rc, "(string) (\$m['ip'] ?? ''),", 'CSV column');
        $tab = (string) file_get_contents($root . '/src/ItemTab.php');
        T::ok(strpos($tab, 'getPublicAddresses') > strpos($tab, 'if ($canComputer) {'));
    });
}
