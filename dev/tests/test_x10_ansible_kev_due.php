<?php
// Ansible inventory export, CISA KEV due dates.
use GlpiPlugin\Softwaredeck\{AnsibleInventory, ReportBuilder, Settings};

T::test('Ansible inventory: groups by priority and software, only valid host names', function () {
    $pcs = [
        ['name' => 'PC-0815', 'kev' => 1, 'critical' => 1, 'red' => 1, 'open' => 0, 'outdated' => 0,
         'problems' => [['software' => 'Google Chrome'], ['software' => 'Notepad++ (64-bit x64)']]],
        ['name' => 'srv01.example.org', 'kev' => 0, 'critical' => 0, 'red' => 0, 'open' => 0, 'outdated' => 2,
         'problems' => [['software' => 'Google Chrome'], ['software' => '7-Zip (x64)']]],
        ['name' => "evil\n[all]\nx", 'kev' => 1, 'problems' => [['software' => 'Google Chrome']]],
        ['name' => 'bad name with spaces', 'red' => 1, 'problems' => [['software' => 'X']]],
        ['name' => '-leadingdash', 'red' => 1, 'problems' => [['software' => 'X']]],
        ['name' => str_repeat('a', 64), 'red' => 1, 'problems' => [['software' => 'X']]],
        ['name' => 'host;rm -rf /', 'red' => 1, 'problems' => [['software' => 'X']]],
        ['name' => 'Google-Chrome-PC', 'outdated' => 1, 'problems' => [['software' => 'Google  Chrome!']]],
    ];
    $inv = AnsibleInventory::build($pcs, '2026-11-26 22:40');
    $t   = $inv['text'];
    T::eq($inv['hosts'], 3);
    T::eq($inv['skipped'], 5);
    T::contains($t, "[softwaredeck:children]\nsd_kev\nsd_critical\nsd_red\nsd_outdated\n");
    T::contains($t, "[sd_kev]\npc-0815\n");
    T::contains($t, "[sd_outdated]\ngoogle-chrome-pc\nsrv01.example.org\n");
    T::contains($t, "[sd_sw_google_chrome]\npc-0815\nsrv01.example.org\n");
    T::contains($t, "[sd_sw_google_chrome_2]\ngoogle-chrome-pc\n", 'same group name of another software: own group');
    T::contains($t, "[sd_sw_notepad_64_bit_x64]\npc-0815\n");
    T::contains($t, "[sd_sw_7_zip_x64]\nsrv01.example.org\n");
    T::no(str_contains($t, '[sd_open]'), 'empty groups are left out');
    T::no(str_contains($t, 'evil') || str_contains($t, 'rm -rf') || str_contains($t, 'spaces'), 'invalid names never reach the file');
    // every line is a comment, empty, a group header or a host/group name
    foreach (explode("\n", trim($t)) as $line) {
        T::eq(preg_match('/^(#.*|\[[a-z0-9_]+(:children)?\]|[a-z0-9._-]+|)$/', $line), 1, "safe line: $line");
    }
    T::eq(AnsibleInventory::groupName('***'), 'sd_sw_software');
    T::ok(AnsibleInventory::isHostName('a.b-c.d1'));
    T::no(AnsibleInventory::isHostName('a..b'));
    T::no(AnsibleInventory::isHostName('a.'));
    T::no(AnsibleInventory::isHostName(''));
    $empty = AnsibleInventory::build([], 'x<y>');
    T::contains($empty['text'], "[softwaredeck:children]\n");
    T::no(str_contains($empty['text'], '<'), 'the time is sanitised too');
});

T::test('Ansible route: same rights as the computer view, download, filters kept', function () {
    $src = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/Controller/ComputersController.php');
    T::contains($src, "#[Route('/Computers/Ansible', name: 'softwaredeck_computers_ansible', methods: ['GET'])]");
    T::contains($src, "if (!Session::haveRight('computer', READ)) {");
    T::eq(substr_count($src, '$this->compute($request)'), 2, 'page and export use the same checks and data');
    T::contains($src, "makeDisposition('attachment', 'softwaredeck-inventory.ini')");
    T::contains($src, "'X-Content-Type-Options', 'nosniff'");
    $tpl = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/computers.html.twig');
    T::contains($tpl, 'href="{{ ansible_url }}" download');
});

T::test('CISA KEV due date in the CVE list, overdue marked', function () {
    $items = [nvd_cve('CVE-2026-1001', 8.8, '2026-08-01', [nvd_match('php:php', ['versionEndExcluding' => '8.2.20'])], ['kev' => true]),
              nvd_cve('CVE-2026-1002', 9.8, '2026-08-02', [nvd_match('php:php', ['versionEndExcluding' => '8.2.20'])], ['kev' => true]),
              nvd_cve('CVE-2026-1003', 5.0, '2026-08-03', [nvd_match('php:php', ['versionEndExcluding' => '8.2.20'])])];
    $kev = [
        ['cve' => 'CVE-2026-1001', 'vendor' => 'PHP', 'product' => 'PHP', 'name' => 'x', 'date_added' => '2026-08-05', 'due_date' => '2026-08-26', 'ransomware' => false],
        ['cve' => 'CVE-2026-1002', 'vendor' => 'PHP', 'product' => 'PHP', 'name' => 'y', 'date_added' => '2026-12-20', 'due_date' => '2027-01-10', 'ransomware' => false],
        ['cve' => 'CVE-2026-1003', 'vendor' => 'PHP', 'product' => 'PHP', 'name' => 'z', 'date_added' => '2026-08-05', 'due_date' => 'soon', 'ransomware' => false],
    ];
    $nvd = snapshot_of($items, ['php:php'], ['php:php']);
    $b   = new ReportBuilder([], Settings::defaults(), $kev, NOW, $nvd, null);
    $inst = [['computers_id' => 1, 'computer' => 'PC1', 'version' => '8.2.7', 'software' => 'PHP 8.2.7 (x64)', 'last_inventory_update' => null,
              'state' => '', 'type' => '', 'entity' => 'Root', 'os' => 'Windows', 'osversion' => '11']];
    $d   = $b->buildDetail('PHP (x64)', $inst, null, 30);
    $due = array_column($d['vulns'], 'kev_due', 'cve');
    T::eq($due['CVE-2026-1001'], '2026-08-26');
    T::eq($due['CVE-2026-1002'], '2027-01-10');
    T::eq($due['CVE-2026-1003'], null, 'not actively exploited for the NVD record: no due date; invalid date dropped anyway');
    T::eq($d['today'], '2027-01-01');
    T::eq($d['kev_overdue'], 1, 'only the passed one');
    $tpl = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/cve_section.html.twig');
    T::eq(substr_count($tpl, 'sd.kev_due('), 3, 'NVD list and both KEV lists');
});

T::test('computer view: user column (GLPI user, else login, else inventory contact)', function () {
    T::eq(ReportBuilder::userOf(['user_firstname' => 'Max', 'user_realname' => 'Muster', 'user_login' => 'mmuster', 'user_contact' => 'x']), 'Max Muster');
    T::eq(ReportBuilder::userOf(['user_firstname' => null, 'user_realname' => null, 'user_login' => 'mmuster', 'user_contact' => 'x']), 'mmuster');
    T::eq(ReportBuilder::userOf(['user_login' => null, 'user_contact' => 'DOMAIN\\anna']), 'DOMAIN\\anna', 'alternate username from the inventory');
    T::eq(ReportBuilder::userOf([]), '');
    T::eq(ReportBuilder::userOf(['user_contact' => "a\nb\x00c"]), 'a b c', 'control characters removed');
    T::eq(mb_strlen(ReportBuilder::userOf(['user_contact' => str_repeat('x', 500)])), 100);
    $items = [['name' => 'Tool', 'os_split' => false, 'latest' => '2', 'versions' => [['version' => '1', 'eco_key' => '', 'status' => 'outdated',
        'color' => 'warning', 'cve_max' => null, 'cve_sev' => 'none', 'cve_risk' => false, 'rollout' => false]]]];
    $rows  = [['computers_id' => 4, 'computer' => 'PC4', 'software' => 'Tool', 'version' => '1', 'entity' => 'Root', 'os' => 'Windows', 'osversion' => '11',
               'last_inventory_update' => null, 'user_firstname' => 'Max', 'user_realname' => 'Muster', 'user_login' => 'mm', 'user_contact' => '']];
    $view  = ReportBuilder::buildComputers($rows, $items, 30, NOW);
    T::eq($view['computers'][0]['user'], 'Max Muster');
    $db = new DBmysql();
    (new \GlpiPlugin\Softwaredeck\SoftwareRepository($db))->getInstallations(new \GlpiPlugin\Softwaredeck\ReportFilters(), ['Tool']);
    T::eq($db->seen[0]['LEFT JOIN']['glpi_users']['ON'], ['glpi_computers' => 'users_id', 'glpi_users' => 'id'], 'read-only join');
    T::ok(!in_array('glpi_users.password', $db->seen[0]['SELECT'], true) && count(preg_grep('/^glpi_users\./', $db->seen[0]['SELECT'])) === 3, 'only name fields of the user');
    $tpl = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/computers.html.twig');
    T::contains($tpl, "<td>{{ pc.user|default('') ?: '–' }}</td>");
});

T::test('user column also in the computer list of a software (report, tab, print, CSV)', function () {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, null, null);
    $inst = [
        ['computers_id' => 1, 'computer' => 'PC1', 'version' => '1.0', 'software' => 'Tool', 'last_inventory_update' => null, 'state' => '', 'type' => '',
         'entity' => 'Root', 'os' => 'Windows', 'osversion' => '11', 'user_firstname' => 'Anna', 'user_realname' => 'Berg', 'user_login' => 'aberg', 'user_contact' => ''],
        ['computers_id' => 2, 'computer' => 'PC2', 'version' => '1.0', 'software' => 'Tool', 'last_inventory_update' => null, 'state' => '', 'type' => '',
         'entity' => 'Root', 'os' => 'Windows', 'osversion' => '11'],
    ];
    $d = $b->buildDetail('Tool', $inst, null, 30);
    T::eq(array_column($d['machines'], 'user', 'name'), ['PC1' => 'Anna Berg', 'PC2' => '']);
    $root = $GLOBALS['SD_ROOT'];
    $body = (string) file_get_contents($root . '/templates/partials/report_body.html.twig');
    T::contains($body, "<td>{{ m.user|default('') ?: '–' }}</td>");
    T::contains($body, "<th>{{ __('User', 'softwaredeck') }}</th>");
    T::contains((string) file_get_contents($root . '/src/Controller/ReportController.php'), "(string) (\$m['user'] ?? ''),");
    T::contains((string) file_get_contents($root . '/templates/print.html.twig'), 'report_body.html.twig');
});

T::test('GitHub release: license, NVD notice, changelog, copyright', function () {
    $root = $GLOBALS['SD_ROOT'];
    $lic  = (string) file_get_contents($root . '/LICENSE');
    T::contains($lic, 'GNU GENERAL PUBLIC LICENSE');
    T::contains($lic, 'Version 3, 29 June 2007');
    $notice = 'This product uses the NVD API but is not endorsed or certified by the NVD.';
    foreach (['templates/partials/eol_status.html.twig', 'templates/config.html.twig', 'templates/tab_software.html.twig', 'templates/tab_computer.html.twig', 'README.md'] as $f) {
        T::contains((string) file_get_contents($root . '/' . $f), $notice, "$f has the NVD notice");
    }
    T::contains((string) file_get_contents($root . '/CHANGELOG.md'), '## 1.0.0');
    T::contains((string) file_get_contents($root . '/setup.php'), '@copyright 2026 Husisusi');
    $composer = json_decode((string) file_get_contents($root . '/composer.json'), true);
    T::eq($composer['license'], 'GPL-3.0-or-later');
    T::eq($composer['homepage'], 'https://github.com/husisusi/softwaredeck');
});
