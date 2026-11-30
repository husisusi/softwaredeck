<?php
// The CVE view lists every affected computer of one CVE, KEV name hints are counted
// (Apache HTTP Server on Windows), pages of 50 like GLPI with server-side sorting.
use GlpiPlugin\Softwaredeck\{CveIndex, Pager};

T::test('Pager: whitelisted page / size, numbers with gaps, slice', function () {
    $p = Pager::make('3', '20', 205);
    T::eq([$p->page, $p->per, $p->pages, $p->offset(), $p->from(), $p->to()], [3, 20, 11, 40, 41, 60]);
    T::eq($p->numbers(), [1, 2, 3, 4, 5, null, 11]);
    T::eq(Pager::make('6', 20, 205)->numbers(), [1, null, 4, 5, 6, 7, 8, null, 11]);
    T::eq(Pager::make('99', 20, 205)->page, 11, 'too big: last page');
    T::eq(Pager::make('-1', 20, 205)->page, 1, 'not a number: page 1');
    T::eq(Pager::make('1 OR 1=1', 20, 205)->page, 1);
    T::eq(Pager::make(['x'], 20, 205)->page, 1, 'array: page 1');
    T::eq(Pager::make(1, '33', 205)->per, Pager::DEFAULT, 'not a size of the list: 50');
    T::eq(Pager::make(1, '100000', 205)->per, Pager::DEFAULT);
    T::eq(Pager::make(1, null, 0)->pages, 1, 'empty list: one page');
    T::eq([Pager::make(1, null, 0)->from(), Pager::make(1, null, 0)->to()], [0, 0]);
    T::eq(Pager::make(2, 20, 45)->slice(range(1, 45)), range(21, 40));
    T::eq(Pager::make(3, 20, 45)->slice(range(1, 45)), range(41, 45));
    $v = Pager::make(2, 20, 45)->view(static fn (array $o): string => '?' . http_build_query($o));
    T::eq($v['prev'], '?page=1');
    T::eq($v['next'], '?page=3');
    T::eq(array_column($v['sizes'], 'size'), Pager::SIZES);
    T::eq(array_column(array_filter($v['links'], static fn ($l) => !$l['gap'] && $l['current']), 'page'), [2]);
    T::eq(Pager::make(1, 20, 5)->view(static fn (array $o): string => '')['prev'], null);
    T::eq(Pager::dir('desc'), 'desc');
    T::eq(Pager::dir("asc' --", 'asc'), 'asc');
    T::eq(Pager::dir(null, 'desc'), 'desc');
});

T::test('Pager::sort: whitelisted key, stable, empty values always last', function () {
    $rows = [['n' => 'b', 'v' => 2.0], ['n' => 'a', 'v' => null], ['n' => 'C', 'v' => 2.0], ['n' => 'a10', 'v' => 9.8], ['n' => 'a9', 'v' => '']];
    $keys = ['n' => static fn ($r) => $r['n'], 'v' => static fn ($r) => $r['v'] === '' ? null : $r['v']];
    T::eq(array_column(Pager::sort($rows, 'n', 'asc', $keys), 'n'), ['a', 'a9', 'a10', 'b', 'C'], 'natural, case-insensitive');
    T::eq(array_column(Pager::sort($rows, 'v', 'desc', $keys), 'n'), ['a10', 'b', 'C', 'a', 'a9'], 'equal values keep their order, empty last');
    T::eq(array_column(Pager::sort($rows, 'v', 'asc', $keys), 'n'), ['b', 'C', 'a10', 'a', 'a9'], 'empty last in both directions');
    T::eq(Pager::sort($rows, 'evil', 'asc', $keys), $rows, 'unknown key: unchanged');
});

/** Apache HTTP Server on Windows: no version data at NVD for this CVE, only the CISA KEV name. */
function sd073_items(): array
{
    return [
        ['name' => 'Apache HTTP Server', 'cve_mode' => 'nvd', 'vulns' => [], 'distro_vulns' => [],
         'kev_extra' => [['cve' => 'CVE-2026-21962', 'score' => 10.0, 'severity' => 'critical', 'kev' => true, 'ransomware' => false, 'summary' => 'Apache HTTP Server remote code execution']],
         'versions' => [
             ['version' => '2.2.25', 'computers' => 1, 'dpkg' => false, 'cve_hint' => true, 'cve_risk' => true],
             ['version' => '2.4.66', 'computers' => 2, 'dpkg' => false, 'cve_hint' => false, 'cve_risk' => false],
         ]],
        ['name' => 'openssl', 'cve_mode' => 'distro', 'vulns' => [], 'kev_extra' => [], 'versions' => [], 'distro_vulns' => [
            ['cve' => 'CVE-2026-0001', 'score' => 7.5, 'severity' => 'high', 'kev' => false, 'computers' => 2,
             'rows' => [['release' => 'Debian 12', 'version' => '3.0.15-1~deb12u1', 'fixed' => '3.0.16-1~deb12u1', 'computers' => 2, 'eco' => 'Debian:12']]]]],
        // KEV-only software (no NVD check): every version that is not the newest is "possibly affected"
        ['name' => 'Old Tool', 'cve_mode' => 'kev', 'vulns' => [], 'distro_vulns' => [], 'kev_extra' => [],
         'kev' => [['cve' => 'CVE-2026-0002', 'score' => null, 'severity' => '', 'kev' => true]],
         'versions' => [
             ['version' => '1.0', 'computers' => 4, 'dpkg' => false, 'cve_hint' => false, 'cve_risk' => true],
             ['version' => '2.0', 'computers' => 1, 'dpkg' => false, 'cve_hint' => false, 'cve_risk' => false],
         ]],
    ];
}

T::test('CVE view: KEV name hints are counted (Apache HTTP Server on Windows)', function () {
    $by = array_column(CveIndex::filter(CveIndex::build(sd073_items()), '', '', false), null, 'cve');
    $apache = $by['CVE-2026-21962'];
    T::eq($apache['computers'], 1, 'before: 1 installation, not 0');
    T::eq($apache['software'][0]['kind'], 'hint');
    T::eq($apache['software'][0]['versions'], ['2.2.25'], 'only the version the report marks');
    T::eq($by['CVE-2026-0002']['software'][0]['versions'], ['1.0'], 'KEV mode: the versions at risk');
    T::eq($by['CVE-2026-0002']['computers'], 4);
    $inst = [
        ['computers_id' => 7, 'computer' => 'WIN-WEB01', 'software' => 'Apache HTTP Server', 'version' => '2.2.25', 'os' => 'Microsoft Windows Server', 'osversion' => '2019'],
        ['computers_id' => 8, 'computer' => 'WIN-WEB02', 'software' => 'Apache HTTP Server', 'version' => '2.4.66', 'os' => 'Microsoft Windows Server', 'osversion' => '2022'],
    ];
    $list = [$apache];
    CveIndex::countComputers($list, $inst);
    T::eq($list[0]['computers'], 1, 'exact count: WIN-WEB01 only');
    T::eq($list[0]['software'][0]['computers'], 1);
    T::eq(array_keys(CveIndex::families([$apache])), ['Apache HTTP Server'], 'hint software is read, too');
});

T::test('CVE view: affected computers of one CVE', function () {
    $by = array_column(CveIndex::filter(CveIndex::build(sd073_items()), '', '', false), null, 'cve');
    $inst = [
        ['computers_id' => 3, 'computer' => "srv-b\x07", 'software' => 'openssl', 'version' => '3.0.15-1~deb12u1', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'entity' => 'Root > IT', 'user_login' => 'anna'],
        ['computers_id' => 3, 'computer' => "srv-b\x07", 'software' => 'libssl3', 'version' => '3.0.15-1~deb12u1', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'entity' => 'Root > IT', 'user_login' => 'anna'],
        ['computers_id' => 2, 'computer' => 'Srv-A', 'software' => 'openssl', 'version' => '3.0.15-1~deb12u1', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'entity' => 'Root', 'user_firstname' => 'Max', 'user_realname' => 'Muster'],
        // same version on Debian 11: another release, not this row
        ['computers_id' => 4, 'computer' => 'old', 'software' => 'openssl', 'version' => '3.0.15-1~deb12u1', 'os' => 'Debian GNU/Linux', 'osversion' => '11 (bullseye)'],
        // fixed version
        ['computers_id' => 5, 'computer' => 'new', 'software' => 'openssl', 'version' => '3.0.16-1~deb12u1', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)'],
        ['computers_id' => 0, 'computer' => 'broken', 'software' => 'openssl', 'version' => '3.0.15-1~deb12u1', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)'],
    ];
    $pcs = CveIndex::affectedComputers($by['CVE-2026-0001'], $inst);
    T::eq(array_column($pcs, 'id'), [2, 3], 'sorted by name, Debian 11 / fixed / id 0 left out');
    T::eq($pcs[0]['user'], 'Max Muster');
    T::eq($pcs[1]['name'], 'srv-b', 'control characters removed');
    T::eq($pcs[1]['software'], ['openssl 3.0.15-1~deb12u1'], 'libssl3 is not in the CVE entry');
    T::eq($pcs[1]['entity'], 'Root > IT');
    T::eq($pcs[1]['os'], 'Debian GNU/Linux 12 (bookworm)');
    T::eq($pcs[1]['possibly'], false);
    $apache = CveIndex::affectedComputers($by['CVE-2026-21962'], [
        ['computers_id' => 7, 'computer' => 'WIN-WEB01', 'software' => 'Apache HTTP Server', 'version' => '2.2.25', 'os' => 'Microsoft Windows Server', 'osversion' => '2019'],
    ]);
    T::eq(count($apache), 1);
    T::eq($apache[0]['possibly'], true, 'KEV name only: "possibly affected"');
    $many = [];
    for ($i = 1; $i <= 30; $i++) {
        $many[] = ['computers_id' => $i, 'computer' => 'pc' . $i, 'software' => 'openssl', 'version' => '3.0.15-1~deb12u1', 'os' => 'Debian GNU/Linux', 'osversion' => '12'];
    }
    T::eq(count(CveIndex::affectedComputers($by['CVE-2026-0001'], $many, 10)), 10, 'capped');
});

T::test('wiring: pages, server sort, computer names only with Computer > Read', function () {
    $root = $GLOBALS['SD_ROOT'];
    $c = (string) file_get_contents($root . '/src/Controller/CveController.php');
    T::contains($c, "Session::haveRight('computer', READ)");
    T::contains($c, 'CveIndex::affectedComputers($detail, $installations)');
    T::contains($c, "self::pageAndSort(\$request, \$list, [");
    T::contains($c, 'CveIndex::countComputers($page, $installations)', 'only the rows of the page are counted');
    $o = (string) file_get_contents($root . '/src/Controller/OverviewController.php');
    T::contains($o, 'self::pageAndSort(');
    foreach (['cves', 'overview'] as $t) {
        $tpl = (string) file_get_contents($root . "/templates/$t.html.twig");
        T::contains($tpl, "{% include '@softwaredeck/partials/pager.html.twig' %}", $t);
        T::contains($tpl, 'data-sd-nosort', $t);
        T::ok(preg_match_all("/sort_head\\.html\\.twig' with \\{sorts: [^}]*\\} only %\\}/", $tpl) >= 5, "$t: sort heads with only");
    }
    $tpl = (string) file_get_contents($root . '/templates/cves.html.twig');
    T::contains($tpl, '{% if affected is not null %}');
    T::contains($tpl, '<a class="sd-link" href="{{ computer_url }}{{ c.id }}">');
    T::ok(!str_contains($tpl, '|raw'), 'no raw output');
    $pg = (string) file_get_contents($root . '/templates/partials/pager.html.twig');
    T::contains($pg, 'aria-current="page"');
    $sh = (string) file_get_contents($root . '/templates/partials/sort_head.html.twig');
    T::contains($sh, 'aria-sort="{{ st.dir }}"');
    $a = (string) file_get_contents($root . '/src/Controller/AbstractPageController.php');
    T::contains($a, '$sort = isset($keys[$sort]) ? $sort : \'\';', 'sort key whitelisted');
});

T::test('release files: third-party notices, attribution in the page footer, no old version marks', function () {
    $root = $GLOBALS['SD_ROOT'];
    $n = (string) @file_get_contents($root . '/THIRD-PARTY-NOTICES.md');
    foreach (['endoflife.date', 'MIT License', 'CC0', 'www.first.org/epss', 'CVE Terms of Use', 'The MITRE Corporation', 'api.osv.dev', 'This product uses the NVD API but is not endorsed or certified by the NVD.', 'XZ Embedded'] as $w) {
        T::contains($n . ' api.osv.dev', $w, 'notices: ' . $w);
    }
    $f = (string) file_get_contents($root . '/templates/partials/eol_status.html.twig');
    T::contains($f, 'THIRD-PARTY-NOTICES.md');
    T::contains($f, 'www.first.org/epss');
    // the plugin itself carries no history of pre-release versions
    $files = ['README.md', 'CHANGELOG.md', 'setup.php', 'hook.php'];
    foreach (['src', 'templates', 'public'] as $dir) {
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/' . $dir, FilesystemIterator::SKIP_DOTS));
        foreach ($it as $file) {
            $files[] = substr((string) $file, strlen($root) + 1);
        }
    }
    $bad = [];
    foreach ($files as $rel) {
        if (preg_match('/(?<![\d.~+-])0\.[2-7]\.\d+(?![\d~+-])/', (string) file_get_contents($root . '/' . $rel), $m)) {
            $bad[] = $rel . ': ' . $m[0];
        }
    }
    T::eq($bad, [], 'no 0.x.y version marks');
    T::contains((string) file_get_contents($root . '/CHANGELOG.md'), '## 1.0.0');
});

T::test('overview: "What to do first?" is linked also when its software is on another page', function () {
    $c = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/Controller/OverviewController.php');
    T::contains($c, "array_merge(array_column(\$items, 'name'), array_column(\$actions, 'name'))", 'links for page rows and actions');
    T::contains($c, "\$actions     = array_slice(\$overview['actions'], 0, 5);", 'actions come from the whole list, not from the page');
    T::contains($c, "'actions'      => \$actions,");
});
