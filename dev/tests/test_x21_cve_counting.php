<?php
// One computer counts once per CVE (php7.4, php7.4-cli, libapache2-mod-php7.4 ... on one computer),
// compact KPI tiles with an "i", sortable tables.
use GlpiPlugin\Softwaredeck\{CveIndex, SoftwareFamily};

T::test('CVE view: every computer once, however many affected packages', function () {
    $pkgs = ['php7.4', 'php7.4-cli', 'php7.4-common', 'libapache2-mod-php7.4'];
    $items = [];
    foreach ($pkgs as $p) {
        $items[] = ['name' => $p, 'vulns' => [], 'kev_extra' => [], 'distro_vulns' => [
            ['cve' => 'CVE-2026-109618', 'score' => 9.8, 'severity' => 'critical', 'word' => null, 'kev' => true, 'pro' => false, 'unpublished' => false, 'computers' => 3,
             'rows' => [['release' => 'Ubuntu 20.04 LTS', 'version' => '7.4.3-4ubuntu2.29', 'fixed' => null, 'computers' => 3, 'unpublished' => false, 'eco' => 'Ubuntu:20.04:LTS']]]]];
    }
    // Notepad++: NVD data, version-exact
    $items[] = ['name' => SoftwareFamily::of('Notepad++ (64-bit x64)'), 'kev_extra' => [], 'distro_vulns' => [], 'vulns' => [
        ['cve' => 'CVE-2026-25926', 'score' => 7.3, 'severity' => 'high', 'kev' => false, 'source' => 'cna', 'versions' => ['8.9.1', '8.8'], 'computers' => 3, 'fixed' => '≥ 8.9.2']]];
    $list = CveIndex::filter(CveIndex::build($items), '', '', false);
    T::eq($list[0]['computers'], 12, 'before counting: installations');
    $inst = [];
    foreach ([1, 2, 3] as $pc) {
        foreach ($pkgs as $p) {
            $inst[] = ['computers_id' => $pc, 'software' => $p, 'version' => '7.4.3-4ubuntu2.29', 'os' => 'Ubuntu', 'osversion' => '20.04.6 LTS'];
        }
    }
    // the same version on a 22.04 computer is NOT this row (other release)
    $inst[] = ['computers_id' => 9, 'software' => 'php7.4', 'version' => '7.4.3-4ubuntu2.29', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS'];
    // Notepad++: two computers, one with two versions (portable + installed)
    $inst[] = ['computers_id' => 20, 'software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.1', 'os' => 'Microsoft Windows', 'osversion' => '11'];
    $inst[] = ['computers_id' => 20, 'software' => 'Notepad++ (64-bit x64)', 'version' => '8.8', 'os' => 'Microsoft Windows', 'osversion' => '11'];
    $inst[] = ['computers_id' => 21, 'software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.1', 'os' => 'Microsoft Windows', 'osversion' => '11'];
    $inst[] = ['computers_id' => 22, 'software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.2', 'os' => 'Microsoft Windows', 'osversion' => '11'];
    $fam = array_keys(CveIndex::families($list));
    sort($fam);
    $want = [...$pkgs, SoftwareFamily::of('Notepad++ (64-bit x64)')];
    sort($want);
    T::eq($fam, $want);
    CveIndex::countComputers($list, $inst);
    $by = array_column($list, null, 'cve');
    T::eq($by['CVE-2026-109618']['computers'], 3, '3 computers, not 12 installations');
    T::eq($by['CVE-2026-109618']['installations'], 12);
    T::eq($by['CVE-2026-109618']['unique'], true);
    T::eq(array_unique(array_column($by['CVE-2026-109618']['software'], 'computers')), [3], 'per package: 3 computers each');
    T::eq($by['CVE-2026-25926']['computers'], 2, 'Notepad++: computer 20 once, 22 has the fix');
    T::eq($list[0]['cve'], 'CVE-2026-109618', 'still worst first');
});

T::test('KPI tiles: explanation behind an "i", printable', function () {
    $root = $GLOBALS['SD_ROOT'];
    $m = (string) file_get_contents($root . '/templates/partials/macros.html.twig');
    T::contains($m, '<span class="sd-kpi__info" tabindex="0" role="note" aria-label="{{ sub }}">i</span>');
    T::ok(!str_contains($m, 'sd-kpi__sub'), 'no text block under the number any more');
    $css = (string) file_get_contents($root . '/public/css/softwaredeck.css');
    T::contains($css, '.sd-page .sd-kpi__info:hover + .sd-kpi__tip, .sd-page .sd-kpi__info:focus-visible + .sd-kpi__tip { display: block; }');
    T::contains($css, '.sd-page .sd-kpi__tip { display: block; position: static;');
});

T::test('sortable tables: client side, accessible, textContent only', function () {
    $root = $GLOBALS['SD_ROOT'];
    $js = (string) file_get_contents($root . '/public/js/softwaredeck.js');
    T::contains($js, 'function bindSort(table)');
    T::contains($js, "th.setAttribute('aria-sort', dir);");
    T::contains($js, "button.type = 'button';");
    T::contains($js, "querySelectorAll('.sd-page table.sd-table, table.sd-table').forEach(bindSort)");
    T::ok(!str_contains($js, '.innerHTML'), 'no innerHTML');
    $o = (string) file_get_contents($root . '/templates/overview.html.twig');
    T::contains($o, 'data-sort="{{ item.compliance }}"');
    T::contains((string) file_get_contents($root . '/templates/cves.html.twig'), 'data-sort="{{ e.epss is not null ? e.epss : \'\' }}"');
});
