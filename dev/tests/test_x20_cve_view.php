<?php
// CVE view and the tidied filter form.
use GlpiPlugin\Softwaredeck\{CveIndex, ReportBuilder, Settings};

function cve_items(): array
{
    return [
        ['name' => 'nginx', 'vulns' => [], 'kev_extra' => [], 'distro_vulns' => [
            ['cve' => 'CVE-2026-15176', 'score' => 7.5, 'severity' => 'high', 'word' => null, 'kev' => false, 'pro' => false, 'unpublished' => true, 'computers' => 2,
             'rows' => [['release' => 'Debian 12', 'version' => '1.22.1-9+deb12u10', 'fixed' => '1.22.1-9+deb12u11', 'computers' => 2, 'unpublished' => true]]]]],
        ['name' => 'Notepad++', 'kev_extra' => [], 'distro_vulns' => [], 'vulns' => [
            ['cve' => 'CVE-2026-25926', 'score' => 7.3, 'severity' => 'high', 'kev' => false, 'ransomware' => false, 'epss' => 0.02, 'published' => '2026-02-01',
             'summary' => 'Notepad++ prior to 8.9.2 allows code execution', 'source' => 'cna', 'versions' => ['8.9.1'], 'computers' => 5, 'fixed' => '≥ 8.9.2', 'kev_due' => null],
            ['cve' => 'CVE-2026-99999', 'score' => 9.8, 'severity' => 'critical', 'kev' => true, 'ransomware' => true, 'epss' => 0.9, 'published' => '2026-11-01',
             'summary' => 'Remote code execution in plugin manager', 'source' => 'nvd', 'versions' => ['8.9.1', '8.8'], 'computers' => 7, 'fixed' => '≥ 8.9.6', 'kev_due' => '2026-11-20']]],
        ['name' => 'Chrome', 'vulns' => [], 'distro_vulns' => [], 'kev_extra' => [['cve' => 'CVE-2026-99999', 'date_added' => '2026-11-10']]],
        ['name' => 'broken', 'vulns' => [['cve' => '<script>', 'computers' => 1]], 'distro_vulns' => [], 'kev_extra' => []],
    ];
}

T::test('CveIndex: one row per CVE, worst first, all affected software', function () {
    $idx = CveIndex::build(cve_items());
    T::eq(array_keys($idx), ['CVE-2026-99999', 'CVE-2026-15176', 'CVE-2026-25926'], 'KEV first, then severity, score; invalid ids dropped');
    $e = $idx['CVE-2026-99999'];
    T::eq([$e['kev'], $e['ransomware'], $e['score'], $e['severity'], $e['computers'], $e['kev_due']], [true, true, 9.8, 'critical', 7, '2026-11-20']);
    T::eq(array_column($e['software'], 'name'), ['Notepad++', 'Chrome'], 'exact match and KEV name hint');
    T::eq($e['sources'], ['nvd', 'hint']);
    T::eq($idx['CVE-2026-15176']['software'][0]['rows'][0]['unpublished'], true, 'distribution row with "fix announced"');
    T::eq($idx['CVE-2026-25926']['software'][0]['fixed'], '≥ 8.9.2');
});

T::test('CveIndex::filter: CVE number, words, severity, exploited', function () {
    $idx = CveIndex::build(cve_items());
    T::eq(array_column(CveIndex::filter($idx, 'cve-2026-25926', '', false), 'cve'), ['CVE-2026-25926'], 'lower case number');
    T::eq(CveIndex::filter($idx, 'CVE-2020-0001', '', false), [], 'unknown number: nothing');
    T::eq(array_column(CveIndex::filter($idx, 'notepad', '', false), 'cve'), ['CVE-2026-99999', 'CVE-2026-25926'], 'software name');
    T::eq(array_column(CveIndex::filter($idx, 'remote code -plugin', '', false), 'cve'), [], 'words of the description, -word');
    T::eq(array_column(CveIndex::filter($idx, 'remote code', '', false), 'cve'), ['CVE-2026-99999']);
    T::eq(array_column(CveIndex::filter($idx, '', 'critical', false), 'cve'), ['CVE-2026-99999']);
    T::eq(array_column(CveIndex::filter($idx, '', 'high', false), 'cve'), ['CVE-2026-99999', 'CVE-2026-15176', 'CVE-2026-25926']);
    T::eq(array_column(CveIndex::filter($idx, '', '', true), 'cve'), ['CVE-2026-99999']);
    T::eq(array_column(CveIndex::filter($idx, 'nginx', '', false), 'cve'), ['CVE-2026-15176'], 'distribution CVE found by software name');
});

T::test('CveIndex from a real overview (Debian data)', function () {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, null, null, null, [], osv_snapshot(nginx_records()), null);
    $rows = [['software' => 'nginx', 'version' => '1.22.1-9+deb12u10', 'computers' => 2]];
    $os   = [['software' => 'nginx', 'version' => '1.22.1-9+deb12u10', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 2]];
    $idx  = CveIndex::build($b->buildOverview($rows, null, 'all', $os)['items']);
    T::ok(isset($idx['CVE-2026-15176']));
    T::eq($idx['CVE-2026-15176']['software'][0]['name'], 'nginx');
    T::eq($idx['CVE-2026-15176']['computers'], 2);
});

T::test('wiring: route, rights, links, form layout', function () {
    $root = $GLOBALS['SD_ROOT'];
    $c = (string) file_get_contents($root . '/src/Controller/CveController.php');
    T::contains($c, "#[Route('/Cves', name: 'softwaredeck_cves', methods: ['GET'])]");
    T::contains($c, '$this->checkReadRight();');
    T::contains($c, "in_array(\$sev, [Cvss::CRITICAL, Cvss::HIGH, Cvss::MEDIUM, Cvss::LOW], true)");
    T::contains((string) file_get_contents($root . '/src/Controller/AbstractPageController.php'), "'cves'      => self::url('/Cves')");
    $t = (string) file_get_contents($root . '/templates/cves.html.twig');
    T::contains($t, 'https://nvd.nist.gov/vuln/detail/{{ cve_query|url_encode }}');
    T::ok(!str_contains($t, '|raw'), 'no raw output');
    foreach (['overview.html.twig', 'computers.html.twig'] as $p) {
        T::contains((string) file_get_contents($root . '/templates/' . $p), 'sd_urls.cves');
    }
    T::contains((string) file_get_contents($root . '/templates/partials/cve_section.html.twig'), "sd_urls.cves|default(null) and not print_mode|default(false)");
    $f = (string) file_get_contents($root . '/templates/partials/filter_form.html.twig');
    T::contains($f, 'sd-field__head');
    T::contains($f, 'name="sub_entities"');
    T::ok(!str_contains($f, 'sd-field--check'), 'the checkbox is no own grid cell any more');
    $css = (string) file_get_contents($root . '/public/css/softwaredeck.css');
    T::contains($css, '.sd-page .sd-filters__actions { grid-column: 1 / -1;');
});
