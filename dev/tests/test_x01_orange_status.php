<?php
// Run together with the other test files (helpers come from test_parser_matcher.php and test_settings_report.php).
// status "up to date, vulnerability open" (orange), Java "fixed in" text, collapsible CVE card.
use GlpiPlugin\Softwaredeck\{Cvss, VersionEvaluator, VersionUtil, VulnMatcher, ReportBuilder};

/** Real-world case: Oracle list style, 21.0.13 is the highest listed update of line 21. */
function java_items(): array
{
    return [nvd_cve('CVE-2026-114938', 8.1, '2026-11-17', [
        nvd_match('oracle:jdk', [], '17.0.21'), nvd_match('oracle:jdk', [], '21.0.13'),
        nvd_match('oracle:jdk', [], '25.0.5'),  nvd_match('oracle:jdk', [], '27.0.1'),
        nvd_match('oracle:jre', [], '21.0.13'),
    ])];
}

T::test('Java: "fixed in" names the next possible version, not the last affected one', function () {
    $m    = matcher_for(java_items(), ['oracle:jdk', 'oracle:jre']);
    $java = $m->product('openjdk-21-jre-headless');
    foreach (['21.0.12.1+1-1~24.04.4', '21.0.13'] as $v) {
        $f = $m->scan($java, $v);
        T::eq($f[0]['cve'] ?? null, 'CVE-2026-114938', $v);
        // Java 9+ can fix it in a patch release (JEP 322): 21.0.13.1 is the next possible version
        T::eq($f[0]['fixed'] ?? null, '≥ 21.0.13.1', $v . ': display text');
        // ordering data is NOT changed: still "last affected version" + "greater than"
        T::eq($f[0]['fixed_parts'] ?? null, [21, 0, 13], $v . ': parts');
        T::eq($f[0]['fixed_gt'] ?? null, true, $v . ': gt');
    }
    // the patch release 21.0.13.1 ("+" = build follows) is newer than the last affected 21.0.13
    foreach (['21.0.13.1+2-1~24.04.1', '21.0.13.1+2-1~deb13u1', '21.0.14', '21.0.14.1+3-1~24.04.1'] as $v) {
        T::eq($m->scan($java, $v), [], $v . ' is clean');
    }
    // another line of the same list
    $f = $m->scan($java, '17.0.20');
    T::eq($f[0]['fixed'] ?? null, '≥ 17.0.21.1', '17.0.21 is the last affected one of line 17');
});

T::test('Java 8: next update after the last affected one', function () {
    $items = [nvd_cve('CVE-2026-8001', 7.5, '2026-08-01', [nvd_match('oracle:jre', [], '1.8.0:update391')])];
    // "8u391" written as NVD version with update: use the plain form the NVD uses for Oracle
    $items = [nvd_cve('CVE-2026-8001', 7.5, '2026-08-01', [nvd_match('oracle:jdk', [], '8u391')])];
    $m = matcher_for($items, ['oracle:jdk', 'oracle:jre']);
    $java = $m->product('OpenJDK 8u381');
    $f = $m->scan($java, '8u381');
    T::eq($f[0]['fixed'] ?? null, '≥ 8u392');
    T::eq($m->scan($java, '8u392'), [], '8u392 is not affected');
});

T::test('Not Java: texts stay as they were (NVD own text, "greater than" for inclusive ends)', function () {
    $items = [nvd_cve('CVE-2026-8101', 7.5, '2026-08-01', [nvd_match('php:php', ['versionEndIncluding' => '8.2.10'])])];
    $m = matcher_for($items, ['php:php']);
    $p = $m->product('PHP 8.2.5');
    T::eq($m->scan($p, '8.2.5')[0]['fixed'], '> 8.2.10', 'PHP is unchanged');
});

T::test('VersionEvaluator::applyOpenVuln only changes "current"', function () {
    $mk = fn (string $s) => ['status' => $s, 'color' => VersionEvaluator::COLORS[$s]];
    $r = VersionEvaluator::applyOpenVuln($mk(VersionEvaluator::CURRENT));
    T::eq($r['status'], VersionEvaluator::CURRENT_VULN);
    T::eq($r['color'], 'orange');
    foreach ([VersionEvaluator::OUTDATED, VersionEvaluator::SECURITY, VersionEvaluator::EOL, VersionEvaluator::BELOW_MIN, VersionEvaluator::UNKNOWN] as $s) {
        T::eq(VersionEvaluator::applyOpenVuln($mk($s))['status'], $s, $s . ' keeps its own meaning');
    }
    T::no(in_array(VersionEvaluator::CURRENT_VULN, VersionEvaluator::RED, true), 'orange is not red');
    T::eq(VersionEvaluator::COLORS[VersionEvaluator::CURRENT_VULN], 'orange');
});

T::test('ReportBuilder: newest version with an open serious CVE is "up to date, vulnerability open"', function () {
    // a Debian/Ubuntu openjdk package is rated with distribution data, so this uses an upstream build
    $rows = [['software' => 'OpenJDK 21', 'version' => '21.0.13.1', 'computers' => 3]];
    [$b, $report] = build_report($rows, java_items(), ['oracle:jdk', 'oracle:jre']);
    $it = $report['items'][0];
    T::eq($it['cve_mode'], 'nvd');
    $v = $it['versions'][0];
    T::eq($v['status'], VersionEvaluator::CURRENT_VULN);
    T::eq($v['color'], 'orange');
    // '21.0.13.1' without "+" and without a hint in the name may be an installer build number: safe side
    T::eq($v['cve_update_to'], '≥ 21.0.13.1');
    T::eq($v['dpkg'], false);
    T::eq($it['counts'][VersionEvaluator::CURRENT_VULN], 3);
    T::eq($it['counts'][VersionEvaluator::CURRENT], 0);
    T::eq($it['compliance'], 0, 'compliance counts only really clean installations');
    T::eq($it['red'], 0, 'not red');
    T::eq($it['problems'], 3, 'but a problem');
    T::eq(array_column($it['segments'], 'status'), [VersionEvaluator::CURRENT_VULN]);
    T::eq($it['segments'][0]['color'], 'orange');
    T::eq($report['kpi']['current_vuln'], 3);
    T::eq($report['kpi']['current'], 0);
    T::eq($report['kpi']['red'], 0);

    // filter "problems" keeps it
    [, $problems] = build_report($rows, java_items(), ['oracle:jdk', 'oracle:jre'], ['show' => 'problems']);
    T::eq(count($problems['items']), 1);
});

T::test('ReportBuilder: detail view (computers) carries the orange status and sorts it after red', function () {
    // CVE-A: line 21 up to 21.0.14 (the newest installed one is affected too), CVSS 8.1
    $items = [nvd_cve('CVE-2026-7001', 8.1, '2026-11-17', [nvd_match('oracle:jdk', [], '21.0.14'), nvd_match('oracle:jre', [], '21.0.14')])];
    $rows  = [['software' => 'OpenJDK 21', 'version' => '21.0.14', 'computers' => 1]];
    [$b] = build_report($rows, $items, ['oracle:jdk', 'oracle:jre']);
    $inst = [
        ['computers_id' => 1, 'computer' => 'pc-new', 'software' => 'OpenJDK 21', 'version' => '21.0.14', 'last_inventory_update' => '2026-12-30 10:00:00'],
        ['computers_id' => 2, 'computer' => 'pc-old', 'software' => 'OpenJDK 21', 'version' => '21.0.12', 'last_inventory_update' => '2026-12-30 10:00:00'],
    ];
    $detail = $b->buildDetail('OpenJDK 21', $inst, null, 30, NOW);
    $by = array_column($detail['machines'], 'status', 'name');
    T::eq($by['pc-new'] ?? null, VersionEvaluator::CURRENT_VULN, 'newest version, CVE still open');
    T::eq($by['pc-old'] ?? null, VersionEvaluator::SECURITY, 'older: update missing');
    T::eq(array_column($detail['machines'], 'name'), ['pc-old', 'pc-new'], 'red first, then orange');
    T::eq($detail['red_computers'], 1);
    T::eq($detail['problem_computers'], 1, '"Outdated" tile: orange is not outdated');
    T::eq($detail['cve_computers'], 0);
    T::eq($detail['cve_any_computers'], 2, 'both are affected by a known vulnerability');
    T::eq(array_column($detail['segments'], 'status'), [VersionEvaluator::CURRENT_VULN, VersionEvaluator::SECURITY], 'bar: orange before red');
});

T::test('ReportBuilder: a serious or exploited CVE with a released fix makes the newest version in GLPI red', function () {
    // PHP 8.2.20 is the newest in GLPI, but the NVD names the fix 8.2.30: a newer version exists
    $php = fn (float $score, bool $kev) => [nvd_cve('CVE-2026-9001', $score, '2026-08-01', [nvd_match('php:php', ['versionEndExcluding' => '8.2.30'])], ['kev' => $kev])];
    $rows = [['software' => 'PHP 8.2.20 (x64)', 'version' => '8.2.20', 'computers' => 2]];
    $status = function (array $items, array $opts = []) use ($rows) {
        [, $r] = build_report($rows, $items, ['php:php'], $opts);
        return $r['items'][0]['versions'][0]['status'];
    };
    T::eq($status($php(6.9, false)), VersionEvaluator::CURRENT, 'medium: stays green');
    T::eq($status($php(7.0, false)), VersionEvaluator::SECURITY, 'CVSS 7.0 is the border');
    T::eq($status($php(9.8, false)), VersionEvaluator::SECURITY);
    T::eq($status($php(4.0, true)), VersionEvaluator::SECURITY, 'actively exploited counts even when the score is low');
    // no fix known (open end): stays orange
    $open = fn (float $score) => [nvd_cve('CVE-2026-9002', $score, '2026-08-01', [nvd_match('php:php', ['versionStartIncluding' => '8.2.0'])])];
    T::eq($status($open(9.8)), VersionEvaluator::CURRENT_VULN, 'no fixed version: up to date, vulnerability open');
    // data of the product not complete: no exact check, so no orange either
    T::eq($status($php(9.8, false), ['loaded' => []]), VersionEvaluator::CURRENT, 'not precise = no claim');
});

T::test('ReportBuilder: outdated stays yellow/red, orange never replaces a stronger status', function () {
    $items = [nvd_cve('CVE-2026-9101', 9.8, '2026-08-01', [nvd_match('php:php', ['versionEndExcluding' => '8.2.30'])])];
    $rows = [
        ['software' => 'PHP 8.2.31 (x64)', 'version' => '8.2.31', 'computers' => 1],
        ['software' => 'PHP 8.2.7 (x64)',  'version' => '8.2.7',  'computers' => 1],
    ];
    [, $r] = build_report($rows, $items, ['php:php']);
    $by = array_column($r['items'][0]['versions'], 'status', 'version');
    T::eq($by['8.2.31'], VersionEvaluator::CURRENT, 'fixed version: green');
    T::eq($by['8.2.7'], VersionEvaluator::SECURITY, 'old + serious CVE: red');
    T::eq($r['kpi']['current_vuln'], 0);
});

T::test('Segments: order is green, yellow, orange, red, grey', function () {
    $counts = [
        VersionEvaluator::CURRENT => 1, VersionEvaluator::OUTDATED => 2, VersionEvaluator::CURRENT_VULN => 3,
        VersionEvaluator::SECURITY => 4, VersionEvaluator::EOL => 5, VersionEvaluator::BELOW_MIN => 0, VersionEvaluator::UNKNOWN => 6,
    ];
    $seg = ReportBuilder::segments($counts, 21);
    T::eq(array_column($seg, 'status'), ['current', 'outdated', 'current_vuln', 'security', 'eol', 'unknown']);
    T::eq(array_column($seg, 'color'), ['success', 'warning', 'orange', 'danger', 'danger', 'secondary']);
});

/* ---- display layer: every status is covered everywhere (static checks of the files) ---- */

T::test('Every status has a label, a macro branch and CSS for its colour', function () {
    $root  = $GLOBALS['SD_ROOT'];
    $macro = (string) file_get_contents($root . '/templates/partials/macros.html.twig');
    $css   = (string) file_get_contents($root . '/public/css/softwaredeck.css');
    $ctl   = (string) file_get_contents($root . '/src/Controller/AbstractPageController.php');
    foreach (VersionEvaluator::COLORS as $status => $color) {
        if ($status === VersionEvaluator::UNKNOWN) {
            continue; // "unknown" is the default branch of the label and badge code
        }
        T::contains($macro, "status == '" . $status . "'", 'status_label / badge for ' . $status);
        T::contains($css, '.sd-bg-' . $color . ' ', 'bar colour ' . $color);
        T::contains($css, '.sd-badge--' . $color . ' ', 'badge colour ' . $color);
        T::contains($ctl, 'VersionEvaluator::' . strtoupper($status), 'statusLabel() for ' . $status);
    }
    T::contains($css, '.sd-kpi--orange::before');
    // every colour of the overview list exists in COLORS or is the known extra one
    $overview = (string) file_get_contents($root . '/templates/overview.html.twig');
    T::contains($overview, "status: 'current_vuln', color: 'orange'");
});

T::test('Collapsible CVE card: markup, script and print rules', function () {
    $root = $GLOBALS['SD_ROOT'];
    $tpl  = (string) file_get_contents($root . '/templates/partials/cve_section.html.twig');
    $mac  = (string) file_get_contents($root . '/templates/partials/macros.html.twig');
    $js   = (string) file_get_contents($root . '/public/js/softwaredeck.js');
    $css  = (string) file_get_contents($root . '/public/css/softwaredeck.css');

    // button: hidden until the script shows it, accessible, no print page
    T::contains($mac, 'sd-collapse" hidden');
    T::contains($mac, 'aria-controls="{{ target }}" aria-expanded="true"');
    T::contains($tpl, "not print_mode|default(false) and ((r.cve_mode == 'nvd'", 'no button on the print page');
    T::eq(substr_count($tpl, "collapse_button('sd-cve-body', can_collapse)"), 2, 'nvd and kev card');
    T::eq(substr_count($tpl, 'id="sd-cve-body"'), 2, 'target exists in both cards');
    // header (title, badge, summary) is outside of the folded part
    $nvd = substr($tpl, (int) strpos($tpl, "{% if r.cve_mode == 'nvd' %}"), (int) strpos($tpl, "{% elseif r.cve_mode == 'kev' %}"));
    T::ok(strpos($nvd, 'sd-card__subtitle') < strpos($nvd, 'id="sd-cve-body"'), 'summary line stays visible');
    T::ok(strpos($nvd, 'sd-card__title') < strpos($nvd, 'id="sd-cve-body"'), 'title stays visible');

    // script: no innerHTML, text only via textContent, validated id, only "1" is stored
    T::eq(preg_match('/\\.(innerHTML|outerHTML)\\b|insertAdjacentHTML\\(|\\beval\\(|document\\.write/', $js), 0, 'no HTML injection or eval in the script');
    T::contains($js, "ID_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/");
    T::contains($js, "setItem(COLLAPSE_KEY + id, '1')");
    T::contains($js, "removeItem(COLLAPSE_KEY + id)");
    T::contains($js, "root.querySelectorAll('button[data-sd-collapse]')"); // bindAll(document) and for AJAX tabs
    // print: folded card is printed completely, button is not
    T::contains($css, '.sd-page .sd-collapsible[hidden] { display: block !important; }');
    T::contains($css, '.sd-page .sd-collapse { display: none !important; }');
});
