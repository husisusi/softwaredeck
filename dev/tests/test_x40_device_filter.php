<?php
// Computer lists: status buttons ("not up to date" …), copy names / IP addresses of the rows shown,
// IP column in the computer view; loading circle while a plugin page is built.

use GlpiPlugin\Softwaredeck\{Cvss, ReportBuilder, VersionEvaluator};

T::test('ReportBuilder::machineFlags: one status group, "notok" for update and action required', function () {
    T::eq(ReportBuilder::machineFlags(VersionEvaluator::CURRENT, false, 0, Cvss::NONE, false), ['ok']);
    T::eq(ReportBuilder::machineFlags(VersionEvaluator::OUTDATED, false, 0, Cvss::NONE, false), ['update', 'notok']);
    T::eq(ReportBuilder::machineFlags(VersionEvaluator::CURRENT_VULN, false, 2, Cvss::HIGH, false), ['update', 'notok', 'cve']);
    foreach (VersionEvaluator::RED as $red) {
        T::eq(array_slice(ReportBuilder::machineFlags($red, false, 0, Cvss::NONE, false), 0, 2), ['red', 'notok']);
    }
    T::eq(ReportBuilder::machineFlags(VersionEvaluator::SECURITY, true, 3, Cvss::CRITICAL, true), ['red', 'notok', 'kev', 'cve', 'critical', 'old']);
    T::eq(ReportBuilder::machineFlags(VersionEvaluator::ACCEPTED, false, 0, Cvss::NONE, false), ['accepted']);
    T::eq(ReportBuilder::machineFlags(VersionEvaluator::UNKNOWN, false, 0, Cvss::NONE, true), ['unknown', 'old']);
    // "ok" never together with "notok": the buttons exclude each other
    foreach ([VersionEvaluator::CURRENT, VersionEvaluator::OUTDATED, VersionEvaluator::EOL, VersionEvaluator::ACCEPTED, VersionEvaluator::UNKNOWN] as $st) {
        $f = ReportBuilder::machineFlags($st, true, 1, Cvss::CRITICAL, true);
        T::no(in_array('ok', $f, true) && in_array('notok', $f, true));
        foreach ($f as $flag) {
            T::ok(preg_match('/^[a-z]{1,20}$/', $flag) === 1, 'flag usable as remembered value');
        }
    }
});

T::test('ReportBuilder::computerFlags and the flags in buildDetail / buildComputers', function () {
    T::eq(ReportBuilder::computerFlags(['red' => 2, 'kev' => 1, 'critical' => 0, 'open' => 0, 'outdated' => 3, 'inventory_old' => true]), ['red', 'kev', 'update', 'old']);
    T::eq(ReportBuilder::computerFlags(['red' => 0, 'kev' => 0, 'critical' => 1, 'open' => 1, 'outdated' => 0, 'inventory_old' => false]), ['critical', 'open']);
    $rb = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/ReportBuilder.php');
    T::contains($rb, "\$machines[count(\$machines) - 1]['flags'] = self::machineFlags(");
    T::contains($rb, "\$p['flags'] = self::computerFlags(\$p);");
});

T::test('templates: buttons, copy buttons and row attributes (report list and computer view)', function () {
    $root = $GLOBALS['SD_ROOT'];
    $rep = (string) file_get_contents($root . '/templates/partials/report_body.html.twig');
    $pcs = (string) file_get_contents($root . '/templates/computers.html.twig');
    foreach ([[$rep, '#sd-machines-table', 'm', 'machflag'], [$pcs, '#sd-computers-table', 'pc', 'pcflag']] as [$t, $table, $v, $remember]) {
        T::contains($t, 'data-sd-js-only hidden');
        T::contains($t, 'data-sd-remember="' . $remember . '"');
        T::contains($t, 'data-sd-copy="' . $table . '" data-sd-filter-local data-sd-copy-attr="data-sd-name"');
        T::contains($t, 'data-sd-copy="' . $table . '" data-sd-filter-local data-sd-copy-attr="data-sd-ip"');
        T::contains($t, '<tr data-sd-flags="{{ ' . $v . '.flags|default([])|join(\' \') }}" data-sd-name="{{ ' . $v . '.name }}" data-sd-ip="{{ ' . $v . '.ip|default(\'\') }}"');
        T::contains($t, 'class="form-control sd-quickfilter');
        T::ok(substr_count($t, 'data-sd-filter="' . $table . '" data-sd-filter-local') >= 2, 'text field and buttons in the same (local) filter');
    }
    T::contains($rep, "{'flag': 'notok', 'label': __('Not up to date', 'softwaredeck')");
    T::contains($rep, "{% if not print_mode|default(false) and r.machines is not empty %}", 'no buttons in the PDF');
    T::contains($pcs, "<td class=\"sd-nowrap sd-ip\">{{ pc.ip|default('') ?: '–' }}</td>");
    $cc = (string) file_get_contents($root . '/src/Controller/ComputersController.php');
    T::contains($cc, "ReportBuilder::withAddresses(\$shown, \$repo->getPublicAddresses(array_column(\$shown, 'id')))");
});

T::test('JS: copy only names or IPs; loading circle only for plugin pages', function () {
    $js = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/public/js/softwaredeck.js');
    T::contains($js, "if (attr !== 'data-sd-name' && attr !== 'data-sd-ip') {");
    T::contains($js, "var LOADING_PATH = /\\/plugins\\/softwaredeck\\/(Overview|Report|Computers|Cves|Config|Exception(\\/Delete)?)\\/?$/;");
    T::contains($js, "a.hasAttribute('download')");
    T::contains($js, "window.addEventListener('pageshow', hideLoading);");
    T::contains($js, "window.setTimeout(hideLoading, 60000);");
    T::no((bool) preg_match('/\.innerHTML\s*=|insertAdjacentHTML|\.outerHTML\s*=/', $js), 'text only through textContent');
    $css = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/public/css/softwaredeck.css');
    T::contains($css, '.sd-loading[hidden] { display: none; }');
    T::contains($css, 'background: transparent; pointer-events: none; }', 'transparent, like GLPI');
    T::no(str_contains($js, 'textContent = loadingText') || str_contains($css, '.sd-loading__text'), 'no visible text');
    T::contains($css, '@media print { .sd-loading { display: none !important; } }');
});
