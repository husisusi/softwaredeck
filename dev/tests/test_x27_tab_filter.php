<?php
// Computer tab: filter bar and two-tone rows (markup contract between Twig and the script; the
// behaviour itself is checked in a real browser by dev/tools/browser_check.py).
T::test('computer tab: filter bar, row flags, two-tone tables', function () {
    $dir = $GLOBALS['SD_ROOT'];
    $tpl = (string) file_get_contents($dir . '/templates/tab_computer.html.twig');
    $js  = (string) file_get_contents($dir . '/public/js/softwaredeck.js');
    $css = (string) file_get_contents($dir . '/public/css/softwaredeck.css');
    T::ok(str_contains($tpl, 'data-sd-js-only hidden'), 'bar hidden without JavaScript');
    T::ok(substr_count($tpl, 'data-sd-filter=".sd-tabsw" data-sd-filter-local') >= 2, 'text field and buttons, local scope');
    T::eq(substr_count($tpl, 'sd-table--zebra sd-tabsw'), 2, 'both tables of the tab');
    T::eq(substr_count($tpl, 'data-sd-filter-section'), 2, 'groups can be hidden / opened');
    foreach (["'problems'", "group.flag", "'red'", "'cve'", "'kev'", "'critical'"] as $f) {
        T::ok(str_contains($tpl, $f), 'flag ' . $f);
    }
    T::ok(str_contains($tpl, 'data-sd-flags="{{ flags|join(\' \') }}"'), 'flags escaped by Twig');
    T::ok(!preg_match('/\.innerHTML\s*=|insertAdjacentHTML|outerHTML\s*=/', $js), 'no HTML from strings');
    T::ok(str_contains($js, "removeAttribute('hidden')") || str_contains($js, 'el.hidden = false'), 'script shows the bar');
    T::ok(str_contains($css, '.sd-tabfilter[hidden]'), 'hidden wins over display:flex');
    foreach (['templates/computers.html.twig', 'templates/cves.html.twig', 'templates/partials/report_body.html.twig'] as $f) {
        T::ok(str_contains((string) file_get_contents($dir . '/' . $f), 'sd-table--zebra'), 'two-tone: ' . $f);
    }
});

T::test('computer tab: Debian/Ubuntu packages only vouched for by GLPI are "source not checked"', function () {
    $rows = [
        ['software' => 'docker-ce', 'version' => '5:27.3.1-1~ubuntu.24.04~noble', 'computers' => 3],
        ['software' => 'zentyal-core', 'version' => '8.1.4', 'computers' => 1],
        ['software' => '7-Zip 26.06 (x64)', 'version' => '26.06', 'computers' => 5],
    ];
    $b = new GlpiPlugin\Softwaredeck\ReportBuilder([], GlpiPlugin\Softwaredeck\Settings::defaults(), [], NOW);
    $items = $b->buildOverview($rows, null)['items'];
    $ubuntu = ['os' => 'Ubuntu', 'osversion' => '24.04.5 LTS (Noble Numbat)'];
    $view = GlpiPlugin\Softwaredeck\ReportBuilder::buildComputerSoftware([
        ['software' => 'docker-ce', 'version' => '5:27.3.1-1~ubuntu.24.04~noble'] + $ubuntu,
        ['software' => 'zentyal-core', 'version' => '8.1.4'] + $ubuntu,
    ], $items);
    T::eq(count($view['unchecked']), 2, 'docker and zentyal: not checked');
    T::eq($view['kpi']['unchecked'], 2);
    T::eq($view['kpi']['ok'], 0, 'not counted as up to date');
    $win = GlpiPlugin\Softwaredeck\ReportBuilder::buildComputerSoftware([
        ['software' => '7-Zip 26.06 (x64)', 'version' => '26.06', 'os' => 'Microsoft Windows 11 Pro', 'osversion' => '25H2'],
    ], $items);
    T::eq($win['kpi']['ok'], 1, 'Windows: GLPI comparison stays up to date (*)');
    T::eq($win['kpi']['unchecked'], 0);
});

T::test('computer tab: source column, copy, reset, clear, remembered button, inventory age', function () {
    $dir = $GLOBALS['SD_ROOT'];
    $tpl = (string) file_get_contents($dir . '/templates/tab_computer.html.twig');
    $js  = (string) file_get_contents($dir . '/public/js/softwaredeck.js');
    $tab = (string) file_get_contents($dir . '/src/ItemTab.php');
    T::eq(substr_count($tpl, "<th>{{ __('Source', 'softwaredeck') }}</th>"), 2);
    T::ok(str_contains($tpl, 'data-sd-name="{{ line.raw }}"'), 'name for copying');
    T::ok(str_contains($tpl, 'data-sd-filter-reset=".sd-tabsw" data-sd-filter-local hidden'), 'reset hidden until a filter is active');
    T::ok(str_contains($tpl, 'data-sd-remember="tabflag"'), 'button choice remembered');
    T::ok(str_contains($tpl, "'flag': 'unchecked'"), 'button and group "source not checked"');
    foreach (['overview', 'computers', 'cves', 'partials/report_body', 'tab_computer'] as $t) {
        T::ok(str_contains((string) file_get_contents($dir . "/templates/$t.html.twig"), 'data-sd-clear-label'), 'x in ' . $t);
    }
    T::ok(str_contains($js, "/^[a-z]{1,20}$/.test(flag)"), 'stored value checked before use');
    T::ok(str_contains($js, 'x.textContent = '), 'x via textContent');
    T::ok(str_contains($js, "document.createElement('mark')"), 'hits marked with DOM nodes');
    T::ok(str_contains($tab, "'last_inventory_update', 'date_mod'"), 'inventory age from the computer record');
    T::ok(!preg_match('/\$DB|->update\(|->add\(/', $tab), 'tab writes nothing');
});
