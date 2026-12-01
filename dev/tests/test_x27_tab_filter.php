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
