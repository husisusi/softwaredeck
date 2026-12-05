<?php
// Filter card: search always visible with "x", other fields under "Advanced search", chips for
// active filters. Behaviour in a real browser: dev/tools/browser_check.py.
use GlpiPlugin\Softwaredeck\FilterState;

T::test('filter card: markup contract', function () {
    $f = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/filter_form.html.twig');
    $adv = strpos($f, 'data-sd-advanced data-sd-open');
    T::ok($adv !== false, 'advanced panel');
    T::ok(strpos($f, 'name="search"') < $adv, 'search field outside the folded panel');
    T::ok(strpos($f, 'name="os"') > $adv && strpos($f, 'name="entities_id"') === false && strpos($f, "name: 'entities_id'") > $adv, 'other fields inside');
    T::contains($f, 'data-sd-clear-submit');
    T::contains($f, 'data-sd-nojs-only');
    T::contains($f, 'data-sd-js-only hidden');
    // always folded when a page loads (also after a search with advanced filters); the chips show what is set
    T::contains($f, 'data-sd-advanced data-sd-open="0"');
    $js = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/public/js/softwaredeck.js');
    T::contains($js, "set(false);\n      // Esc in the panel folds it");
    T::contains($f, 'filters.toQuery(base|merge(c.off))|url_encode');
    T::ok(!str_contains($f, '<details'), 'no more folded card: search always visible');
    T::ok(!str_contains($f, '|raw'), 'escaped output');
});

T::test('filter card: chip link (sd_form, value left out) clears the remembered value', function () {
    $session = [];
    FilterState::resolve(['sd_form' => 'overview', 'os' => 'linux', 'search' => 'java'], $session);
    T::eq($session[FilterState::SESSION_KEY]['os'] ?? null, 'linux');
    $r = FilterState::resolve(['sd_form' => 'overview', 'search' => 'java'], $session);
    T::eq($r['os'] ?? '', '', 'chip "x": os gone');
    T::eq($r['search'] ?? '', 'java', 'search kept');
    $r = FilterState::resolve([], $session);
    T::eq($r['os'] ?? '', '', 'also on the next visit');
});
