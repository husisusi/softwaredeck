<?php
// Classic look: square stickers, flat light colours, square bars with a solid fill (no gaps), no glow.
// The classic block sits at the end of the stylesheet, so it wins over the older rules.

T::test('classic look: block at the end, square corners, solid square bars, pulse without glow', function () {
    $css = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/public/css/softwaredeck.css');
    $pos = strpos($css, 'Classic look:');
    T::ok($pos !== false, 'classic block present');
    $tail = substr($css, (int) $pos);
    T::ok(str_contains($tail, '--sd-radius: 2px;'), 'small radius');
    // the only round thing: the loading circle (like GLPI's spinner), on request
    $noLoading = preg_replace('/\.sd-loading__circle \{[^}]*\}/', '', $tail);
    T::ok(!str_contains($noLoading, '999px') && !str_contains($noLoading, '50%;'), 'nothing round in the classic block');
    T::ok(!str_contains($tail, 'repeating-linear-gradient') && !str_contains($tail, '.sd-bar::after'), 'no lines inside the bars');
    T::ok(str_contains($tail, '.sd-page .sd-bar { height: 1.25rem; gap: 0; }'), 'segments without gaps');
    T::ok(str_contains($tail, '.sd-bg-success   { background: color-mix(in srgb, var(--sd-success) 72%, #fff); }'), 'fill a little lighter than the base colour');
    T::ok(str_contains($tail, 'print-color-adjust: exact'), 'bars also print');
    // the last @keyframes sd-pulse wins: opacity only, no glow
    $last = substr($css, (int) strrpos($css, '@keyframes sd-pulse'));
    $last = substr($last, 0, (int) strpos($last, "}\n}") + 3);
    T::ok(!str_contains($last, 'box-shadow'), 'pulse has no glow');
    // "action required" stays visible inside the dark frame
    T::ok(str_contains($tail, ':is(.sd-bar, .sd-versions__track) .sd-bg-critical'), 'critical segment visible in the dark frame');
    // the solid red CVE sticker is light now, with a darker text
    T::ok((bool) preg_match('/\.sd-badge--cve[^{]*\{[^}]*color-mix\(in srgb, var\(--sd-danger\) 75%/', $tail), 'cve sticker light');
});

T::test('long status words in the version list wrap inside their column', function () {
    $css = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/public/css/softwaredeck.css');
    T::contains($css, '.sd-page .sd-versions__row > * { min-width: 0; }');
    T::contains($css, '.sd-page .sd-versions__badge .sd-badge { white-space: normal; max-width: 100%; overflow-wrap: anywhere;');
    // the wrap rule must come after the general badge rule (nowrap), so it wins
    T::ok(strrpos($css, '.sd-versions__badge .sd-badge') > strpos($css, 'white-space: nowrap;'), 'order');
});

T::test('overview: narrower status column, "All software" framed and light red', function () {
    $root = $GLOBALS['SD_ROOT'];
    $css = (string) file_get_contents($root . '/public/css/softwaredeck.css');
    T::contains($css, '.sd-page .sd-col-bar { width: 20%; min-width: 9rem; }');
    T::contains((string) file_get_contents($root . '/templates/overview.html.twig'), 'sd-table sd-table--overview" id="sd-overview-table"');
    $back = substr($css, (int) strrpos($css, '.sd-page .sd-back {'));
    T::contains($back, 'border: 1px solid color-mix(in srgb, var(--sd-danger) 45%, var(--sd-surface));');
    foreach (['report', 'computers', 'cves'] as $t) {
        T::contains((string) file_get_contents($root . '/templates/' . $t . '.html.twig'), '<a class="sd-back" href="{{ sd_urls.overview }}">');
    }
});
