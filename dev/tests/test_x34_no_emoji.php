<?php
// No emoji or symbol characters in what the plugin shows: icons are Tabler icons (as GLPI), sort marks are CSS.
// And every text of the templates has a German translation in de_DE.po (the .po must be rebuilt after text changes).

function sd_x34_files(string $root): array
{
    $out = [];
    foreach (['templates', 'src', 'public', 'locales'] as $dir) {
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/' . $dir, FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            if (preg_match('/\.(twig|php|js|css|po|pot)$/', $f->getFilename())) {
                $out[] = $f->getPathname();
            }
        }
    }
    sort($out);
    return $out;
}

T::test('no emoji or symbol characters in templates, code, styles and translations', function () {
    $root = $GLOBALS['SD_ROOT'];
    // arrows (U+2190-21FF), misc technical/symbols/dingbats (U+2300-27BF), enclosed (U+2460-24FF),
    // shapes and arrows (U+25A0-25FF, U+2B00-2BFF), emoji planes, variation selector 16
    $re = '/[\x{2190}-\x{21FF}\x{2300}-\x{27BF}\x{2460}-\x{24FF}\x{25A0}-\x{25FF}\x{2B00}-\x{2BFF}\x{1F000}-\x{1FAFF}\x{FE0F}]/u';
    $allowed = ['→'];   // a plain arrow in running text ("1.0 → 2.0") is typography, not an icon
    foreach (sd_x34_files($root) as $f) {
        $text = (string) file_get_contents($f);
        preg_match_all($re, $text, $m);
        $bad = array_values(array_diff(array_unique($m[0]), $allowed));
        T::eq($bad, [], 'symbols in ' . substr($f, strlen($root) + 1));
    }
});

T::test('icons are Tabler icons, decorative and hidden from screen readers', function () {
    $root  = $GLOBALS['SD_ROOT'];
    $macro = (string) file_get_contents($root . '/templates/partials/macros.html.twig');
    foreach (['check', 'alert-triangle', 'arrow-up', 'x', 'info-circle', 'refresh'] as $icon) {
        T::contains($macro, '<i class="ti ti-' . $icon . ' sd-ic" aria-hidden="true"></i>');
    }
    $ov = (string) file_get_contents($root . '/templates/overview.html.twig');
    T::contains($ov, '<i class="ti ti-flame sd-ic" aria-hidden="true"></i>');
    // the endoflife.date marker keeps a text for screen readers and print
    T::contains($macro, '<span class="sd-sr">endoflife.date</span>');
    $css = (string) file_get_contents($root . '/public/css/softwaredeck.css');
    T::contains($css, '.sd-page .sd-ic {');
});

T::test('every template text has a German translation', function () {
    $root = $GLOBALS['SD_ROOT'];
    $po   = (string) file_get_contents($root . '/locales/de_DE.po');
    preg_match_all('/^msgid "((?:[^"\\\\]|\\\\.)*)"$/m', $po, $m);
    $ids = array_flip(array_map('stripcslashes', $m[1]));
    $missing = [];
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/templates', FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) {
        $t = (string) file_get_contents($f->getPathname());
        preg_match_all("/__\\('((?:[^'\\\\]|\\\\.)*)',\\s*'softwaredeck'\\)/", $t, $mm);
        foreach ($mm[1] as $s) {
            $s = str_replace("\\'", "'", $s);
            if (!isset($ids[$s])) {
                $missing[] = $s;
            }
        }
    }
    T::eq(array_values(array_unique($missing)), []);
});
