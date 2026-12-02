<?php
// Better search: "linux" in the OS field finds every Linux distribution, like a text field search.
use GlpiPlugin\Softwaredeck\{FilterState, ReportBuilder, ReportFilters, SearchTerms, Settings, SoftwareRepository, VersionEvaluator};

T::test('SearchTerms: words, -exclude, "phrase", *, CVE', function () {
    $t = SearchTerms::parse('  Java  -runtime "visual c++" php*-fpm CVE-2026-1234 cve-2025-0001 ');
    T::eq($t->words, ['java', 'visual c++', 'php*-fpm', 'cve-2025-0001'], 'only the first CVE number is the CVE filter');
    T::eq($t->without, ['runtime']);
    T::eq($t->cve, 'CVE-2026-1234');
    T::eq(SearchTerms::parse('cve-2026-1234')->cve, 'CVE-2026-1234', 'lower case CVE');
    T::eq(SearchTerms::parse('-CVE-2026-1234')->cve, null, 'an excluded CVE is no CVE filter');
    T::ok(SearchTerms::parse('   ')->isEmpty());
    T::ok(SearchTerms::parse('- * ** ""')->isEmpty(), 'nothing searchable');
    T::eq(count(SearchTerms::parse(implode(' ', range(1, 30)))->words), SearchTerms::MAX_TERMS, 'at most 8 terms');
    T::eq(SearchTerms::parse("a\x00b\nc")->words, ['a', 'b', 'c'], 'control characters are spaces');
    // LIKE: user % and _ are literal, * is the only wildcard
    T::eq(SearchTerms::like('php*-fpm'), '%php%-fpm%');
    T::eq(SearchTerms::like('100%_x'), '%100\%\_x%');
    T::eq(SearchTerms::like('a\\b'), '%a\\\\b%');
    // OS groups
    T::ok(in_array('ubuntu', SearchTerms::osAlternatives('linux'), true));
    T::ok(in_array('rocky', SearchTerms::osAlternatives('linux'), true));
    T::eq(SearchTerms::osAlternatives('windows 11'), ['windows 11']);
    // the same rules in PHP
    $linux = SearchTerms::parse('linux');
    foreach (['Ubuntu', 'Debian GNU/Linux', 'Linux Mint', 'Rocky Linux', 'AlmaLinux', 'Red Hat Enterprise Linux', 'openSUSE Leap', 'Raspbian GNU/Linux'] as $os) {
        T::ok($linux->matches($os, true), $os . ' is Linux');
    }
    foreach (['Microsoft Windows 11 Pro', 'macOS', 'FreeBSD'] as $os) {
        T::ok(!$linux->matches($os, true), $os . ' is no Linux');
    }
    T::ok(SearchTerms::parse('linux -mint')->matches('Ubuntu', true));
    T::ok(!SearchTerms::parse('linux -mint')->matches('Linux Mint', true));
    T::ok(SearchTerms::parse('windows 11')->matches('Microsoft Windows 11 Pro', true));
    T::ok(!SearchTerms::parse('windows 11')->matches('Microsoft Windows 10 Pro', true));
    T::ok(SearchTerms::parse('php*-fpm')->matches('php8.2-fpm'));
});

/** All conditions of a WHERE tree that are LIKE values, flattened (for the checks). */
function sd_likes(mixed $w, array &$out): void
{
    if ($w instanceof \Glpi\DBAL\QuerySubQuery) {
        sd_likes($w->c, $out);
        return;
    }
    if (!is_array($w)) {
        return;
    }
    foreach ($w as $k => $v) {
        if (is_array($v) && ($v[0] ?? null) === 'LIKE' && is_string($k)) {
            $out[] = $k . ' ' . $v[1];
        } else {
            sd_likes($v, $out);
        }
    }
}

T::test('SoftwareRepository: OS text and software words as bound LIKE values', function () {
    $db   = new DBmysql();
    $repo = new SoftwareRepository($db);
    $repo->getVersionCounts(ReportFilters::fromArray(['os' => 'linux -mint', 'search' => 'java -runtime CVE-2026-1234']));
    $c = $db->seen[0];
    $likes = [];
    sd_likes($c['WHERE'], $likes);
    T::ok(in_array('glpi_softwares.name %java%', $likes, true), 'software word');
    T::ok(in_array('glpi_softwares.name %runtime%', $likes, true), 'excluded word (inside NOT)');
    T::ok(!in_array('glpi_softwares.name %cve-2026-1234%', $likes, true), 'the CVE number is not a name search');
    T::ok(in_array('glpi_operatingsystems.name %ubuntu%', $likes, true), 'linux group: ubuntu');
    T::ok(in_array('glpi_operatingsystems.name %debian%', $likes, true), 'linux group: debian');
    T::ok(in_array('glpi_operatingsystemversions.name %ubuntu%', $likes, true), 'also the OS version text');
    T::ok(in_array('glpi_operatingsystems.name %mint%', $likes, true), 'excluded OS');
    $json = json_encode($c['WHERE']);
    T::contains($json, '"NOT"');
    // the subquery: only SELECT, itemtype Computer, joined OS and OS version
    $sub = null;
    array_walk_recursive($c['WHERE'], static function ($v) use (&$sub) {
        if ($v instanceof \Glpi\DBAL\QuerySubQuery && isset($v->c['LEFT JOIN']['glpi_operatingsystems'])) {
            $sub = $v->c;
        }
    });
    T::ok($sub !== null, 'OS subquery');
    T::eq($sub['FROM'], 'glpi_items_operatingsystems');
    T::eq($sub['WHERE']['glpi_items_operatingsystems.itemtype'], 'Computer');
    T::eq(array_values(array_diff(array_keys($sub), ['SELECT', 'FROM', 'LEFT JOIN', 'WHERE'])), [], 'only SELECT');
    // no OS text: no subquery; percent signs from the user are literal
    $db->seen = [];
    $repo->getVersionCounts(ReportFilters::fromArray(['search' => '100%']));
    $likes = [];
    sd_likes($db->seen[0]['WHERE'], $likes);
    T::eq($likes, ['glpi_softwares.name %100\%%']);
});

T::test('ReportFilters and FilterState: os text kept, old OS id no longer remembered', function () {
    $f = ReportFilters::fromArray(['os' => str_repeat('x', 300) . "\n", 'search' => 'a']);
    T::eq(mb_strlen($f->os), 100);
    T::eq(ReportFilters::fromArray(['os' => ['array']])->os, '', 'only strings');
    T::eq(ReportFilters::fromArray(['os' => 'linux'])->toQuery()['os'], 'linux');
    T::ok(ReportFilters::fromArray(['os' => 'linux'])->isFiltered());
    T::ok(in_array('os', FilterState::KEYS, true));
    T::ok(!in_array('operatingsystems_id', FilterState::KEYS, true), 'the old drop-down value is not remembered any more');
    T::eq(ReportFilters::fromArray(['operatingsystems_id' => '7'])->osId, 7, 'old links still work');
});

T::test('CVE number in the search: only software with this CVE', function () {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, null, null, null, [], osv_snapshot(nginx_records()), null);
    $rows = [['software' => 'nginx', 'version' => '1.22.1-9+deb12u10', 'computers' => 2], ['software' => 'curl', 'version' => '7.88.1-10+deb12u12', 'computers' => 1]];
    $os   = [['software' => 'nginx', 'version' => '1.22.1-9+deb12u10', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 2],
             ['software' => 'curl', 'version' => '7.88.1-10+deb12u12', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 1]];
    $all = $b->buildOverview($rows, null, 'all', $os);
    T::eq(count($all['items']), 2);
    $hit = $b->buildOverview($rows, null, 'all', $os, 'CVE-2026-15176');
    T::eq(array_column($hit['items'], 'name'), ['nginx']);
    T::eq($b->buildOverview($rows, null, 'all', $os, 'CVE-2020-0001')['items'], [], 'unknown CVE: nothing');
    T::eq($hit['kpi'], $all['kpi'], 'the tiles keep showing the whole inventory');
    T::ok(ReportBuilder::itemHasCve(['vulns' => [['cve' => 'CVE-2026-1']], 'versions' => []], 'CVE-2026-1'));
    T::ok(ReportBuilder::itemHasCve(['kev' => [['cve' => 'CVE-2026-2']], 'versions' => []], 'CVE-2026-2'));
    T::ok(!ReportBuilder::itemHasCve(['vulns' => [['cve' => 'CVE-2026-10']], 'versions' => []], 'CVE-2026-1'), 'exact number');
});

T::test('wiring: form, cache key, shortcut', function () {
    $root = $GLOBALS['SD_ROOT'];
    $form = (string) file_get_contents($root . '/templates/partials/filter_form.html.twig');
    T::contains($form, 'name="os"');
    T::contains($form, '<datalist');
    T::contains($form, "filters.toQuery(base|merge({'os':");
    T::ok(!str_contains($form, "name: 'operatingsystems_id'"), 'drop-down replaced');
    T::contains((string) file_get_contents($root . '/src/Controller/AbstractPageController.php'), "'ostext' => \$f->os");
    T::contains((string) file_get_contents($root . '/src/Controller/AbstractPageController.php'), '$filters->searchTerms()->cve');
    $js = (string) file_get_contents($root . '/public/js/softwaredeck.js');
    T::contains($js, "ev.key !== '/'");
    T::contains($js, "tag === 'input' || tag === 'textarea'");
});
