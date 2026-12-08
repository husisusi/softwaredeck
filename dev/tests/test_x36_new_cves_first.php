<?php
// A CVE published yesterday must not wait a day behind hundreds of older records, and the CVE view
// must never say "not affected" for a CVE the plugin has no versions of.
// Uses FakeCna, cna_feed(), C3_NOW (test_x09) and tv_record()/tv_rows() (test_x35).

use GlpiPlugin\Softwaredeck\CnaFeed;
use GlpiPlugin\Softwaredeck\NvdFeed;
use GlpiPlugin\Softwaredeck\VulnMatcher;

function x36_rec(string $p, int $f, string $k = 'teamviewer:teamviewer'): array
{
    return ['k' => $k, 's' => 7.5, 'v' => '3.1', 'p' => $p, 'd' => 'x', 'r' => [], 'src' => '', 'f' => $f];
}

T::test('CnaFeed::todo: all never fetched records, newest CVE first; re-fetches capped', function () {
    $now  = C3_NOW;
    $cves = [];
    for ($i = 1; $i <= 600; $i++) {          // never fetched, published over 600 days
        $cves[sprintf('CVE-2025-%05d', $i)] = x36_rec(gmdate('Y-m-d', $now - (700 - $i) * 86400), 0);
    }
    for ($i = 1; $i <= 500; $i++) {          // fetched 8 days ago: due again
        $cves[sprintf('CVE-2024-%05d', $i)] = x36_rec('2024-06-01', $now - 8 * 86400);
    }
    $cves['CVE-2024-99999'] = x36_rec('2024-06-01', $now - 3600);          // fresh: not again
    $cves['CVE-2026-125690'] = x36_rec('2026-11-24', 0);                    // newest, added last
    $todo = CnaFeed::todo($cves, $now);
    T::eq($todo[0], 'CVE-2026-125690', 'newest first, even when it was found last');
    T::eq(count($todo), 601 + CnaFeed::MAX_FETCH_RUN, 'every new record (more than 400) + 400 re-fetches');
    T::no(in_array('CVE-2024-99999', $todo, true));
    T::eq($todo[1], 'CVE-2025-00600', 'then by publication date, newest first');
    T::eq(array_slice($todo, 0, 601), array_values(array_filter($todo, static fn (string $id): bool => $cves[$id]['f'] === 0)), 'new records before re-fetches');
});

T::test('CnaFeed: records left over after a run are fetched at once, without a new discovery', function () {
    $dir   = fresh_dir('cna-x36');
    array_map('unlink', glob($dir . '/*') ?: []);
    $fake  = new FakeCna();
    $clock = C3_NOW;
    $old   = ['pv' => CnaFeed::PARSER_VERSION, 'cves' => [
        'CVE-2026-10001' => x36_rec('2026-03-01', 0),
        'CVE-2026-10002' => x36_rec('2026-02-01', $clock - 3600),
        'CVE-2026-125690' => x36_rec('2026-11-24', 0),
    ]];
    file_put_contents($dir . '/cna-data.json', json_encode($old));
    // state of a run that just ended (discovery 1 hour ago, idle)
    file_put_contents($dir . '/cna-state.json', json_encode(['v' => 1, 'phase' => 'idle', 'discovered_at' => $clock - 3600, 'next_allowed' => $clock - 10]));
    $fake->records['CVE-2026-125690'] = tv_record(tv_rows(), 'CVE-2026-125690');
    $feed = cna_feed($fake, $clock, $dir);
    T::ok($feed->isDue(), 'not fetched records -> due, before the next daily discovery');
    cna_run($feed, $clock);
    T::eq($fake->urls[0] ?? '', CnaFeed::RECORD_URL . 'cves/2026/125xxx/CVE-2026-125690.json', 'newest record first, no NVD keyword search');
    T::eq(array_filter($fake->urls, static fn (string $u): bool => str_starts_with($u, NvdFeed::BASE)), [], 'no new discovery');
    T::eq(count($fake->urls), 2, 'the two never fetched records, not the fresh one');
    $snap = $feed->snapshot();
    T::ok(isset($snap['CVE-2026-125690']), 'TeamViewer CVE has versions now');
    T::ok(in_array(['15.65', '15.84.7', 0], $snap['CVE-2026-125690']['r']['teamviewer:teamviewer'] ?? [], true), 'main range up to the fix 15.84.7');
    T::no($feed->isDue(), 'nothing left: idle until the next discovery');
    T::eq(array_keys($feed->withoutVersions()), ['CVE-2026-10001', 'CVE-2026-10002'], '404 (not in cvelistV5 yet) and an old record without versions');
});

T::test('VulnMatcher::recordState: versions / no versions / unknown', function () {
    $m = new VulnMatcher(['records' => [
        'CVE-2026-1' => ['s' => 9.8, 'v' => '3.1', 'p' => '2026-01-01', 'd' => '', 'k' => 0, 'r' => ['teamviewer:teamviewer' => [[null, '15.84.7', 0]]]],
        'CVE-2026-2' => ['s' => 9.8, 'v' => '3.1', 'p' => '2026-01-01', 'd' => '', 'k' => 0, 'r' => []],
        'CVE-2026-3' => ['s' => 9.8, 'v' => '3.1', 'p' => '2026-01-01', 'd' => '', 'k' => 0, 'r' => ['teamviewer:teamviewer' => []]],
    ], 'loaded' => ['teamviewer:teamviewer'], 'skipped' => []], [], [], [], 1095, NOW);
    T::eq($m->recordState('CVE-2026-1'), 'versions');
    T::eq($m->recordState('CVE-2026-2'), 'no_versions');
    T::eq($m->recordState('CVE-2026-3'), 'no_versions');
    T::eq($m->recordState('CVE-2026-125690'), 'unknown');
});

T::test('CVE view: green "not affected" only with version data', function () {
    $root = $GLOBALS['SD_ROOT'];
    $t = (string) file_get_contents($root . '/templates/cves.html.twig');
    T::contains($t, "{% if detail is null and cve_state == 'versions' %}");
    T::contains($t, "{% elseif detail is null and cve_state == 'no_versions' %}");
    T::contains($t, 'data-sd-cve-state="{{ cve_state|default(\'unknown\') }}"');
    // the green sentence appears exactly once, in the "versions" branch
    T::eq(substr_count($t, 'No software in your inventory is affected by this CVE'), 1);
    $c = (string) file_get_contents($root . '/src/Controller/CveController.php');
    T::contains($c, "\$cveState = \$builder->cveDataState(\$cve);");
    T::contains($c, "isset(CnaFeed::fromSettings()->withoutVersions()[\$cve])");
    T::contains($c, "'cve_state'    => \$cveState,");
});
