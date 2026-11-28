<?php
// robustness. The NVD adds version data to only part of the new CVEs (since 2026), so
//  - actively exploited CVEs (CISA KEV) without NVD version data stay visible as a name hint in NVD mode,
//  - "0 CVE" is no longer shown as a green "all clear",
//  - products outside the exact check are shown as "not checked" (+ filter + coverage tile),
//  - OBS Studio is in the catalogue, the settings example was wrong.
// Run together with the other test files (helpers: test_settings_report.php, fixtures.php).
use GlpiPlugin\Softwaredeck\{NvdCatalog, ReportBuilder, ReportFilters, Settings, VersionEvaluator, VulnMatcher};

// NVD mode is only active when the NVD copy holds any data at all: one unrelated PHP record makes it so.
function nvd_on(array $extra = []): array
{
    return array_merge([nvd_cve('CVE-2026-7001', 5.0, '2026-03-01', [nvd_match('php:php', ['versionEndExcluding' => '8.2.30'])])], $extra);
}

const NPP_KEYS = ['notepad-plus-plus:notepad++', 'php:php'];

function npp_rows(): array
{
    return [
        ['software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.9.1', 'computers' => 111],
        ['software' => 'Notepad++ (64-bit x64)', 'version' => '8.9.1',   'computers' => 5],
        ['software' => 'Notepad++ (64-bit x64)', 'version' => '8.8.9',   'computers' => 14],
    ];
}

function npp_kev(string $cve = 'CVE-2025-99001'): array
{
    return [['cve' => $cve, 'vendor' => 'Notepad++', 'product' => 'Notepad++', 'name' => 'Notepad++ Updater Download of Code Without Integrity Check',
             'date_added' => '2026-09-01', 'due' => '2026-09-22', 'ransomware' => false, 'description' => 'x']];
}

T::test('KEV safety net: exploited CVE without NVD version data stays visible in NVD mode', function () {
    // the NVD copy has NO record of CVE-2025-99001 (not analysed): without the safety net the report would say "0 CVE"
    [, $r] = build_report(npp_rows(), nvd_on(), NPP_KEYS, ['kev' => npp_kev()]);
    $it = $r['items'][0];
    T::eq($it['cve_mode'], 'nvd', 'still the exact mode');
    T::eq($it['cve_total'], 0, 'nothing known by version');
    T::eq($it['kev_extra_count'], 1);
    T::eq($it['kev_extra'][0]['cve'], 'CVE-2025-99001');
    $v = array_column($it['versions'], null, 'version');
    T::eq($v['8.9.9.1']['cve_hint'], false, 'newest version: probably patched');
    T::eq($v['8.9.9.1']['cve_risk'], false);
    T::eq($v['8.9.1']['cve_hint'], true, 'not the newest: possibly affected');
    T::eq($v['8.9.1']['cve_risk'], true);
    T::eq($v['8.8.9']['cve_hint'], true);
    T::eq($v['8.9.1']['cve_count'], 0, 'the hint is not an exact finding');
    T::eq($it['cve_risk'], 5 + 14, 'computers possibly affected');
    T::eq($r['kpi']['cve_installations'], 19);
    T::eq($r['kpi']['cve_products'], 1);
    // does not turn anything orange or red by itself
    T::eq($v['8.9.9.1']['status'], VersionEvaluator::CURRENT);
    T::eq($it['cve_affected'], 0);
});

T::test('KEV safety net: not used when the NVD knows the CVE for this product', function () {
    // CVE is in the NVD data of the product, but the installed versions are not in its range
    $items = [nvd_cve('CVE-2025-99001', 8.8, '2026-01-10', [nvd_match('notepad-plus-plus:notepad++', ['versionEndExcluding' => '8.0'])], ['kev' => true])];
    [, $r] = build_report(npp_rows(), nvd_on($items), NPP_KEYS, ['kev' => npp_kev()]);
    $it = $r['items'][0];
    T::eq($it['kev_extra_count'], 0, 'NVD has version data: it decides');
    T::eq($it['cve_risk'], 0);
    T::eq($it['cve_total'], 0);
    // a CVE the NVD knows only for ANOTHER product is still "no version data" for this one
    $other = [nvd_cve('CVE-2025-99001', 8.8, '2026-01-10', [nvd_match('php:php', ['versionEndExcluding' => '8.2.30'])], ['kev' => true])];
    [, $r2] = build_report(npp_rows(), nvd_on($other), NPP_KEYS, ['kev' => npp_kev()]);
    T::eq($r2['items'][0]['kev_extra_count'], 1);
});

T::test('KEV safety net: exact finding and hint do not double count', function () {
    $items = [
        nvd_cve('CVE-2026-25926', 7.3, '2026-02-10', [nvd_match('notepad-plus-plus:notepad++', ['versionEndExcluding' => '8.9.2'])]),
        nvd_cve('CVE-2025-88001', 6.0, '2026-02-11', [nvd_match('notepad-plus-plus:notepad++', ['versionEndExcluding' => '8.9.2'])], ['kev' => true]),
    ];
    $kev = array_merge(npp_kev(), npp_kev('CVE-2025-88001'));
    [, $r] = build_report(npp_rows(), nvd_on($items), NPP_KEYS, ['kev' => $kev]);
    $it = $r['items'][0];
    T::eq($it['kev_extra_count'], 1, 'only the one without NVD data is a hint');
    T::eq($it['kev_extra'][0]['cve'], 'CVE-2025-99001');
    T::eq($it['cve_total'], 2);
    $v = array_column($it['versions'], null, 'version');
    T::eq($v['8.9.1']['cve_count'], 2);
    T::eq($v['8.9.1']['cve_kev'], 1);
    T::eq($v['8.9.9.1']['cve_risk'], false);
    T::eq($it['cve_risk'], 5 + 14, 'each computer once');
});

T::test('KEV safety net: only exact or manual name matches, never "similar", never without exact data', function () {
    $rows = [['software' => 'Google Chrome', 'version' => '120.0.1', 'computers' => 3], ['software' => 'Google Chrome', 'version' => '131.0.9', 'computers' => 1]];
    $kev  = [['cve' => 'CVE-2025-77001', 'vendor' => 'Google', 'product' => 'Chromium V8', 'name' => 'V8 type confusion', 'date_added' => '2026-09-01',
              'due' => '2026-09-22', 'ransomware' => false, 'description' => 'x']];
    [, $r] = build_report($rows, nvd_on([nvd_cve('CVE-2026-7002', 5.0, '2026-03-01', [nvd_match('google:chrome', ['versionEndExcluding' => '100'])])]), ['google:chrome', 'php:php'], ['kev' => $kev]);
    $it = $r['items'][0];
    T::eq($it['cve_mode'], 'nvd');
    T::eq($it['kev_extra_count'], 0, 'a similar name match is too uncertain for this');
    // data of the product not complete: no exact mode, the old KEV hint mode as before
    [, $r2] = build_report(npp_rows(), nvd_on(), NPP_KEYS, ['kev' => npp_kev(), 'loaded' => []]);
    $it2 = $r2['items'][0];
    T::eq($it2['cve_mode'], 'kev');
    T::eq($it2['kev_extra_count'], 0);
    T::eq($it2['cve_risk'], 5 + 14, 'same result as without a NVD record');
});

T::test('VulnMatcher::knowsCve', function () {
    $items = [nvd_cve('CVE-2026-1001', 7.0, '2026-01-01', [nvd_match('notepad-plus-plus:notepad++', ['versionEndExcluding' => '8.9.2'])]),
              nvd_cve('CVE-2026-1002', 7.0, '2026-01-01', [])];
    $m = new VulnMatcher(snapshot_of($items, ['notepad-plus-plus:notepad++'], ['notepad-plus-plus:notepad++'], []));
    $p = NvdCatalog::resolve('Notepad++ (64-bit x64)');
    T::ok($m->knowsCve($p, 'CVE-2026-1001'));
    T::no($m->knowsCve($p, 'CVE-2026-1002'), 'record without ranges');
    T::no($m->knowsCve($p, 'CVE-2026-4040'), 'unknown CVE');
    T::no($m->knowsCve(['cpe' => ['php:php']], 'CVE-2026-1001'), 'other product');
});

T::test('Filter "not checked": products outside the exact check', function () {
    $rows = array_merge(npp_rows(), [['software' => 'Mystery Tool', 'version' => '1.0', 'computers' => 4]]);
    [, $all] = build_report($rows, nvd_on(), NPP_KEYS);
    T::eq($all['kpi']['software'], 2);
    T::eq($all['kpi']['cve_checked'], 1);
    $names = array_column($all['items'], 'name');
    sort($names);
    T::eq($names, ['Mystery Tool', 'Notepad++ (64-bit x64)']);
    [, $un] = build_report($rows, nvd_on(), NPP_KEYS, ['show' => 'unchecked']);
    T::eq(array_column($un['items'], 'name'), ['Mystery Tool']);
    T::eq($un['items'][0]['cve_mode'], 'none');
    T::eq($un['kpi']['cve_checked'], 1, 'the tile counts all, not only the filtered');
    T::eq(ReportFilters::fromArray(['show' => 'unchecked'])->show, 'unchecked');
    T::eq(ReportFilters::fromArray(['show' => 'bogus'])->show, 'all');
});

T::test('OBS Studio is in the catalogue', function () {
    $key = static fn (string $n): ?string => NvdCatalog::resolve($n)['key'] ?? null;
    T::eq($key('OBS Studio'), 'obs');
    T::eq($key('obs-studio'), 'obs');
    T::eq($key('OBS Studio 31.0.2'), 'obs');
    T::eq($key('OBS Studio (64-bit)'), 'obs');
    T::eq($key('obs-studio-plugins'), null);
    T::eq($key('OBS'), null);
    T::eq($key('OBS Studio Portable'), null);
    T::eq(NvdCatalog::resolve('OBS Studio')['cpe'], ['obsproject:obs_studio']);
    T::ok(in_array('obsproject:obs_studio', NvdCatalog::requiredKeys(), true));
    T::ok(NvdCatalog::isValidCpe('obsproject:obs_studio'));
    T::eq(NvdCatalog::escapeCpe('obsproject:obs_studio'), 'obsproject:obs_studio', 'underscore needs no escaping');
});

T::test('Settings page example: the right side has no backslashes (the plugin escapes it itself)', function () {
    $tpl = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/config.html.twig');
    preg_match_all('~<code>([^<]*=&gt;[^<]*)</code>~', $tpl, $m);
    T::ok(count($m[1]) >= 2, 'examples found');
    foreach ($m[1] as $example) {
        $parts = explode('=&gt;', $example);
        $cpe   = strtolower(trim($parts[1] ?? ''));
        if ($cpe === 'vendor:product' || !str_contains($example, 'foo') && !str_contains($example, 'Notepad')) {
            continue;
        }
        T::ok(NvdCatalog::isValidCpe($cpe), 'the example would be accepted: ' . $cpe);
    }
    T::no(NvdCatalog::isValidCpe('notepad-plus-plus:notepad\\+\\+'), 'with backslashes it is rejected');
    T::ok(NvdCatalog::isValidCpe('notepad-plus-plus:notepad++'));
});

T::test('Display: no green "all clear" for 0 CVE, honest texts and notes (static checks)', function () {
    $root = $GLOBALS['SD_ROOT'];
    $mac  = (string) file_get_contents($root . '/templates/partials/macros.html.twig');
    $cve  = (string) file_get_contents($root . '/templates/partials/cve_section.html.twig');
    $ov   = (string) file_get_contents($root . '/templates/overview.html.twig');
    $ctl  = (string) file_get_contents($root . '/src/Controller/OverviewController.php');
    T::no(str_contains($mac, '✓ 0 CVE'), 'no check mark before 0 CVE (macros)');
    T::no(str_contains($cve, '✓ {{ __(\'No known'), 'no green sentence (card)');
    T::no(preg_match('~sd-text-success[^>]*>[^<]*0 CVE~', $mac . $cve) === 1, '0 CVE is never green');
    T::contains($mac, "__('not checked', 'softwaredeck')", 'overview cell says "not checked"');
    T::contains($cve, 'does not mean "safe"', 'permanent note about NVD data gaps in the NVD card');
    T::contains($cve, 'r.kev_extra', 'extra table for KEV entries without NVD data');
    T::contains($ov, "__('Checked for vulnerabilities'", 'coverage tile');
    T::contains($ov, 'kpi.cve_checked ~', 'tile shows X / Y');
    T::contains($ctl, "__('not checked', 'softwaredeck')", 'CSV says "not checked"');
    // the hint badge text is plain text via Twig autoescape (no |raw anywhere)
    foreach ([$mac, $cve, $ov] as $t) {
        T::no(str_contains($t, '|raw'), 'no |raw');
    }
});

T::test('Coverage tile counts the right things', function () {
    $rows = array_merge(npp_rows(), [['software' => 'Mystery Tool', 'version' => '1.0', 'computers' => 4], ['software' => 'Other Tool', 'version' => '2.0', 'computers' => 1]]);
    [, $r] = build_report($rows, nvd_on(), NPP_KEYS);
    T::eq($r['kpi']['software'], 3);
    T::eq($r['kpi']['cve_checked'], 1);
    // skipped product is NOT counted as checked
    [, $r2] = build_report($rows, nvd_on(), NPP_KEYS, ['loaded' => ['php:php'], 'skipped' => ['notepad-plus-plus:notepad++']]);
    T::eq($r2['kpi']['cve_checked'], 0);
});
