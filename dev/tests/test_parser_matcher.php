<?php
use GlpiPlugin\Softwaredeck\{NvdParser, VulnMatcher, NvdCatalog, Cvss};


T::test('NvdParser: one CPE page', function () {
    $wanted = ['oracle:jdk' => true, 'php:php' => true];
    $long   = str_repeat('Lorem ipsum dolor ', 40) . "\x07control";
    $page = nvd_page([
        nvd_cve('CVE-2024-0001', 9.8, '2024-01-15', [nvd_match('oracle:jdk', ['versionStartIncluding' => '17.0.0', 'versionEndExcluding' => '17.0.10'])], ['desc' => $long]),
        nvd_cve('CVE-2024-0002', 5.3, '2024-02-01', [nvd_match('other:product', ['versionEndExcluding' => '2.0'])]),         // not ours
        nvd_cve('CVE-2024-0003', 7.5, '2024-02-02', [nvd_match('php:php', ['versionEndIncluding' => '8.2.10'])]),
        nvd_cve('CVE-2024-0004', 6.0, '2024-02-03', [nvd_match('php:php', ['versionEndExcluding' => '8.1'], '*')], ['status' => 'Rejected']),
        nvd_cve('CVE-2024-0005', 8.1, '2024-02-04', [['vulnerable' => false] + nvd_match('php:php', ['versionEndExcluding' => '8.1'])]),  // "running on" entry, not vulnerable
        ['cve' => ['id' => '<script>', 'vulnStatus' => 'Analyzed']],                                                          // invalid id
        'garbage',
        nvd_cve('CVE-2024-0006', null, '2024-03-01', [nvd_match('php:php', ['versionEndExcluding' => '8.0.1'])]),             // not rated yet
    ], 8);
    $r = NvdParser::parsePage($page, 'cpe', $wanted);
    T::eq($r['total'], 8);
    T::eq($r['count'], 8);
    T::eq(array_keys($r['upserts']), ['CVE-2024-0001', 'CVE-2024-0003', 'CVE-2024-0006']);
    T::eq($r['deletes'], ['CVE-2024-0004'], 'rejected CVEs are removed');
    $a = $r['upserts']['CVE-2024-0001'];
    T::eq($a['s'], 9.8);
    T::eq($a['v'], '3.1');
    T::eq($a['p'], '2024-01-15');
    T::eq($a['k'], 0);
    T::eq($a['r'], ['oracle:jdk' => [['17.0.0', '17.0.10', 0]]]);
    T::ok(mb_strlen($a['d']) <= 300, 'description is shortened');
    T::no(str_contains($a['d'], "\x07"), 'control characters are removed');
    T::eq($r['upserts']['CVE-2024-0003']['r'], ['php:php' => [[null, '8.2.10', 2]]], 'end inclusive = flag 2');
    T::eq($r['upserts']['CVE-2024-0006']['s'], null);
});

T::test('NvdParser: score preference and CPE details', function () {
    $wanted = ['oracle:jdk' => true];
    $both = nvd_cve('CVE-2024-1000', 5.0, '2024-01-01', [nvd_match('oracle:jdk', ['versionEndExcluding' => '9'])], ['metric' => 'cvssMetricV2', 'cvss' => '2.0']);
    $both['cve']['metrics']['cvssMetricV31'] = [['type' => 'Secondary', 'cvssData' => ['version' => '3.1', 'baseScore' => 9.1]]];
    $both['cve']['metrics']['cvssMetricV40'] = [['type' => 'Primary', 'cvssData' => ['version' => '4.0', 'baseScore' => 9.3]]];
    $r = NvdParser::parsePage(nvd_page([$both]), 'cpe', $wanted);
    T::eq($r['upserts']['CVE-2024-1000']['s'], 9.1, 'CVSS 3.1 wins over 4.0 and 2.0');

    $v2 = nvd_cve('CVE-2024-1001', 9.8, '2024-01-01', [nvd_match('oracle:jdk', ['versionEndExcluding' => '9'])], ['metric' => 'cvssMetricV2', 'cvss' => '2.0']);
    $r = NvdParser::parsePage(nvd_page([$v2]), 'cpe', $wanted);
    T::eq($r['upserts']['CVE-2024-1001']['v'], '2.0');

    // Oracle writes the update separately: version "1.8.0", update "update_391"
    $one = nvd_cve('CVE-2024-1002', 7.4, '2024-01-01', [nvd_match('oracle:jdk', [], '1.8.0', 'update_391'), nvd_match('oracle:jdk', [], '-', '*')]);
    $r = NvdParser::parsePage(nvd_page([$one]), 'cpe', $wanted);
    T::eq($r['upserts']['CVE-2024-1002']['r'], ['oracle:jdk' => [['1.8.0_391', '1.8.0_391', 4]]], 'single version, "-" ignored');

    // operating system entries (part "o") and broken ranges are ignored
    $os = nvd_cve('CVE-2024-1003', 7.4, '2024-01-01', [
        ['vulnerable' => true, 'criteria' => 'cpe:2.3:o:oracle:jdk:*:*:*:*:*:*:*:*'],
        nvd_match('oracle:jdk', ['versionEndExcluding' => '1; DROP TABLE']),
    ]);
    $r = NvdParser::parsePage(nvd_page([$os]), 'cpe', $wanted);
    T::eq($r['upserts'], [], 'nothing usable = nothing stored');
});

T::test('NvdParser: modes and bad input', function () {
    $wanted = ['php:php' => true];
    $items = [
        nvd_cve('CVE-2024-2001', 9.8, '2024-01-01', [], ['kev' => true]),                                              // only in KEV
        nvd_cve('CVE-2024-2002', 5.0, '2024-01-01', [nvd_match('other:thing', ['versionEndExcluding' => '2'])]),       // unrelated
        nvd_cve('CVE-2024-2003', 5.0, '2024-01-01', [nvd_match('php:php', ['versionEndExcluding' => '8.3'])]),
    ];
    $kev = NvdParser::parsePage(nvd_page($items), 'kev', $wanted);
    T::eq(array_keys($kev['upserts']), ['CVE-2024-2001', 'CVE-2024-2002', 'CVE-2024-2003'], 'KEV mode keeps every CVE');
    T::eq($kev['upserts']['CVE-2024-2001']['k'], 1);
    $delta = NvdParser::parsePage(nvd_page($items), 'delta', $wanted);
    T::eq(array_keys($delta['upserts']), ['CVE-2024-2001', 'CVE-2024-2003'], 'delta keeps KEV and matching CVEs');
    T::eq($delta['deletes'], ['CVE-2024-2002'], 'delta removes CVEs that no longer match');
    T::eq(NvdParser::parsePage(['foo' => 'bar'], 'cpe', $wanted), null);
    T::eq(NvdParser::parsePage(['vulnerabilities' => [], 'totalResults' => '5'], 'cpe', $wanted), null, 'total must be an integer');
    T::eq(NvdParser::parsePage(['vulnerabilities' => 'x', 'totalResults' => 1], 'cpe', $wanted), null);
    T::eq(NvdParser::splitCpe('cpe:2.3:a:vendor:prod\:uct:1.0:*:*:*:*:*:*:*'), null, 'escaped colons are rejected (conservative)');
    T::eq(NvdParser::splitCpe('cpe:2.3:a:Vendor:Prod_1:1.0:*:*:*:*:*:*:*')['vendor'], 'vendor');
    T::eq(NvdParser::splitCpe('cpe:2.3:a:Ven dor:p:1:*'), null, 'spaces are not allowed');
    T::eq(NvdParser::splitCpe('nonsense'), null);
});

/** Builds a matcher from compact test data. */
function matcher_for(array $items, array $keys, array $opts = []): VulnMatcher
{
    $snap = snapshot_of($items, $opts['loaded'] ?? $keys, $keys, $opts['skipped'] ?? []);
    return new VulnMatcher($snap, $opts['epss'] ?? [], $opts['kev'] ?? [], [], $opts['window'] ?? 1095, NOW);
}

T::test('VulnMatcher: Java release lines and exact versions (Oracle style)', function () {
    $items = [
        // range style (OpenJDK-like): 17.0.0 <= v < 17.0.10
        nvd_cve('CVE-2025-0001', 9.8, '2025-04-01', [nvd_match('oracle:jdk', ['versionStartIncluding' => '17.0.0', 'versionEndExcluding' => '17.0.10'])]),
        // list style (Oracle): single versions of release line 8
        nvd_cve('CVE-2025-0002', 7.5, '2025-05-01', [
            nvd_match('oracle:jdk', [], '1.8.0', 'update_381'),
            nvd_match('oracle:jdk', [], '1.8.0', 'update_391'),
            nvd_match('oracle:jre', [], '1.8.0', 'update_391'),
        ]),
    ];
    $m = matcher_for($items, ['oracle:jdk', 'oracle:jre']);
    $java = $m->product('OpenJDK 17.0.9');
    T::eq($java['key'], 'java');
    T::ok($m->isComplete($java));

    $f = $m->scan($java, '17.0.9');
    T::eq(array_column($f, 'cve'), ['CVE-2025-0001']);
    T::eq($f[0]['severity'], Cvss::CRITICAL);
    T::eq($f[0]['fixed'], '≥ 17.0.10');
    T::eq($m->scan($java, '17.0.10'), [], 'fixed version is clean');

    // Java 8: everything up to update 391 is affected, 8u401 is not
    $f = $m->scan($java, '8u381');
    T::eq(array_column($f, 'cve'), ['CVE-2025-0002']);
    T::eq($f[0]['fixed'], '≥ 8u392', 'Java: "> 8u391" is shown as the next update, so it is not read as the fix itself');
    T::eq(array_column($m->scan($java, '1.8.0_391'), 'cve'), ['CVE-2025-0002'], 'Windows style 1.8.0_391');
    T::eq(array_column($m->scan($java, '8.0.3910'), 'cve'), ['CVE-2025-0002'], 'Oracle MSI number 8.0.3910 = 8u391');
    T::eq($m->scan($java, '8u401'), []);
    // another release line is NOT dragged in
    T::eq($m->scan($java, '11.0.5'), []);
    // too imprecise for an exact answer
    T::eq($m->scan($java, '17'), null, 'one number is not enough for Java');
    T::eq($m->scan($java, '17.0'), null, 'two numbers are not enough for Java');
    T::eq(count($m->scan($java, 'jdk-8u381')), 1, 'jdk-8u381 is precise');
    T::eq($m->scan($java, 'unknown'), null);
});

T::test('VulnMatcher: PHP with Debian/Ubuntu versions', function () {
    $items = [nvd_cve('CVE-2025-0100', 8.8, '2025-06-01', [
        nvd_match('php:php', ['versionStartIncluding' => '8.2.0', 'versionEndExcluding' => '8.2.14']),
        nvd_match('php:php', ['versionStartIncluding' => '8.3.0', 'versionEndExcluding' => '8.3.1']),
    ])];
    $m = matcher_for($items, ['php:php']);
    $p = $m->product('php8.2-cli');
    T::eq(array_column($m->scan($p, '2:8.2.7-1ubuntu1'), 'cve'), ['CVE-2025-0100'], 'epoch and distro suffix do not break the match');
    T::eq($m->scan($p, '8.2.14+dfsg-1'), []);
    T::eq($m->scan($p, '8.3.0')[0]['fixed'], '≥ 8.3.1');
    T::eq($m->scan($p, '8.1.9'), [], 'older line not in the range');
    T::eq($m->scan($p, '8'), null, 'too imprecise');
});

T::test('VulnMatcher: OpenSSL letter versions', function () {
    $items = [nvd_cve('CVE-2025-0200', 7.5, '2025-06-01', [nvd_match('openssl:openssl', ['versionStartIncluding' => '1.1.1', 'versionEndExcluding' => '1.1.1w'])])];
    $m = matcher_for($items, ['openssl:openssl']);
    $p = $m->product('OpenSSL 1.1.1k');
    T::eq(array_column($m->scan($p, '1.1.1k'), 'cve'), ['CVE-2025-0200']);
    T::eq($m->scan($p, '1.1.1k')[0]['fixed'], '≥ 1.1.1w', 'the NVD text is shown, not an internal number');
    T::eq($m->scan($p, '1.1.1w'), []);
    T::eq($m->scan($p, '3.0.13-1ubuntu1'), []);
});

T::test('VulnMatcher: window, KEV, EPSS, sorting, completeness', function () {
    $items = [
        nvd_cve('CVE-2020-0001', 9.8, '2020-01-01', [nvd_match('php:php', ['versionEndExcluding' => '9'])]),   // older than the window
        nvd_cve('CVE-2026-0001', 5.0, '2026-06-01', [nvd_match('php:php', ['versionEndExcluding' => '9'])]),
        nvd_cve('CVE-2026-0002', 9.8, '2026-06-02', [nvd_match('php:php', ['versionEndExcluding' => '9'])]),
        nvd_cve('CVE-2026-0003', 9.8, '2026-06-03', [nvd_match('php:php', ['versionEndExcluding' => '9'])], ['kev' => true]),
        nvd_cve('CVE-2026-0004', 7.2, '2026-06-04', [nvd_match('php:php', ['versionEndExcluding' => '9'])]),
        nvd_cve('CVE-2026-0005', null, '2026-06-05', [nvd_match('php:php', ['versionEndExcluding' => '9'])]),
    ];
    $m = matcher_for($items, ['php:php'], [
        'epss' => ['CVE-2026-0002' => 0.5], 'kev' => [['cve' => 'CVE-2026-0004', 'ransomware' => true]],
    ]);
    $p = $m->product('php8.2-cli');
    $f = $m->scan($p, '8.2.1');
    T::eq(array_column($f, 'cve'), ['CVE-2026-0003', 'CVE-2026-0002', 'CVE-2026-0004', 'CVE-2026-0001', 'CVE-2026-0005'], 'critical first, exploited before the rest, unrated last; 2020 CVE is outside the window');
    T::eq($f[0]['kev'], true);
    T::eq($f[1]['epss'], 0.5);
    T::eq($f[2]['kev'], true, 'KEV list entry counts, too');
    T::eq($f[2]['ransomware'], true);
    T::eq($f[4]['severity'], Cvss::NONE);
    T::eq($f[4]['score'], null);
    T::eq($m->scoreOf('CVE-2026-0002'), ['score' => 9.8, 'severity' => 'critical']);
    T::eq($m->scoreOf('CVE-2099-0000'), null);
    T::eq(VulnMatcher::updateTarget($f)['text'] ?? null, '≥ 9');

    // a long window brings the old CVE back
    $wide = matcher_for($items, ['php:php'], ['window' => 3650]);
    T::eq(count($wide->scan($p, '8.2.1')), 6);

    // not completely downloaded: no statement
    $partial = matcher_for($items, ['php:php'], ['loaded' => []]);
    T::no($partial->isComplete($p));
    T::no($partial->active(), 'no loaded product = no exact mode');
    // skipped products are not complete, but reported as such
    $skipped = matcher_for($items, ['php:php'], ['loaded' => ['openssl:openssl'], 'skipped' => ['php:php']]);
    T::no($skipped->isComplete($p));
    T::ok($skipped->isSkipped($p));
    T::no($m->isSkipped($p));
});

T::test('VulnMatcher::updateTarget', function () {
    $f = [
        ['fixed' => '≥ 17.0.10', 'fixed_parts' => [17, 0, 10], 'fixed_gt' => false],
        ['fixed' => '≥ 17.0.12', 'fixed_parts' => [17, 0, 12], 'fixed_gt' => false],
        ['fixed' => null, 'fixed_parts' => null, 'fixed_gt' => false],
    ];
    T::eq(VulnMatcher::updateTarget($f)['text'], '≥ 17.0.12');
    T::eq(VulnMatcher::updateTarget([]), null);
    $eq = [
        ['fixed' => '≥ 8u391', 'fixed_parts' => [8, 0, 391], 'fixed_gt' => false],
        ['fixed' => '> 8u391', 'fixed_parts' => [8, 0, 391], 'fixed_gt' => true],
    ];
    T::eq(VulnMatcher::updateTarget($eq)['text'], '> 8u391', '"greater than" is stricter than "at least"');
});

T::test('VulnMatcher: range borders (including / excluding)', function () {
    $items = [
        nvd_cve('CVE-2025-0300', 7.5, '2025-06-01', [nvd_match('php:php', ['versionStartExcluding' => '8.2.0', 'versionEndIncluding' => '8.2.10'])]),
        nvd_cve('CVE-2025-0301', 7.5, '2025-06-01', [nvd_match('php:php', ['versionStartIncluding' => '8.3.0', 'versionEndExcluding' => '8.3.5'])]),
    ];
    $m = matcher_for($items, ['php:php']);
    $p = $m->product('php8.2-cli');
    $ids = static fn (string $v): array => array_column($m->scan($p, $v) ?? [], 'cve');
    T::eq($ids('8.2.0'), [], 'start excluding: the start itself is not affected');
    T::eq($ids('8.2.1'), ['CVE-2025-0300']);
    T::eq($ids('8.2.10'), ['CVE-2025-0300'], 'end including: the end itself is affected');
    T::eq($ids('8.2.11'), []);
    T::eq($ids('8.3.0'), ['CVE-2025-0301'], 'start including: the start itself is affected');
    T::eq($ids('8.3.4'), ['CVE-2025-0301']);
    T::eq($ids('8.3.5'), [], 'end excluding: the fixed version is clean');
    T::eq($m->scan($p, '8.2.5')[0]['fixed'], '> 8.2.10', 'inclusive end = fixed in "greater than"');
});
