<?php
// Java patch releases (JEP 322): "17.0.21.1+2" is 17.0.21 patch 1, newer than 17.0.21.
// Real case: Microsoft Build of OpenJDK 17.0.21.1+2 was reported with a CVE whose last
// affected version is 17.0.21 (Oracle list style).

use GlpiPlugin\Softwaredeck\{ReportBuilder, VersionUtil};

/** Like the user's NVD record: single versions per release line (Oracle list style). */
function java_patch_items(): array
{
    return [nvd_cve('CVE-2026-91403', 9.1, '2026-10-21', [
        nvd_match('oracle:jdk', [], '11.0.33'), nvd_match('oracle:jdk', [], '17.0.21'),
        nvd_match('oracle:jdk', [], '21.0.13'), nvd_match('oracle:jre', [], '17.0.21'),
    ])];
}

T::test('VersionUtil: Java patch release counts with "+" or in vendor / CVE data', function () {
    T::eq(VersionUtil::parse('17.0.21.1+2', 'java'), [17, 0, 21, 1], '"+" follows: patch release');
    T::eq(VersionUtil::parse('21.0.13.1+2-1~24.04.1', 'java'), [21, 0, 13, 1], 'Ubuntu package of the patch release');
    T::eq(VersionUtil::parse('17.0.21.1', 'java', true), [17, 0, 21, 1], 'CVE / vendor data: patch release');
    // without "+" an installer may write the build number there (Temurin MSI 17.0.9.9 = 17.0.9+9)
    T::eq(VersionUtil::parse('17.0.9.9', 'java'), [17, 0, 9], 'installer build number stays ignored');
    T::eq(VersionUtil::parse('17.0.21.1', 'java'), [17, 0, 21], 'unclear: safe side (older)');
    // three numbers and a build: unchanged
    T::eq(VersionUtil::parse('17.0.13+11', 'java'), [17, 0, 13]);
    T::eq(VersionUtil::parse('21.0.5+11-1ubuntu1~24.04', 'java'), [21, 0, 5]);
    // Java 8 never has patch releases
    T::eq(VersionUtil::parse('8.0.2010.9', 'java', true), [8, 0, 201]);
    T::eq(VersionUtil::parse('1.8.0_511', 'java', true), [8, 0, 511]);
    T::eq(VersionUtil::parse('8u511', 'java', true), [8, 0, 511]);
    // Oracle bundled patch release 17.0.21.0.1 is not newer than 17.0.21 for security purposes
    T::eq(VersionUtil::compare(VersionUtil::parse('17.0.21.0.1', 'java', true), [17, 0, 21]), 0);
    T::eq(VersionUtil::compare([17, 0, 21, 1], [17, 0, 21]), 1, 'patch 1 is newer');
    T::eq(VersionUtil::compare([17, 0, 21, 1], [17, 0, 22]), -1, 'but older than the next update');
    T::eq(VersionUtil::precision('17.0.21.1+2', 'java'), 4);
    T::eq(VersionUtil::javaDotted('17.0.21.1+2'), '17.0.21.1');
    T::eq(VersionUtil::format([17, 0, 21, 1], 'java'), '17.0.21.1');
    // other styles are not touched
    T::eq(VersionUtil::parse('17.0.21.1', 'default', true), [17, 0, 21, 1]);
    T::eq(VersionUtil::parse('2.6.7.1', 'default'), [2, 6, 7, 1]);
});

T::test('VersionUtil::javaWithPatch: patch release from the software name', function () {
    $ms = 'Microsoft Build of OpenJDK 17.0.21.1+2 (x64)';
    T::eq(VersionUtil::javaWithPatch('17.0.21.1', $ms), '17.0.21.1+2');
    T::eq(VersionUtil::javaWithPatch('17.0.21.12', $ms), '17.0.21.1+2', 'MSI version with a build number');
    T::eq(VersionUtil::javaWithPatch('17.0.21', $ms), '17.0.21.1+2');
    T::eq(VersionUtil::javaWithPatch('17.0.20', $ms), '17.0.20', 'other update: the version wins');
    T::eq(VersionUtil::javaWithPatch('21.0.21.1', $ms), '21.0.21.1', 'other release line');
    T::eq(VersionUtil::javaWithPatch('17.0.21.1+2', $ms), '17.0.21.1+2', 'already exact');
    T::eq(VersionUtil::javaWithPatch('17.0.21.3+1', $ms), '17.0.21.3+1', 'own patch release wins');
    // names without a patch release
    T::eq(VersionUtil::javaWithPatch('17.0.13.11', 'Microsoft Build of OpenJDK 17.0.13+11 (x64)'), '17.0.13.11');
    T::eq(VersionUtil::javaWithPatch('17.0.21.1', 'Eclipse Temurin JDK with Hotspot 17.0.21.1 (x64)'), '17.0.21.1', 'no "+": unclear');
    T::eq(VersionUtil::javaWithPatch('8.0.5110.33', 'Java 8 Update 511 (64-bit)'), '8.0.5110.33');
    T::eq(VersionUtil::javaWithPatch('8.0.511', 'Something 8.0.511.1+2'), '8.0.511', 'Java 8 has no patch releases');
    T::eq(VersionUtil::javaWithPatch('17.0.21', 'Tool 117.0.21.1+2'), '17.0.21', 'number must stand alone');
    T::eq(VersionUtil::javaWithPatch('', $ms), '', 'empty version');
});

T::test('VulnMatcher: Microsoft Build of OpenJDK 17.0.21.1+2 is not affected by "17.0.21" (the user\'s case)', function () {
    $m    = matcher_for(java_patch_items(), ['oracle:jdk', 'oracle:jre']);
    $java = $m->product('Microsoft Build of OpenJDK 17.0.21.1+2 (x64)');
    T::ok($java !== null, 'is a Java product');
    T::eq($m->scan($java, '17.0.21.1+2'), [], '17.0.21.1+2 is clean');
    $f = $m->scan($java, '17.0.21');
    T::eq($f[0]['cve'] ?? null, 'CVE-2026-91403', '17.0.21 is affected');
    T::eq($f[0]['fixed'] ?? null, '≥ 17.0.21.1', 'a patch release can fix it');
    $f = $m->scan($java, '11.0.30');
    T::eq($f[0]['fixed'] ?? null, '≥ 11.0.33.1');
});

T::test('VulnMatcher: fix in a patch release ("< 17.0.21.1") is not lost (the dangerous direction)', function () {
    $items = [nvd_cve('CVE-2026-91404', 8.8, '2026-11-17', [
        nvd_match('oracle:jdk', ['versionStartIncluding' => '17.0.0', 'versionEndExcluding' => '17.0.21.1']),
    ])];
    $m    = matcher_for($items, ['oracle:jdk', 'oracle:jre']);
    $java = $m->product('Microsoft Build of OpenJDK 17.0.21+7 (x64)');
    $f = $m->scan($java, '17.0.21');
    T::eq($f[0]['cve'] ?? null, 'CVE-2026-91404', '17.0.21 is still affected (was read as 17.0.21 = fix before)');
    T::eq($f[0]['fixed'] ?? null, '≥ 17.0.21.1');
    T::eq($f[0]['fixed_parts'] ?? null, [17, 0, 21, 1]);
    T::eq($m->scan($java, '17.0.21.1+2'), [], 'the patch release is clean');
    T::eq($m->scan($java, '17.0.22'), [], 'the next update is clean');
    // unclear notation errs on the safe side
    T::eq($m->scan($java, '17.0.21.1')[0]['cve'] ?? null, 'CVE-2026-91404', '"17.0.21.1" without "+" may be a build number');
});

T::test('ReportBuilder: patch release from the name, version as GLPI shows it', function () {
    $keys = ['oracle:jdk', 'oracle:jre'];
    foreach (['17.0.21.1', '17.0.21.12'] as $ver) {
        $rows = [['software' => 'Microsoft Build of OpenJDK 17.0.21.1+2 (x64)', 'version' => $ver, 'computers' => 2]];
        [, $report] = build_report($rows, java_patch_items(), $keys);
        $v = $report['items'][0]['versions'][0];
        T::eq($v['version'], $ver, $ver . ': shown as installed');
        T::eq((int) ($v['cve_count'] ?? 0), 0, $ver . ': no CVE');
        T::eq($report['items'][0]['cve_mode'], 'nvd', $ver . ': checked exactly');
    }
    // without a patch release in the name nothing changes
    $rows = [['software' => 'Microsoft Build of OpenJDK 17.0.21+7 (x64)', 'version' => '17.0.21.7', 'computers' => 1]];
    [, $report] = build_report($rows, java_patch_items(), $keys);
    T::eq((int) ($report['items'][0]['versions'][0]['cve_count'] ?? 0), 1, '17.0.21 build 7 is affected');
    T::eq($report['items'][0]['versions'][0]['cve_update_to'] ?? null, '≥ 17.0.21.1');
});

T::test('Template: Java hint no longer says that only three numbers count', function () {
    $t = file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig');
    T::no(str_contains($t, 'Only the first three numbers count'), 'old hint removed');
    T::ok(str_contains($t, 'a patch release like 21.0.13.1'), 'new hint');
});
