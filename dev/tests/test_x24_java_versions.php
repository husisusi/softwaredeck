<?php
// Java 8 versions in their own notations: Oracle MSI "8.0.2010.9" (= 8u201), endoflife.date "8u511",
// NVD ranges "8.121" / "1.8.121" (= 8u121). Real-world case: "Java 8 Update 201" was "up to date".
use GlpiPlugin\Softwaredeck\{ReportBuilder, Settings, SoftwareFamily, VersionEvaluator, VersionUtil, VulnMatcher};

T::test('Java notations', function () {
    T::eq(VersionUtil::parse('8.0.2010.9', 'java'), [8, 0, 201], 'Oracle MSI with build');
    T::eq(VersionUtil::parse('8.121', 'java'), [8, 0, 121], 'Java 8 has no minor version');
    T::eq(VersionUtil::parse('1.8.121', 'java'), [8, 0, 121]);
    T::eq(VersionUtil::parse('1.8.0_391', 'java'), [8, 0, 391], 'unchanged');
    T::eq(VersionUtil::parse('8u391', 'java'), [8, 0, 391], 'unchanged');
    T::eq(VersionUtil::parse('21.0.13', 'java'), [21, 0, 13], 'other Java lines unchanged');
    T::eq(VersionUtil::parse('17.0.9.9', 'java'), [17, 0, 9]);
    T::eq(VersionUtil::javaDotted('8.0.2010.9'), '8.0.201');
    T::eq(VersionUtil::javaDotted('8u511'), '8.0.511');
    T::eq(VersionEvaluator::normalize('8u511'), '8.0.511', 'endoflife.date writes 8u511');
    T::eq(VersionEvaluator::normalize('jdk8u391'), '8.0.391');
    T::eq(VersionEvaluator::normalize('2.38.1'), '2.38.1', 'other versions unchanged');
    foreach (['Java 8 Update 201', 'Java 8 Update 511 (64-bit)', 'Java(TM) SE Runtime Environment 8', 'JRE 8', 'Oracle JDK 21'] as $n) {
        T::ok(ReportBuilder::looksLikeJava($n), $n);
    }
    foreach (['JavaScript Engine', 'Java Updater', 'Javac Helper', 'Notepad++', ''] as $n) {
        T::ok(!ReportBuilder::looksLikeJava($n), $n === '' ? '(empty)' : $n);
    }
});

T::test('Java 8 Update 201 is not "up to date" (real-world case)', function () {
    $products = ['oracle-jdk' => ['label' => 'Oracle JDK', 'aliases' => [], 'releases' => [
        ['name' => '8', 'label' => '8', 'isEol' => false, 'eolFrom' => '2030-12-31', 'latest' => '8u511', 'latestDate' => '2026-10-24'],
        ['name' => '21', 'label' => '21', 'isEol' => false, 'eolFrom' => '2031-09-30', 'latest' => '21.0.11', 'latestDate' => '2026-10-20'],
    ]]];
    $settings = ['product_mappings' => [['pattern' => '^Java \\d+ Update', 'product' => 'oracle-jdk']]] + Settings::defaults();
    $b = new ReportBuilder($products, $settings, [], NOW);
    $items = $b->buildOverview([
        ['software' => 'Java 8 Update 201', 'version' => '8.0.2010.9', 'computers' => 1],
        ['software' => 'Java 8 Update 511 (64-bit)', 'version' => '8.0.5110.33', 'computers' => 1],
        ['software' => 'Java 8 Update 471', 'version' => '8.0.4710.11', 'computers' => 1],
    ], null)['items'];
    $by = [];
    foreach ($items as $it) {
        foreach ($it['versions'] as $v) {
            $by[$it['name']] = $v;
        }
    }
    $vs = [];
    foreach ($items as $it) {
        foreach ($it['versions'] as $v) {
            $vs[$v['version']] = $v;
        }
    }
    T::eq(count(array_filter($items, static fn ($it) => $it['name'] === 'Java 8 Update')), 1, 'Java 8 Update 201 and 471: one family');
    $old = $vs['8.0.2010.9'];
    T::ok(in_array($old['status'], [VersionEvaluator::OUTDATED, VersionEvaluator::SECURITY], true), 'outdated, got ' . $old['status']);
    T::eq($old['cycle_latest'] ?? $old['latest'], '8u511', 'update to 8u511, written the Java way');
    T::eq($by['Java 8 Update (64-bit)']['status'], VersionEvaluator::CURRENT, 'newest Java 8 stays green');
});

T::test('Java 8 NVD range "8.121": 8u201 not affected, fix written 8u122', function () {
    $items = [nvd_cve('CVE-2026-3289', 9.6, '2026-01-27', [nvd_match('oracle:jre', ['versionEndIncluding' => '1.8.121'])])];
    $m = matcher_for($items, ['oracle:jdk', 'oracle:jre']);
    $java = $m->product('Java 8 Update 201');
    T::ok($java !== null, 'Java 8 Update 201 is in the catalogue');
    T::eq($m->scan($java, '8.0.2010.9'), [], '8u201 (Oracle MSI) is newer than 8u121');
    $f = $m->scan($java, '8.0.1010.13');
    T::eq($f[0]['fixed'] ?? null, '≥ 8u122', 'not "≥ 8.121.1"');
});

T::test('alone in GLPI, but a fix exists: security update missing (Java 8 Update 201 / OpenVPN 2.6.7, real-world)', function () {
    T::eq(SoftwareFamily::of('Java 8 Update 201'), 'Java 8 Update');
    T::eq(SoftwareFamily::of('Java 8 Update 471 (64-bit)'), 'Java 8 Update (64-bit)');
    T::eq(SoftwareFamily::of('OpenVPN 2.6.7-I001 amd64'), 'OpenVPN amd64');
    T::eq(SoftwareFamily::of('OpenVPN 2.6.15-I001 amd64'), 'OpenVPN amd64');
    T::eq(SoftwareFamily::of('Javascript Update 2 Tool'), 'Javascript Update 2 Tool', 'only Java lines');
    $items = [nvd_cve('CVE-2026-3301', 9.8, '2026-01-20', [nvd_match('oracle:jre', ['versionEndIncluding' => '1.8.491'])], ['kev' => true])];
    $snap = snapshot_of($items, ['oracle:jdk', 'oracle:jre'], ['oracle:jdk', 'oracle:jre'], []);
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, $snap);
    $it = $b->buildOverview([['software' => 'Java 8 Update 201', 'version' => '8.0.2010.9', 'computers' => 1]], null)['items'][0];
    $v = $it['versions'][0];
    T::eq($v['status'], VersionEvaluator::SECURITY, 'not "up to date, vulnerability open"');
    T::eq($v['reason'], 'fix_exists');
    T::eq($v['latest'], '≥ 8u492');
    T::contains((string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig'), "v.reason|default('') == 'fix_exists'");
});
