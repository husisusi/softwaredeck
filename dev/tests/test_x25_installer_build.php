<?php
// MSI build number glued to the version: "OpenVPN 2.6.7-I001 amd64" installs as 2.6.701.
// Real-world case: rated above the newest 2.6 release (2.6.15) and shown as "up to date".
use GlpiPlugin\Softwaredeck\{ReportBuilder, Settings, VersionEvaluator};

T::test('installer build mark', function () {
    T::eq(ReportBuilder::installerVersion('OpenVPN 2.6.7-I001 amd64', '2.6.701'), '2.6.7');
    T::eq(ReportBuilder::installerVersion('OpenVPN 2.6.7-I001 amd64', '2.6.7'), '2.6.7');
    T::eq(ReportBuilder::installerVersion('OpenVPN 2.6.15-I001 amd64', '2.6.1501'), '2.6.15');
    T::eq(ReportBuilder::installerVersion('OpenVPN 2.6.7-I001 amd64', '2.6.801'), null, 'other build');
    T::eq(ReportBuilder::installerVersion('OpenVPN 2.6.7 amd64', '2.6.701'), null, 'no mark');
    T::eq(ReportBuilder::installerVersion('7-Zip 24.08 (x64)', '24.08'), null);
});

T::test('OpenVPN 2.6.7-I001 (2.6.701) with endoflife.date reference is outdated, not up to date', function () {
    $products = ['openvpn' => ['label' => 'OpenVPN', 'aliases' => [], 'releases' => [
        ['name' => '2.6', 'label' => '2.6', 'isEol' => false, 'eolFrom' => null, 'latest' => '2.6.15', 'latestDate' => '2026-09-01'],
    ]]];
    $settings = ['product_mappings' => [['pattern' => '^OpenVPN', 'product' => 'openvpn']]] + Settings::defaults();
    $items = [nvd_cve('CVE-2026-4101', 8.7, '2026-03-10', [nvd_match('openvpn:openvpn', ['versionEndIncluding' => '2.6.12'])])];
    $snap = snapshot_of($items, ['openvpn:openvpn'], ['openvpn:openvpn'], []);
    $b = new ReportBuilder($products, $settings, [], NOW, $snap);
    $it = $b->buildOverview([['software' => 'OpenVPN 2.6.7-I001 amd64', 'version' => '2.6.701', 'computers' => 1]], null)['items'][0];
    $v = $it['versions'][0];
    T::eq($v['version'], '2.6.701', 'shown as installed');
    T::ok(in_array($v['status'], [VersionEvaluator::OUTDATED, VersionEvaluator::SECURITY], true), 'outdated, got ' . $v['status']);
    T::eq($v['status'], VersionEvaluator::SECURITY, 'CVSS 8.7 on 2.6.7: red');
    $b2 = new ReportBuilder($products, $settings, [], NOW, $snap);
    $v2 = $b2->buildOverview([['software' => 'OpenVPN 2.6.15-I001 amd64', 'version' => '2.6.1501', 'computers' => 1]], null)['items'][0]['versions'][0];
    T::eq($v2['status'], VersionEvaluator::CURRENT, 'newest 2.6.15 stays green');
});
