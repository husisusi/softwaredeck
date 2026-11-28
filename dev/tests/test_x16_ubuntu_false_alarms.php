<?php
// The computer view of an Ubuntu 22.04 server (real-world version strings):
//  - php8.4-imap / php8.4-pspell (Sury, PECL extensions 1.0.x) were "9.8 critical, 55 CVE, update to >= 8.1.28"
//  - ansible 10.7.0 / ansible-core 2.17.14: "end of life, update to 10.7.0 / 2.17.14" (= the installed version)
//  - "Ubuntu LTS" 22.04.5 was "update available 2404.1.31.0" (the Windows WSL app of the same name)
//  - acl 2.3.1-1 "update available 2.3.2" (a version of Ubuntu 24.04 / Debian 13, never on 22.04)
use GlpiPlugin\Softwaredeck\{NvdCatalog, ReportBuilder, Settings, VersionEvaluator};

T::test('NVD catalogue: imap / pspell are PHP only up to 8.3', function () {
    foreach (['php8.1-imap', 'php8.3-imap', 'php8.3-pspell', 'php7.4-imap', 'php8.4-cli', 'php8.4-fpm', 'libapache2-mod-php8.4'] as $n) {
        T::eq(NvdCatalog::resolve($n)['cpe'] ?? null, ['php:php'], $n);
    }
    foreach (['php8.4-imap', 'php8.4-pspell', 'php8.5-imap', 'php8.4-apcu', 'php8.2-redis', 'php8.3-imagick'] as $n) {
        T::eq(NvdCatalog::resolve($n), null, $n . ': extension with an own version');
    }
});

T::test('the version must fit the version line in the package name', function () {
    T::ok(ReportBuilder::fitsNameLine('php8.4-cli', '8.4.14-1+ubuntu22.04.1+deb.sury.org+1'));
    T::ok(!ReportBuilder::fitsNameLine('php8.4-imap', '3:1.0.3-2+ubuntu22.04.1+deb.sury.org+1'), 'PECL imap 1.0.3');
    T::ok(!ReportBuilder::fitsNameLine('php8.4-pspell', '3:1.0.1-4+ubuntu22.04.1+deb.sury.org+1'));
    T::ok(!ReportBuilder::fitsNameLine('php8.2-apcu', '5.1.28-3+debsuryorg12.1+1'));
    T::ok(ReportBuilder::fitsNameLine('libapache2-mod-php8.1', '8.1.34-15+debsuryorg12.1+1'));
    T::ok(!ReportBuilder::fitsNameLine('libapache2-mod-php8.1', '8.2.1-1'));
    T::ok(ReportBuilder::fitsNameLine('php8.2', '8.2.35-1~deb12u1'));
    T::ok(!ReportBuilder::fitsNameLine('php8.2', '8.20.1-1'), '8.20 is not 8.2');
    T::ok(ReportBuilder::fitsNameLine('python3.11-venv', '3.11.2-6+deb12u4'));
    T::ok(ReportBuilder::fitsNameLine('libpython3.12t64', '3.12.3-1ubuntu0.8'));
    T::ok(ReportBuilder::fitsNameLine('openjdk-17-jre-headless', '17.0.13+11-2~deb12u1'));
    T::ok(ReportBuilder::fitsNameLine('openjdk-8-jre', '8u432-ga~us1-0ubuntu2~22.04'));
    T::ok(!ReportBuilder::fitsNameLine('openjdk-17-jre', '21.0.5+11-1'));
    T::ok(ReportBuilder::fitsNameLine('postgresql-15', '15.10-0+deb12u1'));
    T::ok(ReportBuilder::fitsNameLine('PHP (x64)', '8.3.4'), 'no line in the name');
    T::ok(ReportBuilder::fitsNameLine('Python 3.12.1 (64-bit)', '3.12.1150.0'), 'Windows installer names are not touched');
    T::ok(ReportBuilder::fitsNameLine('ansible-core', '2.17.14-1ppa~jammy'));
});

T::test('package versions', function () {
    foreach (['2.3.1-1', '1:2.38.1-5+deb12u1', '2018.04.16-0-1', '0.9.2-1', '5.16.2-1', '3:1.0.3-2+ubuntu22.04.1+deb.sury.org+1', '1.5.2-6+deb12u2'] as $v) {
        T::ok(VersionEvaluator::isPackageVersion($v), $v);
    }
    foreach (['2.3.1', '24.08', '2024-01-15', '158.0.8127.88', '0.24', '7.0.0-beta1', 'v1.2-final', '22.04.5 LTS (Jammy Jellyfish)'] as $v) {
        T::ok(!VersionEvaluator::isPackageVersion($v), $v);
    }
});

function ubuntu_products(): array
{
    return [
        'ansible-core' => ['label' => 'ansible-core', 'aliases' => [], 'releases' => [
            ['name' => '2.19', 'label' => '2.19', 'isEol' => false, 'eolFrom' => '2026-11-30', 'latest' => '2.19.6', 'latestDate' => '2026-10-20'],
            ['name' => '2.20', 'label' => '2.20', 'isEol' => false, 'eolFrom' => '2027-05-31', 'latest' => '2.20.3', 'latestDate' => '2026-11-03'],
            ['name' => '2.17', 'label' => '2.17', 'isEol' => true, 'eolFrom' => '2025-11-30', 'latest' => '2.17.14', 'latestDate' => '2025-09-08'],
        ]],
        'firefox' => ['label' => 'Firefox', 'aliases' => [], 'releases' => [
            ['name' => '160', 'label' => '160', 'isEol' => false, 'eolFrom' => null, 'latest' => '160.0.2', 'latestDate' => '2026-11-24'],
            ['name' => '159', 'label' => '159', 'isEol' => true, 'eolFrom' => '2026-11-10', 'latest' => '159.0.1', 'latestDate' => '2026-11-03'],
        ]],
    ];
}

function ubuntu_view(array $rows): array
{
    $settings = ['product_mappings' => [['pattern' => '^ansible-core$', 'product' => 'ansible-core'], ['pattern' => '^firefox$', 'product' => 'firefox']]] + Settings::defaults();
    $b = new ReportBuilder(ubuntu_products(), $settings, [], NOW, php_nvd());
    $out = [];
    foreach ($b->buildOverview($rows, null)['items'] as $it) {
        foreach ($it['versions'] as $v) {
            $out[$v['version']] = $v + ['_name' => $it['name']];
        }
    }
    return $out;
}

T::test('real-world case: Ubuntu 22.04 server', function () {
    $vs = ubuntu_view([
        ['software' => 'php8.4-imap', 'version' => '3:1.0.3-2+ubuntu22.04.1+deb.sury.org+1', 'computers' => 1],
        ['software' => 'php8.4-pspell', 'version' => '3:1.0.1-4+ubuntu22.04.1+deb.sury.org+1', 'computers' => 1],
        ['software' => 'ansible-core', 'version' => '2.17.14-1ppa~jammy', 'computers' => 1],
        ['software' => 'firefox', 'version' => '159.0.1-1', 'computers' => 1],
        ['software' => 'Ubuntu 22.04.5 LTS', 'version' => '22.04.5 LTS (Jammy Jellyfish)', 'computers' => 3],
        ['software' => 'Ubuntu 20.04.6 LTS', 'version' => '20.04.6 LTS (Focal Fossa)', 'computers' => 1],
        ['software' => 'Ubuntu 24.04 LTS', 'version' => '2404.1.31.0', 'computers' => 2],
        ['software' => 'acl', 'version' => '2.3.1-1', 'computers' => 3],
        ['software' => 'acl', 'version' => '2.3.2-1', 'computers' => 2],
        ['software' => 'php8.1-cli', 'version' => '8.1.30-1+debsuryorg12.1+1', 'computers' => 1],
        ['software' => 'php8.1-cli', 'version' => '8.1.34-15+debsuryorg12.1+1', 'computers' => 1],
    ]);

    // PECL extensions: no PHP CVEs, no "critical"
    foreach (['3:1.0.3-2+ubuntu22.04.1+deb.sury.org+1', '3:1.0.1-4+ubuntu22.04.1+deb.sury.org+1'] as $k) {
        T::eq($vs[$k]['cve_count'] ?? 0, 0, $k);
        T::ok($vs[$k]['status'] !== VersionEvaluator::CURRENT_VULN && !in_array($vs[$k]['status'], VersionEvaluator::RED, true), $k);
        T::ok(($vs[$k]['cve_sev'] ?? 'none') !== 'critical');
    }
    // ansible-core: EOL is right, but the target is the newest line, not the installed version
    $a = $vs['2.17.14-1ppa~jammy'];
    T::eq($a['status'], VersionEvaluator::EOL);
    T::eq($a['line_ended'] ?? false, true);
    T::eq($a['line_latest'] ?? null, '2.17.14');
    T::eq($a['cycle_latest'], null);
    T::eq($a['latest'], '2.20.3', 'update to the newest line');
    // Firefox 159 after 160 is out: EOL, target 160.0.2
    T::eq($vs['159.0.1-1']['status'], VersionEvaluator::EOL);
    T::eq($vs['159.0.1-1']['latest'], '160.0.2');
    // the operating system: supported until 2027-06-01, never compared with the WSL app
    $u = $vs['22.04.5 LTS (Jammy Jellyfish)'];
    T::eq($u['status'], VersionEvaluator::CURRENT, 'Ubuntu 22.04 is supported');
    T::eq($u['reason'], 'os_release');
    T::eq($u['release'], 'Ubuntu 22.04 LTS');
    T::eq($u['eol_from'], '2027-06-01');
    T::eq($u['latest'], null, 'no "update to 2404.1.31.0"');
    $f = $vs['20.04.6 LTS (Focal Fossa)'];
    T::eq($f['status'], VersionEvaluator::EOL, '20.04 standard support ended 2025-05-31');
    T::eq($f['evidence'], 'os_eol');
    T::ok($vs['2404.1.31.0']['reason'] !== 'os_release', 'the WSL app is no operating system entry');
    // acl: no cross-release comparison without distribution data
    T::eq($vs['2.3.1-1']['status'], VersionEvaluator::UNKNOWN);
    T::eq($vs['2.3.1-1']['reason'], 'pkg_no_data');
    T::eq($vs['2.3.2-1']['status'], VersionEvaluator::CURRENT, 'the newest stays green');
    // third-party repositories keep their comparison (one line for all releases): Sury PHP 8.1.30 < 8.1.34
    T::ok(in_array($vs['8.1.30-1+debsuryorg12.1+1']['status'], [VersionEvaluator::OUTDATED, VersionEvaluator::SECURITY, VersionEvaluator::EOL], true));
});

T::test('computer view: update target and the "new release line" mark', function () {
    $settings = ['product_mappings' => [['pattern' => '^ansible-core$', 'product' => 'ansible-core']]] + Settings::defaults();
    $b = new ReportBuilder(ubuntu_products(), $settings, [], NOW);
    $items = $b->buildOverview([['software' => 'ansible-core', 'version' => '2.17.14-1ppa~jammy', 'computers' => 1]], null)['items'];
    $view = ReportBuilder::buildComputers([['computers_id' => 7, 'computer' => 'rundeck', 'software' => 'ansible-core', 'version' => '2.17.14-1ppa~jammy',
        'entity' => 'E', 'os' => 'Ubuntu 22.04.5 LTS', 'last_inventory_update' => date('Y-m-d H:i:s', NOW)]], $items, 30, NOW);
    $p = $view['computers'][0]['problems'][0];
    T::eq($p['latest'], '2.20.3');
    T::eq($p['line_ended'], true);
    T::contains((string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/computers.html.twig'), 'p.line_ended');
    T::contains((string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/tab_computer.html.twig'), 'v.line_ended');
    $m = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig');
    foreach (["'pkg_no_data'", "'name_line'", "'os_release'", 'v.line_ended'] as $needle) {
        T::contains($m, $needle);
    }
});

T::test('edge cases: Ubuntu packages are no operating system, endoflife verdicts and PHP lines stay', function () {
    $vs = ubuntu_view([
        ['software' => 'ubuntu-advantage-tools', 'version' => '32.3~22.04', 'computers' => 1],
        ['software' => 'ubuntu-pro-client', 'version' => '32.3', 'computers' => 1],
        ['software' => 'Ubuntu 13.04', 'version' => '13.04', 'computers' => 1],
        ['software' => 'ansible-core', 'version' => '2.19.4-1', 'computers' => 1],
        ['software' => 'ansible-core', 'version' => '2.19.6-1', 'computers' => 1],
    ]);
    T::ok($vs['32.3~22.04']['reason'] !== 'os_release', 'a package named ubuntu-*');
    T::ok($vs['32.3']['reason'] !== 'os_release', 'no release "32.3"');
    T::ok($vs['13.04']['reason'] !== 'os_release', 'release without a known support end: not rated as OS');
    T::eq($vs['2.19.4-1']['status'], VersionEvaluator::OUTDATED, 'an exact endoflife.date verdict stays (not weak)');
    T::eq($vs['2.19.4-1']['latest'] ?? null, '2.20.3');

    // a PHP package whose version does not fit its line: no PHP CVE, no PHP verdict (even with an exact product)
    $settings = ['product_mappings' => [['pattern' => '^php8', 'product' => 'php']]] + Settings::defaults();
    $b  = new ReportBuilder(php_products(), $settings, [], NOW, php_nvd());
    $it = $b->buildOverview([['software' => 'php8.2-cli', 'version' => '5.1.0', 'computers' => 1], ['software' => 'php8.2-cli', 'version' => '8.2.20', 'computers' => 1]], null)['items'][0];
    $v  = array_column($it['versions'], null, 'version');
    T::eq($v['5.1.0']['status'], VersionEvaluator::UNKNOWN);
    T::eq($v['5.1.0']['reason'], 'name_line');
    T::eq($v['5.1.0']['cve_count'] ?? 0, 0, 'no PHP CVE on a version that is not PHP 8.2');
    T::ok(($v['8.2.20']['cve_count'] ?? 0) > 0, 'the real PHP 8.2.20 keeps its CVEs');
});
