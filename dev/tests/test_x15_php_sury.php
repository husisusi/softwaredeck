<?php
// php8.2-apcu from Ondřej Surý's repository was rated with the PHP 8.2 fixes of
// Debian 12 (9.8 critical, 67 CVE, "fixed in 8.2.36-1~deb12u1"). Two causes: the name pattern
// "php8.x-*" took every extension as part of the PHP source, and the new Sury version format
// "+debsuryorg12.1+1" was not recognised as a third-party repository.
// The version strings below are real-world ones.
use GlpiPlugin\Softwaredeck\{DistroCatalog, DistroRating, ReportBuilder, Settings, VersionEvaluator};

function php82_records(): array
{
    return [
        osv_debian('CVE-2026-40001', ['Debian:12' => '8.2.36-1~deb12u1'], V_HIGH, 'not yet assigned', '2026-11-20T10:00:00Z', 'php8.2'),
        osv_debian('CVE-2026-40002', ['Debian:12' => '8.2.30-1~deb12u1'], V_HIGH, 'not yet assigned', '2026-11-20T10:00:00Z', 'php8.2'),
    ];
}

T::test('Sury versions: old and new format are third-party (real strings from GLPI)', function () {
    $sury = [
        '5.1.28-1+0~20260118.53+debian12~1.gbp5969fc',
        '5.1.28-1+0~20260511.56+debian12~1.gbp5969fc',
        '5.1.28-2+0~20260623.59+debian12~1.gbp4679cd',
        '5.1.28-3+debsuryorg12.1+1',
        '8.2.30-1+deb.sury.org~bookworm+1',
        '8.3.14-1+ubuntu22.04.1+deb.sury.org+1',
    ];
    foreach ($sury as $v) {
        T::eq(DistroCatalog::thirdPartyName($v), 'Sury', $v);
        T::ok(DistroCatalog::isThirdParty($v), $v);
        T::ok(!DistroCatalog::isArchiveVersion($v), 'not a Debian archive build: ' . $v);
    }
    T::eq(DistroCatalog::thirdPartyName('5:27.3.1-1~debian.12~bookworm'), 'Docker');
    T::eq(DistroCatalog::thirdPartyName('5:27.3.1-1~ubuntu.24.04~noble'), 'Docker');
    T::eq(DistroCatalog::thirdPartyName('20.18.1-1nodesource1'), 'NodeSource');
    T::eq(DistroCatalog::thirdPartyName('16.6-1.pgdg120+1'), 'PGDG');
    T::eq(DistroCatalog::thirdPartyName('1:11.4.4+maria~deb12'), 'MariaDB');
    // Debian's own packages are no third-party packages
    foreach (['8.2.36-1~deb12u1', '1:9.2p1-2+deb12u7', '5.1.22+4.0.11-2', '8.1.2-1ubuntu2.20', '3.0.13-0ubuntu3.5', '2.36-9+deb12u10'] as $v) {
        T::eq(DistroCatalog::thirdPartyName($v), null, $v);
        T::ok(!DistroCatalog::isThirdParty($v), $v);
    }
});

T::test('php8.x: only binaries of the PHP source belong to it, extensions do not', function () {
    foreach (['php8.2', 'php8.2-cli', 'php8.2-fpm', 'php8.2-common', 'php8.2-mysql', 'php8.2-curl', 'php8.2-gd', 'php8.2-intl',
              'php8.2-mbstring', 'php8.2-xml', 'php8.2-zip', 'php8.2-opcache', 'php8.2-readline', 'php8.2-ldap', 'php8.2-imap',
              'libapache2-mod-php8.2', 'libphp8.2-embed', 'php8.4-cli'] as $b) {
        T::eq(DistroCatalog::staticSourceOf($b), preg_replace('/^.*?(php8\.\d).*$/', '$1', $b), $b);
    }
    foreach (['php8.2-apcu', 'php8.2-redis', 'php8.2-imagick', 'php8.2-xdebug', 'php8.2-memcached', 'php8.2-igbinary', 'php8.2-mongodb',
              'php8.2-msgpack', 'php8.2-amqp', 'php8.2-yaml', 'php8.2-ssh2', 'php8.2-xmlrpc', 'php8.2-interbase', 'php8.4-imap', 'php8.4-pspell'] as $b) {
        T::eq(DistroCatalog::staticSourceOf($b), null, $b . ': own project, own version');
    }
});

T::test('safety net: a version must fit the version line of its source', function () {
    T::ok(DistroCatalog::fitsSource('php8.2', '8.2.36-1~deb12u1'));
    T::ok(DistroCatalog::fitsSource('php8.2', '8.2.7-1~deb12u1'));
    T::ok(!DistroCatalog::fitsSource('php8.2', '5.1.28-3+debsuryorg12.1+1'), 'APCu version');
    T::ok(!DistroCatalog::fitsSource('php8.2', '8.20.1-1'), '8.20 is not 8.2');
    T::ok(!DistroCatalog::fitsSource('php8.2', '8.3.1-1'));
    T::ok(DistroCatalog::fitsSource('python3.11', '3.11.2-6+deb12u4'));
    T::ok(!DistroCatalog::fitsSource('python3.11', '3.1.1-1'));
    T::ok(DistroCatalog::fitsSource('openjdk-17', '17.0.13+11-2~deb12u1'));
    T::ok(DistroCatalog::fitsSource('openjdk-8', '8u432-ga-1~deb12u1'));
    T::ok(!DistroCatalog::fitsSource('openjdk-17', '1.17-1'));
    T::ok(DistroCatalog::fitsSource('postgresql-15', '15.10-0+deb12u1'));
    T::ok(!DistroCatalog::fitsSource('postgresql-15', '16.1-1'));
    T::ok(DistroCatalog::fitsSource('ruby3.1', '3.1.2-7+deb12u1'));
    T::ok(DistroCatalog::fitsSource('openssl', '1.1.1n-0+deb11u5'), 'no version in the source name: no statement');
    T::ok(DistroCatalog::fitsSource('openssh', '1:9.2p1-2+deb12u7'));
    T::ok(DistroCatalog::fitsSource('php8.2', '2:8.2.36-1'), 'epoch is ignored');
    T::ok(!DistroCatalog::fitsSource('php8.2', 'garbage'), 'unreadable: does not fit');

    // in the rating: no verdict instead of the PHP fixes (also when a name rule should ever be wrong again)
    $d12 = DistroCatalog::release('Debian GNU/Linux', '12 (bookworm)');
    $dr  = new DistroRating(osv_snapshot(php82_records()), NOW);
    $r   = $dr->rate('php8.2-cli', '5.1.28-3', $d12);
    T::eq($r['state'], DistroRating::NOFIT);
    T::eq($r['missing'], []);
    T::eq($r['source'], 'php8.2');
    T::eq($dr->rate('php8.2-cli', '8.2.26-1~deb12u1', $d12)['state'], DistroRating::MISSING, 'the real PHP is still rated');
    T::eq($dr->rate('php8.2-cli', '8.2.36-1~deb12u1', $d12)['state'], DistroRating::OK);
});

/** EOL catalogue and NVD data of PHP, as the overview gets them. */
function php_products(): array
{
    return ['php' => ['label' => 'PHP', 'aliases' => [], 'releases' => [
        ['name' => '8.2', 'label' => '8.2', 'isEol' => false, 'eolFrom' => '2026-12-31', 'latest' => '8.2.30', 'latestDate' => '2026-10-23'],
        ['name' => '5.6', 'label' => '5.6', 'isEol' => true, 'eolFrom' => '2018-12-31', 'latest' => '5.6.40', 'latestDate' => '2019-01-10'],
    ]]];
}

function php_nvd(): array
{
    return snapshot_of([
        nvd_cve('CVE-2026-41001', 9.8, '2026-06-01', [nvd_match('php:php', ['versionEndExcluding' => '8.1.33'])]),            // no start: matches every old number
        nvd_cve('CVE-2026-41002', 7.5, '2026-07-01', [nvd_match('php:php', ['versionStartIncluding' => '8.2.0', 'versionEndExcluding' => '8.2.30'])]),
    ], ['php:php'], ['php:php']);
}

function sury_overview(array $rows, array $os): array
{
    $b = new ReportBuilder(php_products(), Settings::defaults(), [], NOW, php_nvd(), null, null, [], osv_snapshot(php82_records()));
    $items = $b->buildOverview($rows, null, 'all', $os)['items'];
    $out = [];
    foreach ($items as $it) {
        $out[$it['name']] = $it;
    }
    return $out;
}

T::test('real-world case: php8.2-apcu 5.1.28-3+debsuryorg12.1+1 on Debian 12 is not red with PHP CVEs', function () {
    $v    = '5.1.28-3+debsuryorg12.1+1';
    $rows = [['software' => 'php8.2-apcu', 'version' => $v, 'computers' => 1]];
    $os   = [['software' => 'php8.2-apcu', 'version' => $v, 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 1]];
    $it   = sury_overview($rows, $os)['php8.2-apcu'];
    $ver  = $it['versions'][0];
    T::ok(!in_array($ver['status'], VersionEvaluator::RED, true), 'not red, was: 9.8 critical, 67 CVE');
    T::eq($ver['cve_count'] ?? 0, 0, 'no PHP CVE on APCu');
    T::eq($ver['dpkg'] ?? false, false, 'not rated as a Debian package');
    T::eq($ver['repo'] ?? null, 'Sury', 'shown as Sury');
    T::ok(($ver['cve_update_to'] ?? null) === null, 'no "fixed in 8.2.36"');
    T::ok(($ver['cycle'] ?? null) !== '5.6' && $ver['status'] !== VersionEvaluator::EOL, 'not taken as PHP 5 (end of life)');
});

T::test('PHP itself from Sury is compared with the real PHP versions (real findings stay)', function () {
    $old = '8.2.20-1+debsuryorg12.1+1';
    $new = '8.2.30-1+debsuryorg12.1+1';
    $rows = [['software' => 'php8.2-cli', 'version' => $old, 'computers' => 2], ['software' => 'php8.2-cli', 'version' => $new, 'computers' => 3]];
    $os   = [['software' => 'php8.2-cli', 'version' => $old, 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 2],
             ['software' => 'php8.2-cli', 'version' => $new, 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 3]];
    $vs = array_column(sury_overview($rows, $os)['php8.2-cli']['versions'], null, 'version');
    T::eq($vs[$old]['dpkg'], false, 'Sury: no Debian fixes');
    T::eq($vs[$old]['repo'], 'Sury');
    T::eq($vs[$old]['status'], VersionEvaluator::SECURITY, 'old PHP 8.2.20 with a 7.5 CVE of PHP: red');
    T::eq($vs[$old]['evidence'], 'cve');
    T::eq($vs[$old]['distro'], false, 'Sury ships upstream: no back-port caveat');
    T::eq($vs[$new]['status'], VersionEvaluator::CURRENT);
    // Sury's Ubuntu PPA has "ubuntu" in the version: still upstream PHP, real findings stay red
    $ppa  = '8.2.20-1+ubuntu22.04.1+deb.sury.org+1';
    $ppa2 = '8.2.30-1+ubuntu22.04.1+deb.sury.org+1';
    $u    = ['os' => 'Ubuntu', 'osversion' => '22.04.5 LTS (Jammy Jellyfish)'];
    $vs   = array_column(sury_overview(
        [['software' => 'php8.2-cli', 'version' => $ppa, 'computers' => 1], ['software' => 'php8.2-cli', 'version' => $ppa2, 'computers' => 1]],
        [['software' => 'php8.2-cli', 'version' => $ppa, 'computers' => 1] + $u, ['software' => 'php8.2-cli', 'version' => $ppa2, 'computers' => 1] + $u]
    )['php8.2-cli']['versions'], null, 'version');
    T::eq($vs[$ppa]['distro'], false);
    T::eq($vs[$ppa]['repo'], 'Sury');
    T::eq($vs[$ppa]['status'], VersionEvaluator::SECURITY);
    // the Debian 12 package of PHP is still rated with the Debian data
    $deb  = '8.2.26-1~deb12u1';
    $it = sury_overview([['software' => 'php8.2-cli', 'version' => $deb, 'computers' => 1]],
        [['software' => 'php8.2-cli', 'version' => $deb, 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 1]])['php8.2-cli'];
    T::eq($it['versions'][0]['dpkg'], true);
    T::eq($it['versions'][0]['distro_state'], DistroRating::MISSING);
    T::eq($it['versions'][0]['distro_source'], 'php8.2', 'shown in the "?"');
});

T::test('templates: Sury tag, "no fit" reason, source in the "?"', function () {
    $tpl = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig');
    T::contains($tpl, "st == 'nofit'");
    T::contains($tpl, 'v.repo');
    T::contains($tpl, 'Compared with the security data of the source package %s.');
    T::contains((string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/tab_computer.html.twig'), 'v.repo');
});
