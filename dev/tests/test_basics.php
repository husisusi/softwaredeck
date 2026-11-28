<?php
use GlpiPlugin\Softwaredeck\{VersionUtil, Cvss, VersionEvaluator, NvdCatalog, HttpFetcher, CsvExport, EpssClient, DataDir};

T::test('VersionUtil: parse/format', function () {
    T::eq(VersionUtil::parse('8.2.12'), [8, 2, 12]);
    T::eq(VersionUtil::parse('2:8.2.7-1'), [8, 2, 7], 'Debian epoch is not a version');
    T::eq(VersionUtil::parse('3.0.13-1ubuntu1'), [3, 0, 13]);
    T::eq(VersionUtil::parse(''), null);
    T::eq(VersionUtil::parse('abc'), null);
    T::eq(VersionUtil::parse('8u391', 'java'), [8, 0, 391]);
    T::eq(VersionUtil::parse('1.8.0_391', 'java'), [8, 0, 391]);
    T::eq(VersionUtil::parse('8.0.3910', 'java'), [8, 0, 391], 'Oracle MSI number');
    T::eq(VersionUtil::parse('17.0.9', 'java'), [17, 0, 9]);
    T::eq(VersionUtil::parse('3.12.1150.0', 'python'), [3, 12, 1], 'Python MSI number');
    T::eq(VersionUtil::format([8, 0, 391], 'java'), '8u391');
    T::eq(VersionUtil::format([17, 0, 9], 'java'), '17.0.9');
});

T::test('VersionUtil::precision counts the written parts', function () {
    T::eq(VersionUtil::precision('17', 'java'), 1, 'padded parts do not count');
    T::eq(VersionUtil::precision('17.0', 'java'), 2);
    T::eq(VersionUtil::precision('17.0.9', 'java'), 3);
    T::eq(VersionUtil::precision('8u391', 'java'), 3);
    T::eq(VersionUtil::precision('1.8.0_391', 'java'), 3);
    T::eq(VersionUtil::precision('8.0.3910', 'java'), 3);
    T::eq(VersionUtil::precision('2:17.0.9+9-1', 'java'), 3);
    T::eq(VersionUtil::precision('8.2.12'), 3);
    T::eq(VersionUtil::precision('x', 'java'), 0);
    T::eq(VersionUtil::precision(''), 0);
});

T::test('VersionUtil: compare', function () {
    T::eq(VersionUtil::compare([8, 2], [8, 2, 0]), 0, 'padding zeros are equal');
    T::eq(VersionUtil::compare([8, 2, 1], [8, 2]), 1);
    T::eq(VersionUtil::compare([8, 10], [8, 9]), 1, 'numeric, not text');
    T::eq(VersionUtil::compare(VersionUtil::parse('1.1.1v'), VersionUtil::parse('1.1.1w')), -1, 'OpenSSL letter versions');
    T::eq(VersionUtil::compare(VersionUtil::parse('1.1.1w'), VersionUtil::parse('3.0.0')), -1);
});

T::test('Cvss: severity bands', function () {
    T::eq(Cvss::severity(10.0), Cvss::CRITICAL);
    T::eq(Cvss::severity(9.0), Cvss::CRITICAL);
    T::eq(Cvss::severity(8.9), Cvss::HIGH);
    T::eq(Cvss::severity(7.0), Cvss::HIGH);
    T::eq(Cvss::severity(6.9), Cvss::MEDIUM);
    T::eq(Cvss::severity(4.0), Cvss::MEDIUM);
    T::eq(Cvss::severity(3.9), Cvss::LOW);
    T::eq(Cvss::severity(0.0), Cvss::NONE);
    T::eq(Cvss::severity(null), Cvss::NONE);
    T::eq(Cvss::severity(9.8, '2.0'), Cvss::HIGH, 'CVSS v2 has no "critical"');
    T::eq(Cvss::cleanScore(9.8), 9.8);
    T::eq(Cvss::cleanScore('9.8'), null, 'text instead of a number is rejected');
    T::eq(Cvss::cleanScore(11), null, 'out of range');
    T::eq(Cvss::cleanScore(-1), null);
    T::eq(Cvss::cleanScore('abc'), null);
    T::ok(Cvss::rank(Cvss::CRITICAL) > Cvss::rank(Cvss::HIGH));
    T::ok(Cvss::rank(Cvss::HIGH) > Cvss::rank(Cvss::MEDIUM));
    T::ok(Cvss::rank(Cvss::MEDIUM) > Cvss::rank(Cvss::LOW));
    T::ok(Cvss::rank(Cvss::LOW) > Cvss::rank(Cvss::NONE));
});

T::test('VersionEvaluator::normalize strips the epoch', function () {
    T::eq(VersionEvaluator::normalize('2:8.2.7-1'), '8.2.7');
    T::eq(VersionEvaluator::normalize('8.2.12'), '8.2.12');
    T::eq(VersionEvaluator::normalize('x'), null);
});

T::test('NvdCatalog: names of Debian/Windows packages are found', function () {
    $key = static fn (string $n): ?string => NvdCatalog::resolve($n)['key'] ?? null;
    T::eq($key('php8.2-cli'), 'php');
    T::eq($key('php8.2-fpm'), 'php');
    T::eq($key('PHP 8.2.12 (x64)'), 'php');
    T::eq($key('openjdk-17-jre-headless'), 'java');
    T::eq($key('OpenJDK 17.0.9'), 'java');
    T::eq($key('Java 8 Update 391 (64-bit)'), 'java');
    T::eq($key('Java(TM) SE Development Kit 17.0.9 (64-bit)'), 'java');
    T::eq($key('libssl3'), 'openssl');
    T::eq($key('OpenSSL 1.1.1w'), 'openssl');
    T::eq($key('python3.11'), 'python');
    T::eq($key('Python 3.12.1 (64-bit)'), 'python');
    T::eq($key('7-Zip 23.01 (x64)'), '7zip');
    T::eq($key('Google Chrome'), 'chrome');
    T::eq($key('apache2'), 'httpd');
    T::eq($key('Notepad++ (64-bit x64)'), 'notepadpp');
    T::eq($key('Notepad++'), 'notepadpp');
    T::eq($key('Notepad++ 8.6.2 (64-bit x64)'), 'notepadpp');
});

T::test('NvdCatalog: meta packages and look-alikes are NOT matched (no false alarms)', function () {
    foreach (['php', 'postgresql', 'ruby', 'Notepad', 'Notepad2', 'Notepad++ plugin Compare', 'Notepad++ Portable', 'libreoffice', 'Java Updater', 'Java Auto Updater', 'openjdk-17-ca-certificates', 'phpmyadmin', 'python3-pip'] as $n) {
        T::eq(NvdCatalog::resolve($n), null, $n);
    }
});

T::test('NvdCatalog: every built-in entry is consistent', function () {
    foreach (NvdCatalog::builtIn() as $key => $p) {
        T::ok($p['cpe'] !== [], "$key has cpe");
        foreach ($p['cpe'] as $cpe) {
            T::ok(NvdCatalog::isValidCpe($cpe), "$key cpe $cpe");
        }
        T::ok(@preg_match('~' . $p['match'] . '~iu', '') !== false, "$key match regex compiles");
        if (isset($p['exclude'])) {
            T::ok(@preg_match('~' . $p['exclude'] . '~iu', '') !== false, "$key exclude regex compiles");
        }
        T::ok(($p['min'] ?? 2) >= 1);
    }
    T::ok(count(NvdCatalog::requiredKeys()) >= 27);
});

T::test('NvdCatalog: custom entries win and are validated', function () {
    $custom = [['pattern' => '^Firefox', 'cpe' => 'mozilla:firefox']];
    $r = NvdCatalog::resolve('Firefox 120.0', $custom);
    T::eq($r['cpe'] ?? null, ['mozilla:firefox']);
    T::eq($r['custom'] ?? null, true);
    T::ok(in_array('mozilla:firefox', NvdCatalog::requiredKeys($custom), true));
    // invalid CPE names are ignored, not downloaded
    $bad = [['pattern' => '^Firefox', 'cpe' => 'mozilla:firefox&x=1'], ['pattern' => '^Foo', 'cpe' => '../../etc']];
    T::eq(NvdCatalog::resolve('Firefox 120.0', $bad), null);
    T::no(in_array('mozilla:firefox&x=1', NvdCatalog::requiredKeys($bad), true));
    T::no(NvdCatalog::isValidCpe('a:b:c'));
    T::no(NvdCatalog::isValidCpe('vendor'));
    T::no(NvdCatalog::isValidCpe("vendor:prod\nuct"));
    T::ok(NvdCatalog::isValidCpe('mozilla:firefox'));
});

T::test('HttpFetcher::isAllowedUrl allowlist', function () {
    foreach (['https://services.nvd.nist.gov/rest/json/cves/2.0?x=1', 'https://endoflife.date/api/v1/products/php', 'https://www.cisa.gov/x.json',
              'https://raw.githubusercontent.com/cisagov/kev-data/main/x.json', 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz', 'https://epss.cyentia.com/x'] as $u) {
        T::ok(HttpFetcher::isAllowedUrl($u), $u);
    }
    foreach (['http://services.nvd.nist.gov/x', 'https://evil.example/x', 'https://services.nvd.nist.gov.evil.example/x', 'https://user:pw@services.nvd.nist.gov/x',
              'https://services.nvd.nist.gov:8443/x', 'ftp://services.nvd.nist.gov/x', 'https://services.nvd.nist.gov\\@evil.example/x', "https://services.nvd.nist.gov/a b",
              'https://127.0.0.1/', 'file:///etc/passwd', '//services.nvd.nist.gov/x', 'https://evil.example/?https://services.nvd.nist.gov/', ''] as $u) {
        T::no(HttpFetcher::isAllowedUrl($u), $u);
    }
});

T::test('CsvExport: formula protection and clean lines', function () {
    T::eq(CsvExport::cell('=1+1'), "'=1+1");
    T::eq(CsvExport::cell('+cmd'), "'+cmd");
    T::eq(CsvExport::cell('@SUM(A1)'), "'@SUM(A1)");
    T::eq(CsvExport::cell(' =x'), "' =x");
    T::eq(CsvExport::cell("a\nb"), 'a b');
    T::eq(CsvExport::cell(9.8), '9,8', 'German decimal comma');
    T::eq(CsvExport::cell(null), '');
    T::eq(CsvExport::cell('CVE-2024-0001'), 'CVE-2024-0001');
});

T::test('EpssClient::parseCsv', function () {
    $lines = ['#model_version:v2025.03.14,score_date:2026-01-01T00:00:00Z', 'cve,epss,percentile'];
    for ($i = 1; $i <= 1200; $i++) {
        $lines[] = sprintf('CVE-2020-%04d,%s,0.5', $i, $i === 7 ? '0.97500' : '0.00100');
    }
    $lines[] = 'CVE-2021-1234,0.01000,0.6';
    $csv = implode("\n", $lines) . "\n";
    $err = '';
    $out = EpssClient::parseCsv($csv, $err);
    T::eq($out['CVE-2020-0007'] ?? null, 0.975);
    T::eq($out['CVE-2021-1234'] ?? null, 0.01, 'exactly 1 % is kept');
    T::no(isset($out['CVE-2020-0001']), 'below 1 % is dropped');
    $gz = EpssClient::parseCsv((string) gzencode($csv), $err);
    T::eq($gz, $out, 'gzip gives the same result');
    T::eq(EpssClient::parseCsv("cve,epss\nCVE-2020-0001,0.5,0.1\n", $err), null, 'too small = not an EPSS file');
    T::eq(EpssClient::parseCsv('<html>Not Found</html>', $err), null);
    T::eq(EpssClient::parseCsv("\x1f\x8b garbage", $err), null, 'broken gzip');
});

T::test('DataDir: protected folder, atomic write, uninstall cleanup', function () {
    $dir = GLPI_PLUGIN_DOC_DIR . '/dd-test';
    T::ok(DataDir::prepare($dir));
    T::ok(is_file($dir . '/.htaccess'));
    T::contains((string) file_get_contents($dir . '/.htaccess'), 'Require all denied');
    T::ok(is_file($dir . '/index.html'));
    T::ok(DataDir::write($dir . '/a.json', '{"a":1}'));
    T::eq(file_get_contents($dir . '/a.json'), '{"a":1}');
    T::eq(glob($dir . '/*.tmp') ?: [], [], 'no temp file left behind');
    file_put_contents($dir . '/b.lock', '');
    file_put_contents($dir . '/keep.txt', 'not ours');
    DataDir::remove($dir);
    T::no(is_file($dir . '/a.json'));
    T::no(is_file($dir . '/b.lock'));
    T::no(is_file($dir . '/.htaccess'));
    T::ok(is_file($dir . '/keep.txt'), 'foreign files are not deleted');
    unlink($dir . '/keep.txt');
    @rmdir($dir);
    $mode = substr(sprintf('%o', fileperms(GLPI_PLUGIN_DOC_DIR)), -4);
    T::ok(true, "docs dir mode $mode");
});
