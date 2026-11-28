<?php
use GlpiPlugin\Softwaredeck\{HttpFetcher, EpssClient};

// Fake network: $script maps url => [status, body, location, error]; every call is recorded.
function sd_fake(array $script, array &$calls): callable
{
    return static function (string $url) use ($script, &$calls): array {
        $calls[] = $url;
        return $script[$url] ?? [404, 'no', '', ''];
    };
}

$CUR = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
$DAY = 'https://epss.empiricalsecurity.com/epss_scores-2026-11-24.csv.gz';

T::test('HttpFetcher::absoluteLocation', function () use ($CUR) {
    $b = 'https://epss.empiricalsecurity.com/dir/file.gz?x=1';
    T::eq(HttpFetcher::absoluteLocation($b, 'https://endoflife.date/a'), 'https://endoflife.date/a', 'absolute stays');
    T::eq(HttpFetcher::absoluteLocation($b, '//www.cisa.gov/x'), 'https://www.cisa.gov/x', 'scheme-relative keeps https');
    T::eq(HttpFetcher::absoluteLocation($b, '/epss_scores-2026-11-24.csv.gz'), 'https://epss.empiricalsecurity.com/epss_scores-2026-11-24.csv.gz');
    T::eq(HttpFetcher::absoluteLocation($b, 'other.gz'), 'https://epss.empiricalsecurity.com/dir/other.gz', 'relative to the folder');
    T::eq(HttpFetcher::absoluteLocation($CUR, 'x.gz'), 'https://epss.empiricalsecurity.com/x.gz');
    T::eq(HttpFetcher::absoluteLocation($b, '?y=2'), 'https://epss.empiricalsecurity.com/dir/file.gz?y=2');
    T::eq(HttpFetcher::absoluteLocation($b, '/a.gz#frag'), 'https://epss.empiricalsecurity.com/a.gz', 'fragment removed');
    T::eq(HttpFetcher::absoluteLocation($b, '  /a.gz  '), 'https://epss.empiricalsecurity.com/a.gz', 'blanks around are removed');
    foreach (['', '   ', '#only', '../x', './x', 'a/../b', "/a\nb", '/a b', '/a\\b', "/a\x00b", str_repeat('a', 2100)] as $bad) {
        T::eq(HttpFetcher::absoluteLocation($b, $bad), null, 'refused: ' . substr(var_export($bad, true), 0, 30));
    }
    T::eq(HttpFetcher::absoluteLocation('http://epss.empiricalsecurity.com/x', '/y'), null, 'base must be https');
    T::eq(HttpFetcher::absoluteLocation('not a url', '/y'), null);
    // the result of a hostile Location is still checked by isAllowedUrl
    foreach (['http://epss.empiricalsecurity.com/x', 'https://evil.example/x', 'https:evil.example', 'https://epss.empiricalsecurity.com.evil.example/x',
              'https://epss.empiricalsecurity.com@evil.example/x', '//evil.example/x', 'https://127.0.0.1/x', 'https://[::1]/x',
              'https://epss.empiricalsecurity.com:8443/x', 'javascript:alert(1)', 'file:///etc/passwd', 'ftp://epss.empiricalsecurity.com/x'] as $evil) {
        $abs = HttpFetcher::absoluteLocation($b, $evil);
        T::no($abs !== null && HttpFetcher::isAllowedUrl($abs), 'hostile Location is not usable: ' . $evil);
    }
});

T::test('HttpFetcher::followRedirects: normal answers', function () use ($CUR) {
    $calls = []; $err = ''; $st = null; $hops = -1;
    $body = HttpFetcher::followRedirects(sd_fake([$CUR => [200, 'DATA', '', '']], $calls), $CUR, $err, $st, $hops);
    T::eq([$body, $err, $st, $hops, count($calls)], ['DATA', '', 200, 0, 1]);

    $calls = [];
    T::eq(HttpFetcher::followRedirects(sd_fake([$CUR => [404, 'x', '', '']], $calls), $CUR, $err, $st), null);
    T::eq([$err, $st], ['HTTP 404', 404]);
    T::eq(HttpFetcher::followRedirects(sd_fake([$CUR => [200, '', '', '']], $calls), $CUR, $err, $st), null);
    T::eq($err, 'Empty response');
    T::eq(HttpFetcher::followRedirects(sd_fake([$CUR => [200, null, '', '']], $calls), $CUR, $err, $st), null);
    T::eq($err, 'Empty response');
    T::eq(HttpFetcher::followRedirects(sd_fake([$CUR => [0, null, '', 'Operation timed out']], $calls), $CUR, $err, $st), null);
    T::eq([$err, $st], ['Operation timed out', 0]);
    T::eq(HttpFetcher::followRedirects(sd_fake([$CUR => [503, 'x', '', '']], $calls), $CUR, $err, $st), null);
    T::eq($err, 'HTTP 503');
});

T::test('HttpFetcher::followRedirects: follows allowed redirects', function () use ($CUR, $DAY) {
    // the real case: cyentia 301 -> current 302 -> dated file
    $cy = 'https://epss.cyentia.com/epss_scores-current.csv.gz';
    foreach ([301, 302, 303, 307, 308] as $code) {
        $calls = []; $err = ''; $hops = 0;
        $s = [$CUR => [$code, '', '/epss_scores-2026-11-24.csv.gz', ''], $DAY => [200, 'GZ', '', '']];
        T::eq(HttpFetcher::followRedirects(sd_fake($s, $calls), $CUR, $err, $st, $hops), 'GZ', "HTTP $code is followed");
        T::eq([$calls, $hops, $st], [[$CUR, $DAY], 1, 200]);
    }
    $calls = [];
    $s = [$cy => [301, '', $CUR, ''], $CUR => [302, '', $DAY, ''], $DAY => [200, 'GZ', '', '']];
    T::eq(HttpFetcher::followRedirects(sd_fake($s, $calls), $cy, $err, $st, $hops), 'GZ');
    T::eq([$calls, $hops], [[$cy, $CUR, $DAY], 2], 'two hops');
    // the last allowed hop: 3 redirects, then the file
    $u = ['https://endoflife.date/a', 'https://endoflife.date/b', 'https://endoflife.date/c', 'https://endoflife.date/d'];
    $calls = [];
    $s = [$u[0] => [302, '', $u[1], ''], $u[1] => [302, '', '/c', ''], $u[2] => [302, '', '/d', ''], $u[3] => [200, 'OK', '', '']];
    T::eq(HttpFetcher::followRedirects(sd_fake($s, $calls), $u[0], $err, $st, $hops), 'OK');
    T::eq([count($calls), $hops], [4, 3], 'three redirects are still fine');
});

T::test('HttpFetcher::followRedirects: refuses everything outside the allow-list', function () use ($CUR) {
    $evil = [
        'https://evil.example/x'                       => 'evil.example',
        'http://epss.empiricalsecurity.com/x'          => 'epss.empiricalsecurity.com',   // downgrade to http
        'https://127.0.0.1/x'                          => '127.0.0.1',
        'https://169.254.169.254/latest/meta-data/'    => '169.254.169.254',
        'https://epss.empiricalsecurity.com:8443/x'    => 'epss.empiricalsecurity.com',
        'https://u:p@epss.empiricalsecurity.com/x'     => 'epss.empiricalsecurity.com',
        'https://d111.cloudfront.net/epss.gz'          => 'd111.cloudfront.net',
        '//evil.example/x'                             => 'evil.example',
    ];
    foreach ($evil as $target => $host) {
        $calls = []; $err = ''; $hops = 0;
        $s = [$CUR => [302, '', $target, ''], $target => [200, 'SECRET', '', '']];
        T::eq(HttpFetcher::followRedirects(sd_fake($s, $calls), $CUR, $err, $st, $hops), null, "refused: $target");
        T::eq($calls, [$CUR], "nothing was requested from $target");
        T::contains($err, 'Redirect to a server that is not allowed', $target);
        T::eq($hops, 1);
    }
    // the refused host is named in the message (that is how an admin sees what is missing)
    $calls = [];
    HttpFetcher::followRedirects(sd_fake([$CUR => [302, '', 'https://d111.cloudfront.net/epss.gz', '']], $calls), $CUR, $err, $st);
    T::eq($err, 'Redirect to a server that is not allowed: d111.cloudfront.net');
    // hostile characters in the host never reach the message
    HttpFetcher::followRedirects(sd_fake([$CUR => [302, '', 'https://evil.example<script>x</script>/', '']], $calls), $CUR, $err, $st);
    T::no(str_contains($err, '<'), 'no markup in the error text');
    T::ok(strlen($err) < 150);
    // the first URL is checked as well
    $calls = [];
    T::eq(HttpFetcher::followRedirects(sd_fake([], $calls), 'https://evil.example/x', $err, $st), null);
    T::eq([$err, $calls], ['URL not allowed', []]);
});

T::test('HttpFetcher::followRedirects: limits and broken answers', function () use ($CUR) {
    $err = ''; $st = null; $hops = 0;
    // loop
    $a = 'https://endoflife.date/a'; $b = 'https://endoflife.date/b';
    $calls = [];
    T::eq(HttpFetcher::followRedirects(sd_fake([$a => [302, '', $b, ''], $b => [302, '', $a, '']], $calls), $a, $err, $st), null);
    T::eq([$err, count($calls)], ['Redirect loop', 2]);
    // endless chain of different addresses: stops after MAX_REDIRECTS hops
    $calls = [];
    $fn = static function (string $url) use (&$calls): array {
        $calls[] = $url;
        return [302, '', '/' . count($calls), ''];
    };
    T::eq(HttpFetcher::followRedirects($fn, $a, $err, $st, $hops), null);
    T::eq([$err, count($calls), $hops], ['Too many redirects', HttpFetcher::MAX_REDIRECTS + 1, HttpFetcher::MAX_REDIRECTS]);
    // redirect without or with a useless Location
    foreach (['', '   ', '../x', "/a\nb", '#x'] as $loc) {
        $calls = [];
        T::eq(HttpFetcher::followRedirects(sd_fake([$CUR => [302, '', $loc, '']], $calls), $CUR, $err, $st), null);
        T::eq($err, 'HTTP 302 without a usable Location', var_export($loc, true));
        T::eq(count($calls), 1);
    }
    // an error on the second hop is reported as such
    $calls = [];
    $s = [$CUR => [302, '', '/x.gz', ''], 'https://epss.empiricalsecurity.com/x.gz' => [403, 'denied', '', '']];
    T::eq(HttpFetcher::followRedirects(sd_fake($s, $calls), $CUR, $err, $st), null);
    T::eq([$err, $st], ['HTTP 403', 403]);
    // 304 and other 3xx without redirect meaning are plain errors
    $calls = [];
    T::eq(HttpFetcher::followRedirects(sd_fake([$CUR => [304, '', '/x', '']], $calls), $CUR, $err, $st), null);
    T::eq([$err, count($calls)], ['HTTP 304', 1]);
});

T::test('HttpFetcher::get: refuses a URL outside the allow-list before any network access', function () {
    $err = ''; $st = 99;
    T::eq(HttpFetcher::get('https://evil.example/x', 1000, 5, $err, $st), null);
    T::eq([$err, $st], ['URL not allowed', 0]);
});

T::test('EpssClient: addresses', function () {
    $m = new ReflectionMethod(EpssClient::class, 'urls');
    $urls = $m->invoke(new EpssClient());
    T::eq(count($urls), 3);
    T::eq($urls[0], EpssClient::URL_PRIMARY);
    T::eq($urls[1], 'https://epss.empiricalsecurity.com/epss_scores-' . gmdate('Y-m-d', time() - 86400) . '.csv.gz', 'file of yesterday (UTC)');
    T::eq($urls[2], EpssClient::URL_FALLBACK);
    foreach ($urls as $u) {
        T::ok(HttpFetcher::isAllowedUrl($u), $u);
    }
    T::eq(preg_match('#^https://epss\.empiricalsecurity\.com/epss_scores-\d{4}-\d{2}-\d{2}\.csv\.gz$#', $urls[1]), 1);
});
