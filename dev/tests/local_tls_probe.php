<?php
// Real cURL against a local HTTPS server: checks what the unit tests cannot
// (Location header capture, no automatic redirect, size limit, time limit).
// Started by tools/local_tls_check.sh - not part of run.php.
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/lib.php';
use GlpiPlugin\Softwaredeck\HttpFetcher;

$base = 'https://127.0.0.1:' . (int) getenv('SD_PORT');
$once = new ReflectionMethod(HttpFetcher::class, 'requestOnce');
$call = static fn (string $path, int $max = 1000000, int $secs = 5): array
    => $once->invoke(null, $base . $path, $max, microtime(true) + $secs);
$hits = static function () use ($call): array {
    return json_decode((string) $call('/hits')[1], true) ?: [];
};

T::test('real cURL: relative redirect is reported, not followed', function () use ($call, $hits) {
    [$st, $body, $loc, $err] = $call('/redir');
    T::eq([$st, $loc, $err], [302, '/final.gz', '']);
    T::eq($hits()['/final.gz'] ?? 0, 0, 'cURL did not follow by itself');
});
T::test('real cURL: absolute redirect (case-insensitive header name)', function () use ($call, $base) {
    [$st, , $loc, $err] = $call('/abs');
    T::eq([$st, $loc, $err], [301, $base . '/final.gz', '']);
    [$st, , $loc] = $call('/evil');
    T::eq([$st, $loc], [302, 'https://evil.example/x'], 'LOCATION in capitals');
});
T::test('real cURL: normal answer, 404, size limit, time limit', function () use ($call) {
    T::eq($call('/final.gz'), [200, 'hello', '', '']);
    T::eq($call('/nothing')[0], 404);
    $r = $call('/big', 100000);
    T::eq([$r[0] === 200 || $r[0] === 0, $r[1], $r[3]], [true, null, 'Response too large'], 'download aborted at the limit');
    $t = microtime(true);
    $r = $call('/slow', 1000000, 2);
    T::ok(microtime(true) - $t < 4.5, 'gave up after about 2 s');
    T::eq($r[1], null);
    T::ok($r[3] !== '', 'timeout reported');
    T::eq($call('/final.gz', 1000000, -5), [0, null, '', 'Timeout'], 'budget already used up');
});
T::test('real cURL: certificate of an unknown CA is refused', function () use ($once, $base) {
    // the probe is started with curl.cainfo = test CA; here a deliberately wrong host name
    $r = $once->invoke(null, 'https://localhost:' . (int) getenv('SD_PORT') . '/final.gz', 1000, microtime(true) + 5);
    T::eq($r[0], 0, 'name does not match the certificate (IP only)');
    T::ok($r[3] !== '');
});

T::test('real cURL: POST with JSON body (OSV), redirect answer not followed', function () use ($once, $base, $hits) {
    $json = '{"package":{"name":"openssh","ecosystem":"Ubuntu:22.04:LTS"}}';
    [$st, $body, , $err] = $once->invoke(null, $base . '/echo', 100000, microtime(true) + 5, $json);
    T::eq([$st, $err], [200, '']);
    $e = json_decode((string) $body, true);
    T::eq($e['method'] ?? null, 'POST');
    T::eq($e['ctype'] ?? null, 'application/json');
    T::eq($e['accept'] ?? null, 'application/json');
    T::eq($e['body'] ?? null, $json, 'body sent unchanged');
    [$st, , $loc] = $once->invoke(null, $base . '/postredir', 100000, microtime(true) + 5, $json);
    T::eq([$st, $loc], [307, '/echo']);
    T::eq($hits()['POST /echo'] ?? 0, 1, 'cURL did not follow the redirect of a POST');
});

echo "\n", T::$pass, ' passed, ', T::$fail, " failed\n";
foreach (T::$failures as $f) { echo "  FAIL ", $f, "\n"; }
exit(T::$fail === 0 ? 0 : 1);
