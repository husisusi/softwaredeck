<?php
use GlpiPlugin\Softwaredeck\{NvdFeed, NvdCatalog, HttpFetcher};

/**
 * A fake NVD: answers like the documented API (schema-modelled fixtures).
 * $handler(array $query, string $url): array{0:int, 1:?string}  [http status, body]
 */
final class FakeNvd
{
    public array $urls = [];
    public int $now = 1798761600; // 2027-01-01
    /** @var callable */
    public $handler;

    public function __construct(callable $handler) { $this->handler = $handler; }

    public function fetcher(): callable
    {
        return function (string $url, int $max, int $timeout, string &$error, ?int &$status): ?string {
            $this->urls[] = $url;
            parse_str((string) parse_url($url, PHP_URL_QUERY), $q);
            [$status, $body] = ($this->handler)($q, $url);
            if ($body === null) {
                $error = 'HTTP ' . $status;
            }
            return $body;
        };
    }

    public function clock(): callable { return fn (): int => $this->now; }
}

/** Standard fake: KEV list + one CVE per product; php has 3 CVEs delivered in pages of 2. */
function standard_nvd(array &$overrides = []): FakeNvd
{
    return new FakeNvd(function (array $q) use (&$overrides) {
        $start = (int) ($q['startIndex'] ?? 0);
        $slice = static fn (array $all): array => [200, json_encode(nvd_page(array_slice($all, $start, 2), count($all), $start))];
        if (array_key_exists('hasKev', $q)) {
            return $slice([nvd_cve('CVE-2024-9001', 9.8, '2024-05-05', [], ['kev' => true])]);
        }
        if (isset($q['lastModStartDate'])) {
            return [200, json_encode(nvd_page($overrides['delta'] ?? [], count($overrides['delta'] ?? [])))];
        }
        $key = preg_replace('/^cpe:2\.3:a:|(:\*)+$/', '', (string) ($q['virtualMatchString'] ?? ''));
        if (isset($overrides[$key])) {
            $o = $overrides[$key];
            return is_callable($o) ? $o($q) : $o;
        }
        if ($key === 'php:php') {
            return $slice([
                nvd_cve('CVE-2024-0101', 9.8, '2024-06-01', [nvd_match('php:php', ['versionEndExcluding' => '8.2.14'])]),
                nvd_cve('CVE-2024-0102', 5.5, '2024-06-02', [nvd_match('php:php', ['versionEndExcluding' => '8.2.15'])]),
                nvd_cve('CVE-2024-0103', 7.1, '2024-06-03', [nvd_match('php:php', ['versionEndExcluding' => '8.3.2'])]),
            ]);
        }
        return [200, json_encode(nvd_page([], 0))];
    });
}

/** Steps until nothing is pending (each step = at most one request). */
function run_feed(NvdFeed $feed, FakeNvd $nvd, int $maxSteps = 600): int
{
    $steps = 0;
    while ($steps++ < $maxSteps) {
        $before = count($nvd->urls);
        $r = $feed->step(true);
        T::ok(count($nvd->urls) - $before <= 1, 'at most ONE request per step');
        if (!$r['pending']) {
            return $steps;
        }
        $nvd->now += NvdFeed::PACE + 1;
    }
    return $steps;
}

function fresh_dir(string $name): string
{
    $d = GLPI_PLUGIN_DOC_DIR . '/' . $name;
    @mkdir($d, 0777, true);
    return $d;
}

T::test('NvdFeed: first download (seed)', function () {
    $o = [];
    $nvd  = standard_nvd($o);
    $feed = new NvdFeed(fresh_dir('seed'), [], $nvd->fetcher(), $nvd->clock());
    T::eq($feed->status(true)['pending'], true, 'nothing downloaded yet = work to do');
    $steps = run_feed($feed, $nvd);
    T::ok($steps < 200, "finished after $steps steps");

    $st = $feed->status(true);
    T::eq($st['pending'], false);
    T::eq($st['phase'], 'idle');
    T::eq($st['loaded'], $st['required'], 'every product loaded');
    T::eq($st['skipped'], []);
    T::eq($st['last_error'], '');
    $snap = (new NvdFeed(fresh_dir('seed'), [], $nvd->fetcher(), $nvd->clock()))->snapshot();
    T::eq($snap['kev_ok'], true);
    T::ok(isset($snap['records']['CVE-2024-0101'], $snap['records']['CVE-2024-0103']), 'php CVEs of the second page are there, too');
    T::eq($snap['records']['CVE-2024-9001']['k'], 1, 'KEV entry');
    T::eq(count(array_filter($snap['loaded'], fn ($k) => $k === NvdFeed::KEV_MARK)), 1);

    // privacy and allowlist: only fixed catalogue names, https, allowed host
    $products = array_flip(NvdCatalog::requiredKeys());
    foreach ($nvd->urls as $url) {
        T::ok(HttpFetcher::isAllowedUrl($url), "allowed URL: $url");
        T::ok(str_starts_with($url, NvdFeed::BASE . '?'));
        parse_str((string) parse_url($url, PHP_URL_QUERY), $q);
        if (isset($q['virtualMatchString'])) {
            $key = str_replace('\\', '', preg_replace('/^cpe:2\.3:a:|(:\*)+$/', '', $q['virtualMatchString'])); // NVD notation: \+ -> +
            T::ok(isset($products[$key]), "product from the catalogue: $key");
        }
    }
    T::ok(is_file(fresh_dir('seed') . '/.htaccess'), 'data folder is protected');
});

T::test('NvdFeed: pace, lock and switched-off state', function () {
    $o = [];
    $nvd  = standard_nvd($o);
    $feed = new NvdFeed(fresh_dir('pace'), [], $nvd->fetcher(), $nvd->clock());
    $r = $feed->step(true);
    T::eq($r['did'], true);
    $n = count($nvd->urls);
    $r = $feed->step(true); // same second
    T::eq($r['did'], false, 'the NVD pace is respected');
    T::eq(count($nvd->urls), $n);
    T::ok($r['wait'] > 0);

    // a second browser at the same moment: busy, no request
    $lock = fopen(fresh_dir('pace') . '/' . NvdFeed::LOCK_FILE, 'c');
    flock($lock, LOCK_EX);
    $nvd->now += 100;
    $r = (new NvdFeed(fresh_dir('pace'), [], $nvd->fetcher(), $nvd->clock()))->step(true);
    T::eq($r['busy'], true);
    T::eq(count($nvd->urls), $n, 'busy = no request');
    flock($lock, LOCK_UN);
    fclose($lock);

    // switched off: never contacts the NVD
    $off = new NvdFeed(fresh_dir('off'), [], $nvd->fetcher(), $nvd->clock());
    $r = $off->step(false);
    T::eq($r['pending'], false);
    T::eq($r['did'], false);
    T::eq($off->status(false)['pending'], false);
    T::eq(count($nvd->urls), $n);
});

T::test('NvdFeed: unknown products (404) are skipped, "full" CPE form is tried first', function () {
    $o = [
        'putty:putty' => function (array $q) {
            // this server only accepts the complete 13-field name
            return str_ends_with((string) $q['virtualMatchString'], ':*:*:*:*:*:*:*:*')
                ? [200, json_encode(nvd_page([nvd_cve('CVE-2024-0201', 8.0, '2024-07-01', [nvd_match('putty:putty', ['versionEndExcluding' => '0.80'])])]))]
                : [404, null];
        },
        'winscp:winscp' => [404, null],
    ];
    $nvd  = standard_nvd($o);
    $feed = new NvdFeed(fresh_dir('skip'), [], $nvd->fetcher(), $nvd->clock());
    run_feed($feed, $nvd);
    $st = $feed->status(true);
    T::eq($st['skipped'], ['winscp:winscp']);
    T::eq($st['pending'], false, 'a skipped product does not block the run');
    $snap = $feed->snapshot();
    T::ok(isset($snap['records']['CVE-2024-0201']), 'putty worked with the full name');
    T::ok(in_array('putty:putty', $snap['loaded'], true));
    T::no(in_array('winscp:winscp', $snap['loaded'], true), 'skipped = not "loaded" = no false "no vulnerabilities"');
    T::eq($snap['skipped'], ['winscp:winscp']);
    $winscpCalls = array_filter($nvd->urls, fn ($u) => str_contains($u, 'winscp'));
    T::eq(count($winscpCalls), 2, 'short form, then full form, then skipped');

    // a later daily update keeps the skipped list (no false "complete")
    $nvd->now += 90000;
    run_feed($feed, $nvd);
    T::eq($feed->snapshot()['skipped'], ['winscp:winscp'], 'still skipped after the delta run');
});

T::test('NvdFeed: failures - backoff, abort, old data stays', function () {
    $o = [];
    $nvd  = standard_nvd($o);
    $dir  = fresh_dir('fail');
    $feed = new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock());
    run_feed($feed, $nvd);
    $recordsBefore = $feed->snapshot()['records'];
    T::ok(count($recordsBefore) >= 4);

    // a day later the NVD is down
    $nvd->now += 90000;
    $o['delta'] = [];
    $down = new FakeNvd(fn () => [503, null]);
    $down->now = $nvd->now;
    $feed = new NvdFeed($dir, [], $down->fetcher(), $down->clock());
    T::eq($feed->status(true)['pending'], true, 'a day old = refresh due');
    $waits = [];
    for ($i = 0; $i < NvdFeed::MAX_FAILS; $i++) {
        $r = $feed->step(true);
        $waits[] = $r['wait'];
        $down->now += 400;
    }
    T::eq(array_slice($waits, 0, 3), [60, 120, 240], 'waiting time grows');
    T::eq(count($down->urls), NvdFeed::MAX_FAILS);
    $st = $feed->status(true);
    T::eq($st['phase'], 'idle', 'aborted');
    T::contains($st['last_error'], 'HTTP 503');
    T::eq($st['pending'], false, 'no hammering: retry only after the pause');
    T::ok($st['wait'] > 3000, 'about one hour pause');
    $after = (new NvdFeed($dir, [], $down->fetcher(), $down->clock()))->snapshot();
    T::eq($after['records'], $recordsBefore, 'old data is still used');

    // after the pause it tries again
    $down->now += NvdFeed::RETRY_AFTER + 10;
    T::eq((new NvdFeed($dir, [], $down->fetcher(), $down->clock()))->status(true)['pending'], true);
});

T::test('NvdFeed: garbage from the server is not stored', function () {
    foreach (['not json at all', '{"vulnerabilities":"x"}', '[]'] as $i => $body) {
        $nvd  = new FakeNvd(fn () => [200, $body]);
        $dir  = fresh_dir("garbage$i");
        $feed = new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock());
        $r = $feed->step(true);
        T::eq($r['did'], true);
        T::contains($r['error'], 'Unexpected NVD response');
        T::eq($feed->snapshot()['records'], []);
    }
    $huge = new FakeNvd(fn () => [200, json_encode(nvd_page([], NvdFeed::MAX_TOTAL_RESULTS + 1))]);
    $feed = new NvdFeed(fresh_dir('huge'), [], $huge->fetcher(), $huge->clock());
    $r = $feed->step(true);
    T::contains($r['error'], 'too large', 'an absurd result count is refused');
    T::eq($feed->status(true)['phase'], 'idle');
});

T::test('NvdFeed: daily update (delta) adds, changes and removes', function () {
    $o = [];
    $nvd  = standard_nvd($o);
    $dir  = fresh_dir('delta');
    $feed = new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock());
    run_feed($feed, $nvd);
    T::eq($feed->status(true)['pending'], false);

    $nvd->now += 3600;
    T::eq($feed->status(true)['pending'], false, 'one hour later: nothing to do');
    T::eq(run_feed($feed, $nvd, 5) <= 1, true);

    $nvd->now += 90000; // > 24 h
    T::eq($feed->status(true)['pending'], true);
    $o['delta'] = [
        nvd_cve('CVE-2024-0101', 9.8, '2024-06-01', [], ['status' => 'Rejected']),                                  // rejected -> removed
        nvd_cve('CVE-2024-0102', 5.5, '2024-06-02', [nvd_match('php:php', ['versionEndExcluding' => '8.2.20'])]),  // range changed
        nvd_cve('CVE-2026-7777', 9.1, '2026-12-30', [nvd_match('php:php', ['versionEndExcluding' => '8.4.1'])]),   // new
        nvd_cve('CVE-2026-8888', 9.1, '2026-12-30', [nvd_match('unrelated:thing', ['versionEndExcluding' => '1'])]), // not ours
    ];
    $before = count($nvd->urls);
    run_feed($feed, $nvd);
    $deltaUrls = array_values(array_filter(array_slice($nvd->urls, $before), fn ($u) => str_contains($u, 'lastModStartDate')));
    T::eq(count($deltaUrls), 1, 'one global query for the whole day');
    T::contains($deltaUrls[0], 'lastModStartDate=2026-12-31T', 'starts at the previous run (with overlap)');
    $rec = $feed->snapshot()['records'];
    T::no(isset($rec['CVE-2024-0101']), 'rejected CVE removed');
    T::eq($rec['CVE-2024-0102']['r']['php:php'], [[null, '8.2.20', 0]], 'range updated');
    T::ok(isset($rec['CVE-2026-7777']), 'new CVE added');
    T::no(isset($rec['CVE-2026-8888']), 'unrelated CVE ignored');
    T::eq($feed->status(true)['pending'], false);
});

T::test('NvdFeed: after 30 days everything is rebuilt beside the old data', function () {
    $o = [];
    $nvd  = standard_nvd($o);
    $dir  = fresh_dir('reseed');
    $feed = new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock());
    run_feed($feed, $nvd);

    $nvd->now += 40 * 86400;
    T::eq($feed->status(true)['pending'], true);
    // the rebuilt data no longer has CVE-2024-0102
    $o['php:php'] = [200, json_encode(nvd_page([nvd_cve('CVE-2024-0101', 9.8, '2024-06-01', [nvd_match('php:php', ['versionEndExcluding' => '8.2.14'])])]))];
    // first step of the rebuild: old data is still served
    $feed->step(true);
    $nvd->now += 7;
    T::eq($feed->status(true)['phase'], 'seed');
    $mid = (new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock()))->snapshot();
    T::ok(isset($mid['records']['CVE-2024-0102']), 'during the rebuild the old data is used');
    T::ok(count($mid['loaded']) > 0);
    run_feed($feed, $nvd);
    $done = (new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock()))->snapshot();
    T::no(isset($done['records']['CVE-2024-0102']), 'swapped in when finished');
    T::ok(isset($done['records']['CVE-2024-0101']));
    T::eq($feed->status(true)['pending'], false);
    $raw = json_decode((string) file_get_contents($dir . '/' . NvdFeed::DATA_FILE), true);
    T::eq($raw['cves_new'], [], 'rebuild area is empty again');

    // a failed rebuild must not destroy anything
    $nvd->now += 40 * 86400;
    $broken = new FakeNvd(fn () => [500, null]);
    $broken->now = $nvd->now;
    $f2 = new NvdFeed($dir, [], $broken->fetcher(), $broken->clock());
    for ($i = 0; $i < NvdFeed::MAX_FAILS; $i++) {
        $f2->step(true);
        $broken->now += 400;
    }
    $kept = (new NvdFeed($dir, [], $broken->fetcher(), $broken->clock()))->snapshot();
    T::ok(isset($kept['records']['CVE-2024-0101']), 'data survives an aborted rebuild');
});

T::test('NvdFeed: "update now", own products and tampered state file', function () {
    $o = [];
    $nvd  = standard_nvd($o);
    $dir  = fresh_dir('force');
    $custom = [['pattern' => '^Firefox', 'cpe' => 'mozilla:firefox']];
    $feed = new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock());
    run_feed($feed, $nvd);
    T::eq($feed->status(true)['pending'], false);

    // an own product added later is fetched without a full rebuild
    $withCustom = new NvdFeed($dir, $custom, $nvd->fetcher(), $nvd->clock());
    T::eq($withCustom->status(true)['pending'], true);
    $before = count($nvd->urls);
    run_feed($withCustom, $nvd);
    $new = array_slice($nvd->urls, $before);
    T::eq(count($new), 1, 'only the new product is downloaded');
    T::contains($new[0], 'mozilla%3Afirefox');

    // "update now"
    $nvd->now += 10;
    T::ok($withCustom->requestRefresh());
    T::eq($withCustom->status(true)['pending'], true);
    $before = count($nvd->urls);
    run_feed($withCustom, $nvd);
    T::ok(count(array_filter(array_slice($nvd->urls, $before), fn ($u) => str_contains($u, 'lastModStartDate'))) === 1);

    // a tampered state file: invalid names are dropped, nonsense is ignored
    $state = json_decode((string) file_get_contents($dir . '/' . NvdFeed::STATE_FILE), true);
    $state['loaded'][] = 'evil;rm -rf';
    $state['jobs'] = [['t' => 'cpe', 'k' => '../../etc/passwd'], ['t' => 'shell', 'k' => 'x'], ['t' => 'kev']];
    $state['phase'] = 'seed';
    $state['last_error'] = "bad\x00\x1b[31m text";
    file_put_contents($dir . '/' . NvdFeed::STATE_FILE, json_encode($state));
    $f = new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock());
    $s = $f->status(true);
    T::no(str_contains($s['last_error'], "\x1b"), 'control characters removed');
    $snap = $f->snapshot();
    T::no(in_array('evil;rm -rf', $snap['loaded'], true));
    file_put_contents($dir . '/' . NvdFeed::STATE_FILE, '{{{ not json');
    $f = new NvdFeed($dir, [], $nvd->fetcher(), $nvd->clock());
    T::eq($f->status(true)['phase'], 'idle', 'broken state file = start from scratch');
});
