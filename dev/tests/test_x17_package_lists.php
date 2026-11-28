<?php
// the package lists of the releases (apt) as ground truth.
// Real-world cases (real version strings, Ubuntu 22.04 / 24.04 and Debian 12 servers):
//  - nginx 1.24.0-2ubuntu7.20 with 7.21 in noble-security: "missing" is right
//  - nginx on Debian 12 deb12u10 while the fix deb12u11 is only announced: NOT "missing"
//  - libdrm-* 2.4.113-2~ubuntu0.22.04.1 was taken for Docker (third-party)
//  - gir1.2-glib-2.0 1.72.0-1 on 22.04: source learned from 24.04 (glib2.0) => "1.64.1 older" (wrong)
//  - apport-symptoms / init / javascript-common (native packages): compared across releases
use GlpiPlugin\Softwaredeck\{AptCatalog, AptFeed, AptListParser, DataDir, DistroCatalog, DistroRating, HttpFetcher, ReportBuilder, Settings, VersionEvaluator, XzDecoder};

function apt_packages(array $pkgs): string
{
    $out = '';
    foreach ($pkgs as $p) {
        $out .= 'Package: ' . $p[0] . "\n";
        if (isset($p[2]) && $p[2] !== $p[0]) {
            $out .= 'Source: ' . $p[2] . (isset($p[3]) ? ' (' . $p[3] . ')' : '') . "\n";
        }
        $out .= 'Version: ' . $p[1] . "\nArchitecture: amd64\nDescription: test package\n long text line one\n .\n long text line two\n\n";
    }
    return $out;
}

function apt_inrelease(string $dist, array $files, string $date = 'Fri, 27 Nov 2026 10:00:00 UTC', string $valid = '', bool $signed = true, bool $byHash = false): string
{
    $body = "Origin: Test\nSuite: " . $dist . "\nCodename: " . explode('-', $dist)[0] . "\nDate: " . $date . "\n" . ($byHash ? "Acquire-By-Hash: yes\n" : '')
        . ($valid !== '' ? 'Valid-Until: ' . $valid . "\n" : '') . "Architectures: amd64 arm64\nComponents: main universe\nMD5Sum:\n";
    foreach ($files as $path => $data) {
        $body .= ' ' . md5($data) . ' ' . strlen($data) . ' ' . $path . "\n";
    }
    $body .= "SHA256:\n";
    foreach ($files as $path => $data) {
        $body .= ' ' . hash('sha256', $data) . ' ' . str_pad((string) strlen($data), 9, ' ', STR_PAD_LEFT) . ' ' . $path . "\n";
    }
    if (!$signed) {
        return $body;
    }
    return "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" . $body . "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n";
}

/** A fake archive: URL => body, everything logged. */
final class FakeArchive
{
    public array $files = [];
    public array $log = [];
    public array $status = [];

    public function fetch(): callable
    {
        return function (string $url, int $maxBytes, int $timeout, string &$error, ?int &$status): ?string {
            $this->log[] = $url;
            if (!HttpFetcher::isAllowedUrl($url)) {
                $error = 'host not allowed';
                return null;
            }
            if (isset($this->status[$url])) {
                $status = $this->status[$url];
                $error = 'HTTP ' . $status;
                return null;
            }
            if (!isset($this->files[$url])) {
                $status = 404;
                $error = 'HTTP 404';
                return null;
            }
            if (strlen($this->files[$url]) > $maxBytes) {
                $error = 'Response too large';
                return null;
            }
            $status = 200;
            return $this->files[$url];
        };
    }

    /** Publishes one distribution of the catalogue with the given lists (component => Packages text). */
    public function publish(string $key, array $lists, string $ext = '.gz', array $extra = [], bool $byHash = false): void
    {
        $d     = AptCatalog::dists()[$key];
        $files = [];
        foreach ($lists as $comp => $text) {
            $plain = $comp . '/binary-amd64/Packages';
            $data  = match ($ext) {
                '.gz'   => gzencode($text, 6),
                '.xz'   => apt_xz($text),
                default => $text,
            };
            $files[$plain . $ext] = $data;
            $files[$comp . '/binary-arm64/Packages.gz'] = gzencode('Package: armonly' . "\nVersion: 1-1\n");
            $this->files[$d['base'] . '/dists/' . $d['dist'] . '/' . $plain . $ext] = $data;
            if ($byHash) {
                $this->files[$d['base'] . '/dists/' . $d['dist'] . '/' . $comp . '/binary-amd64/by-hash/SHA256/' . hash('sha256', $data)] = $data;
            }
        }
        $this->files[$d['base'] . '/dists/' . $d['dist'] . '/InRelease'] = apt_inrelease($d['dist'], $files + $extra, 'Fri, 27 Nov 2026 10:00:00 UTC', '', true, $byHash);
    }
}

function apt_xz(string $text): string
{
    $in  = tempnam(sys_get_temp_dir(), 'sdxz');
    file_put_contents($in, $text);
    $out = (string) shell_exec('xz -6 -c ' . escapeshellarg($in));
    unlink($in);
    return $out;
}

function apt_dir(): string
{
    $dir = GLPI_PLUGIN_DOC_DIR . '/apt-' . bin2hex(random_bytes(4));
    DataDir::prepare($dir);
    return $dir;
}

function apt_run(AptFeed $feed, int &$clock, int $max = 200): array
{
    $steps = 0;
    do {
        $r = $feed->step(true);
        $clock += 2;
        $steps++;
    } while ($r['pending'] && $steps < $max);
    return ['steps' => $steps] + $r;
}

T::test('AptListParser: three fields, chunks, continuation lines, bad names skipped', function () {
    $text = apt_packages([
        ['nginx', '1.24.0-2ubuntu7.21'],
        ['libnginx-mod-http-geoip', '1.24.0-2ubuntu7.21', 'nginx'],
        ['gir1.2-glib-2.0', '1.72.0-1', 'gobject-introspection', '1.72.0-1'],
        ['Bad_Name', '1.0-1'],
        ['Bad_Too', '1.0-1', 'goodsrc'],
        ['ok-name', 'bad version with spaces'],
    ]);
    $p = new AptListParser();
    $p->feed($text);
    $p->finish();
    T::eq($p->out, "nginx\t1.24.0-2ubuntu7.21\tnginx\nlibnginx-mod-http-geoip\t1.24.0-2ubuntu7.21\tnginx\ngir1.2-glib-2.0\t1.72.0-1\tgobject-introspection\n");
    T::eq($p->count, 6);
    // the same text in random pieces (gzip stream)
    foreach ([1, 7, 64, 333] as $size) {
        $q = new AptListParser();
        foreach (str_split($text, $size) as $c) {
            $q->feed($c);
        }
        $q->finish();
        T::eq($q->out, $p->out, 'chunk size ' . $size);
    }
    // a "Package:" inside a description continuation line is no package
    $q = new AptListParser();
    $q->feed("Package: a\nVersion: 1-1\nDescription: x\n Package: evil\n Version: 9-9\n\nPackage: b\r\nVersion: 2-1\r\n");
    $q->finish();
    T::eq($q->out, "a\t1-1\ta\nb\t2-1\tb\n", 'continuation lines and CRLF');
});

T::test('InRelease: distribution, dates, SHA256 list, signed wrapper', function () {
    $files = ['main/binary-amd64/Packages.gz' => 'x'];
    $now   = strtotime('2026-11-28 12:00:00 UTC');
    $r = AptFeed::parseInRelease(apt_inrelease('noble-security', $files), 'noble-security', $now);
    T::ok(is_array($r));
    T::eq($r['files']['main/binary-amd64/Packages.gz'], [hash('sha256', 'x'), 1]);
    T::eq(AptFeed::parseInRelease(apt_inrelease('noble-security', $files, 'Fri, 27 Nov 2026 10:00:00 UTC', '', false), 'noble-security', $now)['files'] ?? null,
        ['main/binary-amd64/Packages.gz' => [hash('sha256', 'x'), 1]], 'unsigned Release text');
    T::eq(AptFeed::parseInRelease(apt_inrelease('jammy-security', $files), 'noble-security', $now), 'InRelease is for another distribution');
    T::eq(AptFeed::parseInRelease(apt_inrelease('noble', $files, 'Fri, 27 Nov 2026 10:00:00 UTC', 'Sat, 21 Nov 2026 10:00:00 UTC'), 'noble', $now), 'InRelease expired (Valid-Until)');
    T::ok(is_array(AptFeed::parseInRelease(apt_inrelease('noble', $files, 'Fri, 27 Nov 2026 10:00:00 UTC', 'Fri, 04 Dec 2026 10:00:00 UTC'), 'noble', $now)), 'still valid');
    T::eq(AptFeed::parseInRelease(apt_inrelease('noble', $files, 'Mon, 30 Nov 2026 10:00:00 UTC'), 'noble', $now), 'InRelease dated in the future');
    T::eq(AptFeed::parseInRelease(apt_inrelease('noble', []), 'noble', $now), 'InRelease without SHA256 list');
    T::eq(AptFeed::parseInRelease("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nSuite: noble\n", 'noble', $now), 'InRelease not readable');
    T::eq(AptFeed::parseInRelease("<html>error</html>", 'noble', $now), 'InRelease not readable');
    // files outside the SHA256 block do not count
    $md5only = "Suite: noble\nDate: Fri, 27 Nov 2026 10:00:00 UTC\nMD5Sum:\n " . md5('x') . " 1 main/binary-amd64/Packages.gz\n";
    T::eq(AptFeed::parseInRelease($md5only, 'noble', $now), 'InRelease without SHA256 list');
    $sha512 = "Suite: noble\nDate: Fri, 27 Nov 2026 10:00:00 UTC\nSHA512:\n " . hash('sha256', 'y') . " 1 main/binary-amd64/Packages.gz\nSHA256:\n " . hash('sha256', 'x') . " 1 main/binary-amd64/Packages\n";
    T::eq(AptFeed::parseInRelease($sha512, 'noble', $now)['files'], ['main/binary-amd64/Packages' => [hash('sha256', 'x'), 1]], 'only lines of the SHA256 block');
});

T::test('AptCatalog: fixed hosts and paths only', function () {
    $hosts = AptCatalog::hosts();
    sort($hosts);
    T::eq($hosts, ['archive.ubuntu.com', 'deb.debian.org', 'packages.sury.org', 'ppa.launchpadcontent.net', 'security.debian.org', 'security.ubuntu.com']);
    foreach ($hosts as $h) {
        T::ok(in_array($h, HttpFetcher::ALLOWED_HOSTS, true), $h . ' allowed');
    }
    T::eq(count(HttpFetcher::ALLOWED_HOSTS), 15);
    T::eq(count(AptCatalog::dists()), 20, '5 releases x 3 pockets + 5 Sury');
    $k = 'distro|Ubuntu:24.04:LTS|noble-security';
    T::eq(AptCatalog::inReleaseUrl($k), 'https://security.ubuntu.com/ubuntu/dists/noble-security/InRelease');
    T::eq(AptCatalog::listUrl($k, 'main/binary-amd64/Packages.gz'), 'https://security.ubuntu.com/ubuntu/dists/noble-security/main/binary-amd64/Packages.gz');
    foreach (['../../etc/passwd', 'main/binary-amd64/Packages.bz2', 'restricted/binary-amd64/Packages.gz', 'main/binary-arm64/Packages.gz',
              'main/binary-amd64/Packages.gz?x=1', 'main/source/Sources.gz', 'main/binary-amd64/../Packages.gz', "main/binary-amd64/Packages.gz\n"] as $bad) {
        T::eq(AptCatalog::listUrl($k, $bad), null, $bad);
    }
    T::eq(AptCatalog::inReleaseUrl('distro|Ubuntu:24.04:LTS|evil'), null);
    T::eq(AptCatalog::listUrl('distro|Debian:12|bookworm', 'universe/binary-amd64/Packages.gz'), null, 'Debian: main only');
    foreach (AptCatalog::dists() as $key => $d) {
        T::ok(str_starts_with($d['base'], 'https://'), $key);
        T::ok(HttpFetcher::isAllowedUrl((string) AptCatalog::inReleaseUrl($key)), $key);
    }
});

T::test('XzDecoder: equal to the xz tool, garbage is null', function () {
    if (trim((string) shell_exec('command -v xz')) === '') {
        T::ok(true, 'xz not installed: skipped');
        return;
    }
    $text = '';
    for ($i = 0; $i < 3000; $i++) {
        $text .= apt_packages([['pkg' . $i, '1.' . ($i % 97) . '-' . ($i % 5) . 'ubuntu0.22.04.' . $i, 'src' . intdiv($i, 3)]]);
    }
    $xz = apt_xz($text);
    T::eq(XzDecoder::decode($xz, strlen($text) + 10), $text);
    T::eq(XzDecoder::decode($xz, 1000), null, 'output limit');
    T::eq(XzDecoder::decode(substr($xz, 0, -20), strlen($text) + 10), null, 'truncated');
    $bad = $xz;
    $bad[(int) (strlen($bad) / 2)] = chr(ord($bad[(int) (strlen($bad) / 2)]) ^ 0x55);
    T::eq(XzDecoder::decode($bad, strlen($text) + 10), null, 'flipped byte: check fails');
    T::eq(XzDecoder::decode('not xz', 100), null);
});

/** The archive of the real-world cases. */
function apt_archive(): FakeArchive
{
    $a = new FakeArchive();
    // Ubuntu 22.04: release, updates, security
    $a->publish('distro|Ubuntu:22.04:LTS|jammy', [
        'main' => apt_packages([['nginx', '1.18.0-6ubuntu14'], ['gir1.2-glib-2.0', '1.72.0-1', 'gobject-introspection'], ['apport-symptoms', '0.24'],
                                ['init', '1.62'], ['javascript-common', '11+nmu1'], ['libdrm2', '2.4.110-1ubuntu1', 'libdrm'], ['openssh-client', '1:8.9p1-3', 'openssh']]),
        'universe' => apt_packages([['ansible', '2.10.8+merged+base+2.10.8+dfsg-1']]),
    ]);
    $a->publish('distro|Ubuntu:22.04:LTS|jammy-updates', [
        'main' => apt_packages([['libdrm2', '2.4.113-2~ubuntu0.22.04.1', 'libdrm'], ['libdrm-common', '2.4.113-2~ubuntu0.22.04.1', 'libdrm'], ['apport-symptoms', '0.24']]),
        'universe' => apt_packages([]),
    ]);
    $a->publish('distro|Ubuntu:22.04:LTS|jammy-security', [
        'main' => apt_packages([['openssh-client', '1:8.9p1-3ubuntu0.18', 'openssh'], ['nginx', '1.18.0-6ubuntu14.8']]),
        'universe' => apt_packages([]),
    ], '.xz');
    // Ubuntu 24.04
    $a->publish('distro|Ubuntu:24.04:LTS|noble', ['main' => apt_packages([['nginx', '1.24.0-2ubuntu7'], ['gir1.2-glib-2.0', '2.80.0-6ubuntu1', 'glib2.0']]), 'universe' => apt_packages([])]);
    $a->publish('distro|Ubuntu:24.04:LTS|noble-updates', ['main' => apt_packages([['nginx', '1.24.0-2ubuntu7.21']]), 'universe' => apt_packages([])]);
    $a->publish('distro|Ubuntu:24.04:LTS|noble-security', ['main' => apt_packages([['nginx', '1.24.0-2ubuntu7.21']]), 'universe' => apt_packages([])]);
    // Debian 12
    $a->publish('distro|Debian:12|bookworm', ['main' => apt_packages([['nginx', '1.22.1-9+deb12u3'], ['libssl3', '3.0.15-1~deb12u1', 'openssl']])], '');
    $a->publish('distro|Debian:12|bookworm-updates', ['main' => apt_packages([])]);
    $a->publish('distro|Debian:12|bookworm-security', ['main' => apt_packages([['nginx', '1.22.1-9+deb12u10'], ['libssl3', '3.0.17-1~deb12u2', 'openssl']])]);
    // Sury
    $a->publish('sury|Ubuntu:22.04:LTS|jammy', ['main' => apt_packages([['php8.1-cli', '8.1.34-1+ubuntu22.04.1+deb.sury.org+1', 'php8.1'],
                                                                  ['php8.1-cli', '8.1.33-1+ubuntu22.04.1+deb.sury.org+1', 'php8.1']])]);
    $a->publish('sury|Debian:12|bookworm', ['main' => apt_packages([['php8.1-cli', '8.1.34-15+debsuryorg12.1+1', 'php8.1']])]);
    // Ubuntu 26.04, Debian 13 and two Sury releases are not published: 404
    return $a;
}

function apt_names(): array
{
    return ['nginx', 'gir1.2-glib-2.0', 'apport-symptoms', 'init', 'javascript-common', 'libdrm2', 'libdrm-common', 'openssh-client', 'ansible',
            'libssl3', 'libssl1.1', 'php8.1-cli', 'Firefox', 'Some Windows App 1.0', 'ubuntu-pro-client'];
}

T::test('AptFeed: a full run with the fake archive', function () {
    $dir   = apt_dir();
    $arc   = apt_archive();
    $clock = strtotime('2026-11-28 12:00:00 UTC');
    $feed  = new AptFeed($dir, $arc->fetch(), function () use (&$clock): int { return $clock; }, static fn (): array => apt_names());
    T::ok($feed->isDue(true));
    T::eq($feed->step(false)['did'], false, 'switched off: nothing');
    T::eq($arc->log, []);
    $r = apt_run($feed, $clock);
    T::eq($r['pending'], false, 'run ends');
    // requests: only InRelease and amd64 lists named there, only on the fixed hosts
    foreach ($arc->log as $url) {
        T::ok(HttpFetcher::isAllowedUrl($url), $url);
        T::ok(preg_match('#/dists/[a-z-]+/(InRelease|(main|universe)/binary-amd64/Packages(\.gz|\.xz)?)$#', $url) === 1, $url);
        T::ok(!str_contains($url, '?') && !str_contains($url, 'nginx'), 'no inventory data in the URL');
    }
    T::eq(count(array_filter($arc->log, static fn ($u) => str_ends_with($u, '/InRelease'))), 20, 'every distribution once');
    T::eq(count(array_filter($arc->log, static fn ($u) => str_contains($u, 'binary-arm64'))), 0, 'amd64 only');

    $snap = (new AptFeed($dir))->snapshot();
    T::eq($snap['ecos']['Ubuntu:24.04:LTS']['b']['nginx'], ['1.24.0-2ubuntu7.21', 's', 'nginx'], 'same version: security pocket wins');
    T::eq($snap['ecos']['Ubuntu:22.04:LTS']['b']['nginx'], ['1.18.0-6ubuntu14.8', 's', 'nginx'], 'from the .xz list');
    T::eq($snap['ecos']['Ubuntu:22.04:LTS']['b']['libdrm2'], ['2.4.113-2~ubuntu0.22.04.1', 'u', 'libdrm']);
    T::eq($snap['ecos']['Ubuntu:22.04:LTS']['b']['gir1.2-glib-2.0'][2], 'gobject-introspection');
    T::eq($snap['ecos']['Ubuntu:24.04:LTS']['b']['gir1.2-glib-2.0'][2], 'glib2.0');
    T::eq($snap['ecos']['Debian:12']['b']['nginx'], ['1.22.1-9+deb12u10', 's', 'nginx'], 'from the plain list');
    T::eq($snap['ecos']['Ubuntu:22.04:LTS']['complete'], true);
    T::eq($snap['ecos']['Ubuntu:26.04:LTS']['complete'], false, 'not published: incomplete, never "not in the release"');
    T::eq($snap['sury']['Ubuntu:22.04:LTS']['b']['php8.1-cli'], '8.1.34-1+ubuntu22.04.1+deb.sury.org+1', 'newest of two');
    T::ok(!isset($snap['ecos']['Ubuntu:22.04:LTS']['b']['armonly']));
    T::ok(!isset($snap['names']['Firefox']) && !isset($snap['names']['Some Windows App 1.0']), 'only package-like names are kept');
    T::ok(isset($snap['names']['libssl1.1']));
    // files: only own names, web protection stays
    foreach (scandir($dir) as $f) {
        if ($f[0] === '.') {
            continue;
        }
        T::ok(in_array($f, ['apt-state.json', 'apt-data.json', 'apt.lock', '.htaccess', 'index.php', 'index.html', 'web.config'], true) || preg_match(AptFeed::LIST_RE, $f) === 1, $f);
    }
    $st = $feed->status(true);
    T::eq($st['pending'], false);
    T::ok($st['lists'] > 10);
    T::ok(str_contains($st['last_error'], '404') || $st['errors'] !== [], 'missing distributions are noted');

    // second run after the TTL: unchanged lists are NOT downloaded again
    $arc->log = [];
    $clock += AptFeed::TTL + 10;
    T::ok($feed->isDue(true));
    apt_run($feed, $clock);
    T::eq(count(array_filter($arc->log, static fn ($u) => !str_ends_with($u, '/InRelease'))), 0, 'only InRelease again');
    // a new security update: exactly one list
    $arc->log = [];
    $arc->publish('distro|Ubuntu:24.04:LTS|noble-security', ['main' => apt_packages([['nginx', '1.24.0-2ubuntu7.22']]), 'universe' => apt_packages([])]);
    $clock += AptFeed::TTL + 10;
    apt_run($feed, $clock);
    T::eq(count(array_filter($arc->log, static fn ($u) => !str_ends_with($u, '/InRelease'))), 1, 'one changed list');
    T::eq((new AptFeed($dir))->snapshot()['ecos']['Ubuntu:24.04:LTS']['b']['nginx'][0], '1.24.0-2ubuntu7.22');
    $tsv = array_filter(scandir($dir), static fn ($f) => preg_match(AptFeed::LIST_RE, $f) === 1);
    T::eq(count($tsv), count(array_unique(array_map(static fn ($f) => $f, $tsv))));
    // new names in GLPI: filtered again without any download
    $arc->log = [];
    $clock += AptFeed::NAMES_EVERY + 10;
    $feed2 = new AptFeed($dir, $arc->fetch(), function () use (&$clock): int { return $clock; }, static fn (): array => ['nginx']);
    apt_run($feed2, $clock);
    T::eq($arc->log, [], 'names filter: local only');
    T::eq(array_keys((new AptFeed($dir))->snapshot()['ecos']['Ubuntu:24.04:LTS']['b']), ['nginx']);
});

T::test('AptFeed: wrong checksum, wrong size, foreign distribution, tampered state', function () {
    $dir   = apt_dir();
    $arc   = apt_archive();
    $url   = 'https://security.ubuntu.com/ubuntu/dists/jammy-security/main/binary-amd64/Packages.xz';
    $arc->files[$url] = apt_xz(apt_packages([['nginx', '9.9.9-1']])); // not what InRelease says
    $arc->files['https://deb.debian.org/debian/dists/bookworm-updates/InRelease'] = apt_inrelease('bullseye-updates', ['main/binary-amd64/Packages.gz' => 'x']);
    $clock = strtotime('2026-11-28 12:00:00 UTC');
    $feed  = new AptFeed($dir, $arc->fetch(), function () use (&$clock): int { return $clock; }, static fn (): array => apt_names());
    apt_run($feed, $clock);
    $snap = $feed->snapshot();
    T::eq($snap['ecos']['Ubuntu:22.04:LTS']['b']['nginx'][0], '1.18.0-6ubuntu14', 'the forged list is not used');
    T::eq($snap['ecos']['Ubuntu:22.04:LTS']['complete'], false, 'a list is missing: incomplete');
    T::eq($snap['ecos']['Debian:12']['complete'], false, 'foreign InRelease: incomplete');
    $errors = implode(' | ', $feed->status()['errors']);
    T::contains($errors, 'checksum does not match');
    T::contains($errors, 'another distribution');

    // tampered state file: a job with a foreign URL path or host is dropped
    $state = json_decode((string) file_get_contents($dir . '/apt-state.json'), true);
    $state['phase'] = 'run';
    $state['jobs']  = [
        ['t' => 'list', 'k' => 'distro|Debian:12|bookworm', 'p' => '../../../../etc/passwd', 'sha' => str_repeat('a', 64), 'size' => 10],
        ['t' => 'list', 'k' => 'evil|x|y', 'p' => 'main/binary-amd64/Packages.gz', 'sha' => str_repeat('a', 64), 'size' => 10],
        ['t' => 'rel', 'k' => 'https://evil.example/InRelease'],
        ['t' => 'fetch', 'url' => 'https://evil.example/'],
    ];
    $state['next_allowed'] = 0;
    file_put_contents($dir . '/apt-state.json', json_encode($state));
    $arc->log = [];
    $feed->step(true);
    T::eq($arc->log, [], 'nothing requested from a tampered job list');
    $after = json_decode((string) file_get_contents($dir . '/apt-state.json'), true);
    T::ok(!str_contains(json_encode($after), 'passwd') && !str_contains(json_encode($after), 'evil'), 'tampered jobs dropped when the state is read');
    // tampered data file: wrong values are dropped when read
    file_put_contents($dir . '/apt-data.json', json_encode(['v' => 1, 'at' => 1, 'names' => ['nginx', '<script>'], 'ecos' => [
        'Ubuntu:24.04:LTS' => ['complete' => true, 'at' => 1, 'b' => ['nginx' => ['1.0-1', 'x', 'nginx'], 'ok' => ['1.0-1', 's', 'ok'], '<b>' => ['1-1', 's', 'b']]],
        'Evil:1' => ['complete' => true, 'at' => 1, 'b' => []]]]));
    $snap = (new AptFeed($dir))->snapshot();
    T::eq(array_keys($snap['ecos']), ['Ubuntu:24.04:LTS']);
    T::eq(array_keys($snap['ecos']['Ubuntu:24.04:LTS']['b']), ['ok']);
    T::eq(array_keys($snap['names']), ['nginx']);
    // switched off when "online", "distribution data" or "package lists" is off
    T::eq(AptFeed::enabled(['online_lookup' => true, 'distro_check' => true, 'apt_check' => true]), true);
    T::eq(AptFeed::enabled(['online_lookup' => false, 'distro_check' => true, 'apt_check' => true]), false);
    T::eq(AptFeed::enabled(['online_lookup' => true, 'distro_check' => false, 'apt_check' => true]), false);
    T::eq(AptFeed::enabled(['online_lookup' => true, 'distro_check' => true, 'apt_check' => false]), false);
    T::eq(Settings::defaults()['apt_check'], true);
});

T::test('AptFeed: network down - retries, old data stays', function () {
    $dir   = apt_dir();
    $arc   = apt_archive();
    $clock = strtotime('2026-11-28 12:00:00 UTC');
    $feed  = new AptFeed($dir, $arc->fetch(), function () use (&$clock): int { return $clock; }, static fn (): array => apt_names());
    apt_run($feed, $clock);
    $before = $feed->snapshot();
    $down = new AptFeed($dir, static function (string $url, int $m, int $t, string &$error, ?int &$status): ?string {
        $error = 'Could not resolve host';
        return null;
    }, function () use (&$clock): int { return $clock; }, static fn (): array => apt_names());
    $clock += AptFeed::TTL + 10;
    for ($i = 0; $i < 400; $i++) {
        $r = $down->step(true);
        $clock += max(2, $r['wait']);
        if (!$r['pending']) {
            break;
        }
    }
    T::eq($r['pending'], false, 'gives up after the retries');
    $after = (new AptFeed($dir))->snapshot();
    foreach ($before['ecos'] as $eco => $e) {
        T::eq([$after['ecos'][$eco]['b'], $after['ecos'][$eco]['complete']], [$e['b'], $e['complete']], 'old data still used: ' . $eco);
    }
    T::contains($down->status()['last_error'], 'Could not resolve host');
});

/** DistroRating with OSV records and the package lists. */
function apt_snapshot(array $ecos, array $names, array $sury = []): array
{
    $out = ['ecos' => [], 'sury' => [], 'names' => array_fill_keys($names, true), 'at' => NOW];
    foreach ($ecos as $eco => $b) {
        $out['ecos'][$eco] = ['complete' => true, 'at' => NOW, 'b' => $b];
    }
    foreach ($sury as $eco => $b) {
        $out['sury'][$eco] = ['at' => NOW, 'b' => $b];
    }
    return $out;
}

function nginx_records(): array
{
    return [
        osv_ubuntu('CVE-2026-42945', ['Ubuntu:24.04:LTS' => ['fixed' => '1.24.0-2ubuntu7.21'], 'Ubuntu:22.04:LTS' => ['fixed' => '1.18.0-6ubuntu14.9']], 'medium', V_MED, '2026-11-20T10:00:00Z', 'nginx'),
        osv_debian('CVE-2026-15176', ['Debian:12' => '1.22.1-9+deb12u11'], V_HIGH, 'not yet assigned', '2026-11-24T09:47:26Z', 'nginx'),
    ];
}

T::test('real-world case nginx: "missing" only when the archive has the fix', function () {
    $u2404 = DistroCatalog::release('Ubuntu', '24.04.3 LTS');
    $u2204 = DistroCatalog::release('Ubuntu', '22.04.5 LTS');
    $d12   = DistroCatalog::release('Debian GNU/Linux', '12 (bookworm)');
    $apt   = apt_snapshot([
        'Ubuntu:24.04:LTS' => ['nginx' => ['1.24.0-2ubuntu7.21', 's', 'nginx']],
        'Ubuntu:22.04:LTS' => ['nginx' => ['1.18.0-6ubuntu14.8', 's', 'nginx']],
        'Debian:12'        => ['nginx' => ['1.22.1-9+deb12u10', 's', 'nginx']],
    ], ['nginx']);
    $dr = new DistroRating(osv_snapshot(nginx_records()), NOW, [], null, $apt);
    // apt-cache policy: Installed 7.20, Candidate 7.21 (noble-security) => missing is right
    $r = $dr->rate('nginx', '1.24.0-2ubuntu7.20', $u2404);
    T::eq($r['state'], DistroRating::MISSING);
    T::eq($r['update_to'], '1.24.0-2ubuntu7.21');
    T::eq($dr->rate('nginx', '1.24.0-2ubuntu7.21', $u2404)['state'], DistroRating::OK, 'after the update');
    // announced fix 14.9, archive only has 14.8: not "missing", but listed as announced
    $r = $dr->rate('nginx', '1.18.0-6ubuntu14.8', $u2204);
    T::eq($r['state'], DistroRating::OK, 'the server has no update: no "missing"');
    T::eq(count($r['open']), 1);
    T::eq($r['open'][0]['unpublished'], true);
    T::eq($r['open'][0]['fixed'], '1.18.0-6ubuntu14.9');
    // an older install: the newest of the archive (14.8) does not fix it either -> still not missing
    T::eq($dr->rate('nginx', '1.18.0-6ubuntu14.4', $u2204)['state'], DistroRating::OK);
    // Debian 12: deb12u11 announced, archive deb12u10
    $r = $dr->rate('nginx', '1.22.1-9+deb12u10', $d12);
    T::eq([$r['state'], count($r['missing']), $r['open'][0]['unpublished'] ?? null], [DistroRating::OK, 0, true]);
    // without package lists: as before (missing)
    $old = new DistroRating(osv_snapshot(nginx_records()), NOW);
    T::eq($old->rate('nginx', '1.22.1-9+deb12u10', $d12)['state'], DistroRating::MISSING, 'without lists: unchanged');

    // in the report: no red, "fix announced" counted
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, null, null, null, [], osv_snapshot(nginx_records()), $apt);
    $rows = [['software' => 'nginx', 'version' => '1.22.1-9+deb12u10', 'computers' => 2], ['software' => 'nginx', 'version' => '1.24.0-2ubuntu7.20', 'computers' => 1]];
    $os   = [['software' => 'nginx', 'version' => '1.22.1-9+deb12u10', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 2],
             ['software' => 'nginx', 'version' => '1.24.0-2ubuntu7.20', 'os' => 'Ubuntu', 'osversion' => '24.04.3 LTS', 'computers' => 1]];
    $vs = array_column($b->buildOverview($rows, null, 'all', $os)['items'][0]['versions'], null, 'version');
    T::eq($vs['1.22.1-9+deb12u10']['status'], VersionEvaluator::CURRENT);
    T::eq($vs['1.22.1-9+deb12u10']['cve_unpublished'], 1);
    T::eq($vs['1.24.0-2ubuntu7.20']['status'], VersionEvaluator::OUTDATED, 'medium fix missing: yellow');
    T::eq($vs['1.24.0-2ubuntu7.20']['latest'], '1.24.0-2ubuntu7.21');
    $m = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig');
    T::contains($m, 'v.cve_unpublished');
    T::contains((string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/distro_section.html.twig'), 'v.unpublished');
});

T::test('libdrm "~ubuntu0.22.04.1" is an Ubuntu back-port, not Docker', function () {
    foreach (['2.4.113-2~ubuntu0.22.04.1', '23.2.1-1ubuntu3.1~22.04.3', '1.0-1~ubuntu0.24.04.2'] as $v) {
        T::eq(DistroCatalog::isThirdParty($v), false, $v);
        T::eq(DistroCatalog::thirdPartyName($v), null, $v);
    }
    T::eq(DistroCatalog::isArchiveVersion('2.4.113-2~ubuntu0.22.04.1'), true);
    T::eq(DistroCatalog::releaseMarker('2.4.113-2~ubuntu0.22.04.1')['label'] ?? null, 'Ubuntu 22.04');
    foreach (['5:27.3.1-1~ubuntu.22.04~jammy', '5:24.0.7-1~ubuntu.24.04~noble', '5:27.3.1-1~debian.12~bookworm'] as $v) {
        T::eq(DistroCatalog::isThirdParty($v), true, 'Docker: ' . $v);
        T::eq(DistroCatalog::thirdPartyName($v), 'Docker', $v);
    }
    // in the report: rated per release with the package list
    $apt = apt_snapshot(['Ubuntu:22.04:LTS' => ['libdrm-common' => ['2.4.113-2~ubuntu0.22.04.1', 'u', 'libdrm'], 'libdrm2' => ['2.4.113-2~ubuntu0.22.04.1', 'u', 'libdrm']]], ['libdrm-common', 'libdrm2']);
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, null, null, null, [], osv_snapshot([]), $apt);
    $rows = [['software' => 'libdrm-common', 'version' => '2.4.113-2~ubuntu0.22.04.1', 'computers' => 1], ['software' => 'libdrm-common', 'version' => '2.4.120-1', 'computers' => 1]];
    $os   = [['software' => 'libdrm-common', 'version' => '2.4.113-2~ubuntu0.22.04.1', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS', 'computers' => 1],
             ['software' => 'libdrm-common', 'version' => '2.4.120-1', 'os' => 'Ubuntu', 'osversion' => '24.04.3 LTS', 'computers' => 1]];
    T::eq($b->distroNames($rows), ['libdrm-common']);
    $vs = array_column($b->buildOverview($rows, null, 'all', $os)['items'][0]['versions'], null, 'version');
    T::eq($vs['2.4.113-2~ubuntu0.22.04.1']['status'], VersionEvaluator::CURRENT, 'newest of 22.04, not "update to 2.4.120"');
    T::eq($vs['2.4.113-2~ubuntu0.22.04.1']['distro_state'], 'repo_current');
    T::eq($vs['2.4.120-1']['status'], VersionEvaluator::UNKNOWN, 'no list of 24.04 loaded here: grey');
});

T::test('gir1.2-glib-2.0: source only from the same release', function () {
    $u2204 = DistroCatalog::release('Ubuntu', '22.04.5 LTS');
    // OSV learned gir1.2-glib-2.0 => glib2.0 from Ubuntu 24.04 only
    $glib = [osv_ubuntu('CVE-2026-50001', ['Ubuntu:24.04:LTS' => ['fixed' => '2.80.0-6ubuntu3.4', 'bins' => ['libglib2.0-0t64' => null, 'gir1.2-glib-2.0' => null]],
                                          'Ubuntu:22.04:LTS' => ['fixed' => '2.72.4-0ubuntu2.6', 'bins' => ['libglib2.0-0' => null, 'libglib2.0-bin' => null]]], 'medium', V_MED, '2026-11-20T10:00:00Z', 'glib2.0')];
    $dr = new DistroRating(osv_snapshot($glib), NOW);
    T::eq($dr->sourceInfo('gir1.2-glib-2.0', 'Ubuntu:22.04:LTS'), ['glib2.0', 'other']);
    $r = $dr->rate('gir1.2-glib-2.0', '1.72.0-1', $u2204);
    T::eq($r['state'], DistroRating::NODATA, 'version line 1.72 does not fit glib 2.72: no verdict, never "older 1.64"');
    // with the package list: the source of 22.04 is gobject-introspection (no security data)
    $apt = apt_snapshot(['Ubuntu:22.04:LTS' => ['gir1.2-glib-2.0' => ['1.72.0-1', 'r', 'gobject-introspection']]], ['gir1.2-glib-2.0']);
    $dr = new DistroRating(osv_snapshot($glib), NOW, [], null, $apt);
    T::eq($dr->sourceInfo('gir1.2-glib-2.0', 'Ubuntu:22.04:LTS'), ['gobject-introspection', 'repo']);
    $r = $dr->rate('gir1.2-glib-2.0', '1.72.0-1', $u2204);
    T::eq($r['state'], DistroRating::NODATA, 'not downloaded source: no data (not "pending")');
    T::eq($dr->rateByRepo('gir1.2-glib-2.0', '1.72.0-1', 'Ubuntu:22.04:LTS')['state'], 'current');
    // the real glib binary of 22.04 is still rated with the glib data
    T::eq($dr->rate('libglib2.0-0', '2.72.4-0ubuntu2.5', $u2204)['state'], DistroRating::MISSING);
});

T::test('native packages and packages without security data: the newest of THEIR release', function () {
    $apt = apt_snapshot([
        'Ubuntu:22.04:LTS' => ['apport-symptoms' => ['0.24', 'r', 'apport-symptoms'], 'init' => ['1.62', 'r', 'init-system-helpers'],
                               'javascript-common' => ['11+nmu1', 'r', 'javascript-common'], 'acl' => ['2.3.1-1', 'r', 'acl'],
                               'zstd' => ['1.4.8+dfsg-3build1', 'r', 'libzstd'], 'bash' => ['5.1-6ubuntu1.1', 's', 'bash']],
        'Ubuntu:24.04:LTS' => ['apport-symptoms' => ['0.25', 'r', 'apport-symptoms'], 'init' => ['1.66ubuntu1', 'r', 'init-system-helpers'], 'acl' => ['2.3.2-1build1', 'r', 'acl']],
    ], ['apport-symptoms', 'init', 'javascript-common', 'acl', 'zstd', 'bash']);
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, null, null, null, [], osv_snapshot([]), $apt);
    $rows = [];
    $os   = [];
    foreach ([['apport-symptoms', '0.24', '22.04.5 LTS'], ['apport-symptoms', '0.25', '24.04.3 LTS'], ['init', '1.62', '22.04.5 LTS'], ['init', '1.66ubuntu1', '24.04.3 LTS'],
              ['javascript-common', '11+nmu1', '22.04.5 LTS'], ['acl', '2.3.1-1', '22.04.5 LTS'], ['acl', '2.3.2-1build1', '24.04.3 LTS'], ['bash', '5.1-6ubuntu1', '22.04.5 LTS']] as [$n, $v, $osv]) {
        $rows[] = ['software' => $n, 'version' => $v, 'computers' => 1];
        $os[]   = ['software' => $n, 'version' => $v, 'os' => 'Ubuntu', 'osversion' => $osv, 'computers' => 1];
    }
    $view = [];
    foreach ($b->buildOverview($rows, null, 'all', $os)['items'] as $it) {
        foreach ($it['versions'] as $v) {
            $view[$it['name'] . ' ' . $v['version']] = $v;
        }
    }
    foreach (['apport-symptoms 0.24', 'apport-symptoms 0.25', 'init 1.62', 'init 1.66ubuntu1', 'javascript-common 11+nmu1', 'acl 2.3.1-1', 'acl 2.3.2-1build1'] as $k) {
        T::eq($view[$k]['status'], VersionEvaluator::CURRENT, $k . ': newest of its release');
        T::eq($view[$k]['distro_state'], 'repo_current', $k);
    }
    $bash = $view['bash 5.1-6ubuntu1'];
    T::eq($bash['status'], VersionEvaluator::OUTDATED, 'newer in the archive: yellow');
    T::eq($bash['latest'], '5.1-6ubuntu1.1');
    T::eq($bash['repo_pocket'], 's');
    T::ok(!in_array($bash['status'], VersionEvaluator::RED, true), 'never red without security data');
    T::eq($bash['evidence'], null);
    $m = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig');
    T::contains($m, "st == 'repo_current'");
    T::contains($m, "st == 'repo_update'");
    T::contains($m, "{%- elseif st == 'foreign' and v.distro_foreign|default('') == 'repo' %}");
    T::contains($m, "{%- elseif st == 'foreign' %}", 'the old foreign text stays for the heuristics');
});

T::test('endoflife.date / vendor products keep their rating (ansible, firefox)', function () {
    $apt = apt_snapshot(['Ubuntu:22.04:LTS' => ['ansible-core' => ['2.12.0-1ubuntu0.1', 'r', 'ansible-core'], 'firefox' => ['1:1snap1-0ubuntu2', 'r', 'firefox']]], ['ansible-core', 'firefox']);
    $settings = ['product_mappings' => [['pattern' => '^ansible-core$', 'product' => 'ansible-core'], ['pattern' => '^firefox$', 'product' => 'firefox']]] + Settings::defaults();
    $b = new ReportBuilder(ubuntu_products(), $settings, [], NOW, null, null, null, [], osv_snapshot([]), $apt);
    $rows = [['software' => 'ansible-core', 'version' => '2.17.14-1ppa~jammy', 'computers' => 1], ['software' => 'firefox', 'version' => '159.0.1-1', 'computers' => 1]];
    T::eq($b->distroNames($rows), ['ansible-core', 'firefox'], 'split by release, but rated by endoflife.date (below)');
    $os = [['software' => 'ansible-core', 'version' => '2.17.14-1ppa~jammy', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS', 'computers' => 1],
           ['software' => 'firefox', 'version' => '159.0.1-1', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS', 'computers' => 1]];
    foreach ($b->buildOverview($rows, null, 'all', $os)['items'] as $it) {
        T::eq($it['versions'][0]['status'], VersionEvaluator::EOL, $it['name'] . ' split: still end of life');
    }
    $vs = [];
    foreach ($b->buildOverview($rows, null)['items'] as $it) {
        $vs[$it['name']] = $it['versions'][0];
    }
    T::eq($vs['ansible-core']['status'], VersionEvaluator::EOL);
    T::eq($vs['firefox']['status'], VersionEvaluator::EOL);
    // other epoch / newer than the archive: no verdict by the list
    $dr = new DistroRating(osv_snapshot([]), NOW, [], null, $apt);
    T::eq($dr->rateByRepo('firefox', '133.0-1', 'Ubuntu:22.04:LTS'), null, 'epoch 0 vs 1');
    T::eq($dr->rateByRepo('ansible-core', '2.13.0-1', 'Ubuntu:22.04:LTS')['state'], 'newer');
    T::eq($dr->rateByRepo('nope', '1-1', 'Ubuntu:22.04:LTS'), null);
    T::eq($dr->rateByRepo('ansible-core', '2.12.0-1', 'Ubuntu:24.04:LTS'), null, 'no list for 24.04');
});

T::test('not in the package lists of the release: left over (exact), never a guess', function () {
    $d12 = DistroCatalog::release('Debian GNU/Linux', '12 (bookworm)');
    $u2204 = DistroCatalog::release('Ubuntu', '22.04.5 LTS');
    $apt = apt_snapshot(['Debian:12' => ['libssl3' => ['3.0.17-1~deb12u2', 's', 'openssl']], 'Ubuntu:22.04:LTS' => ['libssl3' => ['3.0.2-0ubuntu1.20', 's', 'openssl']]],
        ['libssl3', 'libssl1.1', 'nvidia-driver-535', 'custom-tool']);
    $dr = new DistroRating(osv_snapshot(openssl3_records()), NOW, [], null, $apt);
    $r = $dr->rate('libssl1.1', '1.1.1n-0+deb11u5', $d12);
    T::eq([$r['state'], $r['foreign'], $r['older'], $r['from']], [DistroRating::FOREIGN, 'repo', true, 'Debian 11']);
    // a package of this release that is not in main/universe (restricted, multiverse): no verdict, no yellow
    $r = $dr->rate('nvidia-driver-535', '535.183.01-0ubuntu0.22.04.1', $u2204);
    T::ok($r['state'] !== DistroRating::FOREIGN, 'own release mark: never "foreign"');
    // no mark and not in the list: grey (another source), never yellow
    $r = $dr->rate('custom-tool', '1.0-1', $d12);
    T::eq([$r['state'], $r['older']], [DistroRating::FOREIGN, false]);
    // incomplete lists or a name that was not filtered: no conclusion
    $inc = $apt;
    $inc['ecos']['Debian:12']['complete'] = false;
    T::ok((new DistroRating(osv_snapshot(openssl3_records()), NOW, [], null, $inc))->rate('custom-tool', '1.0-1', $d12)['state'] !== DistroRating::FOREIGN);
    T::ok((new DistroRating(osv_snapshot(openssl3_records()), NOW, [], null, $apt))->rate('other-tool', '1.0-1', $d12)['state'] !== DistroRating::FOREIGN, 'name not in the filter');
    // in the list: no binary / line guessing any more (the heuristics only without lists)
    $r = $dr->rate('libssl3', '3.0.17-1~deb12u2', $d12);
    T::ok($r['state'] !== DistroRating::FOREIGN);
});

T::test('Sury: compared with the newest version of the repository of that release', function () {
    T::eq(ReportBuilder::suryEco('8.1.34-1+ubuntu22.04.1+deb.sury.org+1'), 'Ubuntu:22.04:LTS');
    T::eq(ReportBuilder::suryEco('8.1.34-15+debsuryorg12.1+1'), 'Debian:12');
    T::eq(ReportBuilder::suryEco('8.2.7-1+0~20230831.38+debian12~1.gbpe8ee80'), 'Debian:12');
    T::eq(ReportBuilder::suryEco('8.3.0-1+deb.sury.org~trixie+1'), 'Debian:13');
    T::eq(ReportBuilder::suryEco('8.3.0-1'), null);
    $apt = apt_snapshot(['Ubuntu:22.04:LTS' => []], ['php8.1-cli', 'php8.4-imap'], [
        'Ubuntu:22.04:LTS' => ['php8.1-cli' => '8.1.34-1+ubuntu22.04.1+deb.sury.org+1', 'php8.4-imap' => '3:1.0.3-2+ubuntu22.04.1+deb.sury.org+1'],
        'Debian:12' => ['php8.1-cli' => '8.1.34-15+debsuryorg12.1+1'],
    ]);
    $products = ['php' => ['label' => 'PHP', 'aliases' => [], 'releases' => [
        ['name' => '8.1', 'label' => '8.1', 'isEol' => false, 'eolFrom' => '2027-12-31', 'latest' => '8.1.35', 'latestDate' => '2026-11-20'],
        ['name' => '8.4', 'label' => '8.4', 'isEol' => false, 'eolFrom' => '2028-12-31', 'latest' => '8.4.15', 'latestDate' => '2026-11-20'],
    ]]];
    $settings = ['product_mappings' => [['pattern' => '^php8\.\d-cli$', 'product' => 'php']]] + Settings::defaults();
    $b = new ReportBuilder($products, $settings, [], NOW, null, null, null, [], osv_snapshot([]), $apt);
    $rows = [['software' => 'php8.1-cli', 'version' => '8.1.34-1+ubuntu22.04.1+deb.sury.org+1', 'computers' => 1],
             ['software' => 'php8.1-cli', 'version' => '8.1.33-1+ubuntu22.04.1+deb.sury.org+1', 'computers' => 1],
             ['software' => 'php8.1-cli', 'version' => '8.1.34-15+debsuryorg12.1+1', 'computers' => 1],
             ['software' => 'php8.4-imap', 'version' => '3:1.0.3-2+ubuntu22.04.1+deb.sury.org+1', 'computers' => 1]];
    $vs = [];
    foreach ($b->buildOverview($rows, null)['items'] as $it) {
        foreach ($it['versions'] as $v) {
            $vs[$v['version']] = $v;
        }
    }
    $c = $vs['8.1.34-1+ubuntu22.04.1+deb.sury.org+1'];
    T::eq([$c['status'], $c['source'], $c['reason']], [VersionEvaluator::CURRENT, 'sury', 'sury_current'], 'Sury has nothing newer (8.1.35 upstream is not out there yet)');
    $o = $vs['8.1.33-1+ubuntu22.04.1+deb.sury.org+1'];
    T::eq([$o['status'], $o['latest'], $o['reason']], [VersionEvaluator::OUTDATED, '8.1.34-1+ubuntu22.04.1+deb.sury.org+1', 'sury_update']);
    T::ok(!in_array($o['status'], VersionEvaluator::RED, true), 'only an update of the repository: yellow');
    T::eq($vs['8.1.34-15+debsuryorg12.1+1']['reason'], 'sury_current');
    T::eq($vs['3:1.0.3-2+ubuntu22.04.1+deb.sury.org+1']['status'], VersionEvaluator::CURRENT, 'PECL extension: newest in Sury');
    $m = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig');
    T::contains($m, "'sury_update'");
});

T::test('wiring: background step, settings, uninstall, privacy', function () {
    $root = $GLOBALS['SD_ROOT'];
    $fc = (string) (file_get_contents($root . '/src/Controller/FeedController.php') . file_get_contents($root . '/src/BackgroundRunner.php'));
    T::contains($fc, 'AptFeed::fromSettings');
    T::contains($fc, '->allNames(AptFeed::MAX_NAMES)');
    $repo = (string) file_get_contents($root . '/src/SoftwareRepository.php');
    T::contains($repo, 'public function allNames');
    T::contains((string) file_get_contents($root . '/src/DataDir.php'), "'apt-*.tsv'");
    $cfg = (string) file_get_contents($root . '/templates/config.html.twig');
    T::contains($cfg, 'name="apt_check"');
    T::contains($cfg, 'apt_status');
    $feed = (string) file_get_contents($root . '/src/AptFeed.php');
    T::ok(!str_contains($feed, 'postJson'), 'only GET');
    T::ok(preg_match('/\$this->fetch\)\(\s*\$url/', $feed) === 1);
    foreach (['https://', 'http://'] as $scheme) {
        T::ok(!str_contains($feed, $scheme), 'no URL in AptFeed: all from AptCatalog');
    }
    T::ok(!str_contains((string) file_get_contents($root . '/src/AptListParser.php'), 'http'), 'parser: no network');
    T::eq(PLUGIN_SOFTWAREDECK_VERSION !== '', true);
});
