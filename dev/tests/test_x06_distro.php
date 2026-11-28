<?php
// Debian / Ubuntu packages rated with the distribution's own fix versions (api.osv.dev).
// OSV records below are MODELLED ON real records seen on osv.dev (UBUNTU-CVE-2024-6387,
// DEBIAN-CVE-2024-6387) and on USN-8533-1 (CVE-2026-60002, named by the user). They are not
// downloaded from api.osv.dev: the build environment cannot reach it.
use GlpiPlugin\Softwaredeck\{Cvss, DistroCatalog, DistroRating, DpkgVersion, HttpFetcher, OsvFeed, ReportBuilder, Settings, VersionEvaluator};

function osv_ubuntu(string $cve, array $releases, ?string $priority = 'medium', ?string $vector = null, string $modified = '2026-11-20T10:00:00Z', string $src = 'openssh'): array
{
    $aff = [];
    foreach ($releases as $eco => $r) {
        $events = [['introduced' => '0']];
        if (($r['fixed'] ?? null) !== null) {
            $events[] = ['fixed' => $r['fixed']];
        }
        $bins = [];
        foreach ($r['bins'] ?? ['openssh-client' => null, 'openssh-server' => null] as $b => $v) {
            $bins[] = ['binary_name' => $b, 'binary_version' => $v ?? ($r['fixed'] ?? '')];
        }
        $aff[] = [
            'package' => ['ecosystem' => $eco, 'name' => $src, 'purl' => 'pkg:deb/ubuntu/' . $src . '?arch=source'],
            'ranges' => [['type' => 'ECOSYSTEM', 'events' => $events]],
            'versions' => ['1:8.9p1-3', '1:8.9p1-3ubuntu0.1'],
            'ecosystem_specific' => ['availability' => $r['availability'] ?? 'No subscription required', 'binaries' => $bins],
        ];
    }
    $sev = [];
    if ($vector !== null) {
        $sev[] = ['type' => 'CVSS_V3', 'score' => $vector];
    }
    if ($priority !== null) {
        $sev[] = ['type' => 'Ubuntu', 'score' => $priority];
    }
    return ['id' => 'UBUNTU-' . $cve, 'modified' => $modified, 'published' => '2026-01-01T00:00:00Z',
            'upstream' => [$cve], 'severity' => $sev, 'affected' => $aff, 'schema_version' => '1.7.0'];
}

function osv_debian(string $cve, array $releases, ?string $vector = null, string $urgency = 'not yet assigned', string $modified = '2026-11-24T09:47:26Z', string $src = 'openssh'): array
{
    $aff = [];
    foreach ($releases as $eco => $fixed) {
        $events = [['introduced' => '0']];
        if ($fixed !== null) {
            $events[] = ['fixed' => $fixed];
        }
        $aff[] = ['package' => ['ecosystem' => $eco, 'name' => $src, 'purl' => 'pkg:deb/debian/' . $src . '?arch=source'],
                  'ranges' => [['type' => 'ECOSYSTEM', 'events' => $events]], 'versions' => [],
                  'ecosystem_specific' => ['urgency' => $urgency]];
    }
    return ['id' => 'DEBIAN-' . $cve, 'modified' => $modified, 'upstream' => [$cve],
            'severity' => $vector !== null ? [['type' => 'CVSS_V3', 'score' => $vector]] : [], 'affected' => $aff];
}

const V_HIGH = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H';   // 8.1
const V_MED  = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N';   // 5.9

/** OSV data as OsvFeed stores it, built with OsvFeed::reduce (the real reducer). */
function osv_snapshot(array $records, array $checkedEmpty = [], array $extraChecked = []): array
{
    $pairs = [];
    $bins  = [];
    $mis   = [];
    foreach ($records as $rec) {
        foreach ($rec['affected'] as $a) {
            $eco = $a['package']['ecosystem'];
            $src = $a['package']['name'];
            $red = OsvFeed::reduce($rec, $eco, $src);
            if ($red === null) {
                continue;
            }
            [$cve, $entry, $b, $x] = $red;
            if ($entry !== null) {
                $pairs[$eco . '|' . $src][$cve] = $entry;
            }
            foreach ($b as $bb) {
                if (str_starts_with($eco, 'Ubuntu:')) {
                    $bins[$eco][$bb] = $src;
                }
            }
            foreach ($x as $xx) {
                $mis[$xx] = true;
            }
        }
    }
    $checked = array_fill_keys([...array_keys($pairs), ...$checkedEmpty, ...$extraChecked], true);
    return ['pairs' => $pairs, 'bins' => $bins, 'mismatch' => $mis, 'checked' => $checked, 'fetched_at' => NOW - 3600, 'skipped' => []];
}

function openssh_records(): array
{
    return [
        // CVE-2026-60002 / USN-8533-1: 22.04 fixed in ...ubuntu0.16, 24.04 in ...ubuntu13.18
        osv_ubuntu('CVE-2026-60002', [
            'Ubuntu:22.04:LTS' => ['fixed' => '1:8.9p1-3ubuntu0.16'],
            'Ubuntu:24.04:LTS' => ['fixed' => '1:9.6p1-3ubuntu13.18'],
        ], 'medium', V_MED),
        // regreSSHion: as on osv.dev (22.04 ...ubuntu0.10, 24.04 ...ubuntu13.3, priority high, CVSS 8.1)
        osv_ubuntu('CVE-2024-6387', [
            'Ubuntu:22.04:LTS' => ['fixed' => '1:8.9p1-3ubuntu0.10'],
            'Ubuntu:24.04:LTS' => ['fixed' => '1:9.6p1-3ubuntu13.3'],
        ], 'high', V_HIGH),
        // open in Ubuntu (no fix yet), low
        osv_ubuntu('CVE-2023-51767', ['Ubuntu:22.04:LTS' => ['fixed' => null], 'Ubuntu:24.04:LTS' => ['fixed' => null]], 'low', null),
        // Debian, as on osv.dev
        osv_debian('CVE-2024-6387', ['Debian:12' => '1:9.2p1-2+deb12u3', 'Debian:13' => '1:9.7p1-7'], V_HIGH),
        osv_debian('CVE-2025-26465', ['Debian:12' => '1:9.2p1-2+deb12u5'], 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:N'),
        // Debian says: no security impact for Debian
        osv_debian('CVE-2008-3844', ['Debian:12' => null], null, 'unimportant'),
    ];
}

function distro_builder(array $snapshot, array $kev = [], ?array $settings = null, ?array $nvd = null): ReportBuilder
{
    return new ReportBuilder([], $settings ?? Settings::defaults(), $kev, NOW, $nvd, null, null, [], $snapshot);
}

/* ---------------- dpkg version comparison ---------------- */

T::test('DpkgVersion: Debian rules (epoch, revision, tilde, letters)', function () {
    $cases = [
        ['1:8.9p1-3ubuntu0.18', '1:8.9p1-3ubuntu0.16', 1],
        ['1:8.9p1-3ubuntu0.9', '1:8.9p1-3ubuntu0.10', -1],
        ['1:9.2p1-2+deb12u7', '1:9.2p1-2+deb12u3', 1],
        ['2.36-9+deb12u10', '2.36-9+deb12u9', 1],
        ['1.0~rc1', '1.0', -1],
        ['1.0', '1.0+deb12u1', -1],
        ['1.0a', '1.0+deb12u1', -1],   // letters sort before all other signs
        ['1:1.0', '9.9', 1],
        ['1.0-1', '1.0-1', 0],
        ['1.0', '1.0-0', 0],
        ['1.01', '1.1', 0],
        ['3.0.13-0ubuntu3.5', '3.0.13-0ubuntu3.4', 1],
        ['8.0.40-0ubuntu0.22.04.1', '8.0.40-0ubuntu0.22.04.1~esm1', 1],
        ['1:9.6p1-3ubuntu13.18', '1:9.6p1-3ubuntu13.3', 1],
        ['1.2.3-1~bpo12+1', '1.2.3-1', -1],
        ['2:1.0', '1:9.9', 1],
        ['0:1.0', '1.0', 0],
        ['10.0p1-7', '9.7p1-7', 1],
    ];
    foreach ($cases as [$a, $b, $exp]) {
        $got = DpkgVersion::compare($a, $b);
        T::eq($got === null ? null : ($got <=> 0), $exp, "$a vs $b");
        $rev = DpkgVersion::compare($b, $a);
        T::eq($rev === null ? null : ($rev <=> 0), -$exp, "$b vs $a");
    }
    foreach (['', 'a1.0', '1.0-', ':1.0', 'x:1.0', '1.0 beta', "1.0\n2", str_repeat('1', 201), '1:2:3', '1.0-1:2'] as $bad) {
        T::eq(DpkgVersion::compare($bad, '1.0'), null, 'invalid: ' . json_encode($bad));
    }
});

T::test('DpkgVersion: same result as the real dpkg (when available)', function () {
    if (!function_exists('exec') || trim((string) @shell_exec('command -v dpkg')) === '') {
        T::ok(true, 'dpkg not available: skipped');
        return;
    }
    $versions = ['1:8.9p1-3ubuntu0.18', '1:8.9p1-3ubuntu0.16', '1:8.9p1-3ubuntu0.10', '1:8.9p1-3', '1:9.2p1-2+deb12u3', '1:9.2p1-2+deb12u7',
                 '1:9.7p1-7', '1:10.0p1-7', '2.39.3-9ubuntu6.6', '1:2.39.3-9ubuntu6.6', '1.0~rc1', '1.0', '1.0a', '1.0+b1', '1.0-1~bpo12+1',
                 '3.0.13-0ubuntu3.5', '3.0.13-0ubuntu3.5+esm1', '8.14.1-2', '8.14.1-2+deb13u1', '128.5.0esr-1~deb12u1', '0.9', '0.10', '1.0-0'];
    $n = 0;
    foreach ($versions as $a) {
        foreach ($versions as $b) {
            exec('dpkg --compare-versions ' . escapeshellarg($a) . ' lt ' . escapeshellarg($b), $o, $lt);
            exec('dpkg --compare-versions ' . escapeshellarg($a) . ' eq ' . escapeshellarg($b), $o, $eq);
            $real = $eq === 0 ? 0 : ($lt === 0 ? -1 : 1);
            $mine = DpkgVersion::compare($a, $b);
            T::eq($mine === null ? null : ($mine <=> 0), $real, "dpkg: $a vs $b");
            $n++;
        }
    }
    T::ok($n > 400, "$n pairs compared with dpkg");
});

/* ---------------- catalogue ---------------- */

T::test('DistroCatalog: releases from GLPI operating system names', function () {
    $cases = [
        ['Ubuntu', '22.04.5 LTS (Jammy Jellyfish)', 'Ubuntu:22.04:LTS', 'ubuntu'],
        ['Ubuntu 24.04.1 LTS', '', 'Ubuntu:24.04:LTS', 'ubuntu'],
        ['Ubuntu', '26.04 LTS (Resolute Raccoon)', 'Ubuntu:26.04:LTS', 'ubuntu'],
        ['Ubuntu', '25.10 (Questing Quokka)', 'Ubuntu:25.10', 'ubuntu'],
        ['Linux Mint', '21.3 (Virginia)', 'Ubuntu:22.04:LTS', 'ubuntu'],
        ['Linux Mint', '22.1 (Xia)', 'Ubuntu:24.04:LTS', 'ubuntu'],
        ['LMDE', '6 (faye)', 'Debian:12', 'debian'],
        ['Debian GNU/Linux', '12 (bookworm)', 'Debian:12', 'debian'],
        ['Debian GNU/Linux', '13.2', 'Debian:13', 'debian'],
        ['Debian GNU/Linux trixie', '', 'Debian:13', 'debian'],
        ['Debian GNU/Linux', '11 (bullseye)', 'Debian:11', 'debian'],
        ['Kubuntu', '24.04 LTS', 'Ubuntu:24.04:LTS', 'ubuntu'],
    ];
    foreach ($cases as [$name, $ver, $key, $family]) {
        $r = DistroCatalog::release($name, $ver);
        T::eq($r['key'] ?? null, $key, "$name $ver");
        T::eq($r['family'] ?? null, $family, "$name $ver family");
    }
    T::eq(DistroCatalog::release('Linux Mint', '21.3')['label'], 'Linux Mint 21 (Ubuntu 22.04 LTS)');
    T::eq(DistroCatalog::release('Ubuntu', '22.04.5 LTS')['eol'], '2027-06-01');
    T::eq(DistroCatalog::release('', ''), null, 'no OS');
    T::eq(DistroCatalog::release('Microsoft Windows 11 Pro', '23H2')['family'], 'other');
    T::eq(DistroCatalog::release('Pop!_OS', '22.04 LTS')['family'], 'deblike', 'own repositories: no data');
    T::eq(DistroCatalog::release('Raspbian GNU/Linux', '12 (bookworm)')['family'], 'deblike');
    T::eq(DistroCatalog::release('Peppermint OS', '')['family'], 'other', '"mint" inside a word is not Linux Mint');
    T::eq(DistroCatalog::release('Debian GNU/Linux', 'trixie/sid')['key'], null, 'testing/unstable: no release');
    T::eq(DistroCatalog::release('Red Hat Enterprise Linux', '9.4')['family'], 'other');
});

T::test('DistroCatalog: binary => source, only fixed names, upstream-tracking and third-party left out', function () {
    $map = [
        'openssh-client' => 'openssh', 'openssh-server' => 'openssh', 'libssl3t64' => 'openssl', 'libc6' => 'glibc',
        'php8.3-cli' => 'php8.3', 'libapache2-mod-php8.2' => 'php8.2', 'openjdk-21-jre-headless' => 'openjdk-21',
        'python3.12-minimal' => 'python3.12', 'libpython3.11-stdlib' => 'python3.11', 'postgresql-16' => 'postgresql-16',
        'postgresql-client-15' => 'postgresql-15', 'libavcodec60' => 'ffmpeg', 'libmagickcore-6.q16-7t64' => 'imagemagick',
        'libicu74' => 'icu', 'libpoppler134' => 'poppler', 'libwebkit2gtk-4.1-0' => 'webkit2gtk', 'perl-modules-5.38' => 'perl',
        'bsdutils' => null, 'libdevmapper1.02.1' => null, 'gcc' => null, 'php-common' => null, 'python3' => null,
        'firefox-esr' => null, 'thunderbird' => null, 'chromium' => null, 'google-chrome-stable' => null,
        'Git' => null, 'OpenSSH' => null, 'php9.0-cli' => null, 'openjdk-99-jre' => null, '../etc' => null,
    ];
    foreach ($map as $bin => $src) {
        T::eq(DistroCatalog::staticSourceOf($bin), $src, $bin);
    }
    T::ok(DistroCatalog::isUpstreamTracking('firefox-esr'));
    T::no(DistroCatalog::isUpstreamTracking('openssh-client'));
    // every source of the fixed lists is a valid Debian package name and asked for
    foreach (DistroCatalog::sources() as $s) {
        T::ok(preg_match('/^[a-z0-9][a-z0-9.+\-]{1,60}$/', $s) === 1, "source name $s");
    }
    T::eq(count(DistroCatalog::pairs()), count(DistroCatalog::sources()) * count(DistroCatalog::ECOSYSTEMS));
    T::ok(count(DistroCatalog::pairs()) < 1000, 'bounded number of pairs: ' . count(DistroCatalog::pairs()));
    // archive builds vs third-party repositories
    foreach (['1:8.9p1-3ubuntu0.18', '1:9.2p1-2+deb12u7', '2.7.14build2', '1.2.3-1~bpo12+1', '3.0.13-0ubuntu3.5'] as $v) {
        T::ok(DistroCatalog::isArchiveVersion($v), "archive: $v");
    }
    foreach (['5:27.3.1-1~ubuntu.24.04~noble', '22.11.0-1nodesource1', '8.3.14-1+ubuntu24.04.1+deb.sury.org+1', '16.6-1.pgdg24.04+1',
              '1:10.11.10+maria~ubu2204', '1.26.2-1~noble', '1:7.0.5-1+ubuntu24.04', '8.0.40-1ubuntu22.04', '142.0.7444.59-1'] as $v) {
        T::no(DistroCatalog::isArchiveVersion($v), "not archive: $v");
    }
});

/* ---------------- OSV record reduction ---------------- */

T::test('OsvFeed::reduce: fix version of THIS release, priority, CVSS, Debian "unimportant"', function () {
    $rec = osv_ubuntu('CVE-2026-60002', ['Ubuntu:22.04:LTS' => ['fixed' => '1:8.9p1-3ubuntu0.16'], 'Ubuntu:24.04:LTS' => ['fixed' => '1:9.6p1-3ubuntu13.18']], 'medium', V_MED);
    [$cve, $e, $bins, $mis] = OsvFeed::reduce($rec, 'Ubuntu:22.04:LTS', 'openssh');
    T::eq($cve, 'CVE-2026-60002');
    T::eq($e[0], [['0', '1:8.9p1-3ubuntu0.16', null]], 'only the 22.04 range');
    T::eq($e[1], 'medium');
    T::eq($e[2], 5.9, 'CVSS from the vector');
    T::eq($e[3], 0);
    T::eq($e[4], [], 'binary versions equal the source fix: nothing extra stored');
    T::eq($bins, ['openssh-client', 'openssh-server']);
    T::eq($mis, []);
    T::eq(OsvFeed::reduce($rec, 'Ubuntu:24.04:LTS', 'openssh')[1][0], [['0', '1:9.6p1-3ubuntu13.18', null]]);
    T::eq(OsvFeed::reduce($rec, 'Debian:12', 'openssh')[1], null, 'release not in the record');
    T::eq(OsvFeed::reduce($rec, 'Ubuntu:22.04:LTS', 'openssl')[1], null, 'other package');

    $deb = osv_debian('CVE-2024-6387', ['Debian:12' => '1:9.2p1-2+deb12u3', 'Debian:13' => '1:9.7p1-7'], V_HIGH);
    [, $e] = OsvFeed::reduce($deb, 'Debian:12', 'openssh');
    T::eq($e[0], [['0', '1:9.2p1-2+deb12u3', null]]);
    T::eq($e[1], null, '"not yet assigned" is no priority');
    T::eq($e[2], 8.1);
    T::eq(OsvFeed::reduce(osv_debian('CVE-2008-3844', ['Debian:12' => null], null, 'unimportant'), 'Debian:12', 'openssh')[1], null, 'unimportant: skipped');
    T::eq(OsvFeed::reduce(['withdrawn' => '2026-01-01T00:00:00Z'] + $deb, 'Debian:12', 'openssh')[1], null, 'withdrawn');
    T::eq(OsvFeed::reduce(['id' => 'USN-8533-1'] + $rec, 'Ubuntu:22.04:LTS', 'openssh'), null, 'only per-CVE records');
    T::eq(OsvFeed::reduce(['id' => 'DSA-5724-1'] + $deb, 'Debian:12', 'openssh'), null);

    // binary with an own version (util-linux: bsdutils has an epoch, the source not)
    $ul = osv_ubuntu('CVE-2024-28085', ['Ubuntu:24.04:LTS' => ['fixed' => '2.39.3-9ubuntu6.1', 'bins' => ['util-linux' => null, 'bsdutils' => '1:2.39.3-9ubuntu6.1']]], 'medium', null, '2026-01-01T00:00:00Z', 'util-linux');
    [, $e, $bins, $mis] = OsvFeed::reduce($ul, 'Ubuntu:24.04:LTS', 'util-linux');
    T::eq($e[4], ['bsdutils' => '1:2.39.3-9ubuntu6.1']);
    T::eq($mis, ['bsdutils']);

    // hostile values are dropped
    $bad = osv_ubuntu('CVE-2026-0001', ['Ubuntu:22.04:LTS' => ['fixed' => "1.0<script>", 'bins' => ['../x' => '1.0', 'ok-bin' => 'v e r']]], 'urgent!!', 'CVSS:3.1/AV:X');
    [, $e, $bins] = OsvFeed::reduce($bad, 'Ubuntu:22.04:LTS', 'openssh');
    T::eq($e[0], [['0', null, null]], 'invalid fix version: range without fix');
    T::eq($e[1], null);
    T::eq($e[2], null);
    T::eq($bins, ['ok-bin'], 'invalid binary names dropped');
    T::eq(OsvFeed::rangesOf([['introduced' => '0'], ['fixed' => '1.2-1'], ['introduced' => '1.5-1'], ['last_affected' => '1.6-1'], ['introduced' => '2.0-1']]),
          [['0', '1.2-1', null], ['1.5-1', null, '1.6-1'], ['2.0-1', null, null]]);
});

/* ---------------- rating ---------------- */

T::test('DistroRating: the real-world case - 1:8.9p1-3ubuntu0.18 on Ubuntu 22.04 is fixed for CVE-2026-60002', function () {
    $snap = osv_snapshot(openssh_records());
    $dr   = new DistroRating($snap, NOW);
    $u2204 = DistroCatalog::release('Ubuntu', '22.04.5 LTS (Jammy Jellyfish)');
    $r = $dr->rate('openssh-client', '1:8.9p1-3ubuntu0.18', $u2204);
    T::eq($r['state'], DistroRating::OK, 'no missing fix');
    T::eq($r['missing'], []);
    T::eq(array_column($r['open'], 'cve'), ['CVE-2023-51767'], 'open (no fix in Ubuntu yet) is listed separately');
    T::eq($r['source'], 'openssh');

    $old = $dr->rate('openssh-client', '1:8.9p1-3ubuntu0.15', $u2204);
    T::eq($old['state'], DistroRating::MISSING);
    T::eq(array_column($old['missing'], 'cve'), ['CVE-2026-60002']);
    T::eq($old['missing'][0]['fixed'], '1:8.9p1-3ubuntu0.16');
    T::eq($old['severity'], Cvss::MEDIUM);
    T::eq($old['update_to'], '1:8.9p1-3ubuntu0.16');

    $older = $dr->rate('openssh-server', '1:8.9p1-3ubuntu0.7', $u2204);
    T::eq(array_column($older['missing'], 'cve'), ['CVE-2024-6387', 'CVE-2026-60002'], 'worst first');
    T::eq($older['severity'], Cvss::HIGH);
    T::eq($older['update_to'], '1:8.9p1-3ubuntu0.16', 'the highest fix');

    // same version text on another release is judged with THAT release's data
    $u2404 = DistroCatalog::release('Ubuntu', '24.04.3 LTS');
    T::eq($dr->rate('openssh-client', '1:9.6p1-3ubuntu13.18', $u2404)['state'], DistroRating::OK);
    T::eq($dr->rate('openssh-client', '1:9.6p1-3ubuntu13.14', $u2404)['state'], DistroRating::MISSING);
    // Linux Mint 21 uses the Ubuntu 22.04 packages
    T::eq($dr->rate('openssh-client', '1:8.9p1-3ubuntu0.18', DistroCatalog::release('Linux Mint', '21.3 (Virginia)'))['state'], DistroRating::OK);

    // Debian 12
    $d12 = DistroCatalog::release('Debian GNU/Linux', '12 (bookworm)');
    T::eq($dr->rate('openssh-client', '1:9.2p1-2+deb12u7', $d12)['state'], DistroRating::OK);
    $dm = $dr->rate('openssh-client', '1:9.2p1-2+deb12u2', $d12);
    T::eq(array_column($dm['missing'], 'cve'), ['CVE-2024-6387', 'CVE-2025-26465']);
    T::eq($dm['missing'][0]['score'], 8.1);
    T::eq($dm['severity'], Cvss::HIGH);
    T::eq($dr->rate('openssh-client', '1:9.2p1-2+deb12u4', $d12)['severity'], Cvss::MEDIUM, 'only the medium fix is missing');
    // Debian 13 shipped the fixed version from the start
    T::eq($dr->rate('openssh-client', '1:10.0p1-7', DistroCatalog::release('Debian GNU/Linux', '13 (trixie)'))['state'], DistroRating::OK);
});

T::test('DistroRating: no verdict without data - pending, no data, releases, EOL, ESM, own binary versions', function () {
    $recs = openssh_records();
    $recs[] = osv_ubuntu('CVE-2024-28085', ['Ubuntu:24.04:LTS' => ['fixed' => '2.39.3-9ubuntu6.1', 'bins' => ['util-linux' => null, 'bsdutils' => '1:2.39.3-9ubuntu6.1']]], 'medium', null, '2026-01-01T00:00:00Z', 'util-linux');
    $recs[] = osv_debian('CVE-2024-28085', ['Debian:12' => '2.38.1-5+deb12u1'], V_MED, 'not yet assigned', '2026-01-01T00:00:00Z', 'util-linux');
    $snap = osv_snapshot($recs, ['Ubuntu:22.04:LTS|sudo']);
    $dr   = new DistroRating($snap, NOW);
    $u2204 = DistroCatalog::release('Ubuntu', '22.04');
    T::eq($dr->rate('sudo', '1.9.9-1ubuntu2.4', $u2204)['state'], DistroRating::NODATA, 'checked, but no record: no green');
    T::eq($dr->rate('curl', '7.81.0-1ubuntu1.20', $u2204)['state'], DistroRating::PENDING, 'not downloaded yet');
    T::eq($dr->rate('vim', '2:8.2.3995-1ubuntu2.20', $u2204)['state'], DistroRating::PENDING);
    T::eq($dr->rate('cowsay', '3.03+dfsg2-8', $u2204)['state'], DistroRating::NODATA, 'not in the catalogue');
    T::eq($dr->rate('openssh-client', '1:8.2p1-4ubuntu0.11', DistroCatalog::release('Ubuntu', '20.04.6 LTS'))['state'], DistroRating::EOL, 'standard support ended 2025-05-31');
    T::eq($dr->rate('openssh-client', '1:8.2p1-4ubuntu0.13+esm1', DistroCatalog::release('Ubuntu', '20.04.6 LTS'))['state'], DistroRating::ESM, 'Ubuntu Pro: not covered, not EOL');
    T::eq($dr->rate('openssh-client', '1:8.4p1-5+deb11u3', DistroCatalog::release('Debian GNU/Linux', '11 (bullseye)'))['state'], DistroRating::EOL, 'Debian 11 LTS ended 2026-08-31');
    T::eq($dr->rate('openssh-client', '1:10.0p1-5ubuntu1', DistroCatalog::release('Ubuntu', '26.10'))['state'], DistroRating::RELEASE, 'supported interim release: not downloaded');
    T::eq($dr->rate('openssh-client', '1:9.9p1-3ubuntu3', DistroCatalog::release('Ubuntu', '25.10'))['state'], DistroRating::EOL, '25.10 ended 2026-07-01');
    T::eq($dr->rate('openssh-client', '1:9.2p1-2+deb12u7', DistroCatalog::release('Pop!_OS', '22.04'))['state'], DistroRating::OS);
    T::eq($dr->rate('openssh-client', '1:9.2p1-2+deb12u7', null)['state'], DistroRating::OS, 'no OS known');
    T::eq($dr->rate('openssh-client', 'not a version', $u2204)['state'], DistroRating::UNREADABLE);
    // bsdutils: Ubuntu lists its own binary version -> exact; Debian has no binary data -> no verdict
    $u2404 = DistroCatalog::release('Ubuntu', '24.04');
    T::eq($dr->rate('bsdutils', '1:2.39.3-9ubuntu6.1', $u2404)['state'], DistroRating::OK);
    T::eq($dr->rate('bsdutils', '1:2.39.3-9ubuntu6', $u2404)['state'], DistroRating::MISSING);
    // on Debian the source of bsdutils is only known from Ubuntu: no verdict (nodata instead of binver, both grey)
    T::eq($dr->rate('bsdutils', '1:2.38.1-5+deb12u1', DistroCatalog::release('Debian GNU/Linux', '12'))['state'], DistroRating::NODATA);
    T::eq($dr->rate('util-linux', '2.38.1-5+deb12u1', DistroCatalog::release('Debian GNU/Linux', '12'))['state'], DistroRating::OK);
    // epoch differs from the fix version: never compared
    $snap2 = osv_snapshot([osv_debian('CVE-2026-0009', ['Debian:12' => '1.2-1'], V_HIGH, 'not yet assigned', '2026-01-01T00:00:00Z', 'sudo')]);
    $r = (new DistroRating($snap2, NOW))->rate('sudo', '2:1.0-1', DistroCatalog::release('Debian', '12'));
    T::eq($r['state'], DistroRating::BINVER, 'nothing could be judged');
    T::eq($r['unjudged'], 1);
});

T::test('DistroRating: actively exploited and open CVEs, NVD score as fallback', function () {
    $recs = [
        osv_debian('CVE-2026-7777', ['Debian:12' => null], null, 'not yet assigned', '2026-01-01T00:00:00Z', 'sudo'),
        osv_debian('CVE-2026-7778', ['Debian:12' => '1.9.13p3-1+deb12u2'], null, 'low', '2026-01-01T00:00:00Z', 'sudo'),
    ];
    $snap = osv_snapshot($recs);
    $d12  = DistroCatalog::release('Debian GNU/Linux', '12');
    $dr   = new DistroRating($snap, NOW, ['CVE-2026-7777']);
    $r    = $dr->rate('sudo', '1.9.13p3-1+deb12u2', $d12);
    T::eq($r['state'], DistroRating::OK);
    T::eq($r['kev'], 1, 'open CVE is actively exploited');
    T::eq($r['open'][0]['kev'], true);
    $r = $dr->rate('sudo', '1.9.13p3-1+deb12u1', $d12);
    T::eq($r['severity'], Cvss::LOW, 'Debian urgency "low"');
    // the local NVD copy knows a score that the record does not carry
    $dr2 = new DistroRating($snap, NOW, [], static fn (string $c): ?float => $c === 'CVE-2026-7778' ? 9.8 : null);
    T::eq($dr2->rate('sudo', '1.9.13p3-1+deb12u1', $d12)['severity'], Cvss::CRITICAL);
    T::eq(DistroRating::band('negligible', null), Cvss::LOW);
    T::eq(DistroRating::band('medium', 7.5), Cvss::HIGH, 'the worse of both');
    T::eq(DistroRating::band(null, null), Cvss::NONE);
});

/* ---------------- report ---------------- */

function openssh_rows(): array
{
    return [
        ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'computers' => 9],
        ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.15', 'computers' => 2],
        ['software' => 'openssh-client', 'version' => '1:9.2p1-2+deb12u7', 'computers' => 3],
        ['software' => 'openssh-client', 'version' => '1:9.2p1-2+deb12u2', 'computers' => 1],
        ['software' => 'openssh-client', 'version' => '1:9.6p1-3ubuntu13.18', 'computers' => 4],
    ];
}

function openssh_os_rows(): array
{
    return [
        ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS (Jammy Jellyfish)', 'computers' => 6],
        ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => 'Linux Mint', 'osversion' => '21.3 (Virginia)', 'computers' => 3],
        ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.15', 'os' => 'Ubuntu', 'osversion' => '22.04.4 LTS', 'computers' => 2],
        ['software' => 'openssh-client', 'version' => '1:9.2p1-2+deb12u7', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 3],
        ['software' => 'openssh-client', 'version' => '1:9.2p1-2+deb12u2', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 1],
        ['software' => 'openssh-client', 'version' => '1:9.6p1-3ubuntu13.18', 'os' => 'Ubuntu', 'osversion' => '24.04.3 LTS (Noble Numbat)', 'computers' => 4],
    ];
}

T::test('Report: openssh-client per release - green where Ubuntu/Debian have the fix, no NVD/KEV upstream verdict', function () {
    // NVD data for openssh WITH upstream ranges that hit 8.9p1 and 9.2p1 (an upstream comparison would show "9.4 CRITICAL 28 CVE")
    $nvdItems = [nvd_cve('CVE-2026-60002', 9.4, '2026-10-01', [nvd_match('openbsd:openssh', ['versionEndExcluding' => '10.1'])])];
    $nvd = snapshot_of($nvdItems, ['openbsd:openssh'], ['openbsd:openssh']);
    $kev = [['cve' => 'CVE-2099-0001', 'vendor' => 'OpenBSD', 'product' => 'OpenSSH', 'name' => 'OpenSSH', 'date_added' => '2026-10-01',
             'due' => '2026-10-22', 'ransomware' => false, 'description' => 'x']];
    $b = distro_builder(osv_snapshot(openssh_records()), $kev, null, $nvd);
    T::ok($b->hasDistro());
    $names = $b->distroNames(openssh_rows());
    T::eq($names, ['openssh-client'], 'release information is needed for this package');
    $r  = $b->buildOverview(openssh_rows(), null, 'all', openssh_os_rows());
    $it = $r['items'][0];
    T::eq($it['name'], 'openssh-client');
    T::eq($it['cve_mode'], 'distro');
    T::eq($it['kev_count'], 0, 'no KEV name hint for distribution packages');
    T::eq($it['source'], 'distro');
    T::eq($it['latest'], null, 'no upstream reference');
    T::eq($it['product'], null);
    $rows = [];
    foreach ($it['versions'] as $v) {
        $rows[$v['version'] . ' @ ' . $v['release']] = [$v['status'], $v['computers'], $v['cve_count']];
    }
    T::eq($rows, [
        '1:9.2p1-2+deb12u7 @ Debian 12'           => [VersionEvaluator::CURRENT, 3, 0],
        '1:9.2p1-2+deb12u2 @ Debian 12'           => [VersionEvaluator::SECURITY, 1, 2],
        '1:8.9p1-3ubuntu0.18 @ Ubuntu 22.04 LTS'  => [VersionEvaluator::CURRENT, 9, 0],
        '1:8.9p1-3ubuntu0.15 @ Ubuntu 22.04 LTS'  => [VersionEvaluator::OUTDATED, 2, 1],
        '1:9.6p1-3ubuntu13.18 @ Ubuntu 24.04 LTS' => [VersionEvaluator::CURRENT, 4, 0],
    ], 'one row per version and release, Mint merged into its Ubuntu base');
    $mint = array_values(array_filter($it['versions'], fn ($v) => $v['version'] === '1:8.9p1-3ubuntu0.18'))[0];
    T::eq($mint['derivs'], ['Linux Mint 21']);
    $red = array_values(array_filter($it['versions'], fn ($v) => $v['status'] === VersionEvaluator::SECURITY))[0];
    T::eq($red['evidence'], 'distro');
    T::eq($red['cycle_latest'], '1:9.2p1-2+deb12u5', 'update to the fix version of Debian 12');
    T::eq($red['cve_max'], 8.1);
    T::eq($it['counts'][VersionEvaluator::CURRENT], 16);
    T::eq($it['red'], 1);
    T::eq($it['cve_risk'], 0);
    T::eq($it['distro_total'], 3, 'CVE-2024-6387, CVE-2025-26465, CVE-2026-60002');
    T::eq($it['distro_vulns'][0]['cve'], 'CVE-2024-6387');
    T::eq($it['distro_vulns'][0]['rows'][0]['release'], 'Debian 12');
    T::eq($it['distro_open_total'], 1);
    T::eq($r['kpi']['cve_checked'], 1, 'counts as checked');
    // filter "unchecked" no longer lists it
    T::eq(count($b->buildOverview(openssh_rows(), null, 'unchecked', openssh_os_rows())['items']), 0);
});

T::test('Report: distribution packages without data stay grey, other Linux software keeps its own rating', function () {
    $b = distro_builder(osv_snapshot(openssh_records()));
    $rows = [
        ['software' => 'vim', 'version' => '2:9.1.0016-1ubuntu7.8', 'computers' => 2],               // archive build, not covered: grey
        ['software' => 'docker-ce', 'version' => '5:27.3.1-1~ubuntu.24.04~noble', 'computers' => 2], // third party: own rating
        ['software' => 'google-chrome-stable', 'version' => '142.0.7444.59-1', 'computers' => 1],
        ['software' => 'firefox-esr', 'version' => '128.5.0esr-1~deb12u1', 'computers' => 1],        // follows upstream
        ['software' => 'nodejs', 'version' => '22.11.0-1nodesource1', 'computers' => 1],             // NodeSource: upstream version
    ];
    $osRows = $b->distroNames($rows);
    T::eq($osRows, ['vim', 'nodejs', 'docker-ce', 'google-chrome-stable', 'firefox-esr'], 'catalogue names first; other Debian-like names are split by release, too (no product data, no vendor list)');
    $r  = $b->buildOverview($rows, null, 'all', [
        ['software' => 'vim', 'version' => '2:9.1.0016-1ubuntu7.8', 'os' => 'Ubuntu', 'osversion' => '24.04', 'computers' => 2],
        ['software' => 'nodejs', 'version' => '22.11.0-1nodesource1', 'os' => 'Ubuntu', 'osversion' => '24.04', 'computers' => 1],
    ]);
    $by = array_column($r['items'], null, 'name');
    T::eq($by['vim']['versions'][0]['dpkg'], true);
    T::eq($by['vim']['versions'][0]['status'], VersionEvaluator::UNKNOWN);
    T::eq($by['vim']['versions'][0]['reason'], 'distro_pending', 'vim data not downloaded in this test');
    T::eq($by['docker-ce']['versions'][0]['dpkg'], false);
    T::eq($by['google-chrome-stable']['versions'][0]['dpkg'], false);
    T::eq($by['firefox-esr']['versions'][0]['dpkg'], false);
    T::eq($by['nodejs']['versions'][0]['dpkg'], false, 'third-party build of a catalogue package');
    // switched off: still no upstream verdict, but the reason says why
    $off = Settings::defaults();
    $off['distro_check'] = false;
    $b2 = distro_builder(osv_snapshot(openssh_records()), [], $off);
    T::no($b2->hasDistro());
    $r2 = $b2->buildOverview(openssh_rows(), null, 'all', openssh_os_rows());
    T::eq(array_unique(array_column($r2['items'][0]['versions'], 'reason')), ['distro_off']);
    T::eq($r2['items'][0]['red'], 0);
});

T::test('Report: detail view and computer view use the release of each computer', function () {
    $b = distro_builder(osv_snapshot(openssh_records()));
    $now = date('Y-m-d H:i:s', NOW);
    $inst = [
        ['computers_id' => 1, 'computer' => 'jammy-ok', 'software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS', 'entity' => 'E', 'last_inventory_update' => $now],
        ['computers_id' => 2, 'computer' => 'mint-ok', 'software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => 'Linux Mint', 'osversion' => '21.3', 'entity' => 'E', 'last_inventory_update' => $now],
        ['computers_id' => 3, 'computer' => 'jammy-old', 'software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.15', 'os' => 'Ubuntu', 'osversion' => '22.04.4 LTS', 'entity' => 'E', 'last_inventory_update' => $now],
        ['computers_id' => 4, 'computer' => 'bookworm-old', 'software' => 'openssh-client', 'version' => '1:9.2p1-2+deb12u2', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'entity' => 'E', 'last_inventory_update' => $now],
        ['computers_id' => 5, 'computer' => 'focal', 'software' => 'openssh-client', 'version' => '1:8.2p1-4ubuntu0.11', 'os' => 'Ubuntu', 'osversion' => '20.04.6 LTS', 'entity' => 'E', 'last_inventory_update' => $now],
        ['computers_id' => 6, 'computer' => 'no-os', 'software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => '', 'osversion' => '', 'entity' => 'E', 'last_inventory_update' => $now],
    ];
    $d = $b->buildDetail('openssh-client', $inst, null, 30, NOW);
    $st = array_column($d['machines'], 'status', 'name');
    T::eq($st, ['bookworm-old' => VersionEvaluator::SECURITY, 'focal' => VersionEvaluator::EOL, 'jammy-old' => VersionEvaluator::OUTDATED,
                'no-os' => VersionEvaluator::UNKNOWN, 'jammy-ok' => VersionEvaluator::CURRENT, 'mint-ok' => VersionEvaluator::CURRENT]);
    $rel = array_column($d['machines'], 'release', 'name');
    T::eq($rel['mint-ok'], 'Ubuntu 22.04 LTS');
    T::eq($rel['focal'], 'Ubuntu 20.04 LTS');
    T::eq(array_column($d['machines'], 'os', 'name')['jammy-ok'], 'Ubuntu 22.04.5 LTS');
    T::eq($d['red_computers'], 2, 'missing serious fix + release without support');

    // computer view: only problems, matched with the release of the computer
    $ov   = $b->buildOverview([['software' => 'openssh-client', 'version' => 'x', 'computers' => 1]], null, 'all', [
        ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS', 'computers' => 1],
        ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => 'Linux Mint', 'osversion' => '21.3', 'computers' => 1],
        ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.15', 'os' => 'Ubuntu', 'osversion' => '22.04.4 LTS', 'computers' => 1],
        ['software' => 'openssh-client', 'version' => '1:9.2p1-2+deb12u2', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 1],
        ['software' => 'openssh-client', 'version' => '1:8.2p1-4ubuntu0.11', 'os' => 'Ubuntu', 'osversion' => '20.04.6 LTS', 'computers' => 1],
        ['software' => 'openssh-client', 'version' => '1:8.9p1-3ubuntu0.18', 'os' => '', 'osversion' => '', 'computers' => 1],
    ]);
    $view = ReportBuilder::buildComputers($inst, $ov['items'], 30, NOW);
    T::eq(array_column($view['computers'], 'name'), ['bookworm-old', 'focal', 'jammy-old']);
    T::eq($view['computers'][0]['problems'][0]['release'], 'Debian 12');
    T::eq($view['computers'][0]['problems'][0]['latest'], '1:9.2p1-2+deb12u5');
});

T::test('Report: exceptions and actions work on distribution rows', function () {
    $snap = osv_snapshot(openssh_records());
    $exc  = [['id' => str_repeat('a', 16), 'software' => 'openssh-client', 'version' => '1:9.2p1-2+deb12u2', 'reason' => 'test machine',
              'until' => '2027-02-01', 'max_cvss' => 8.1, 'user' => 'admin', 'created' => '2026-12-01 10:00']];
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, null, null, null, $exc, $snap);
    $r = $b->buildOverview(openssh_rows(), null, 'all', openssh_os_rows());
    $it = $r['items'][0];
    T::eq($it['counts'][VersionEvaluator::ACCEPTED], 1, 'accepted until 2027-02-01');
    T::eq($it['red'], 0);
    $a = ReportBuilder::actions($r['items']);
    T::eq($a[0]['name'] ?? null, 'openssh-client', 'the yellow Ubuntu 22.04 row is still to do');
    T::eq($a[0]['outdated'], 2);
});

/* ---------------- download state machine ---------------- */

final class FakeOsv
{
    public array $calls = [];
    public array $byPair = [];    // pair => list of records (full)
    public array $fail = [];      // list of [status, error] answered next
    public int $pageSize = 1000;
    public array $tooLarge = [];

    public function __invoke(string $url, string $json, int $max, int $timeout, string &$error, ?int &$status): ?string
    {
        $this->calls[] = [$url, $json];
        if ($this->fail !== []) {
            [$status, $error] = array_shift($this->fail);
            return null;
        }
        $status = 200;
        $body = json_decode($json, true);
        if (str_ends_with($url, '/v1/querybatch')) {
            $results = [];
            foreach ($body['queries'] as $q) {
                $pair = $q['package']['ecosystem'] . '|' . $q['package']['name'];
                [$list, $next] = $this->page($pair, (string) ($q['page_token'] ?? ''));
                $res = ['vulns' => array_map(static fn ($v) => ['id' => $v['id'], 'modified' => $v['modified']], $list)];
                if ($next !== null) {
                    $res['next_page_token'] = $next;
                }
                $results[] = $list === [] && $next === null ? [] : $res;
            }
            return json_encode(['results' => $results]);
        }
        $pair = $body['package']['ecosystem'] . '|' . $body['package']['name'];
        if (isset($this->tooLarge[$pair])) {
            $error = 'Response too large';
            $status = 200;
            return null;
        }
        [$list, $next] = $this->page($pair, (string) ($body['page_token'] ?? ''));
        $out = $list === [] ? [] : ['vulns' => $list];
        if ($next !== null) {
            $out['next_page_token'] = $next;
        }
        return json_encode($out);
    }

    private function page(string $pair, string $token): array
    {
        $all   = $this->byPair[$pair] ?? [];
        $start = $token === '' ? 0 : (int) substr($token, 1);
        $list  = array_slice($all, $start, $this->pageSize);
        $next  = $start + $this->pageSize < count($all) ? 'p' . ($start + $this->pageSize) : null;
        return [$list, $next];
    }
}

function osv_feed(FakeOsv $fake, int &$clock, ?string $dir = null): OsvFeed
{
    $dir ??= sys_get_temp_dir() . '/sd-osv-' . bin2hex(random_bytes(4));
    @mkdir($dir, 0700, true);
    return new OsvFeed($dir, $fake, static function () use (&$clock): int { return $clock; }, static fn (): float => 0.0);
}

function run_steps(OsvFeed $feed, int &$clock, int $max = 400): int
{
    $n = 0;
    while ($n < $max) {
        $rep = $feed->step(true);
        $n++;
        if (!$rep['pending']) {
            break;
        }
        $clock += max(1, $rep['wait']);
    }
    return $n;
}

T::test('OsvFeed: first run checks every pair, downloads only pairs with records, then idles', function () {
    $fake = new FakeOsv();
    foreach (openssh_records() as $rec) {
        foreach ($rec['affected'] as $a) {
            $fake->byPair[$a['package']['ecosystem'] . '|' . $a['package']['name']][] = $rec;
        }
    }
    $clock = NOW;
    $feed  = osv_feed($fake, $clock);
    T::ok($feed->isDue(), 'nothing downloaded: due');
    T::no($feed->isDue(false), 'switched off: never due');
    run_steps($feed, $clock);
    T::no($feed->isDue(), 'done');
    $batches = array_filter($fake->calls, fn ($c) => str_ends_with($c[0], '/v1/querybatch'));
    $queries = array_filter($fake->calls, fn ($c) => str_ends_with($c[0], '/v1/query'));
    T::eq(count($batches), (int) ceil(count(DistroCatalog::pairs()) / OsvFeed::BATCH_SIZE), 'every pair checked once');
    T::eq(count($queries), 4, 'only the 4 pairs with records are downloaded: ' . implode(', ', array_map(fn ($c) => json_decode($c[1], true)['package']['ecosystem'], $queries)));
    $snap = $feed->snapshot();
    $keys = array_keys($snap['pairs']);
    sort($keys);
    T::eq($keys, ['Debian:12|openssh', 'Debian:13|openssh', 'Ubuntu:22.04:LTS|openssh', 'Ubuntu:24.04:LTS|openssh']);
    T::eq(count($snap['checked']), count(DistroCatalog::pairs()), 'every pair is known now (empty ones too)');
    T::eq($snap['pairs']['Ubuntu:22.04:LTS|openssh']['CVE-2026-60002'][0], [['0', '1:8.9p1-3ubuntu0.16', null]]);
    T::ok(!isset($snap['pairs']['Debian:12|openssh']['CVE-2008-3844']), 'unimportant one not stored');
    T::eq($snap['bins']['Ubuntu:22.04:LTS']['openssh-client'], 'openssh', 'learned from Ubuntu');
    $st = $feed->status();
    T::eq($st['pairs'], 4);
    T::eq($st['cves'], 9);
    T::eq($st['checked'], count(DistroCatalog::pairs()));

    // privacy: every request is made of catalogue values only
    foreach ($fake->calls as [$url, $json]) {
        T::ok(in_array($url, [OsvFeed::BATCH_URL, OsvFeed::QUERY_URL], true), $url);
        T::ok(HttpFetcher::isAllowedUrl($url));
        $b = json_decode($json, true);
        foreach (str_ends_with($url, 'querybatch') ? $b['queries'] : [$b] as $q) {
            T::eq(array_diff(array_keys($q), ['package', 'page_token']), [], 'no other fields');
            T::eq(array_keys($q['package']), ['name', 'ecosystem'], 'no version is ever sent');
            T::ok(in_array($q['package']['ecosystem'], DistroCatalog::ECOSYSTEMS, true));
            T::ok(in_array($q['package']['name'], DistroCatalog::sources(), true));
        }
    }

    // next day: nothing changed -> one check round, no download
    $fake->calls = [];
    $clock += 86400;
    T::ok($feed->isDue());
    run_steps($feed, $clock);
    T::eq(count(array_filter($fake->calls, fn ($c) => str_ends_with($c[0], '/v1/query'))), 0, 'unchanged pairs are not downloaded again');

    // a record changes -> only that pair is downloaded
    $fake->calls = [];
    $clock += 86400;
    $fake->byPair['Ubuntu:22.04:LTS|openssh'][] = osv_ubuntu('CVE-2026-70000', ['Ubuntu:22.04:LTS' => ['fixed' => '1:8.9p1-3ubuntu0.19']], 'high', V_HIGH, '2026-12-02T00:00:00Z');
    run_steps($feed, $clock);
    $q = array_values(array_filter($fake->calls, fn ($c) => str_ends_with($c[0], '/v1/query')));
    T::eq(count($q), 1);
    T::eq(json_decode($q[0][1], true)['package'], ['name' => 'openssh', 'ecosystem' => 'Ubuntu:22.04:LTS']);
    T::ok(isset($feed->snapshot()['pairs']['Ubuntu:22.04:LTS|openssh']['CVE-2026-70000']));
});

T::test('OsvFeed: pages, failures with back-off, too large package skipped, manipulated state', function () {
    $fake = new FakeOsv();
    $fake->pageSize = 1;
    $fake->byPair['Debian:12|openssh'] = [
        osv_debian('CVE-2024-6387', ['Debian:12' => '1:9.2p1-2+deb12u3'], V_HIGH),
        osv_debian('CVE-2025-26465', ['Debian:12' => '1:9.2p1-2+deb12u5'], V_MED, 'not yet assigned', '2026-11-25T00:00:00Z'),
        osv_debian('CVE-2025-0001', ['Debian:12' => '1:9.2p1-2+deb12u6'], V_MED),
    ];
    $fake->byPair['Debian:12|sudo'] = [osv_debian('CVE-2026-0002', ['Debian:12' => '1.9.13p3-1+deb12u2'], V_MED, 'low', '2026-01-01T00:00:00Z', 'sudo')];
    $fake->tooLarge['Debian:12|sudo'] = true;
    $clock = NOW;
    $feed  = osv_feed($fake, $clock);
    run_steps($feed, $clock);
    $snap = $feed->snapshot();
    T::eq(array_keys($snap['pairs']['Debian:12|openssh']), ['CVE-2024-6387', 'CVE-2025-0001', 'CVE-2025-26465'], 'all pages read');
    T::ok(isset($snap['skipped']['Debian:12|sudo']), 'too large: skipped, the rest goes on');
    T::eq((new DistroRating($snap, NOW))->rate('sudo', '1.9.13p3-1+deb12u1', DistroCatalog::release('Debian', '12'))['state'], DistroRating::NODATA);

    // failures: back-off, then give up for an hour; old data stays
    $fake2 = new FakeOsv();
    $fake2->fail = array_fill(0, OsvFeed::MAX_FAILS, [503, 'HTTP 503']);
    $clock2 = NOW;
    $feed2  = osv_feed($fake2, $clock2);
    $r = $feed2->step(true);
    T::eq($r['did'], true);
    T::eq($r['wait'], 60, 'first back-off 60 s');
    T::eq($feed2->step(true)['did'], false, 'waits');
    for ($i = 1; $i < OsvFeed::MAX_FAILS; $i++) {
        $clock2 += 3600;
        $feed2->step(true);
    }
    $st = $feed2->status();
    T::eq($st['phase'], 'idle', 'aborted');
    T::eq($st['wait'], OsvFeed::RETRY_AFTER);
    T::contains($st['last_error'], 'HTTP 503');

    // a manipulated state file cannot inject foreign packages or releases
    $dir = sys_get_temp_dir() . '/sd-osv-evil-' . bin2hex(random_bytes(3));
    @mkdir($dir, 0700, true);
    file_put_contents($dir . '/' . OsvFeed::STATE_FILE, json_encode([
        'phase' => 'fetch', 'jobs' => ['Debian:12|evil-package', 'Fedora:40|openssh', 'Debian:12|openssh'], 'cur_token' => "x\" OR 1",
        'fp' => ['Debian:12|evil' => '1|x'], 'fetched_at' => -5,
    ]));
    file_put_contents($dir . '/' . OsvFeed::DATA_FILE, json_encode([
        'pairs' => ['Debian:12|evil' => ['CVE-2026-0001' => [[['0', '1.0']], 'high', 9.9, 0, []]],
                    'Debian:12|openssh' => ['CVE-2026-0001' => [[['0', '1.0<x>']], 'urgent', 99, 0, ['../b' => '1']], 'bad' => []]],
        'bins' => ['Debian:12' => ['x' => 'openssh'], 'Ubuntu:22.04:LTS' => ['openssh-client' => 'evil', 'ok' => 'openssh']],
    ]));
    $fake3 = new FakeOsv();
    $clock3 = NOW;
    $feed3 = osv_feed($fake3, $clock3, $dir);
    $snap = $feed3->snapshot();
    T::eq(array_keys($snap['pairs']), ['Debian:12|openssh']);
    T::eq($snap['pairs']['Debian:12|openssh']['CVE-2026-0001'], [[['0', null, null]], null, null, 0, []], 'values cleaned');
    T::eq($snap['bins'], ['Ubuntu:22.04:LTS' => ['ok' => 'openssh']]);
    $feed3->step(true);
    $q = array_map(fn ($c) => json_decode($c[1], true), $fake3->calls);
    T::eq($q[0]['package'] ?? null, ['name' => 'openssh', 'ecosystem' => 'Debian:12'], 'only the valid job is asked, without the bad token');
    T::ok(!isset($q[0]['page_token']));
});

T::test('HttpFetcher::postJson: same host rules as GET', function () {
    $e = '';
    T::eq(HttpFetcher::postJson('https://evil.example/v1/query', '{}', 100, 1, $e), null);
    T::eq($e, 'URL not allowed');
    T::eq(HttpFetcher::postJson('http://api.osv.dev/v1/query', '{}', 100, 1, $e), null, 'https only');
    T::eq(HttpFetcher::postJson('https://api.osv.dev:8443/v1/query', '{}', 100, 1, $e), null, 'port 443 only');
    T::eq(HttpFetcher::postJson('https://api.osv.dev/v1/query', 'not json', 100, 1, $e), null);
    T::eq($e, 'Invalid request body');
    T::eq(HttpFetcher::postJson('https://api.osv.dev/v1/query', str_repeat(' ', HttpFetcher::MAX_POST_BYTES) . '{}', 100, 1, $e), null);
    T::ok(HttpFetcher::isAllowedUrl(OsvFeed::QUERY_URL));
    T::ok(HttpFetcher::isAllowedUrl(OsvFeed::BATCH_URL));
});

T::test('Settings: distribution check on by default, can be switched off', function () {
    T::eq(Settings::defaults()['distro_check'], true);
    T::ok(OsvFeed::enabled(['online_lookup' => true, 'distro_check' => true]));
    T::no(OsvFeed::enabled(['online_lookup' => false, 'distro_check' => true]), 'offline: never');
    T::no(OsvFeed::enabled(['online_lookup' => true, 'distro_check' => false]));
});

/* ---------------- edge cases (found by mutation tests) ---------------- */

T::test('DpkgVersion: the revision is after the LAST hyphen', function () {
    T::eq(DpkgVersion::parse('1:2.0-beta-3'), [1, '2.0-beta', '3']);
    T::eq(DpkgVersion::parse('2.0'), [0, '2.0', '']);
    T::eq(DpkgVersion::compare('2.0-rc-10', '2.0-rc-9') <=> 0, 1, 'revision 10 > 9, upstream "2.0-rc" equal');
});

T::test('DistroRating: range limits, Ubuntu Pro fixes, own binary versions, learned sources', function () {
    $d12 = DistroCatalog::release('Debian GNU/Linux', '12');
    // introduced / last_affected limits
    $rec = osv_debian('CVE-2026-0100', ['Debian:12' => null], V_HIGH, 'not yet assigned', '2026-01-01T00:00:00Z', 'sudo');
    $rec['affected'][0]['ranges'][0]['events'] = [['introduced' => '1.9.13p3-1'], ['last_affected' => '1.9.13p3-1+deb12u1']];
    $dr = new DistroRating(osv_snapshot([$rec]), NOW);
    T::eq(count($dr->rate('sudo', '1.9.13p3-1', $d12)['open']), 1, 'introduced version itself is affected');
    T::eq(count($dr->rate('sudo', '1.9.13p3-1+deb12u1', $d12)['open']), 1, 'last_affected itself is affected');
    T::eq(count($dr->rate('sudo', '1.9.13p3-1+deb12u2', $d12)['open']), 0, 'newer than last_affected');
    T::eq(count($dr->rate('sudo', '1.9.12-1', $d12)['open']), 0, 'older than introduced');

    // fix only with Ubuntu Pro: not installable without Pro -> open, not "missing"
    $pro = osv_ubuntu('CVE-2026-0101', ['Ubuntu:22.04:LTS' => ['fixed' => '1:8.9p1-3ubuntu0.19+esm1', 'availability' => 'Available with Ubuntu Pro']], 'high', V_HIGH);
    $dr = new DistroRating(osv_snapshot([$pro]), NOW);
    $u2204 = DistroCatalog::release('Ubuntu', '22.04');
    $r = $dr->rate('openssh-client', '1:8.9p1-3ubuntu0.18', $u2204);
    T::eq([$r['state'], count($r['open'])], [DistroRating::OK, 1]);
    T::eq($r['open'][0]['pro'], true);
    T::eq($dr->rate('openssh-client', '1:8.9p1-3ubuntu0.18+esm1', $u2204)['state'], DistroRating::MISSING, 'with Pro (esm version) it is a missing fix');

    // own binary version on Ubuntu, but this CVE lists no binary version for it: not judged
    $a = osv_ubuntu('CVE-2026-0102', ['Ubuntu:24.04:LTS' => ['fixed' => '2.39.3-9ubuntu6.1', 'bins' => ['util-linux' => null, 'bsdutils' => '1:2.39.3-9ubuntu6.1']]], 'medium', null, '2026-01-01T00:00:00Z', 'util-linux');
    $b = osv_ubuntu('CVE-2026-0103', ['Ubuntu:24.04:LTS' => ['fixed' => '2.39.3-9ubuntu6.2', 'bins' => ['util-linux' => null]]], 'medium', null, '2026-01-01T00:00:00Z', 'util-linux');
    $r = (new DistroRating(osv_snapshot([$a, $b]), NOW))->rate('bsdutils', '1:2.39.3-9ubuntu6.1', DistroCatalog::release('Ubuntu', '24.04'));
    T::eq([$r['state'], $r['unjudged']], [DistroRating::OK, 1]);

    // own binary version with the SAME epoch (LibreOffice fonts): Debian has no binary data -> no verdict
    $lo = osv_ubuntu('CVE-2026-0104', ['Ubuntu:24.04:LTS' => ['fixed' => '4:24.2.7-0ubuntu0.24.04.7', 'bins' => ['libreoffice-core' => null, 'fonts-opensymbol' => '4:102.12+LibO24.2.7-0ubuntu0.24.04.7']]], 'medium', null, '2026-01-01T00:00:00Z', 'libreoffice');
    $lod = osv_debian('CVE-2026-0104', ['Debian:12' => '4:7.4.7-1+deb12u9'], V_HIGH, 'not yet assigned', '2026-01-01T00:00:00Z', 'libreoffice');
    $dr = new DistroRating(osv_snapshot([$lo, $lod]), NOW);
    T::eq($dr->rate('fonts-opensymbol', '4:102.12+LibO7.4.7-1+deb12u5', $d12)['state'], DistroRating::NODATA, 'never a false green (source only known from Ubuntu)');
    T::eq($dr->rate('libreoffice-core', '4:7.4.7-1+deb12u5', $d12)['state'], DistroRating::MISSING);
    // Ubuntu: the same binary in a CVE without its own binary version is not judged (same epoch, other upstream)
    $lo2 = osv_ubuntu('CVE-2026-0109', ['Ubuntu:24.04:LTS' => ['fixed' => '4:24.2.7-0ubuntu0.24.04.8', 'bins' => ['libreoffice-core' => null]]], 'high', V_HIGH, '2026-01-01T00:00:00Z', 'libreoffice');
    $r = (new DistroRating(osv_snapshot([$lo, $lo2]), NOW))->rate('fonts-opensymbol', '4:102.12+LibO24.2.7-0ubuntu0.24.04.7', DistroCatalog::release('Ubuntu', '24.04'));
    T::eq([$r['state'], $r['unjudged']], [DistroRating::OK, 1], 'not hidden as "fixed" by the bigger upstream number');

    // checked pair without entries
    $snap = osv_snapshot([]);
    $snap['pairs']['Ubuntu:22.04:LTS|sudo'] = [];
    $snap['checked']['Ubuntu:22.04:LTS|sudo'] = true;
    T::eq((new DistroRating($snap, NOW))->rate('sudo', '1.9.9-1ubuntu2.4', $u2204)['state'], DistroRating::NODATA);

    // Ubuntu itself says which source a binary comes from in THIS release
    $snap = osv_snapshot([]);
    $snap['bins'] = ['Ubuntu:22.04:LTS' => ['libmariadb3' => 'mariadb-10.6']];
    $dr = new DistroRating($snap, NOW);
    T::eq($dr->sourceOf('libmariadb3', 'Ubuntu:22.04:LTS'), 'mariadb-10.6');
    T::eq($dr->sourceOf('libmariadb3', 'Debian:12'), 'mariadb', 'fixed list first for Debian');
    T::eq($dr->sourceOf('libmariadb3'), 'mariadb');
});

T::test('OsvFeed::reduce: the highest CVSS vector counts', function () {
    $rec = osv_debian('CVE-2026-0105', ['Debian:12' => '1.0-2'], V_MED);
    $rec['severity'][] = ['type' => 'CVSS_V3', 'score' => V_HIGH];
    $rec['severity'][] = ['type' => 'CVSS_V3', 'score' => 'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N'];
    T::eq(OsvFeed::reduce($rec, 'Debian:12', 'openssh')[1][2], 8.1);
});

T::test('OsvFeed: a change on a later page of the check is noticed', function () {
    $fake = new FakeOsv();
    $fake->pageSize = 1;
    $fake->byPair['Debian:12|openssh'] = [
        osv_debian('CVE-2024-6387', ['Debian:12' => '1:9.2p1-2+deb12u3'], V_HIGH, 'not yet assigned', '2026-11-24T09:47:26Z'),
        osv_debian('CVE-2025-26465', ['Debian:12' => '1:9.2p1-2+deb12u5'], V_MED, 'not yet assigned', '2026-11-25T00:00:00Z'),
    ];
    $clock = NOW;
    $feed  = osv_feed($fake, $clock);
    run_steps($feed, $clock);
    $fake->calls = [];
    $clock += 86400;
    $fake->byPair['Debian:12|openssh'][] = osv_debian('CVE-2026-0106', ['Debian:12' => '1:9.2p1-2+deb12u8'], V_HIGH, 'not yet assigned', '2026-11-30T00:00:00Z');
    run_steps($feed, $clock);
    $starts = array_filter($fake->calls, fn ($c) => str_ends_with($c[0], '/v1/query') && !isset(json_decode($c[1], true)['page_token']));
    T::eq(count($starts), 1, 'third page has a new record: downloaded again (once, with its pages)');
    T::ok(isset($feed->snapshot()['pairs']['Debian:12|openssh']['CVE-2026-0106']));
});

T::test('Report: distribution rows - Debian 13 plain versions, KEV, minimum version, no upstream product', function () {
    $recs = openssh_records();
    $recs[] = osv_debian('CVE-2026-0107', ['Debian:13' => null], V_HIGH);                 // open, actively exploited
    $recs[] = osv_debian('CVE-2026-0108', ['Debian:12' => '1:9.2p1-2+deb12u8'], V_MED);  // missing, actively exploited
    $kev = [
        ['cve' => 'CVE-2026-0107', 'vendor' => 'OpenBSD', 'product' => 'OpenSSH', 'name' => 'x', 'date_added' => '2026-12-01', 'due' => '2026-12-22', 'ransomware' => false, 'description' => 'x'],
        ['cve' => 'CVE-2026-0108', 'vendor' => 'OpenBSD', 'product' => 'OpenSSH', 'name' => 'x', 'date_added' => '2026-12-01', 'due' => '2026-12-22', 'ransomware' => false, 'description' => 'x'],
    ];
    $settings = Settings::defaults();
    $settings['cve_mappings']     = [['pattern' => '^openssh', 'product' => 'OpenSSH']];  // a KEV name hint WOULD match
    $settings['product_mappings'] = [['pattern' => '^openssh', 'product' => 'openssh']];
    $products = ['openssh' => ['label' => 'OpenSSH', 'aliases' => [], 'releases' => [
        ['name' => '10', 'label' => '10', 'isEol' => false, 'eolFrom' => null, 'latest' => '10.2', 'latestDate' => '2026-10-01']]]];
    $nvd = snapshot_of([nvd_cve('CVE-2026-60002', 9.4, '2026-10-01', [nvd_match('openbsd:openssh', ['versionEndExcluding' => '10.1'])])], ['openbsd:openssh'], ['openbsd:openssh']);
    $b = new ReportBuilder($products, $settings, $kev, NOW, $nvd, null, null, [], osv_snapshot($recs));
    $rows = [['software' => 'openssh-client', 'version' => '1:10.0p1-7', 'computers' => 2], ['software' => 'openssh-client', 'version' => '1:9.2p1-2+deb12u7', 'computers' => 1]];
    $os = [
        ['software' => 'openssh-client', 'version' => '1:10.0p1-7', 'os' => 'Debian GNU/Linux', 'osversion' => '13 (trixie)', 'computers' => 2],
        ['software' => 'openssh-client', 'version' => '1:9.2p1-2+deb12u7', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 1],
    ];
    $it = $b->buildOverview($rows, null, 'all', $os)['items'][0];
    $by = array_column($it['versions'], null, 'version');
    T::eq($by['1:10.0p1-7']['dpkg'], true, 'Debian 13 version without a marker is still a distribution package');
    T::eq($by['1:10.0p1-7']['status'], VersionEvaluator::CURRENT_VULN, 'all fixes, but an exploited CVE is open');
    T::eq($by['1:9.2p1-2+deb12u7']['status'], VersionEvaluator::SECURITY, 'missing fix of an exploited CVE: red although only medium');
    T::eq($it['cve_risk'], 3, 'both rows: actively exploited');
    T::eq($it['kev_count'], 0, 'no KEV name list for distribution-only software');
    T::eq($it['cve_product'], null, 'no NVD product for distribution-only software');
    T::eq($it['product'], null, 'no endoflife.date product');
    // a minimum version set by the user still applies
    $it = $b->buildOverview($rows, '10.0', 'all', $os)['items'][0];
    T::eq(array_column($it['versions'], 'status', 'version')['1:9.2p1-2+deb12u7'], VersionEvaluator::BELOW_MIN);
});

T::test('wiring (static checks): background step, pages read only, settings, templates', function () {
    $root = $GLOBALS['SD_ROOT'];
    $feed = (string) (file_get_contents($root . '/src/Controller/FeedController.php') . file_get_contents($root . '/src/BackgroundRunner.php'));
    T::contains($feed, '$osv->step($osvOn)');
    $page = (string) file_get_contents($root . '/src/Controller/AbstractPageController.php');
    T::contains($page, '$osv?->snapshot()', 'pages read the local copy only');
    T::no(str_contains($page, '->step('), 'page views never download');
    T::contains($page, 'getDistroVersionCounts');
    $cfg = (string) file_get_contents($root . '/templates/config.html.twig');
    T::contains($cfg, 'name="distro_check"');
    T::contains($cfg, 'name="refresh_distro"');
    $ctl = (string) file_get_contents($root . '/src/Controller/ConfigController.php');
    T::contains($ctl, "'distro_check'");
    T::contains($ctl, 'requestRefresh()');
    $cve = (string) file_get_contents($root . '/templates/partials/cve_section.html.twig');
    T::contains($cve, "partials/distro_section.html.twig");
    // the OSV classes never touch GLPI data
    foreach (['OsvFeed', 'DistroRating', 'DistroCatalog', 'DpkgVersion'] as $cls) {
        $src = (string) file_get_contents($root . "/src/$cls.php");
        foreach (['$DB', 'SoftwareRepository', '$_GET', '$_POST', '$_SESSION', 'getVersionCounts'] as $bad) {
            T::no(str_contains($src, $bad), "$cls does not use $bad");
        }
    }
    T::eq(count(HttpFetcher::ALLOWED_HOSTS), 15);
    T::ok(in_array('api.osv.dev', HttpFetcher::ALLOWED_HOSTS, true));
    // the version itself is checked in test_x08_chrome_rollout.php
});
