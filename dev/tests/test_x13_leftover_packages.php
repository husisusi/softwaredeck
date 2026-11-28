<?php
// packages that are not packages of the computer's release (field report: libssl1.1 showed a CVE that
// only affects OpenSSL 3). The OSV records are MODELLED ON the real format (Debian Security Tracker / Ubuntu CVE
// Tracker via osv.dev); versions follow real Debian/Ubuntu version texts. NOT downloaded from api.osv.dev.
// Uses helpers of test_x06_distro.php (osv_debian, osv_ubuntu, osv_snapshot, distro_builder): run the whole suite.
use GlpiPlugin\Softwaredeck\{DistroCatalog, DistroRating, ReportBuilder, Settings, VersionEvaluator};

/** OpenSSL as in Debian 12 / Ubuntu 22.04: the release ships OpenSSL 3, a CVE affects only OpenSSL 3. */
function openssl3_records(): array
{
    return [
        // only OpenSSL 3.x: Debian 11 (1.1.1) is "not-affected" and therefore not listed
        osv_debian('CVE-2026-31001', ['Debian:12' => '3.0.17-1~deb12u3', 'Debian:13' => '3.5.4-1~deb13u1'], V_HIGH, 'not yet assigned', '2026-11-20T10:00:00Z', 'openssl'),
        // an old CVE, fixed long before Debian 12 (the tracker lists the sid version of that time)
        osv_debian('CVE-2016-2107', ['Debian:12' => '1.0.2h-1'], V_MED, 'not yet assigned', '2026-11-20T10:00:00Z', 'openssl'),
        osv_ubuntu('CVE-2026-31001', [
            'Ubuntu:22.04:LTS' => ['fixed' => '3.0.2-0ubuntu1.20', 'bins' => ['libssl3' => null, 'libssl-dev' => null, 'openssl' => null]],
            'Ubuntu:24.04:LTS' => ['fixed' => '3.0.13-0ubuntu3.6', 'bins' => ['libssl3t64' => null, 'libssl-dev' => null, 'openssl' => null]],
        ], 'high', V_HIGH, '2026-11-20T10:00:00Z', 'openssl'),
    ];
}

T::test('release markers in version texts (like debsecan: official version numbers)', function () {
    $m = static fn (string $v): ?string => DistroCatalog::releaseMarker($v)['label'] ?? null;
    T::eq($m('1.1.1n-0+deb11u5'), 'Debian 11');
    T::eq($m('3.0.17-1~deb12u3'), 'Debian 12');
    T::eq($m('1:9.7p1-4~bpo12+1'), 'Debian 12', 'backport for Debian 12');
    T::eq($m('2.36-9+deb12u10'), 'Debian 12');
    T::eq($m('1.1.1-1ubuntu2.1~18.04.23'), 'Ubuntu 18.04');
    T::eq($m('9.18.30-0ubuntu0.22.04.2'), 'Ubuntu 22.04');
    T::eq($m('1.2.17-0.1ubuntu7.22.04.2'), 'Ubuntu 22.04');
    T::eq($m('1:8.9p1-3ubuntu0.18'), null, 'most Ubuntu versions name no release');
    T::eq($m('3.0.13-0ubuntu3.6'), null);
    T::eq($m('2.4.52-1ubuntu4.12'), null);
    T::eq($m('1:10.0p1-7'), null);
    T::eq($m('20240910.0ubuntu0.22.04.1'), 'Ubuntu 22.04');
    T::eq($m('1.0.15-1build0.24.04.1'), 'Ubuntu 24.04', 'no-change rebuild');
    T::eq($m('2.9.14+dfsg-1.3+deb12u1ubuntu0.24.04.1'), 'Ubuntu 24.04', 'Ubuntu merge of a Debian update: the Ubuntu mark counts');
    T::eq($m('1.0-2.22.04'), null, 'no Ubuntu revision: numbers alone are no mark');
    T::eq($m('1.0~22.04-1'), null, 'the mark must be in the revision');
});

T::test('marks of the other family, incomplete binary lists, binaries with an own version', function () {
    $u2204 = DistroCatalog::release('Ubuntu', '22.04.5 LTS (Jammy Jellyfish)');
    $u2404 = DistroCatalog::release('Ubuntu', '24.04.3 LTS');
    // a Debian mark on Ubuntu says nothing about the Ubuntu release: rated normally (never hide a finding)
    $dr = new DistroRating(osv_snapshot(openssl3_records()), NOW);
    T::ok($dr->rate('libssl3', '3.0.2-0+deb12u1', $u2204)['state'] !== DistroRating::FOREIGN, 'Debian mark on Ubuntu');
    // binary list of this source with only one binary: too little to call a package "not built here"
    $one = [osv_ubuntu('CVE-2026-31010', ['Ubuntu:22.04:LTS' => ['fixed' => '3.0.2-0ubuntu1.20', 'bins' => ['openssl' => null]]], 'medium', V_MED, '2026-11-20T10:00:00Z', 'openssl')];
    $dr  = new DistroRating(osv_snapshot($one), NOW);
    T::ok($dr->rate('libssl3', '3.0.2-0ubuntu1.19', $u2204)['state'] !== DistroRating::FOREIGN, 'one binary listed: no binary verdict');
    // binaries of OTHER sources do not count for this source
    $dr  = new DistroRating(osv_snapshot([...$one, ...openssh_records()]), NOW);
    T::eq($dr->rate('libssl3', '3.0.2-0ubuntu1.19', $u2204)['state'], DistroRating::MISSING, 'openssh binaries are not openssl binaries');
    // not built and no fix known at all: still yellow (no updates from this release)
    $nofix = [osv_ubuntu('CVE-2026-31011', ['Ubuntu:24.04:LTS' => ['fixed' => null, 'bins' => ['libssl3t64' => '3.0.13-0ubuntu3.5', 'openssl' => '3.0.13-0ubuntu3.5']]], 'medium', V_MED, '2026-11-20T10:00:00Z', 'openssl')];
    $r = (new DistroRating(osv_snapshot($nofix), NOW))->rate('libssl3', '3.0.2-0ubuntu1.19', $u2404);
    T::eq($r['state'], DistroRating::FOREIGN);
    T::eq($r['foreign'], 'binary');
    T::eq($r['older'], true, 'no fix known: no updates from this release');
    // binary with an own version number (libdevmapper 1.02 of the lvm2 source 2.03): the line check is skipped
    $lvm = [osv_ubuntu('CVE-2026-31012', ['Ubuntu:24.04:LTS' => ['fixed' => '2.03.16-3ubuntu3.2',
        'bins' => ['lvm2' => null, 'dmsetup' => '2:1.02.185-3ubuntu3.2', 'libdevmapper1.02.1' => '2:1.02.185-3ubuntu3.2']]], 'medium', V_MED, '2026-11-20T10:00:00Z', 'lvm2')];
    $r = (new DistroRating(osv_snapshot($lvm), NOW))->rate('libdevmapper1.02.1', '2:1.02.185-3ubuntu3.1', $u2404);
    T::eq($r['state'], DistroRating::MISSING, 'own version: compared with its own fix version, never "foreign"');
});

T::test('real-world case: libssl1.1 left over on Debian 12 gets NO OpenSSL-3 CVE', function () {
    $dr  = new DistroRating(osv_snapshot(openssl3_records()), NOW);
    $d12 = DistroCatalog::release('Debian GNU/Linux', '12 (bookworm)');
    $r = $dr->rate('libssl1.1', '1.1.1n-0+deb11u5', $d12);
    T::eq($r['state'], DistroRating::FOREIGN, 'not a package of Debian 12');
    T::eq($r['from'], 'Debian 11');
    T::eq($r['older'], true);
    T::eq($r['foreign'], 'marker');
    T::eq($r['missing'], [], 'no CVE claimed');
    // the real Debian 12 packages are still rated normally
    $ok = $dr->rate('libssl3', '3.0.17-1~deb12u3', $d12);
    T::eq($ok['state'], DistroRating::OK);
    $old = $dr->rate('libssl3', '3.0.15-1~deb12u1', $d12);
    T::eq($old['state'], DistroRating::MISSING);
    T::eq(array_column($old['missing'], 'cve'), ['CVE-2026-31001']);
    // without a release mark: the version line (1 vs 3) decides
    $line = $dr->rate('libssl1.1', '1.1.1w-0', $d12);
    T::eq($line['state'], DistroRating::FOREIGN);
    T::eq($line['foreign'], 'line');
    // a package of Debian 13 on Debian 12 (pinned): foreign, but not "older"
    $newer = $dr->rate('libssl3t64', '3.5.4-1~deb13u1', $d12);
    T::eq($newer['state'], DistroRating::FOREIGN);
    T::eq($newer['older'], false);
    // a backport of the own release belongs to it
    T::ok($dr->rate('libssl3', '3.0.17-1~bpo12+1', $d12)['state'] !== DistroRating::FOREIGN);
});

T::test('Ubuntu: libssl1.1 on 22.04 is not built by openssl of 22.04 (Ubuntu\'s own binary lists)', function () {
    $dr    = new DistroRating(osv_snapshot(openssl3_records()), NOW);
    $u2204 = DistroCatalog::release('Ubuntu', '22.04.5 LTS (Jammy Jellyfish)');
    $u2404 = DistroCatalog::release('Ubuntu', '24.04.3 LTS');
    $r = $dr->rate('libssl1.1', '1.1.1f-1ubuntu2.24', $u2204);
    T::eq($r['state'], DistroRating::FOREIGN);
    T::contains($r['foreign'], 'binary');
    T::eq($r['missing'], []);
    T::eq($dr->rate('libssl3', '3.0.2-0ubuntu1.20', $u2204)['state'], DistroRating::OK);
    T::eq($dr->rate('libssl3', '3.0.2-0ubuntu1.18', $u2204)['state'], DistroRating::MISSING);
    // libssl3 of 22.04 left over on 24.04 (24.04 builds libssl3t64): same version line, but not a 24.04 package
    $left = $dr->rate('libssl3', '3.0.2-0ubuntu1.20', $u2404);
    T::eq($left['state'], DistroRating::FOREIGN);
    T::eq($left['older'], true);
    T::eq($dr->rate('libssl3t64', '3.0.13-0ubuntu3.6', $u2404)['state'], DistroRating::OK);
    // a package of Ubuntu 18.04 (release mark) on 22.04
    $b = $dr->rate('libssl1.1', '1.1.1-1ubuntu2.1~18.04.23', $u2204);
    T::eq($b['from'], 'Ubuntu 18.04');
    // the mark of the own release: belongs here, normal rating
    T::eq($dr->rate('openssl', '3.0.2-0ubuntu0.22.04.1', $u2204)['state'] === DistroRating::FOREIGN, false);
});

T::test('version lines: only OLDER lines are foreign, dates are never compared', function () {
    // Debian 13 ships OpenSSH 10, its newest fix in the data may still be a 9.x fix from before the release
    $recs = [osv_debian('CVE-2024-6387', ['Debian:13' => '1:9.7p1-7'], V_HIGH)];
    $dr   = new DistroRating(osv_snapshot($recs), NOW);
    $d13  = DistroCatalog::release('Debian GNU/Linux', '13 (trixie)');
    T::eq($dr->rate('openssh-client', '1:10.0p1-7', $d13)['state'], DistroRating::OK, 'newer line: fine');
    // date versions (microcode, tzdata style): no line comparison
    $recs = [osv_debian('CVE-2026-31002', ['Debian:12' => '3.20250512.1~deb12u1'], V_MED, 'not yet assigned', '2026-11-20T10:00:00Z', 'intel-microcode')];
    $dr   = new DistroRating(osv_snapshot($recs), NOW);
    $d12  = DistroCatalog::release('Debian GNU/Linux', '12 (bookworm)');
    $r    = $dr->rate('intel-microcode', '3.20240813.2~deb12u1', $d12);
    T::ok($r['state'] !== DistroRating::FOREIGN, 'own release mark');
    // a versioned library name with a NEWER line (synthetic data): rated normally
    $recs = [osv_debian('CVE-2026-31003', ['Debian:13' => '2.0.0-1'], V_HIGH, 'not yet assigned', '2026-11-20T10:00:00Z', 'openssl')];
    $dr   = new DistroRating(osv_snapshot($recs), NOW);
    T::eq($dr->rate('libssl3t64', '3.5.4-1', $d13)['state'], DistroRating::OK, 'newer line of a versioned name: fine');
    T::eq($dr->rate('libssl1.1', '1.1.1w-0', $d13)['state'], DistroRating::FOREIGN, 'older line of a versioned name');
});

T::test('version lines only for package names with a version (libssl1.1, libprocps8)', function () {
    // left-over library of Debian 11 without a release mark: libprocps8 3.3 against the procps 4 fixes of Debian 12
    $recs = [osv_debian('CVE-2023-4016', ['Debian:12' => '2:4.0.2-3+deb12u1'], V_MED, 'low', '2026-11-20T10:00:00Z', 'procps')];
    $dr   = new DistroRating(osv_snapshot($recs), NOW);
    $d12  = DistroCatalog::release('Debian GNU/Linux', '12 (bookworm)');
    $r    = $dr->rate('libprocps8', '2:3.3.17-5', $d12);
    T::eq($r['state'], DistroRating::FOREIGN);
    T::eq($r['foreign'], 'line');
    T::eq($dr->rate('procps', '2:4.0.2-3', $d12)['state'], DistroRating::MISSING, 'the real Debian 12 package is still rated');
    // Ubuntu ships new majors of docker.io in a stable release (20.10 -> 26.x): an old docker.io of 22.04
    // that was never updated is NOT foreign but missing the fix - never hide a real finding
    $recs = [osv_ubuntu('CVE-2024-41110', ['Ubuntu:22.04:LTS' => ['fixed' => '26.1.3-0ubuntu1~22.04.1', 'bins' => ['docker.io' => null]]], 'high', V_HIGH, '2026-11-20T10:00:00Z', 'docker.io')];
    $dr   = new DistroRating(osv_snapshot($recs), NOW);
    $u    = DistroCatalog::release('Ubuntu', '22.04.5 LTS (Jammy Jellyfish)');
    $r    = $dr->rate('docker.io', '20.10.12-0ubuntu4', $u);
    T::eq($r['state'], DistroRating::MISSING, 'plain name: an old line means "not updated"');
    T::eq(count($r['missing']), 1);
    // same on Debian (no binary lists): a plain name is never foreign by its line
    $recs = [osv_debian('CVE-2024-41110', ['Debian:12' => '26.1.5+dfsg1-9~deb12u1'], V_HIGH, 'not yet assigned', '2026-11-20T10:00:00Z', 'docker.io')];
    $dr   = new DistroRating(osv_snapshot($recs), NOW);
    T::eq($dr->rate('docker.io', '20.10.24+dfsg1-1', $d12)['state'], DistroRating::MISSING);
});

T::test('report: libssl1.1 on Debian 12 is yellow "not from this release", no CVE, never red', function () {
    $b    = distro_builder(osv_snapshot(openssl3_records()));
    $rows = [['software' => 'libssl1.1', 'version' => '1.1.1n-0+deb11u5', 'computers' => 3],
             ['software' => 'libssl3', 'version' => '3.0.15-1~deb12u1', 'computers' => 2]];
    $os   = [['software' => 'libssl1.1', 'version' => '1.1.1n-0+deb11u5', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 3],
             ['software' => 'libssl3', 'version' => '3.0.15-1~deb12u1', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 2]];
    $items = array_column($b->buildOverview($rows, null, 'all', $os)['items'], null, 'name');
    $v = $items['libssl1.1']['versions'][0];
    T::eq($v['distro_state'], DistroRating::FOREIGN);
    T::eq($v['status'], VersionEvaluator::OUTDATED, 'yellow: Debian 12 gives it no security updates');
    T::eq($v['cve_count'], 0, 'no CVE');
    T::eq($v['evidence'], null, 'no evidence => never red');
    T::eq($v['distro_from'], 'Debian 11');
    T::eq($items['libssl1.1']['cve_risk'], 0);
    T::eq($items['libssl3']['versions'][0]['status'], VersionEvaluator::SECURITY, 'the real Debian 12 package still red (high CVE fix missing)');
    $tpl = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig');
    T::contains($tpl, "st == 'foreign'");
});

T::test('report: a package of a NEWER release is grey (no verdict), not yellow', function () {
    $b    = distro_builder(osv_snapshot(openssl3_records()));
    $rows = [['software' => 'libssl3', 'version' => '3.5.4-1~deb13u1', 'computers' => 1]];
    $os   = [['software' => 'libssl3', 'version' => '3.5.4-1~deb13u1', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'computers' => 1]];
    $v = $b->buildOverview($rows, null, 'all', $os)['items'][0]['versions'][0];
    T::eq($v['distro_state'], DistroRating::FOREIGN);
    T::eq($v['distro_from'], 'Debian 13');
    T::eq($v['status'], VersionEvaluator::UNKNOWN, 'grey');
    T::eq($v['cve_count'], 0);
});

T::test('detail page of libssl1.1 (the real-world case): no CVE, no red computer, explained once', function () {
    $b   = distro_builder(osv_snapshot(openssl3_records()));
    $now = date('Y-m-d H:i:s', NOW);
    $inst = [
        ['computers_id' => 1, 'computer' => 'bookworm-a', 'software' => 'libssl1.1', 'version' => '1.1.1n-0+deb11u5', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'entity' => 'E', 'last_inventory_update' => $now],
        ['computers_id' => 2, 'computer' => 'bookworm-b', 'software' => 'libssl1.1', 'version' => '1.1.1w-0+deb11u1', 'os' => 'Debian GNU/Linux', 'osversion' => '12 (bookworm)', 'entity' => 'E', 'last_inventory_update' => $now],
        ['computers_id' => 3, 'computer' => 'bullseye', 'software' => 'libssl1.1', 'version' => '1.1.1w-0+deb11u1', 'os' => 'Debian GNU/Linux', 'osversion' => '11 (bullseye)', 'entity' => 'E', 'last_inventory_update' => $now],
    ];
    $d = $b->buildDetail('libssl1.1', $inst, null, 30, NOW);
    $st = array_column($d['machines'], 'status', 'name');
    T::eq($st['bookworm-a'], VersionEvaluator::OUTDATED);
    T::eq($st['bookworm-b'], VersionEvaluator::OUTDATED);
    T::eq($st['bullseye'], VersionEvaluator::EOL, 'Debian 11 itself is out of support (LTS ended 2026-08-31)');
    T::eq($d['red_computers'], 1, 'only the computer with the unsupported release is red');
    T::eq($d['distro_total'] ?? 0, 0, 'no distribution CVE');
    T::eq($d['distro_states']['foreign'] ?? 0, 2, 'counted for the hint of the distribution card');
    $tpl = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/distro_section.html.twig');
    T::contains($tpl, 'states.foreign');
});

T::test('Debian binary with an own version: no verdict even for a CVE without a fix', function () {
    // bsdutils has its own version (epoch 1:) - Ubuntu says so; Debian lists no binaries
    $a = osv_ubuntu('CVE-2026-0102', ['Ubuntu:24.04:LTS' => ['fixed' => '2.39.3-9ubuntu6.1', 'bins' => ['util-linux' => null, 'bsdutils' => '1:2.39.3-9ubuntu6.1']]], 'medium', null, '2026-01-01T00:00:00Z', 'util-linux');
    $d = osv_debian('CVE-2026-0110', ['Debian:12' => null], V_HIGH, 'not yet assigned', '2026-01-01T00:00:00Z', 'util-linux');
    $dr = new DistroRating(osv_snapshot([$a, $d]), NOW);
    $r  = $dr->rate('bsdutils', '1:2.38.1-5+deb12u1', DistroCatalog::release('Debian GNU/Linux', '12'));
    T::eq($r['state'], DistroRating::NODATA, 'not "open": the source data cannot be applied to this binary (nodata, source only known from Ubuntu)');
    T::eq($r['open'], []);
    T::eq($dr->rate('util-linux', '2.38.1-5+deb12u1', DistroCatalog::release('Debian GNU/Linux', '12'))['state'], DistroRating::OK, 'the source binary: open CVE without fix');
});
