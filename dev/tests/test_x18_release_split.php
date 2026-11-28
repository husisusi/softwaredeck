<?php
// Computer tab of an Ubuntu 22.04 server before the package lists are loaded (real version strings)
// (package lists not loaded yet): apport-symptoms 0.24 "update 0.25", command-not-found 22.04.0 "-> 23.04.0",
// libtalloc2 / libtdb1 2.3.3-2build1 "update available, -" - "there are definitely no updates on the server".
// Plus the console command for the crontab of www-data (way 1: the GLPI database stays read-only).
use GlpiPlugin\Softwaredeck\{AptCatalog, AptFeed, DistroCatalog, DistroRating, ReportBuilder, Settings, VersionEvaluator};

function samba_records(): array
{
    // Ubuntu 24.04 builds libtalloc2 / libtdb1 from samba (own binary versions); in 22.04 they have their own sources
    return [osv_ubuntu('CVE-2026-70001', [
        'Ubuntu:22.04:LTS' => ['fixed' => '2:4.15.13+dfsg-0ubuntu1.8', 'bins' => ['samba' => null, 'libsmbclient' => null, 'libwbclient0' => null]],
        'Ubuntu:24.04:LTS' => ['fixed' => '2:4.19.5+dfsg-4ubuntu9.4', 'bins' => ['samba' => null, 'libtalloc2' => '2.4.2-1ubuntu9.4', 'libtdb1' => '1.4.10-1ubuntu9.4', 'libtevent0' => null]],
    ], 'medium', V_MED, '2026-11-20T10:00:00Z', 'samba')];
}

T::test('libtalloc2 / libtdb1: a source known only from another release is no verdict', function () {
    $u2204 = DistroCatalog::release('Ubuntu', '22.04.5 LTS');
    $u2404 = DistroCatalog::release('Ubuntu', '24.04.3 LTS');
    $dr = new DistroRating(osv_snapshot(samba_records()), NOW);
    foreach (['libtalloc2' => '2.3.3-2build1', 'libtdb1' => '1.4.5-2build1'] as $bin => $ver) {
        T::eq($dr->sourceInfo($bin, 'Ubuntu:22.04:LTS'), ['samba', 'other']);
        $r = $dr->rate($bin, $ver, $u2204);
        T::eq($r['state'], DistroRating::NODATA, $bin . ': never "left over / update available"');
        T::eq($r['missing'], []);
    }
    // in 24.04 (where samba builds it) it is still rated exactly with its own binary version
    T::eq($dr->rate('libtalloc2', '2.4.2-1ubuntu9.3', $u2404)['state'], DistroRating::MISSING);
    T::eq($dr->rate('libtalloc2', '2.4.2-1ubuntu9.4', $u2404)['state'], DistroRating::OK);
    // learned from another release, but the version line fits: rated with the data, never "not built here"
    $r = (new DistroRating(osv_snapshot(samba_records()), NOW))->rate('libtevent0', '2:4.15.13+dfsg-0ubuntu1.7', $u2204);
    T::ok($r['state'] !== DistroRating::FOREIGN, 'no binary-list verdict with a source of another release');
    // a real left-over with a known source of THIS release keeps the left-over rule
    $dr = new DistroRating(osv_snapshot(openssl3_records()), NOW);
    T::eq($dr->rate('libssl1.1', '1.1.1n-0+deb11u5', DistroCatalog::release('Debian GNU/Linux', '12 (bookworm)'))['state'], DistroRating::FOREIGN);
});

function u2204_view(?array $apt): array
{
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, null, null, null, [], osv_snapshot(samba_records()), $apt);
    $list = [['apport-symptoms', '0.24', '22.04.5 LTS'], ['apport-symptoms', '0.25', '24.04.3 LTS'], ['command-not-found', '22.04.0', '22.04.5 LTS'],
             ['command-not-found', '23.04.0', '24.04.3 LTS'], ['init', '1.62', '22.04.5 LTS'], ['init', '1.69', '24.04.3 LTS'],
             ['libtalloc2', '2.3.3-2build1', '22.04.5 LTS'], ['libtalloc2', '2.4.2-1ubuntu9.4', '24.04.3 LTS'],
             ['putty', '0.81', 'Windows 11', ], ['putty', '0.83', 'Windows 11']];
    $rows = [];
    $os   = [];
    foreach ($list as [$n, $v, $osv]) {
        $rows[] = ['software' => $n, 'version' => $v, 'computers' => 1];
        $os[]   = ['software' => $n, 'version' => $v, 'os' => str_starts_with($osv, 'Windows') ? 'Microsoft Windows' : 'Ubuntu',
                   'osversion' => str_starts_with($osv, 'Windows') ? '11' : $osv, 'computers' => 1];
    }
    $names = $b->distroNames($rows);
    $os    = array_values(array_filter($os, static fn (array $o): bool => in_array($o['software'], $names, true)));
    $view  = [];
    foreach ($b->buildOverview($rows, null, 'all', $os)['items'] as $it) {
        foreach ($it['versions'] as $v) {
            $view[$it['name'] . ' ' . $v['version']] = $v;
        }
    }
    return [$names, $view];
}

T::test('real-world case without package lists: no update from another release', function () {
    [$names, $view] = u2204_view(null);
    foreach (['apport-symptoms', 'command-not-found', 'init', 'libtalloc2', 'putty'] as $n) {
        T::ok(in_array($n, $names, true), $n . ' split by operating system');
    }
    foreach (['apport-symptoms 0.24', 'command-not-found 22.04.0', 'init 1.62', 'libtalloc2 2.3.3-2build1'] as $k) {
        T::eq($view[$k]['status'], VersionEvaluator::UNKNOWN, $k . ': grey, not "update available"');
        T::ok($view[$k]['latest'] === null || $view[$k]['status'] === VersionEvaluator::UNKNOWN, $k);
    }
    T::eq($view['apport-symptoms 0.24']['reason'], 'pkg_no_data');
    // Windows software keeps the comparison with the newest version in GLPI
    T::eq($view['putty 0.81']['status'], VersionEvaluator::OUTDATED, 'Windows: unchanged');
    T::eq($view['putty 0.83']['status'], VersionEvaluator::CURRENT);
});

T::test('real-world case with package lists: green per release', function () {
    $apt = apt_snapshot([
        'Ubuntu:22.04:LTS' => ['apport-symptoms' => ['0.24', 'r', 'apport-symptoms'], 'command-not-found' => ['22.04.0', 'r', 'command-not-found'],
                               'init' => ['1.62', 'r', 'init-system-helpers'], 'libtalloc2' => ['2.3.3-2build1', 'r', 'talloc']],
        'Ubuntu:24.04:LTS' => ['apport-symptoms' => ['0.25', 'r', 'apport-symptoms'], 'command-not-found' => ['23.04.0', 'r', 'command-not-found'],
                               'init' => ['1.69', 'r', 'init-system-helpers'], 'libtalloc2' => ['2.4.2-1ubuntu9.4', 's', 'samba']],
    ], ['apport-symptoms', 'command-not-found', 'init', 'libtalloc2']);
    [, $view] = u2204_view($apt);
    foreach (['apport-symptoms 0.24', 'command-not-found 22.04.0', 'init 1.62', 'libtalloc2 2.3.3-2build1'] as $k) {
        T::eq($view[$k]['status'], VersionEvaluator::CURRENT, $k . ': newest of Ubuntu 22.04');
    }
    T::eq($view['libtalloc2 2.4.2-1ubuntu9.4']['status'], VersionEvaluator::CURRENT);
});

function sd_console_stubs(): void
{
    // Symfony Console is part of GLPI, not of this test environment: minimal stand-ins
    if (!class_exists('Symfony\\Component\\Console\\Command\\Command', false)) {
        eval('namespace Symfony\\Component\\Console\\Command; class Command { private string $n = ""; private array $o = [];
            public function __construct() { $this->configure(); }
            protected function configure(): void {}
            public function setName(string $n): static { $this->n = $n; return $this; } public function getName(): string { return $this->n; }
            public function setDescription(string $d): static { return $this; }
            public function addOption(string $n, $s = null, $m = null, string $d = "", $def = null): static { $this->o[$n] = $def; return $this; }
            public function getDefaults(): array { return $this->o; }
            public function run(\\Symfony\\Component\\Console\\Input\\InputInterface $input, \\Symfony\\Component\\Console\\Output\\OutputInterface $output): int { return 0; } }');
        eval('namespace Symfony\\Component\\Console\\Input; interface InputInterface { public function getOption(string $n); } class InputOption { const VALUE_REQUIRED = 2; }');
        eval('namespace Symfony\\Component\\Console\\Output; interface OutputInterface { public function writeln($m); }');
    }
}

T::test('console command plugins:softwaredeck:update: loop, budget, pauses', function () {
    sd_console_stubs();
    $cls = 'GlpiPlugin\\Softwaredeck\\Command\\UpdateCommand';
    $cmd = new $cls();
    T::eq($cmd->getName(), 'plugins:softwaredeck:update');
    // GLPI 11 CommandLoader skips plugin commands outside "plugins:<key>" (directory name)
    T::ok(preg_match('/^plugins:softwaredeck(:[a-z0-9_:-]+)?$/', $cmd->getName()) === 1, 'GLPI 11 namespace rule');
    // the real Symfony Command has a NON-static run(): a static run() in the plugin was a fatal error in GLPI
    T::ok(!method_exists($cls, 'run') || !(new \ReflectionMethod($cls, 'run'))->isStatic(), 'no static run()');
    foreach ((new \ReflectionClass($cls))->getMethods() as $m) {
        if ($m->getDeclaringClass()->getName() === $cls && $m->isStatic()) {
            T::ok(!method_exists('Symfony\\Component\\Console\\Command\\Command', $m->getName()), $m->getName() . ' does not shadow a Symfony method');
        }
    }
    T::eq($cmd->getDefaults()['max-minutes'], '50');
    // three steps with work, then nothing pending
    $clock = 1000;
    $slept = [];
    $replies = [['did' => true, 'pending' => true, 'wait' => 6], ['did' => true, 'pending' => true, 'wait' => 1], ['did' => true, 'pending' => false, 'wait' => 0]];
    $r = $cls::loop(3000, static function () use (&$replies): array { return array_shift($replies) + ['error' => '']; },
        static function (int $s) use (&$clock, &$slept): void { $clock += $s; $slept[] = $s; }, static function () use (&$clock): int { return $clock; });
    T::eq([$r['did'], $r['steps'], $r['pending']], [3, 3, false]);
    T::eq($slept, [6, 1], 'pause of each source respected');
    // budget: stops in time, rest in the next run
    $clock = 0;
    $r = $cls::loop(20, static fn (): array => ['did' => true, 'pending' => true, 'wait' => 6, 'error' => ''],
        static function (int $s) use (&$clock): void { $clock += $s; }, static function () use (&$clock): int { return $clock; });
    T::ok($r['steps'] <= 4 && $r['pending'], 'stops inside the budget');
    T::ok($clock <= 20);
    // a source that only waits (retry in an hour): no endless sleeping, at most 30 s per pause
    $clock = 0;
    $max = 0;
    $r = $cls::loop(100000, static fn (): array => ['did' => false, 'pending' => true, 'wait' => 3600, 'error' => 'x'],
        static function (int $s) use (&$clock, &$max): void { $clock += $s; $max = max($max, $s); }, static function () use (&$clock): int { return $clock; });
    T::ok($r['steps'] <= 20 && $max <= 30, 'gives up while only waiting');
    T::eq($r['error'], 'x');
    // run as root: refused (checked in the source; the test itself does not run as root reliably)
    $src = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/Command/UpdateCommand.php');
    T::contains($src, "posix_geteuid() === 0");
    T::contains($src, "if (PHP_SAPI !== 'cli') {");
    T::contains($src, 'max(1, min(120, (int) $raw))');
});

T::test('wiring: shared step, read-only (no automatic action), tab hint', function () {
    $root = $GLOBALS['SD_ROOT'];
    foreach (['hook.php', 'setup.php', 'src/Command/UpdateCommand.php', 'src/BackgroundRunner.php'] as $f) {
        $c = (string) file_get_contents($root . '/' . $f);
        T::ok(!preg_match('/CronTask::|->add\(|->update\(/', preg_replace('#/\*.*?\*/|//[^\n]*#s', '', $c)), $f . ': no GLPI write API');
    }
    T::ok(!is_file($root . '/src/Cron.php'), 'no automatic action');
    $cmd = (string) file_get_contents($root . '/src/Command/UpdateCommand.php');
    T::contains($cmd, 'BackgroundRunner::step()');
    $fc = (string) file_get_contents($root . '/src/Controller/FeedController.php');
    T::contains($fc, 'BackgroundRunner::step()');
    T::contains($fc, "unset(\$body['error'])");
    T::contains((string) file_get_contents($root . '/templates/tab_computer.html.twig'), 'apt_missing');
    T::contains((string) file_get_contents($root . '/src/ItemTab.php'), "'apt_missing'  => \$aptMissing");
    T::contains((string) file_get_contents($root . '/src/ItemTab.php'), "\$aptMissing = (AptFeed::fromSettings()->snapshot()['ecos'][\$rel['key']]['at'] ?? 0) === 0;");
});

T::test('a product mapping (e.g. "python") never makes a weak cross-release comparison on Ubuntu', function () {
    $apt = apt_snapshot([
        'Ubuntu:22.04:LTS' => ['python3-commandnotfound' => ['22.04.0', 'r', 'command-not-found'], 'python3-distupgrade' => ['1:22.04.21', 'u', 'ubuntu-release-upgrader'],
                               'rclone' => ['1.53.3-4ubuntu1.22.04.3', 'u', 'rclone'], 'sensible-utils' => ['0.0.17', 'r', 'sensible-utils'],
                               'software-properties-common' => ['0.99.22.9', 'u', 'software-properties']],
        'Ubuntu:24.04:LTS' => ['python3-commandnotfound' => ['23.04.0', 'r', 'command-not-found'], 'python3-distupgrade' => ['1:24.04.26', 'u', 'ubuntu-release-upgrader']],
    ], ['python3-commandnotfound', 'python3-distupgrade', 'rclone', 'sensible-utils', 'software-properties-common']);
    $products = ['python' => ['label' => 'Python', 'aliases' => [], 'releases' => [
        ['name' => '3.12', 'label' => '3.12', 'isEol' => false, 'eolFrom' => '2028-10-31', 'latest' => '3.12.12', 'latestDate' => '2026-10-01']]],
        'rclone' => ['label' => 'rclone', 'aliases' => [], 'releases' => [['name' => '1', 'label' => '1', 'isEol' => false, 'eolFrom' => null, 'latest' => null, 'latestDate' => null]]]];
    // the user may map "python..." to Python (Windows installers) - also catches python3-* packages
    $settings = ['product_mappings' => [['pattern' => '^python', 'product' => 'python']]] + Settings::defaults();
    $b = new ReportBuilder($products, $settings, [], NOW, null, null, null, [], osv_snapshot([]), $apt);
    $list = [['python3-commandnotfound', '22.04.0', '22.04.5 LTS'], ['python3-commandnotfound', '23.04.0', '24.04.3 LTS'],
             ['python3-distupgrade', '1:22.04.21', '22.04.5 LTS'], ['python3-distupgrade', '1:26.04.27', '26.04 LTS'],
             ['rclone', '1.65.0', '22.04.5 LTS'], ['rclone', '1.68.0', '24.04.3 LTS'],
             ['sensible-utils', '0.0.17', '22.04.5 LTS'], ['sensible-utils', '0.0.22', '24.04.3 LTS'],
             ['software-properties-common', '0.99.22.9', '22.04.5 LTS'], ['software-properties-common', '0.120.2', '26.04 LTS']];
    $rows = [];
    $os   = [];
    foreach ($list as [$n, $v, $osv]) {
        $rows[] = ['software' => $n, 'version' => $v, 'computers' => 1];
        $os[]   = ['software' => $n, 'version' => $v, 'os' => 'Ubuntu', 'osversion' => $osv, 'computers' => 1];
    }
    $names = $b->distroNames($rows);
    foreach (['python3-commandnotfound', 'python3-distupgrade', 'rclone', 'sensible-utils', 'software-properties-common'] as $n) {
        T::ok(in_array($n, $names, true), $n . ' split by release');
    }
    $view = [];
    foreach ($b->buildOverview($rows, null, 'all', $os)['items'] as $it) {
        foreach ($it['versions'] as $v) {
            $view[$it['name'] . ' ' . $v['version']] = $v;
        }
    }
    foreach (['python3-commandnotfound 22.04.0', 'python3-distupgrade 1:22.04.21', 'sensible-utils 0.0.17', 'software-properties-common 0.99.22.9'] as $k) {
        T::eq($view[$k]['status'], VersionEvaluator::CURRENT, $k . ': newest of Ubuntu 22.04, not "update to" a 24.04/26.04 version');
    }
    T::ok(in_array($view['sensible-utils 0.0.17']['reason'], ['repo_current', 'distro_repo_current'], true));
    // product with a line but no exact version (weak): the list of 22.04 decides
    T::eq($view['python3-distupgrade 1:22.04.21']['status'], VersionEvaluator::CURRENT);
    // rclone 1.65.0 is newer than the archive of 22.04 (1.53) = from rclone.org: compared with the other hand-installed rclone
    T::eq([$view['rclone 1.65.0']['status'], $view['rclone 1.65.0']['outside']], [VersionEvaluator::OUTDATED, true]);
    T::ok(!in_array($view['rclone 1.65.0']['status'], VersionEvaluator::RED, true));
    $m = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig');
    T::contains($m, "v.source|default('') == 'repo' and v.reason|default('') == 'repo_current'");
});

T::test('weak verdict of a mapped product: the list of the release decides (source repo)', function () {
    $apt = apt_snapshot(['Ubuntu:22.04:LTS' => ['rclone' => ['1.53.3', 'u', 'rclone'], 'restic' => ['0.12.1', 'r', 'restic']]], ['rclone', 'restic']);
    $products = ['rclone' => ['label' => 'rclone', 'aliases' => [], 'releases' => [['name' => '1', 'label' => '1', 'isEol' => false, 'eolFrom' => null, 'latest' => null, 'latestDate' => null]]],
                 'restic' => ['label' => 'restic', 'aliases' => [], 'releases' => [['name' => '0', 'label' => '0', 'isEol' => false, 'eolFrom' => null, 'latest' => null, 'latestDate' => null]]]];
    $b = new ReportBuilder($products, Settings::defaults(), [], NOW, null, null, null, [], osv_snapshot([]), $apt);
    $rows = [['software' => 'rclone', 'version' => '1.53.3', 'computers' => 1], ['software' => 'rclone', 'version' => '1.68.0', 'computers' => 1],
             ['software' => 'restic', 'version' => '0.12.0', 'computers' => 1], ['software' => 'restic', 'version' => '0.17.1', 'computers' => 1]];
    $os = [['software' => 'rclone', 'version' => '1.53.3', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS', 'computers' => 1],
           ['software' => 'rclone', 'version' => '1.68.0', 'os' => 'Microsoft Windows', 'osversion' => '11', 'computers' => 1],
           ['software' => 'restic', 'version' => '0.12.0', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS', 'computers' => 1],
           ['software' => 'restic', 'version' => '0.17.1', 'os' => 'Microsoft Windows', 'osversion' => '11', 'computers' => 1]];
    $view = [];
    foreach ($b->buildOverview($rows, null, 'all', $os)['items'] as $it) {
        foreach ($it['versions'] as $v) {
            $view[$it['name'] . ' ' . $v['version']] = $v;
        }
    }
    T::eq([$view['rclone 1.53.3']['status'], $view['rclone 1.53.3']['source'], $view['rclone 1.53.3']['reason']], [VersionEvaluator::CURRENT, 'repo', 'repo_current']);
    T::eq([$view['restic 0.12.0']['status'], $view['restic 0.12.0']['latest'], $view['restic 0.12.0']['reason']], [VersionEvaluator::OUTDATED, '0.12.1', 'repo_update']);
    T::ok(!in_array($view['restic 0.12.0']['status'], VersionEvaluator::RED, true));
    T::eq($view['rclone 1.68.0']['status'], VersionEvaluator::CURRENT, 'Windows: unchanged');
});

T::test('Acquire-By-Hash: the list is fetched by its hash (no race with a mirror update)', function () {
    $dir   = apt_dir();
    $arc   = apt_archive();
    $arc->publish('distro|Debian:12|bookworm-security', ['main' => apt_packages([['nginx', '1.22.1-9+deb12u10'], ['libssl3', '3.0.17-1~deb12u2', 'openssl']])], '.xz', [], true);
    // the mirror replaces the named file right after InRelease was read: by-hash still has the right one
    $named = 'https://security.debian.org/debian-security/dists/bookworm-security/main/binary-amd64/Packages.xz';
    $arc->files[$named] = apt_xz(apt_packages([['nginx', '1.22.1-9+deb12u11']]));
    $clock = strtotime('2026-11-28 12:00:00 UTC');
    $feed  = new AptFeed($dir, $arc->fetch(), function () use (&$clock): int { return $clock; }, static fn (): array => apt_names());
    apt_run($feed, $clock);
    T::ok(count(array_filter($arc->log, static fn ($u) => str_contains($u, 'bookworm-security/main/binary-amd64/by-hash/SHA256/'))) === 1, 'fetched by hash');
    T::ok(!in_array($named, $arc->log, true), 'the named file is not used');
    T::eq($feed->snapshot()['ecos']['Debian:12']['b']['nginx'][0], '1.22.1-9+deb12u10');
    T::eq($feed->snapshot()['ecos']['Debian:12']['complete'], true);
    T::ok(!str_contains(implode(' ', $feed->status()['errors']), 'checksum'), 'no checksum error');
    T::eq(AptCatalog::listUrl('distro|Debian:12|bookworm-security', 'main/binary-amd64/by-hash/SHA256/' . str_repeat('a', 64)),
        'https://security.debian.org/debian-security/dists/bookworm-security/main/binary-amd64/by-hash/SHA256/' . str_repeat('a', 64));
    foreach (['main/binary-amd64/by-hash/SHA256/xyz', 'main/binary-amd64/by-hash/MD5Sum/' . str_repeat('a', 32), 'main/binary-amd64/by-hash/SHA256/' . str_repeat('a', 64) . "\n"] as $bad) {
        T::eq(AptCatalog::listUrl('distro|Debian:12|bookworm-security', $bad), null, $bad);
    }
});

T::test('many package names in GLPI: names late in the alphabet are split by release, too', function () {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, null, null, null, [], osv_snapshot([]),
        apt_snapshot(['Ubuntu:22.04:LTS' => ['ucf' => ['3.0043', 'r', 'ucf']], 'Ubuntu:26.04:LTS' => ['ucf' => ['3.0052', 'r', 'ucf']]], ['ucf']));
    $rows = [];
    for ($i = 0; $i < 9000; $i++) {
        $rows[] = ['software' => sprintf('aaa-pkg%05d', $i), 'version' => '1.0-1', 'computers' => 1];
    }
    $rows[] = ['software' => 'ucf', 'version' => '3.0043', 'computers' => 1];
    $rows[] = ['software' => 'ucf', 'version' => '3.0052', 'computers' => 1];
    $names = $b->distroNames($rows);
    T::ok(in_array('ucf', $names, true), 'ucf after 9000 other names');
    $os = [['software' => 'ucf', 'version' => '3.0043', 'os' => 'Ubuntu', 'osversion' => '22.04.5 LTS (Jammy Jellyfish)', 'computers' => 1],
           ['software' => 'ucf', 'version' => '3.0052', 'os' => 'Ubuntu', 'osversion' => '26.04 LTS', 'computers' => 1]];
    $vs = array_column($b->buildOverview(array_slice($rows, -2), null, 'all', $os)['items'][0]['versions'], null, 'version');
    T::eq($vs['3.0043']['status'], VersionEvaluator::CURRENT, 'ucf 3.0043 is the newest of Ubuntu 22.04');
    T::ok(ReportBuilder::MAX_SPLIT_NAMES >= 50000);
});

T::test('glpi-agent installed by hand: compared again with the newest version in GLPI', function () {
    // jammy: no glpi-agent in the lists; noble: glpi-agent 1:1.7.3-1 in universe
    $apt = apt_snapshot(['Ubuntu:22.04:LTS' => ['nginx' => ['1.18.0-6ubuntu14.8', 's', 'nginx']], 'Ubuntu:24.04:LTS' => ['glpi-agent' => ['1:1.7.3-1', 'r', 'glpi-agent']]],
        ['glpi-agent', 'nginx']);
    $b = new ReportBuilder([], Settings::defaults(), [], NOW, null, null, null, [], osv_snapshot([]), $apt);
    $list = [['glpi-agent', '1.14-1', 'Ubuntu', '22.04.5 LTS'], ['glpi-agent', '1.15-1', 'Ubuntu', '22.04.5 LTS'], ['glpi-agent', '1.15-1', 'Ubuntu', '24.04.3 LTS'],
             ['glpi-agent', '1:1.7.3-1', 'Ubuntu', '24.04.3 LTS'], ['glpi-agent', '1.12', 'Microsoft Windows', '11']];
    $rows = [];
    $os   = [];
    foreach ($list as [$n, $v, $o, $ov]) {
        $rows[] = ['software' => $n, 'version' => $v, 'computers' => 1];
        $os[]   = ['software' => $n, 'version' => $v, 'os' => $o, 'osversion' => $ov, 'computers' => 1];
    }
    T::ok(in_array('glpi-agent', $b->distroNames($rows), true));
    $view = [];
    foreach ($b->buildOverview($rows, null, 'all', $os)['items'][0]['versions'] as $v) {
        $view[$v['version'] . ' ' . ($v['eco_key'] ?? '')] = $v;
    }
    $old = $view['1.14-1 Ubuntu:22.04:LTS'];
    T::eq([$old['status'], $old['latest'], $old['outside']], [VersionEvaluator::OUTDATED, '1.15', true], 'hand-installed 1.14 on 22.04: update to 1.15');
    T::eq($view['1.15-1 Ubuntu:22.04:LTS']['status'], VersionEvaluator::CURRENT);
    T::eq($view['1.15-1 Ubuntu:24.04:LTS']['status'], VersionEvaluator::CURRENT, 'newer than the archive of 24.04: hand-installed, newest');
    T::eq($view['1:1.7.3-1 Ubuntu:24.04:LTS']['distro_state'], 'repo_current', 'the archive package of 24.04 is rated by the list');
    T::ok(!in_array($old['status'], VersionEvaluator::RED, true));
    $dr = new DistroRating(osv_snapshot([]), NOW, [], null, $apt);
    T::eq($dr->outsideArchive('glpi-agent', '1.14-1', 'Ubuntu:22.04:LTS'), true, 'not in the jammy lists');
    T::eq($dr->outsideArchive('glpi-agent', '1.15-1', 'Ubuntu:24.04:LTS'), true, 'other epoch than the archive');
    T::eq($dr->outsideArchive('glpi-agent', '1:1.7.3-1', 'Ubuntu:24.04:LTS'), false);
    T::eq($dr->outsideArchive('nginx', '1.18.0-6ubuntu14.4', 'Ubuntu:22.04:LTS'), false, 'older archive version: the archive decides');
    T::eq($dr->outsideArchive('nginx', '1.26.2-1~jammy', 'Ubuntu:22.04:LTS'), true, 'nginx.org build, newer than the archive');
    T::eq($dr->outsideArchive('glpi-agent', '1.14-1', 'Debian:12'), false, 'no lists for this release: no decision');
    T::contains((string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/macros.html.twig'), 'v.outside');
});
