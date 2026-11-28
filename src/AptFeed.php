<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Package lists of the distributions: which version of a package does
 * the archive of a release really offer, and to which source package does it
 * belong?
 *
 * Why: the security data (OSV) only says in which version a CVE is fixed. On
 * a real server "apt" shows the truth: is there a newer version at all? Tools
 * like debsecan and vuls compare with the archive for the same reason. With
 * these lists the plugin no longer guesses:
 *  - "security update missing" only if the archive of the computer's release
 *    really offers a version with the fix,
 *  - a package that does not exist in the release is left over from another
 *    release (exactly, not by version marks),
 *  - the source package of a binary package in exactly this release,
 *  - "update available" for packages without security data (newest version of
 *    this release instead of the newest version anywhere in GLPI),
 *  - the newest version in Ondřej Surý's PHP repositories.
 *
 * Data protection: only the fixed URLs of AptCatalog are requested (InRelease
 * and the package lists it names); the comparison happens locally. The list
 * of software names read from GLPI only filters what is kept on disk.
 *
 * Integrity: the InRelease file (HTTPS, fixed host) names the SHA-256 and size
 * of every list; a list is used only if both match, its distribution name
 * matches and it is not expired (Valid-Until). The PGP signature of InRelease
 * is NOT verified (PHP has no OpenPGP without extra extensions) - HTTPS and
 * the checksums are the protection.
 *
 * Steps like the other feeds: one request per background step, lock, pace,
 * retries, old data stays in use on errors.
 */
final class AptFeed
{
    public const STATE_FILE = 'apt-state.json';
    public const DATA_FILE  = 'apt-data.json';
    public const LOCK_FILE  = 'apt.lock';
    public const LIST_RE    = '/^apt-[0-9a-f]{24}\.tsv$/D';

    public const TTL            = 21600;    // a new run every 6 hours (security pockets change daily)
    public const NAMES_EVERY    = 3600;     // new software names in GLPI: filter again (no download)
    public const PACE           = 1;
    public const RETRY_AFTER    = 3600;
    public const MAX_FAILS      = 4;
    public const MAX_INRELEASE  = 4194304;  // 4 MB
    public const MAX_LIST       = 67108864; // 64 MB compressed
    public const MAX_UNPACKED   = 536870912; // 512 MB of text from one list (streamed for .gz)
    public const MAX_XZ         = 201326592; // 192 MB for .xz (decoded in memory)
    public const MAX_NAMES      = 60000;
    public const MAX_PACKAGES   = 400000;   // per list
    public const TIMEOUT        = 180;
    public const NAME_RE        = '/^[a-z0-9][a-z0-9+.\-]{0,99}$/D';
    public const VERSION_RE     = '/^[0-9A-Za-z.+~:\-]{1,120}$/D';

    /** @var callable(string, int, int, string&, ?int&): ?string */
    private $fetch;
    /** @var callable(): int */
    private $clock;
    /** @var callable(): list<string> */
    private $names;
    private ?array $snapshot = null;

    public function __construct(private string $dir, ?callable $fetch = null, ?callable $clock = null, ?callable $names = null)
    {
        $this->fetch = $fetch ?? static function (string $url, int $maxBytes, int $timeout, string &$error, ?int &$status): ?string {
            return HttpFetcher::get($url, $maxBytes, $timeout, $error, $status);
        };
        $this->clock = $clock ?? static fn (): int => time();
        $this->names = $names ?? static fn (): array => [];
    }

    public static function fromSettings(?callable $names = null): self
    {
        return new self(Settings::getDataDir(), null, null, $names);
    }

    public static function enabled(?array $settings = null): bool
    {
        $settings ??= Settings::all();
        return !empty($settings['online_lookup']) && !empty($settings['distro_check']) && !empty($settings['apt_check']);
    }

    private function now(): int
    {
        return ($this->clock)();
    }

    private function path(string $name): string
    {
        return $this->dir . DIRECTORY_SEPARATOR . $name;
    }

    // ------------------------------------------------------------------ reading

    /**
     * Data for the rating (no network).
     *
     * @return array{ecos: array<string, array{complete:bool, at:int, b:array<string, array{0:string,1:string,2:string}>}>, sury: array<string, array{at:int, b:array<string, string>}>, names: array<string, bool>, at:int}
     */
    public function snapshot(): array
    {
        if ($this->snapshot !== null) {
            return $this->snapshot;
        }
        return $this->snapshot = self::validData(self::readJson($this->path(self::DATA_FILE)));
    }

    /**
     * @param mixed $raw
     * @return array{ecos: array<string, array{complete:bool, at:int, b:array<string, array{0:string,1:string,2:string}>}>, sury: array<string, array{at:int, b:array<string, string>}>, names: array<string, bool>, at:int}
     */
    public static function validData(mixed $raw): array
    {
        $out = ['ecos' => [], 'sury' => [], 'names' => [], 'at' => 0];
        if (!is_array($raw) || ($raw['v'] ?? null) !== 1) {
            return $out;
        }
        $out['at'] = max(0, (int) ($raw['at'] ?? 0));
        foreach (is_array($raw['ecos'] ?? null) ? $raw['ecos'] : [] as $eco => $e) {
            if (!isset(AptCatalog::REPOS[$eco]) || !is_array($e) || !is_array($e['b'] ?? null)) {
                continue;
            }
            $b = [];
            foreach ($e['b'] as $bin => $row) {
                if (is_string($bin) && preg_match(self::NAME_RE, $bin) === 1 && is_array($row) && count($row) === 3
                    && is_string($row[0]) && preg_match(self::VERSION_RE, $row[0]) === 1
                    && in_array($row[1], AptCatalog::POCKETS, true)
                    && is_string($row[2]) && ($row[2] === '' || preg_match(self::NAME_RE, $row[2]) === 1)) {
                    $b[$bin] = [$row[0], $row[1], $row[2]];
                }
            }
            $out['ecos'][$eco] = ['complete' => !empty($e['complete']), 'at' => max(0, (int) ($e['at'] ?? 0)), 'b' => $b];
        }
        foreach (is_array($raw['sury'] ?? null) ? $raw['sury'] : [] as $eco => $e) {
            if (!isset(AptCatalog::SURY[$eco]) || !is_array($e) || !is_array($e['b'] ?? null)) {
                continue;
            }
            $b = [];
            foreach ($e['b'] as $bin => $ver) {
                if (is_string($bin) && preg_match(self::NAME_RE, $bin) === 1 && is_string($ver) && preg_match(self::VERSION_RE, $ver) === 1) {
                    $b[$bin] = $ver;
                }
            }
            $out['sury'][$eco] = ['at' => max(0, (int) ($e['at'] ?? 0)), 'b' => $b];
        }
        foreach (is_array($raw['names'] ?? null) ? $raw['names'] : [] as $n) {
            if (is_string($n) && preg_match(self::NAME_RE, $n) === 1) {
                $out['names'][$n] = true;
            }
        }
        return $out;
    }

    /**
     * @return array<string, mixed> for the settings page
     */
    public function status(bool $enabled = true): array
    {
        $state = $this->loadState();
        $data  = $this->snapshot();
        $ecos  = [];
        foreach (array_keys(AptCatalog::REPOS) as $eco) {
            $e = $data['ecos'][$eco] ?? null;
            $ecos[$eco] = ['complete' => $e['complete'] ?? false, 'at' => $e['at'] ?? 0, 'packages' => count($e['b'] ?? []),
                           'sury' => count($data['sury'][$eco]['b'] ?? [])];
        }
        $bytes = 0;
        foreach ($state['files'] as $f) {
            $bytes += (int) $f['tsv_bytes'];
        }
        return [
            'enabled'    => $enabled,
            'phase'      => $state['phase'],
            'pending'    => $enabled && $this->isPending($state, $this->now()),
            'fetched_at' => $state['fetched_at'],
            'last_error' => $state['last_error'],
            'errors'     => $state['errors'],
            'ecos'       => $ecos,
            'lists'      => count($state['files']),
            'disk'       => $bytes,
            'done'       => $state['run_done'],
            'total'      => $state['run_total'],
            'wait'       => max(0, $state['next_allowed'] - $this->now()),
        ];
    }

    public function isDue(bool $enabled = true): bool
    {
        return $enabled && $this->isPending($this->loadState(), $this->now());
    }

    // ----------------------------------------------------------------- stepping

    /**
     * One request (or one local rebuild) per call.
     *
     * @return array{did:bool, busy:bool, pending:bool, wait:int, phase:string, done:int, total:int, error:string}
     */
    public function step(bool $enabled): array
    {
        if (!$enabled) {
            return ['pending' => false, 'wait' => 0] + $this->reply($this->loadState(), false, false);
        }
        if (!DataDir::prepare($this->dir)) {
            return $this->reply($this->emptyState(), false, false, 'Data folder not writable');
        }
        $lock = @fopen($this->path(self::LOCK_FILE), 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            if ($lock !== false) {
                fclose($lock);
            }
            return $this->reply($this->loadState(), false, true);
        }
        try {
            @set_time_limit(300);
            $state = $this->loadState();
            $now   = $this->now();
            $this->plan($state, $now);
            if ($state['phase'] === 'idle' || $now < $state['next_allowed']) {
                $this->saveState($state);
                return $this->reply($state, false, false);
            }
            $this->runOne($state, $now);
            if ($state['phase'] !== 'idle') {
                $state['next_allowed'] = max($state['next_allowed'], $now + self::PACE);
            }
            $this->saveState($state);
            $this->snapshot = null;
            return $this->reply($state, true, false);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** "Load now": a new run at the next step. */
    public function requestRefresh(): bool
    {
        if (!DataDir::prepare($this->dir)) {
            return false;
        }
        $state = $this->loadState();
        $state['fetched_at']   = 0;
        $state['next_allowed'] = 0;
        $state['fails']        = 0;
        return $this->saveState($state);
    }

    private function isPending(array $state, int $now): bool
    {
        if ($state['phase'] !== 'idle') {
            return true;
        }
        if ($now < $state['next_allowed']) {
            return false;
        }
        return $state['fetched_at'] === 0 || $now - $state['fetched_at'] >= self::TTL
            || ($now - $state['names_at'] >= self::NAMES_EVERY);
    }

    private function plan(array &$state, int $now): void
    {
        if ($state['phase'] !== 'idle' || $now < $state['next_allowed']) {
            return;
        }
        if ($state['fetched_at'] === 0 || $now - $state['fetched_at'] >= self::TTL) {
            // a new run: every InRelease, then the lists that changed, then the local data
            $jobs = [];
            foreach (array_keys(AptCatalog::dists()) as $key) {
                $jobs[] = ['t' => 'rel', 'k' => $key];
            }
            $jobs[] = ['t' => 'build'];
            $state['phase']     = 'run';
            $state['jobs']      = $jobs;
            $state['run_done']  = 0;
            $state['run_total'] = count($jobs);
            $state['run_errors'] = [];
            return;
        }
        if ($now - $state['names_at'] >= self::NAMES_EVERY) {
            $state['phase']     = 'run';
            $state['jobs']      = [['t' => 'build']];
            $state['run_done']  = 0;
            $state['run_total'] = 1;
            $state['run_errors'] = $state['errors'];
        }
    }

    private function runOne(array &$state, int $now): void
    {
        $job = array_shift($state['jobs']);
        if ($job === null) {
            $state['phase'] = 'idle';
            return;
        }
        $state['run_done']++;
        $error = '';
        $ok = match ($job['t']) {
            'rel'   => $this->jobInRelease($state, (string) $job['k'], $now, $error),
            'list'  => $this->jobList($state, (string) $job['k'], (string) $job['p'], (string) $job['sha'], (int) $job['size'], $now, $error, !empty($job['h'])),
            'build' => $this->jobBuild($state, $now, $error),
            default => true,
        };
        if (!$ok) {
            if (($job['soft'] ?? false) || $error === '' || str_starts_with($error, '!')) {
                // a problem of this one file: note it, go on with the others
                $state['run_errors'][(string) ($job['k'] ?? 'build')] = ltrim($error, '!');
            } else {
                $state['fails']++;
                if ($state['fails'] >= self::MAX_FAILS) {
                    $state['run_errors'][(string) ($job['k'] ?? 'build')] = $error;
                    $state['fails'] = 0;
                    $state['next_allowed'] = $now + 60;
                } else {
                    array_unshift($state['jobs'], $job); // retry later
                    $state['run_done']--;
                    $state['next_allowed'] = $now + 60 * (1 << ($state['fails'] - 1));
                    $state['last_error'] = $error;
                    return;
                }
            }
        } else {
            $state['fails'] = 0;
        }
        if ($state['jobs'] === []) {
            $state['phase']      = 'idle';
            $state['errors']     = $state['run_errors'];
            $state['last_error'] = $state['run_errors'] === [] ? '' : (string) reset($state['run_errors']);
        }
    }

    /** Download and check one InRelease file; queue the lists that are new. */
    private function jobInRelease(array &$state, string $key, int $now, string &$error): bool
    {
        $url = AptCatalog::inReleaseUrl($key);
        if ($url === null) {
            return true;
        }
        $status = null;
        $err    = '';
        $body   = ($this->fetch)($url, self::MAX_INRELEASE, 60, $err, $status);
        if ($body === null) {
            if ($status === 404 || $status === 403) {
                // distribution not (yet) offered, e.g. a PPA without a build for a new release
                unset($state['dists'][$key]);
                $error = '!' . self::host($url) . ': HTTP ' . $status;
                return false;
            }
            $error = self::host($url) . ': ' . ($err !== '' ? $err : 'download failed');
            return false;
        }
        $dist = AptCatalog::dists()[$key];
        $rel  = self::parseInRelease($body, $dist['dist'], $now);
        if (is_string($rel)) {
            $error = '!' . self::host($url) . ': ' . $rel;
            return false;
        }
        $wanted = [];
        foreach ($dist['comps'] as $comp) {
            $base = $comp . '/binary-' . AptCatalog::ARCH . '/Packages';
            $pick = null;
            foreach (['.gz', '.xz', ''] as $ext) {
                if (isset($rel['files'][$base . $ext])) {
                    $pick = $base . $ext;
                    break;
                }
            }
            if ($pick === null) {
                continue; // component without amd64 list (e.g. empty pocket)
            }
            [$sha, $size] = $rel['files'][$pick];
            $wanted[$comp] = ['p' => $pick, 'sha' => $sha, 'size' => $size];
            if (!isset($state['files'][$sha]) || !is_file($this->path(self::listFile($sha)))) {
                // newest first: the build job stays the last one
                array_splice($state['jobs'], max(0, count($state['jobs']) - 1), 0, [['t' => 'list', 'k' => $key, 'p' => $pick, 'sha' => $sha, 'size' => $size, 'h' => $rel['byhash']]]);
                $state['run_total']++;
            }
        }
        $state['dists'][$key] = ['date' => $rel['date'], 'valid' => $rel['valid'], 'at' => $now, 'lists' => $wanted];
        return true;
    }

    /** Download, check, decompress and reduce one package list. */
    private function jobList(array &$state, string $key, string $path, string $sha, int $size, int $now, string &$error, bool $byHash = false): bool
    {
        // by hash when the archive offers it - the file under this name never changes
        $url = $byHash ? AptCatalog::listUrl($key, dirname($path) . '/by-hash/SHA256/' . $sha) : null;
        $url ??= AptCatalog::listUrl($key, $path);
        if ($url === null || preg_match('/^[0-9a-f]{64}$/D', $sha) !== 1 || $size < 0 || $size > self::MAX_LIST) {
            $error = '!' . $key . ': list not allowed';
            return false;
        }
        $status = null;
        $err    = '';
        $body   = ($this->fetch)($url, max(1, $size) + 1024, self::TIMEOUT, $err, $status);
        if ($body === null) {
            $error = self::host($url) . ': ' . ($err !== '' ? $err : 'download failed') . ' (' . basename(dirname($path, 2)) . ')';
            return false;
        }
        if (strlen($body) !== $size || !hash_equals($sha, hash('sha256', $body))) {
            $error = '!' . self::host($url) . ': checksum does not match InRelease (' . $path . ')';
            return false;
        }
        $tsv = self::reduceList($body, $path, $err);
        unset($body);
        if ($tsv === null) {
            $error = '!' . self::host($url) . ': ' . $err . ' (' . $path . ')';
            return false;
        }
        if (!DataDir::write($this->path(self::listFile($sha)), $tsv)) {
            $error = 'Data file not writable';
            return false;
        }
        $state['files'][$sha] = ['at' => $now, 'tsv_bytes' => strlen($tsv), 'key' => $key];
        return true;
    }

    /** Local: merge the lists of each release, keep only the names in GLPI, write the data file. */
    private function jobBuild(array &$state, int $now, string &$error): bool
    {
        $names = [];
        foreach (array_slice(($this->names)(), 0, self::MAX_NAMES) as $n) {
            $n = strtolower(trim((string) $n));
            if (preg_match(self::NAME_RE, $n) === 1) {
                $names[$n] = true;
            }
        }
        ksort($names);
        $data = ['v' => 1, 'at' => $now, 'ecos' => [], 'sury' => [], 'names' => array_keys($names)];
        $used = [];
        foreach (AptCatalog::dists() as $key => $dist) {
            $info = $state['dists'][$key] ?? null;
            $eco  = $dist['eco'];
            if ($dist['repo'] === 'distro') {
                $data['ecos'][$eco] ??= ['complete' => true, 'at' => $now, 'b' => []];
            } else {
                $data['sury'][$eco] ??= ['at' => $now, 'b' => []];
            }
            $complete = is_array($info) && ($info['lists'] ?? []) !== [];
            foreach ($info['lists'] ?? [] as $l) {
                $file = $this->path(self::listFile($l['sha']));
                if (!is_file($file)) {
                    $complete = false;
                    continue;
                }
                $used[self::listFile($l['sha'])] = true;
                $handle = @fopen($file, 'r');
                if ($handle === false) {
                    $complete = false;
                    continue;
                }
                while (($line = fgets($handle)) !== false) {
                    $parts = explode("\t", rtrim($line, "\n"));
                    if (count($parts) !== 3 || !isset($names[$parts[0]])) {
                        continue;
                    }
                    [$bin, $ver, $src] = $parts;
                    if ($dist['repo'] === 'sury') {
                        $old = $data['sury'][$eco]['b'][$bin] ?? null;
                        if ($old === null || (DpkgVersion::compare($ver, $old) ?? -1) > 0) {
                            $data['sury'][$eco]['b'][$bin] = $ver;
                        }
                        continue;
                    }
                    $old = $data['ecos'][$eco]['b'][$bin] ?? null;
                    $cmp = $old === null ? 1 : (DpkgVersion::compare($ver, $old[0]) ?? -1);
                    if ($cmp > 0 || ($cmp === 0 && $dist['pocket'] === 's')) {
                        $data['ecos'][$eco]['b'][$bin] = [$ver, $dist['pocket'], $src];
                    }
                }
                fclose($handle);
            }
            if ($dist['repo'] === 'distro' && !$complete) {
                $data['ecos'][$eco]['complete'] = false;
            }
        }
        if (!DataDir::write($this->path(self::DATA_FILE), (string) json_encode($data, JSON_UNESCAPED_SLASHES))) {
            $error = 'Data file not writable';
            return false;
        }
        // lists no InRelease names any more
        foreach (scandir($this->dir) ?: [] as $f) {
            if (preg_match(self::LIST_RE, $f) === 1 && !isset($used[$f])) {
                DataDir::delete($this->dir, $f, self::LIST_RE);
            }
        }
        foreach (array_keys($state['files']) as $sha) {
            if (!isset($used[self::listFile($sha)])) {
                unset($state['files'][$sha]);
            }
        }
        $state['names_at'] = $now;
        if (($state['jobs'] ?? []) === [] && $state['run_total'] > 1) {
            $state['fetched_at'] = $now;
        }
        return true;
    }

    private static function readJson(string $file): mixed
    {
        if (!is_file($file) || !is_readable($file) || filesize($file) > 134217728) {
            return null;
        }
        $text = @file_get_contents($file);
        return is_string($text) ? json_decode($text, true, 16) : null;
    }

    private static function listFile(string $sha): string
    {
        return 'apt-' . substr($sha, 0, 24) . '.tsv';
    }

    private static function host(string $url): string
    {
        return (string) parse_url($url, PHP_URL_HOST);
    }

    // ------------------------------------------------------------------ parsing

    /**
     * Fields of an InRelease (or Release) file.
     *
     * @return array{date:int, valid:int, files:array<string, array{0:string, 1:int}>, byhash:bool}|string error text
     */
    public static function parseInRelease(string $text, string $dist, int $now): array|string
    {
        // only the signed part: between the armor header and the signature
        if (str_starts_with($text, '-----BEGIN PGP SIGNED MESSAGE-----')) {
            $start = strpos($text, "\n\n");
            $end   = strpos($text, "\n-----BEGIN PGP SIGNATURE-----");
            if ($start === false || $end === false || $end < $start) {
                return 'InRelease not readable';
            }
            $text = substr($text, $start + 2, $end - $start - 2);
        }
        $fields = [];
        $files  = [];
        $in256  = false;
        foreach (explode("\n", str_replace("\r", '', $text)) as $line) {
            if ($line === '') {
                continue;
            }
            if ($line[0] === ' ') {
                if ($in256 && preg_match('/^ ([0-9a-f]{64})\s+(\d{1,12})\s+(\S{1,200})$/', $line, $m) === 1) {
                    $files[$m[3]] = [$m[1], (int) $m[2]];
                }
                continue;
            }
            $in256 = false;
            if (preg_match('/^([A-Za-z0-9-]{1,40}):\s*(.*)$/', $line, $m) !== 1) {
                return 'InRelease not readable';
            }
            if ($m[1] === 'SHA256') {
                $in256 = true;
            }
            $fields[$m[1]] = mb_substr($m[2], 0, 200);
        }
        if (($fields['Suite'] ?? null) !== $dist && ($fields['Codename'] ?? null) !== $dist) {
            return 'InRelease is for another distribution';
        }
        $date  = isset($fields['Date']) ? strtotime($fields['Date']) : false;
        $valid = isset($fields['Valid-Until']) ? strtotime($fields['Valid-Until']) : 0;
        if ($date === false || $valid === false) {
            return 'InRelease without a readable date';
        }
        if ($date > $now + 86400) {
            return 'InRelease dated in the future';
        }
        if ($valid > 0 && $valid < $now - 86400) {
            return 'InRelease expired (Valid-Until)';
        }
        if ($files === []) {
            return 'InRelease without SHA256 list';
        }
        return ['date' => $date, 'valid' => $valid, 'files' => $files, 'byhash' => strtolower(trim($fields['Acquire-By-Hash'] ?? '')) === 'yes'];
    }

    /**
     * A package list (Packages, .gz or .xz) as lines "package \t version \t source".
     */
    public static function reduceList(string $body, string $path, string &$error): ?string
    {
        $parser = new AptListParser();
        if (str_ends_with($path, '.xz')) {
            $text = XzDecoder::decode($body, self::MAX_XZ);
            if ($text === null) {
                $error = 'xz data not readable';
                return null;
            }
            $parser->feed($text);
        } elseif (str_ends_with($path, '.gz')) {
            $ctx = @inflate_init(ZLIB_ENCODING_GZIP);
            if ($ctx === false) {
                $error = 'gzip not available';
                return null;
            }
            $total = 0;
            for ($i = 0, $n = strlen($body); $i < $n; $i += 1048576) {
                $chunk = @inflate_add($ctx, substr($body, $i, 1048576), ZLIB_SYNC_FLUSH);
                if ($chunk === false) {
                    $error = 'gzip data not readable';
                    return null;
                }
                $total += strlen($chunk);
                if ($total > self::MAX_UNPACKED) {
                    $error = 'list too large';
                    return null;
                }
                $parser->feed($chunk);
                if ($parser->count > self::MAX_PACKAGES) {
                    $error = 'too many packages';
                    return null;
                }
            }
            if (inflate_get_status($ctx) !== ZLIB_STREAM_END) {
                $last = @inflate_add($ctx, '', ZLIB_FINISH);
                if ($last === false || inflate_get_status($ctx) !== ZLIB_STREAM_END) {
                    $error = 'gzip data incomplete';
                    return null;
                }
                $parser->feed($last);
            }
        } else {
            $parser->feed($body);
        }
        $parser->finish();
        if ($parser->count > self::MAX_PACKAGES) {
            $error = 'too many packages';
            return null;
        }
        return $parser->out;
    }

    // -------------------------------------------------------------------- state

    private function emptyState(): array
    {
        return ['v' => 1, 'phase' => 'idle', 'jobs' => [], 'files' => [], 'dists' => [], 'fetched_at' => 0, 'names_at' => 0,
                'next_allowed' => 0, 'fails' => 0, 'last_error' => '', 'errors' => [], 'run_errors' => [],
                'run_done' => 0, 'run_total' => 0];
    }

    /**
     * State file, checked field by field (a changed file cannot trigger other downloads:
     * jobs only carry keys of AptCatalog and checksums, URLs come from the catalogue).
     */
    private function loadState(): array
    {
        $raw   = self::readJson($this->path(self::STATE_FILE));
        $state = $this->emptyState();
        if (!is_array($raw) || ($raw['v'] ?? null) !== 1) {
            return $state;
        }
        $dists = AptCatalog::dists();
        foreach (['fetched_at', 'names_at', 'next_allowed', 'fails', 'run_done', 'run_total'] as $k) {
            $state[$k] = max(0, (int) ($raw[$k] ?? 0));
        }
        $state['fails']      = min($state['fails'], self::MAX_FAILS);
        $state['phase']      = ($raw['phase'] ?? '') === 'run' ? 'run' : 'idle';
        $state['last_error'] = mb_substr((string) ($raw['last_error'] ?? ''), 0, 300);
        foreach (['errors', 'run_errors'] as $k) {
            foreach (is_array($raw[$k] ?? null) ? array_slice($raw[$k], 0, 40, true) : [] as $ek => $ev) {
                $state[$k][mb_substr((string) $ek, 0, 120)] = mb_substr((string) $ev, 0, 300);
            }
        }
        foreach (is_array($raw['jobs'] ?? null) ? array_slice($raw['jobs'], 0, 200) : [] as $j) {
            if (!is_array($j)) {
                continue;
            }
            $t = $j['t'] ?? '';
            if ($t === 'build') {
                $state['jobs'][] = ['t' => 'build'];
            } elseif ($t === 'rel' && isset($dists[$j['k'] ?? ''])) {
                $state['jobs'][] = ['t' => 'rel', 'k' => (string) $j['k']];
            } elseif ($t === 'list' && isset($dists[$j['k'] ?? '']) && is_string($j['p'] ?? null)
                && AptCatalog::listUrl((string) $j['k'], (string) $j['p']) !== null
                && preg_match('/^[0-9a-f]{64}$/D', (string) ($j['sha'] ?? '')) === 1) {
                $state['jobs'][] = ['t' => 'list', 'k' => (string) $j['k'], 'p' => (string) $j['p'], 'sha' => (string) $j['sha'],
                                    'size' => max(0, min(self::MAX_LIST, (int) ($j['size'] ?? 0))), 'h' => !empty($j['h'])];
            }
        }
        foreach (is_array($raw['files'] ?? null) ? $raw['files'] : [] as $sha => $f) {
            if (preg_match('/^[0-9a-f]{64}$/D', (string) $sha) === 1 && is_array($f)) {
                $state['files'][(string) $sha] = ['at' => max(0, (int) ($f['at'] ?? 0)), 'tsv_bytes' => max(0, (int) ($f['tsv_bytes'] ?? 0)),
                                                  'key' => isset($dists[$f['key'] ?? '']) ? (string) $f['key'] : ''];
            }
        }
        foreach (is_array($raw['dists'] ?? null) ? $raw['dists'] : [] as $key => $d) {
            if (!isset($dists[$key]) || !is_array($d)) {
                continue;
            }
            $lists = [];
            foreach (is_array($d['lists'] ?? null) ? $d['lists'] : [] as $comp => $l) {
                if (in_array($comp, $dists[$key]['comps'], true) && is_array($l)
                    && AptCatalog::listUrl($key, (string) ($l['p'] ?? '')) !== null
                    && preg_match('/^[0-9a-f]{64}$/D', (string) ($l['sha'] ?? '')) === 1) {
                    $lists[$comp] = ['p' => (string) $l['p'], 'sha' => (string) $l['sha'], 'size' => max(0, (int) ($l['size'] ?? 0))];
                }
            }
            $state['dists'][$key] = ['date' => max(0, (int) ($d['date'] ?? 0)), 'valid' => max(0, (int) ($d['valid'] ?? 0)),
                                     'at' => max(0, (int) ($d['at'] ?? 0)), 'lists' => $lists];
        }
        if ($state['phase'] === 'run' && $state['jobs'] === []) {
            $state['phase'] = 'idle';
        }
        return $state;
    }

    private function saveState(array $state): bool
    {
        return DataDir::write($this->path(self::STATE_FILE), (string) json_encode($state, JSON_UNESCAPED_SLASHES));
    }

    /**
     * @return array{did:bool, busy:bool, pending:bool, wait:int, phase:string, done:int, total:int, error:string}
     */
    private function reply(array $state, bool $did, bool $busy, string $error = ''): array
    {
        $now = $this->now();
        return [
            'did'     => $did,
            'busy'    => $busy,
            'pending' => $busy || $this->isPending($state, $now),
            'wait'    => max(0, $state['next_allowed'] - $now),
            'phase'   => $state['phase'] === 'idle' ? 'idle' : 'apt',
            'done'    => $state['run_done'],
            'total'   => $state['run_total'],
            'error'   => $error !== '' ? $error : $state['last_error'],
        ];
    }
}
