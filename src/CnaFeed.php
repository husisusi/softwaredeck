<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Version data of the CVE records (CNA / CISA ADP) for CVEs that the NVD has
 * not analysed. Example: Notepad++ CVE-2026-25926 ("prior to
 * 8.9.2") has no CPE configuration in the NVD, so a pure NVD check never
 * sees it.
 *
 * Two kinds of request, one per background step, never on a page view:
 *  1. discover  NVD keyword search with the fixed word of a CnaCatalog entry
 *               (services.nvd.nist.gov, 6 s pace like NvdFeed). Kept: CVEs of
 *               the last nvd_window_days whose description names the product
 *               and that have NO NVD version data for it.
 *  2. fetch     the CVE record of such a CVE from cvelistV5 on
 *               raw.githubusercontent.com (1 s pace), built from the CVE id.
 * Discovery runs once a day; new records are all fetched in the same run (newest CVE first),
 * a known record is fetched again after REFETCH_AFTER (at most MAX_FETCH_RUN of those a day).
 * The feed only runs while the NVD download itself is idle (FeedController),
 * so both together stay within the NVD limit.
 *
 * PRIVACY: keyword = constant of CnaCatalog, record path = CVE id of the
 * public NVD answer. Nothing from the GLPI inventory is ever sent.
 *
 * Result: snapshot() records in the NvdParser format with "c" = 1 (source
 * CNA/ADP). merge() adds them to the NVD snapshot - only where the NVD has
 * no version data for that product, so the NVD always wins once it has
 * analysed a CVE.
 */
final class CnaFeed
{
    public const STATE_FILE = 'cna-state.json';
    public const DATA_FILE  = 'cna-data.json';
    public const LOCK_FILE  = 'cna.lock';
    public const RECORD_URL = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/';

    public const PACE_NVD      = 6;
    public const PACE_RECORD   = 1;
    public const TTL           = 86400;
    public const REFETCH_AFTER = 604800;  // 7 days
    public const RETRY_AFTER   = 3600;
    public const MAX_FAILS     = 4;
    public const MAX_PAGES     = 10;      // per keyword
    public const MAX_CVES      = 3000;
    public const MAX_FETCH_RUN = 400;     // re-fetches of known records per day at most (new records: all)
    public const MAX_NVD_BYTES = 41943040;
    public const MAX_RECORD_BYTES = 2097152;
    /**
     * Version of CnaParser the stored ranges were made with. Raise it when the parser
     * reads records differently: older data is fetched again at once (not after 7 days).
     * 2 = vendor + product names ("TeamViewer" + "Full Client"), platforms, maintenance lines.
     */
    public const PARSER_VERSION = 2;

    /** @var callable(string, int, int, string&, ?int&): ?string */
    private $fetch;
    /** @var callable(): int */
    private $clock;

    public function __construct(private string $dir, private int $windowDays = 1095, ?callable $fetch = null, ?callable $clock = null)
    {
        $this->fetch = $fetch ?? static function (string $url, int $maxBytes, int $timeout, string &$error, ?int &$status): ?string {
            return HttpFetcher::get($url, $maxBytes, $timeout, $error, $status);
        };
        $this->clock = $clock ?? static fn (): int => time();
    }

    public static function fromSettings(): self
    {
        return new self(Settings::getDataDir(), (int) Settings::get('nvd_window_days'));
    }

    public static function enabledBySettings(): bool
    {
        return (bool) Settings::get('online_lookup') && (bool) Settings::get('nvd_check') && (bool) Settings::get('cna_check');
    }

    // ------------------------------------------------------------------ reading

    /**
     * Records with usable version data, NvdParser format plus "c" = 1.
     *
     * @return array<string, array<string, mixed>>
     */
    public function snapshot(): array
    {
        $out = [];
        foreach ($this->loadData()['cves'] as $id => $c) {
            if ($c['r'] === []) {
                continue;
            }
            $out[$id] = ['s' => $c['s'], 'v' => $c['v'], 'p' => $c['p'], 'd' => $c['d'], 'k' => 0,
                         'r' => [$c['k'] => $c['r']], 'c' => 1, 'src' => $c['src']];
        }
        return $out;
    }

    /**
     * CVEs found by the discovery that have no usable versions (yet): record not fetched yet,
     * or the record names no versions of the product. Used to say "known, but no version data"
     * instead of "not affected".
     *
     * @return array<string, string> CVE id => NVD catalogue key
     */
    public function withoutVersions(): array
    {
        $out = [];
        foreach ($this->loadData()['cves'] as $id => $c) {
            if ($c['r'] === []) {
                $out[(string) $id] = $c['k'];
            }
        }
        return $out;
    }

    /**
     * Adds CNA ranges to the NVD snapshot where the NVD has no ranges for that product.
     *
     * @param array<string, mixed>                  $nvd NvdFeed::snapshot()
     * @param array<string, array<string, mixed>>   $cna snapshot()
     * @return array<string, mixed>
     */
    public static function merge(array $nvd, array $cna): array
    {
        if ($cna === [] || !is_array($nvd['records'] ?? null)) {
            return $nvd;
        }
        foreach ($cna as $id => $rec) {
            $key = (string) array_key_first($rec['r']);
            $old = $nvd['records'][$id] ?? null;
            if (is_array($old) && !empty($old['r'][$key])) {
                continue; // the NVD has analysed it: the NVD decides
            }
            if (is_array($old)) {
                $old['r'][$key] = $rec['r'][$key];
                $old['c']       = 1;
                $old['src']     = $rec['src'];
                $old['s']     ??= $rec['s'];
                $old['v']     ??= $rec['v'];
                $nvd['records'][$id] = $old;
            } else {
                $nvd['records'][$id] = $rec;
            }
        }
        $nvd['cna'] = count($cna);
        return $nvd;
    }

    /**
     * @return array{enabled:bool, phase:string, pending:bool, discovered_at:int, last_error:string, cves:int, usable:int, done:int, total:int, wait:int}
     */
    public function status(bool $enabled = true): array
    {
        $state = $this->loadState();
        $data  = $this->loadData();
        $now   = $this->now();
        return [
            'enabled'       => $enabled,
            'phase'         => $state['phase'],
            'pending'       => $enabled && $this->isPending($state, $now),
            'discovered_at' => $state['discovered_at'],
            'last_error'    => $state['last_error'],
            'cves'          => count($data['cves']),
            'usable'        => count(array_filter($data['cves'], static fn (array $c): bool => $c['r'] !== [])),
            'done'          => $state['done'],
            'total'         => $state['total'],
            'wait'          => max(0, $state['next_allowed'] - $now),
        ];
    }

    public function isDue(bool $enabled = true): bool
    {
        return $enabled && $this->isPending($this->loadState(), $this->now());
    }

    // ----------------------------------------------------------------- stepping

    /**
     * At most ONE request. Safe with many browsers at once (lock: "busy").
     *
     * @return array{did:bool, busy:bool, pending:bool, wait:int, phase:string, done:int, total:int, error:string}
     */
    public function step(bool $enabled): array
    {
        if (!$enabled) {
            return $this->reply($this->loadState(), false, false, '', false);
        }
        if (!DataDir::prepare($this->dir)) {
            return $this->reply($this->emptyState(), false, false, 'Data folder not writable', false);
        }
        $lock = @fopen($this->path(self::LOCK_FILE), 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            return $this->reply($this->loadState(), false, true);
        }
        try {
            $state = $this->loadState();
            $now   = $this->now();
            if ($state['phase'] === 'idle' && $this->isPending($state, $now)) {
                if ($now - $state['discovered_at'] < self::TTL && !$this->parserOutdated() && $this->hasUnfetched()) {
                    // discovery is recent: only fetch the records that are still missing
                    $this->startFetch($state, $now);
                } else {
                    $this->startDiscovery($state);
                }
            }
            if ($state['phase'] === 'idle' || $now < $state['next_allowed']) {
                $this->saveState($state);
                return $this->reply($state, false, false);
            }
            $state['last_attempt'] = $now;
            if ($state['phase'] === 'discover') {
                $this->discoverOne($state, $now);
            } else {
                $this->fetchOne($state, $now);
            }
            $this->saveState($state);
            return $this->reply($state, true, false);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** @param array<string, mixed> $state */
    private function isPending(array $state, int $now): bool
    {
        if ($state['phase'] !== 'idle') {
            return true;
        }
        if ($now < $state['next_allowed']) {
            return false;
        }
        return $now - $state['discovered_at'] >= self::TTL || $this->parserOutdated() || $this->hasUnfetched();
    }

    /** The stored ranges were made by an older CnaParser (see PARSER_VERSION). */
    private function parserOutdated(): bool
    {
        $raw = $this->rawData();
        return is_array($raw) && is_array($raw['cves'] ?? null) && $raw['cves'] !== []
            && (int) ($raw['pv'] ?? 1) < self::PARSER_VERSION;
    }

    /** Records found by the discovery but never fetched (e.g. a run that stopped). */
    private function hasUnfetched(): bool
    {
        foreach ($this->loadData()['cves'] as $c) {
            if ($c['f'] === 0) {
                return true;
            }
        }
        return false;
    }

    /** @return array<string, mixed>|null the data file as stored (validated by loadData() before use) */
    private function rawData(): ?array
    {
        $file = $this->path(self::DATA_FILE);
        if (!is_readable($file)) {
            return null;
        }
        $raw = json_decode((string) file_get_contents($file), true, 16);
        return is_array($raw) ? $raw : null;
    }

    /** @param array<string, mixed> $state */
    private function startDiscovery(array &$state): void
    {
        $state['phase']  = 'discover';
        $state['queue']  = array_keys(CnaCatalog::all());
        $state['cursor'] = 0;
        $state['pages']  = 0;
        $state['seen']   = [];
        $state['todo']   = [];
        $state['fails']  = 0;
        $state['done']   = 0;
        $state['total']  = count($state['queue']);
    }

    /** @param array<string, mixed> $state */
    private function discoverOne(array &$state, int $now): void
    {
        $id    = (string) ($state['queue'][0] ?? '');
        $entry = CnaCatalog::all()[$id] ?? null;
        $state['next_allowed'] = $now + self::PACE_NVD;
        if ($entry === null) {
            $this->nextKeyword($state, $now);
            return;
        }
        $url = NvdFeed::BASE . '?keywordSearch=' . rawurlencode($entry['keyword']) . ($entry['exact'] ? '&keywordExactMatch' : '')
            . '&noRejected&resultsPerPage=200&startIndex=' . (int) $state['cursor'];
        $error  = '';
        $status = 0;
        $body   = ($this->fetch)($url, self::MAX_NVD_BYTES, 60, $error, $status);
        $json   = $body !== null ? json_decode($body, true, 64) : null;
        unset($body);
        if (!is_array($json) || !is_array($json['vulnerabilities'] ?? null) || !is_int($json['totalResults'] ?? null)) {
            $this->fail($state, $now, $error !== '' ? $error : 'Unexpected NVD response');
            return;
        }
        $data  = $this->loadData();
        $since = gmdate('Y-m-d', $now - $this->windowDays * 86400);
        $count = 0;
        foreach ($json['vulnerabilities'] as $item) {
            $count++;
            $cve = is_array($item) && is_array($item['cve'] ?? null) ? $item['cve'] : null;
            $cid = $cve !== null ? (string) ($cve['id'] ?? '') : '';
            if ($cve === null || preg_match('/^CVE-\d{4}-\d{4,7}$/', $cid) !== 1
                || in_array((string) ($cve['vulnStatus'] ?? ''), ['Rejected', 'REJECT'], true)) {
                continue;
            }
            $rec = NvdParser::buildRecord($cve, [$entry['cpe'] => true]);
            if ($rec['r'] !== [] || ($rec['p'] !== '' && $rec['p'] < $since) || !CnaCatalog::matchesDescription($entry, $rec['d'])) {
                continue; // the NVD has versions for it, too old, or another product
            }
            $state['seen'][$cid] = true;
            $old = $data['cves'][$cid] ?? null;
            $data['cves'][$cid] = [
                'k' => $entry['cpe'], 's' => $rec['s'], 'v' => $rec['v'], 'p' => $rec['p'], 'd' => $rec['d'],
                'r' => $old !== null && $old['k'] === $entry['cpe'] ? $old['r'] : [],
                'src' => $old['src'] ?? '', 'f' => $old !== null && $old['k'] === $entry['cpe'] ? $old['f'] : 0,
            ];
            if (count($data['cves']) > self::MAX_CVES) {
                $this->abort($state, $now, 'Too many CVE records');
                return;
            }
        }
        $this->saveData($data);
        $state['fails']  = 0;
        $state['cursor'] += $count;
        $state['pages']++;
        if ($count === 0 || $state['cursor'] >= $json['totalResults'] || $state['pages'] >= self::MAX_PAGES) {
            $this->nextKeyword($state, $now);
        }
    }

    /** @param array<string, mixed> $state */
    private function nextKeyword(array &$state, int $now): void
    {
        array_shift($state['queue']);
        $state['cursor'] = 0;
        $state['pages']  = 0;
        $state['done']++;
        if ($state['queue'] !== []) {
            return;
        }
        // discovery complete: forget CVEs that are gone (analysed by the NVD, rejected, out of the window)
        $data = $this->loadData();
        $data['cves'] = array_intersect_key($data['cves'], $state['seen']);
        $this->saveData($data);
        $state['seen']  = [];
        $this->startFetch($state, $now, $data);
    }

    /**
     * Fetch phase over the records of self::todo().
     *
     * @param array<string, mixed>      $state
     * @param array<string, mixed>|null $data  loadData(), when already loaded
     */
    private function startFetch(array &$state, int $now, ?array $data = null): void
    {
        $data ??= $this->loadData();
        $state['todo']  = self::todo($data['cves'], $now);
        $state['seen']  = [];
        $state['phase'] = $state['todo'] === [] ? 'idle' : 'fetch';
        $state['done']  = 0;
        $state['total'] = count($state['todo']);
        $state['next_allowed'] = $now + self::PACE_RECORD;
        if ($state['phase'] === 'idle') {
            $this->finish($state, $now);
        }
    }

    /** @param array<string, mixed> $state */
    private function fetchOne(array &$state, int $now): void
    {
        $id   = (string) ($state['todo'][0] ?? '');
        $data = $this->loadData();
        $c    = $data['cves'][$id] ?? null;
        $path = CnaParser::recordPath($id);
        $entry = $c !== null ? CnaCatalog::forCpe($c['k']) : null;
        $state['next_allowed'] = $now + self::PACE_RECORD;
        if ($c === null || $path === null || $entry === null) {
            if ($c !== null) {
                $data['cves'][$id]['f'] = $now; // cannot be fetched: do not take it again and again
                $this->saveData($data);
            }
            $this->nextRecord($state, $now);
            return;
        }
        $error  = '';
        $status = 0;
        $body   = ($this->fetch)(self::RECORD_URL . $path, self::MAX_RECORD_BYTES, 20, $error, $status);
        if ($body === null && (int) $status === 404) {
            // not (yet) in cvelistV5: try again after REFETCH_AFTER
            $data['cves'][$id]['f'] = $now;
            $this->saveData($data);
            $this->nextRecord($state, $now);
            return;
        }
        $json = $body !== null ? json_decode($body, true, 64) : null;
        unset($body);
        $parsed = is_array($json) ? CnaParser::parse($json, $id, $entry) : null;
        if ($parsed === null) {
            $this->fail($state, $now, $error !== '' ? $error : 'Unexpected CVE record');
            return;
        }
        if ($parsed['state'] === 'rejected') {
            unset($data['cves'][$id]);
        } else {
            $data['cves'][$id]['r']   = $parsed['ranges'];
            $data['cves'][$id]['src'] = $parsed['src'];
            $data['cves'][$id]['f']   = $now;
            if ($data['cves'][$id]['s'] === null && $parsed['score'] !== null) {
                $data['cves'][$id]['s'] = $parsed['score'];
                $data['cves'][$id]['v'] = $parsed['cvss'];
            }
        }
        $this->saveData($data);
        $state['fails'] = 0;
        $this->nextRecord($state, $now);
    }

    /**
     * Records to fetch in this run, newest CVE first:
     *   1. records never fetched (or of an older parser): ALL of them, so a CVE published
     *      yesterday never waits for the next day behind hundreds of older records;
     *   2. records older than REFETCH_AFTER: at most MAX_FETCH_RUN per run.
     *
     * @param array<string, array{p:string, f:int}> $cves
     * @return list<string>
     */
    public static function todo(array $cves, int $now): array
    {
        $new   = [];
        $stale = [];
        foreach ($cves as $id => $c) {
            if ($c['f'] === 0) {
                $new[(string) $id] = $c['p'];
            } elseif ($now - $c['f'] > self::REFETCH_AFTER) {
                $stale[(string) $id] = $c['p'];
            }
        }
        $newestFirst = static function (array $list): array {
            uksort($list, static fn (string $a, string $b): int => [$list[$b], $b] <=> [$list[$a], $a]);
            return array_map('strval', array_keys($list));
        };
        return array_merge(
            array_slice($newestFirst($new), 0, self::MAX_CVES),
            array_slice($newestFirst($stale), 0, self::MAX_FETCH_RUN)
        );
    }

    /** @param array<string, mixed> $state */
    private function nextRecord(array &$state, int $now): void
    {
        array_shift($state['todo']);
        $state['done']++;
        if ($state['todo'] === []) {
            $this->finish($state, $now);
        }
    }

    /** @param array<string, mixed> $state */
    private function finish(array &$state, int $now): void
    {
        $state['phase']         = 'idle';
        $state['queue']         = [];
        $state['todo']          = [];
        $state['seen']          = [];
        $state['discovered_at'] = $now;
        $state['last_error']    = '';
    }

    /** @param array<string, mixed> $state */
    private function fail(array &$state, int $now, string $message): void
    {
        $state['fails']++;
        $state['last_error'] = self::cleanError($message);
        if ($state['fails'] >= self::MAX_FAILS) {
            $this->abort($state, $now, $message);
            return;
        }
        $state['next_allowed'] = $now + 30 * (2 ** $state['fails']); // 60, 120, 240 s
    }

    /** @param array<string, mixed> $state */
    private function abort(array &$state, int $now, string $message): void
    {
        $state['phase']        = 'idle';
        $state['queue']        = [];
        $state['todo']         = [];
        $state['seen']         = [];
        $state['fails']        = 0;
        $state['last_error']   = self::cleanError($message);
        $state['next_allowed'] = $now + self::RETRY_AFTER;
        // the old data stays in use; the next run starts with a new discovery
        $state['discovered_at'] = max($state['discovered_at'], $now - self::TTL + self::RETRY_AFTER);
    }

    private static function cleanError(string $message): string
    {
        return mb_substr((string) preg_replace('/[^\x20-\x7E]+/', '?', $message), 0, 200);
    }

    /**
     * @param array<string, mixed> $state
     * @return array{did:bool, busy:bool, pending:bool, wait:int, phase:string, done:int, total:int, error:string}
     */
    private function reply(array $state, bool $did, bool $busy, string $error = '', bool $enabled = true): array
    {
        $now = $this->now();
        return [
            'did'     => $did,
            'busy'    => $busy,
            'pending' => $enabled && $this->isPending($state, $now),
            'wait'    => max(0, $state['next_allowed'] - $now),
            'phase'   => $state['phase'] === 'idle' ? 'idle' : 'cna',
            'done'    => $state['done'],
            'total'   => $state['total'],
            'error'   => $error !== '' ? $error : $state['last_error'],
        ];
    }

    // ----------------------------------------------------------------------- files

    private function now(): int
    {
        return (int) ($this->clock)();
    }

    private function path(string $file): string
    {
        return $this->dir . DIRECTORY_SEPARATOR . $file;
    }

    /** @return array<string, mixed> */
    private function emptyState(): array
    {
        return ['v' => 1, 'phase' => 'idle', 'queue' => [], 'cursor' => 0, 'pages' => 0, 'seen' => [], 'todo' => [],
                'discovered_at' => 0, 'last_attempt' => 0, 'next_allowed' => 0, 'fails' => 0, 'last_error' => '',
                'done' => 0, 'total' => 0];
    }

    /**
     * Reads and validates the state file (never trusts its content).
     *
     * @return array<string, mixed>
     */
    private function loadState(): array
    {
        $state = $this->emptyState();
        $file  = $this->path(self::STATE_FILE);
        $raw   = is_readable($file) ? json_decode((string) file_get_contents($file), true, 8) : null;
        if (!is_array($raw)) {
            return $state;
        }
        foreach (['cursor', 'pages', 'discovered_at', 'last_attempt', 'next_allowed', 'fails', 'done', 'total'] as $k) {
            $state[$k] = max(0, (int) ($raw[$k] ?? 0));
        }
        $state['phase']      = in_array($raw['phase'] ?? '', ['discover', 'fetch'], true) ? $raw['phase'] : 'idle';
        $state['last_error'] = self::cleanError((string) ($raw['last_error'] ?? ''));
        $known = CnaCatalog::all();
        $state['queue'] = array_values(array_filter(array_map('strval', (array) ($raw['queue'] ?? [])), static fn (string $k): bool => isset($known[$k])));
        $isId  = static fn (string $id): bool => preg_match('/^CVE-\d{4}-\d{4,7}$/', $id) === 1;
        $state['todo'] = array_slice(array_values(array_filter(array_map('strval', (array) ($raw['todo'] ?? [])), $isId)), 0, self::MAX_CVES + self::MAX_FETCH_RUN);
        $seen = [];
        foreach (array_keys((array) ($raw['seen'] ?? [])) as $id) {
            if ($isId((string) $id) && count($seen) < self::MAX_CVES) {
                $seen[(string) $id] = true;
            }
        }
        $state['seen'] = $seen;
        if (($state['phase'] === 'discover' && $state['queue'] === []) || ($state['phase'] === 'fetch' && $state['todo'] === [])) {
            $state['phase'] = 'idle';
        }
        return $state;
    }

    /** @param array<string, mixed> $state */
    private function saveState(array $state): bool
    {
        return DataDir::write($this->path(self::STATE_FILE), (string) json_encode($state, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /**
     * Reads and validates the data file: every value is checked again, so a
     * manipulated file cannot inject anything but CVE ids, numbers and short texts.
     *
     * @return array{pv:int, cves: array<string, array{k:string, s:?float, v:?string, p:string, d:string, r:list<array{0:?string,1:?string,2:int}>, src:string, f:int}>}
     */
    private function loadData(): array
    {
        $file = $this->path(self::DATA_FILE);
        $raw  = is_readable($file) ? json_decode((string) file_get_contents($file), true, 16) : null;
        $out  = ['pv' => self::PARSER_VERSION, 'cves' => []];
        if (!is_array($raw) || !is_array($raw['cves'] ?? null)) {
            return $out;
        }
        // ranges of an older parser: fetch every record again in this run
        $refetch = (int) ($raw['pv'] ?? 1) < self::PARSER_VERSION;
        $cpes = array_column(CnaCatalog::all(), 'cpe');
        foreach (array_slice($raw['cves'], 0, self::MAX_CVES, true) as $id => $c) {
            $id = (string) $id;
            if (preg_match('/^CVE-\d{4}-\d{4,7}$/', $id) !== 1 || !is_array($c) || !in_array($c['k'] ?? null, $cpes, true)) {
                continue;
            }
            $score = $c['s'] ?? null;
            $ranges = [];
            foreach (array_slice(is_array($c['r'] ?? null) ? $c['r'] : [], 0, CnaParser::MAX_RANGES) as $r) {
                $ok = is_array($r) && count($r) === 3 && is_int($r[2]) && $r[2] >= 0 && $r[2] <= 7;
                foreach ([0, 1] as $i) {
                    $ok = $ok && ($r[$i] === null || (is_string($r[$i]) && preg_match('/^[0-9A-Za-z][0-9A-Za-z.+_\-~]{0,39}$/', $r[$i]) === 1));
                }
                if ($ok) {
                    $ranges[] = [$r[0], $r[1], $r[2]];
                }
            }
            $out['cves'][$id] = [
                'k'   => (string) $c['k'],
                's'   => (is_int($score) || is_float($score)) && $score >= 0 && $score <= 10 ? (float) $score : null,
                'v'   => in_array($c['v'] ?? null, ['2.0', '3.0', '3.1', '4.0'], true) ? $c['v'] : null,
                'p'   => is_string($c['p'] ?? null) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $c['p']) === 1 ? $c['p'] : '',
                'd'   => mb_substr((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', is_string($c['d'] ?? null) ? $c['d'] : ''), 0, NvdParser::MAX_DESCRIPTION),
                'r'   => $ranges,
                'src' => in_array($c['src'] ?? '', ['cna', 'adp'], true) ? $c['src'] : '',
                'f'   => !$refetch && is_int($c['f'] ?? null) && $c['f'] > 0 ? $c['f'] : 0,
            ];
        }
        return $out;
    }

    /** @param array<string, mixed> $data */
    private function saveData(array $data): bool
    {
        return DataDir::write($this->path(self::DATA_FILE), (string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }
}
