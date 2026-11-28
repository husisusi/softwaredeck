<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Local copy of the Debian / Ubuntu security data from api.osv.dev.
 *
 * What is stored: for every pair "release|source package" of DistroCatalog
 * the CVEs with the fix version of THIS release (from the Ubuntu CVE
 * tracker records "UBUNTU-CVE-..." and the Debian security tracker records
 * "DEBIAN-CVE-..."), the distribution's own priority and the CVSS 3 score.
 *
 * Privacy: every request is built from DistroCatalog constants only
 * (package name + release name). Nothing from the inventory is sent.
 *
 * Step by step like NvdFeed: the browser calls Feed/Step in the background,
 * each call does at most STEP_REQUESTS requests within STEP_SECONDS.
 *   check  POST /v1/querybatch (ids + "modified" of all records, BATCH_SIZE
 *          pairs per request, pages followed per pair). A pair whose
 *          fingerprint (number of records + newest change) is new or changed
 *          is queued for "fetch". Pairs without records are stored empty.
 *   fetch  POST /v1/query for one pair (complete records, pages followed),
 *          reduced to what the rating needs.
 * A complete check runs once a day; unchanged pairs cost nothing.
 * State: osv-state.json, data: osv-data.json (files in the plugin data folder).
 */
final class OsvFeed
{
    public const QUERY_URL  = 'https://api.osv.dev/v1/query';
    public const BATCH_URL  = 'https://api.osv.dev/v1/querybatch';
    public const STATE_FILE = 'osv-state.json';
    public const DATA_FILE  = 'osv-data.json';
    public const LOCK_FILE  = 'osv.lock';

    public const PACE          = 1;        // seconds between two steps with requests
    public const TTL           = 86400;    // complete check once a day
    public const REFETCH_AFTER = 1209600;  // 14 days: download a pair again even without a change
    public const RETRY_AFTER   = 3600;
    public const MAX_FAILS     = 4;
    public const BATCH_SIZE    = 100;      // queries per querybatch request (API limit: 1000)
    public const MAX_PAGES     = 30;       // pages per pair and phase
    public const MAX_BYTES     = 16777216; // 16 MB per answer
    public const TIMEOUT       = 40;
    public const STEP_SECONDS  = 8;
    public const STEP_REQUESTS = 4;
    public const MAX_CVES_PAIR = 8000;
    public const MAX_LEARNED   = 6000;
    public const MAX_TEXT      = 120;      // longest version text that is stored

    /** Only the per-CVE records are used (USN/DSA/DLA repeat the same fixes). */
    public const ID_RE = '/^(?:UBUNTU|DEBIAN)-CVE-(\d{4})-(\d{4,7})$/';

    /** Severity words of the distributions that are kept. */
    public const WORDS = ['negligible', 'low', 'medium', 'high', 'critical'];

    /** @var callable(string, string, int, int, string &, ?int &): ?string */
    private $post;

    /** @var callable(): int */
    private $clock;

    /** @var callable(): float */
    private $timer;

    /** @var array<string, mixed>|null */
    private ?array $snapshot = null;

    public function __construct(private string $dir, ?callable $post = null, ?callable $clock = null, ?callable $timer = null)
    {
        $this->post = $post ?? static function (string $url, string $json, int $maxBytes, int $timeout, string &$error, ?int &$status): ?string {
            return HttpFetcher::postJson($url, $json, $maxBytes, $timeout, $error, $status);
        };
        $this->clock = $clock ?? static fn (): int => time();
        $this->timer = $timer ?? static fn (): float => microtime(true);
    }

    public static function fromSettings(): self
    {
        return new self(Settings::getDataDir());
    }

    /** Is the distribution check switched on (and may the plugin go online at all)? */
    public static function enabled(?array $settings = null): bool
    {
        $settings ??= Settings::all();
        return !empty($settings['online_lookup']) && !empty($settings['distro_check']);
    }

    // ------------------------------------------------------------------ reading

    /**
     * Data for the rating (no network).
     *
     * @return array{pairs: array<string, array<string, list<mixed>>>, bins: array<string, array<string, string>>, mismatch: array<string, bool>, checked: array<string, bool>, fetched_at: int, skipped: array<string, string>}
     */
    public function snapshot(): array
    {
        if ($this->snapshot !== null) {
            return $this->snapshot;
        }
        $state = $this->loadState();
        $data  = $this->loadData();
        return $this->snapshot = [
            'pairs'      => $data['pairs'],
            'bins'       => $data['bins'],
            'mismatch'   => $data['mismatch'],
            // pairs whose state is known (with or without records)
            'checked'    => array_fill_keys(array_keys($state['fp']), true),
            'fetched_at' => $state['fetched_at'],
            'skipped'    => $state['skipped'],
        ];
    }

    /**
     * Status for the settings page and the banner (no network).
     *
     * @return array<string, mixed>
     */
    public function status(bool $enabled = true): array
    {
        $state = $this->loadState();
        $now   = $this->now();
        return [
            'enabled'    => $enabled,
            'phase'      => $state['phase'],
            'pending'    => $enabled && $this->isPending($state, $now),
            'fetched_at' => $state['fetched_at'],
            'last_error' => $state['last_error'],
            'pairs'      => $state['stat_pairs'],
            'checked'    => count($state['fp']),
            'pairs_total' => count(DistroCatalog::pairs()),
            'cves'       => $state['stat_cves'],
            'skipped'    => count($state['skipped']),
            'done'       => $state['run_done'],
            'total'      => $state['run_total'],
            'wait'       => max(0, $state['next_allowed'] - $now),
        ];
    }

    public function isDue(bool $enabled = true): bool
    {
        return $enabled && $this->isPending($this->loadState(), $this->now());
    }

    // ----------------------------------------------------------------- stepping

    /**
     * Does at most STEP_REQUESTS requests. Safe with many browsers at once
     * (lock: the others return "busy").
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
            @set_time_limit(120);
            $state  = $this->loadState();
            $now    = $this->now();
            $before = $state['phase'];
            $this->plan($state, $now);
            if ($state['phase'] === 'idle' || $now < $state['next_allowed']) {
                if ($state['phase'] !== $before) {
                    $this->saveState($state);
                }
                return $this->reply($state, false, false);
            }
            $data    = $this->loadData();
            $start   = ($this->timer)();
            $did     = false;
            $changed = false;
            for ($n = 0; $n < self::STEP_REQUESTS && $state['phase'] !== 'idle'; $n++) {
                if ($n > 0 && ($this->timer)() - $start >= self::STEP_SECONDS) {
                    break;
                }
                $ok   = $this->runOne($state, $data, $now, $changed);
                $did  = true;
                if (!$ok) {
                    break; // failure: wait (next_allowed was set)
                }
            }
            if ($state['phase'] !== 'idle') {
                $state['next_allowed'] = max($state['next_allowed'], $now + self::PACE);
            }
            if ($changed) {
                if (!$this->saveData($data)) {
                    $this->fail($state, $now, 'Data file not writable');
                }
                $state['stat_pairs'] = count($data['pairs']);
                $state['stat_cves']  = array_sum(array_map('count', $data['pairs']));
            }
            $this->saveState($state);
            $this->snapshot = null;
            return $this->reply($state, $did, false);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** "Update now": the next steps check everything again. */
    public function requestRefresh(): bool
    {
        if (!DataDir::prepare($this->dir)) {
            return false;
        }
        $lock = @fopen($this->path(self::LOCK_FILE), 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            return false;
        }
        try {
            $state = $this->loadState();
            $state['force']        = true;
            $state['next_allowed'] = 0;
            return $this->saveState($state);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    // ------------------------------------------------------------------ planning

    /**
     * @param array<string, mixed> $state
     * @return list<string>|null pairs to check, null = nothing to do
     */
    private function nextCheck(array $state, int $now): ?array
    {
        $all = DistroCatalog::pairs();
        if ($state['force'] || $state['fetched_at'] === 0) {
            return $all;
        }
        if ($now < $state['next_allowed']) {
            return null;
        }
        if ($now - $state['fetched_at'] >= self::TTL) {
            return $all;
        }
        // pairs added by a plugin update
        $missing = array_values(array_filter($all, static fn (string $p): bool => !isset($state['fp'][$p]) && !isset($state['skipped'][$p])));
        return $missing !== [] ? $missing : null;
    }

    /**
     * @param array<string, mixed> $state
     */
    private function isPending(array $state, int $now): bool
    {
        return $state['phase'] !== 'idle' || $this->nextCheck($state, $now) !== null;
    }

    /**
     * @param array<string, mixed> $state
     */
    private function plan(array &$state, int $now): void
    {
        if ($state['phase'] !== 'idle') {
            return;
        }
        $pairs = $this->nextCheck($state, $now);
        if ($pairs === null) {
            return;
        }
        $full = count($pairs) === count(DistroCatalog::pairs());
        $state['phase']     = 'check';
        $state['queue']     = $pairs;
        $state['tokens']    = [];
        $state['acc']       = [];
        $state['jobs']      = [];
        $state['fp_next']   = [];
        $state['cur_token'] = '';
        $state['cur_pages'] = 0;
        $state['partial']   = null;
        $state['fails']     = 0;
        $state['force']     = false;
        $state['full']      = $full;
        $state['run_total'] = (int) ceil(count($pairs) / self::BATCH_SIZE);
        $state['run_done']  = 0;
        if ($full) {
            $state['skipped'] = []; // tried again
        }
    }

    // ---------------------------------------------------------------- one request

    /**
     * One request of the current phase. false = failure (stop this step).
     *
     * @param array<string, mixed> $state
     * @param array<string, mixed> $data
     */
    private function runOne(array &$state, array &$data, int $now, bool &$changed): bool
    {
        return $state['phase'] === 'check'
            ? $this->runCheck($state, $data, $now, $changed)
            : $this->runFetch($state, $data, $now, $changed);
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $data
     */
    private function runCheck(array &$state, array &$data, int $now, bool &$changed): bool
    {
        // pairs that still have pages first, then new ones
        $batch = [];
        foreach ($state['tokens'] as $pair => $token) {
            if (count($batch) >= self::BATCH_SIZE) {
                break;
            }
            $batch[] = [$pair, (string) $token];
        }
        while (count($batch) < self::BATCH_SIZE && $state['queue'] !== []) {
            $batch[] = [array_shift($state['queue']), ''];
        }
        if ($batch === []) {
            $this->endCheck($state, $now);
            return true;
        }
        $queries = [];
        foreach ($batch as [$pair, $token]) {
            $queries[] = self::queryFor($pair, $token);
        }
        $body = $this->request(self::BATCH_URL, ['queries' => $queries], $state, $now);
        if ($body === null) {
            // put the new pairs back for the next try (tokens stay)
            foreach (array_reverse($batch) as [$pair, $token]) {
                if ($token === '') {
                    array_unshift($state['queue'], $pair);
                }
            }
            return false;
        }
        $results = $body['results'] ?? null;
        if (!is_array($results) || count($results) !== count($batch)) {
            foreach (array_reverse($batch) as [$pair, $token]) {
                if ($token === '') {
                    array_unshift($state['queue'], $pair);
                }
            }
            $this->fail($state, $now, 'Unexpected OSV answer');
            return false;
        }
        $state['fails'] = 0;
        foreach ($batch as $i => [$pair, $token]) {
            $res = is_array($results[$i] ?? null) ? $results[$i] : [];
            $acc = $state['acc'][$pair] ?? [0, '', 0];
            foreach ((array) ($res['vulns'] ?? []) as $v) {
                if (!is_array($v) || preg_match(self::ID_RE, (string) ($v['id'] ?? '')) !== 1) {
                    continue;
                }
                $acc[0]++;
                $mod = self::cleanDate($v['modified'] ?? '');
                if ($mod > $acc[1]) {
                    $acc[1] = $mod;
                }
            }
            $acc[2]++;
            $next = self::cleanToken($res['next_page_token'] ?? '');
            unset($state['tokens'][$pair]);
            if ($next !== '' && $acc[2] < self::MAX_PAGES) {
                $state['tokens'][$pair] = $next;
                $state['acc'][$pair]    = $acc;
                continue;
            }
            unset($state['acc'][$pair]);
            $this->finishPairCheck($state, $data, $pair, $acc[0] . '|' . $acc[1], $now, $changed);
        }
        $state['run_done'] = min($state['run_total'], $state['run_done'] + 1);
        if ($state['queue'] === [] && $state['tokens'] === []) {
            $this->endCheck($state, $now);
        }
        return true;
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $data
     */
    private function finishPairCheck(array &$state, array &$data, string $pair, string $fp, int $now, bool &$changed): void
    {
        if (str_starts_with($fp, '0|')) {
            // no record for this package in this release: store as "no data"
            if (isset($data['pairs'][$pair])) {
                unset($data['pairs'][$pair]);
                $changed = true;
            }
            $state['fp'][$pair]     = $fp;
            $state['loaded'][$pair] = $now;
            return;
        }
        $known = isset($data['pairs'][$pair], $state['loaded'][$pair]);
        $old   = $known && ($state['fp'][$pair] ?? '') === $fp && $now - (int) $state['loaded'][$pair] < self::REFETCH_AFTER;
        if ($old) {
            return;
        }
        $state['jobs'][]          = $pair;
        $state['fp_next'][$pair]  = $fp;
    }

    /**
     * @param array<string, mixed> $state
     */
    private function endCheck(array &$state, int $now): void
    {
        if ($state['jobs'] !== []) {
            $state['phase']     = 'fetch';
            $state['run_total'] = count($state['jobs']);
            $state['run_done']  = 0;
            return;
        }
        $this->finishRun($state, $now);
    }

    /**
     * @param array<string, mixed> $state
     */
    private function finishRun(array &$state, int $now): void
    {
        $state['phase']      = 'idle';
        $state['queue']      = [];
        $state['tokens']     = [];
        $state['acc']        = [];
        $state['jobs']       = [];
        $state['fp_next']    = [];
        $state['partial']    = null;
        $state['cur_token']  = '';
        $state['cur_pages']  = 0;
        if (!empty($state['full']) || $state['fetched_at'] === 0) {
            $state['fetched_at'] = $now;
        }
        $state['full']       = false;
        $state['last_error'] = '';
        $state['last_ok']    = $now;
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $data
     */
    private function runFetch(array &$state, array &$data, int $now, bool &$changed): bool
    {
        $pair = $state['jobs'][0] ?? null;
        if ($pair === null) {
            $this->finishRun($state, $now);
            return true;
        }
        [$eco, $src] = explode('|', $pair, 2);
        $body = $this->request(self::QUERY_URL, self::queryFor($pair, (string) $state['cur_token']), $state, $now, $pair);
        if ($body === null) {
            return false;
        }
        if (!isset($body['vulns']) && !isset($body['next_page_token']) && $body !== []) {
            $this->fail($state, $now, 'Unexpected OSV answer');
            return false;
        }
        $state['fails'] = 0;
        $partial = is_array($state['partial']) ? $state['partial'] : ['c' => [], 'n' => 0, 'm' => '', 'b' => [], 'x' => []];
        foreach ((array) ($body['vulns'] ?? []) as $vuln) {
            if (!is_array($vuln) || preg_match(self::ID_RE, (string) ($vuln['id'] ?? '')) !== 1) {
                continue;
            }
            $partial['n']++;
            $mod = self::cleanDate($vuln['modified'] ?? '');
            if ($mod > $partial['m']) {
                $partial['m'] = $mod;
            }
            $r = self::reduce($vuln, $eco, $src);
            if ($r === null) {
                continue;
            }
            [$cve, $entry, $bins, $mismatch] = $r;
            if ($entry !== null && (isset($partial['c'][$cve]) || count($partial['c']) < self::MAX_CVES_PAIR)) {
                $partial['c'][$cve] = isset($partial['c'][$cve]) ? self::mergeEntry($partial['c'][$cve], $entry) : $entry;
            }
            foreach ($bins as $b) {
                $partial['b'][$b] = true;
            }
            foreach ($mismatch as $b) {
                $partial['x'][$b] = true;
            }
        }
        $state['cur_pages']++;
        $next = self::cleanToken($body['next_page_token'] ?? '');
        if ($next !== '' && $state['cur_pages'] < self::MAX_PAGES) {
            $state['cur_token'] = $next;
            $state['partial']   = $partial;
            return true;
        }

        // pair complete
        ksort($partial['c']);
        if ($partial['c'] === []) {
            unset($data['pairs'][$pair]);
        } else {
            $data['pairs'][$pair] = $partial['c'];
        }
        if (str_starts_with($eco, 'Ubuntu:')) {
            foreach (array_keys($partial['b']) as $b) {
                if (count($data['bins'][$eco] ?? []) < self::MAX_LEARNED || isset($data['bins'][$eco][$b])) {
                    $data['bins'][$eco][$b] = $src;
                }
            }
        }
        foreach (array_keys($partial['x']) as $b) {
            if (count($data['mismatch']) < self::MAX_LEARNED) {
                $data['mismatch'][$b] = true;
            }
        }
        $changed = true;
        $state['fp'][$pair]     = $state['fp_next'][$pair] ?? ($partial['n'] . '|' . $partial['m']);
        $state['loaded'][$pair] = $now;
        unset($state['fp_next'][$pair]);
        array_shift($state['jobs']);
        $state['partial']   = null;
        $state['cur_token'] = '';
        $state['cur_pages'] = 0;
        $state['run_done']  = min($state['run_total'], $state['run_done'] + 1);
        if ($state['jobs'] === []) {
            $this->finishRun($state, $now);
        }
        return true;
    }

    /**
     * One POST. Returns the decoded answer or null (failure handled).
     *
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $state
     * @return array<string, mixed>|null
     */
    private function request(string $url, array $payload, array &$state, int $now, ?string $pair = null): ?array
    {
        $json   = (string) json_encode($payload, JSON_UNESCAPED_SLASHES);
        $error  = '';
        $status = 0;
        $body   = ($this->post)($url, $json, self::MAX_BYTES, self::TIMEOUT, $error, $status);
        $state['last_attempt'] = $now;
        if ($body === null) {
            $error = $error !== '' ? $error : 'Download failed';
            // one package that is too large (or unknown) must not block all others
            if ($pair !== null && ($error === 'Response too large' || in_array((int) $status, [400, 404], true))) {
                $this->skipPair($state, $pair, $error, $now);
                return null;
            }
            $this->fail($state, $now, $error);
            return null;
        }
        $decoded = json_decode($body, true, 64);
        unset($body);
        if (!is_array($decoded)) {
            $this->fail($state, $now, 'Unexpected OSV answer');
            return null;
        }
        return $decoded;
    }

    /**
     * @param array<string, mixed> $state
     */
    private function skipPair(array &$state, string $pair, string $message, int $now): void
    {
        $state['skipped'][$pair] = self::cleanError($message);
        unset($state['fp_next'][$pair]);
        array_shift($state['jobs']);
        $state['partial']   = null;
        $state['cur_token'] = '';
        $state['cur_pages'] = 0;
        $state['run_done']  = min($state['run_total'], $state['run_done'] + 1);
        $state['last_error'] = self::cleanError($pair . ': ' . $message);
        if ($state['jobs'] === []) {
            $this->finishRun($state, $now);
            $state['last_error'] = self::cleanError($pair . ': ' . $message);
        }
    }

    /**
     * @param array<string, mixed> $state
     */
    private function fail(array &$state, int $now, string $message): void
    {
        $state['fails']++;
        $state['last_error'] = self::cleanError($message);
        if ($state['fails'] >= self::MAX_FAILS) {
            // give up for now: the old data stays in use
            $state['phase']        = 'idle';
            $state['queue']        = [];
            $state['tokens']       = [];
            $state['acc']          = [];
            $state['jobs']         = [];
            $state['fp_next']      = [];
            $state['partial']      = null;
            $state['cur_token']    = '';
            $state['cur_pages']    = 0;
            $state['fails']        = 0;
            $state['force']        = false;
            $state['full']         = false;
            $state['next_allowed'] = $now + self::RETRY_AFTER;
            return;
        }
        $state['next_allowed'] = $now + min(3600, 30 * (2 ** $state['fails'])); // 60, 120, 240 s
    }

    // ---------------------------------------------------------------- parsing

    /**
     * The OSV query of a pair. Only catalogue values: release + source name.
     *
     * @return array<string, mixed>
     */
    public static function queryFor(string $pair, string $token = ''): array
    {
        [$eco, $src] = array_pad(explode('|', $pair, 2), 2, '');
        $q = ['package' => ['name' => $src, 'ecosystem' => $eco]];
        if ($token !== '') {
            $q['page_token'] = $token;
        }
        return $q;
    }

    /**
     * Reduces one OSV record to the entry of one release and source package.
     *
     * Entry: [ranges, word, score, pro, binary versions]
     *   ranges          list of [introduced, fixed|null, last_affected|null]
     *   word            priority of the distribution (Ubuntu) or Debian urgency, or null
     *   score           CVSS 3 base score (highest vector), or null
     *   pro             1 = fix only with Ubuntu Pro (ESM)
     *   binary versions binary => fixed binary version, only where it differs
     *                   from the source fix version (Ubuntu data)
     *
     * @param array<string, mixed> $vuln
     * @return array{0:string, 1:?list<mixed>, 2:list<string>, 3:list<string>}|null
     *         [CVE id, entry (null = not relevant), learned binaries, binaries with an own version]
     */
    public static function reduce(array $vuln, string $eco, string $src): ?array
    {
        if (preg_match(self::ID_RE, (string) ($vuln['id'] ?? ''), $m) !== 1) {
            return null;
        }
        $cve = 'CVE-' . $m[1] . '-' . $m[2];
        if (!empty($vuln['withdrawn'])) {
            return [$cve, null, [], []];
        }
        $ranges   = [];
        $word     = null;
        $score    = null;
        $pro      = 0;
        $bv       = [];
        $bins     = [];
        $mismatch = [];
        $found    = false;
        $severities = is_array($vuln['severity'] ?? null) ? $vuln['severity'] : [];
        foreach ((array) ($vuln['affected'] ?? []) as $aff) {
            if (!is_array($aff)) {
                continue;
            }
            $pkg = is_array($aff['package'] ?? null) ? $aff['package'] : [];
            if (($pkg['ecosystem'] ?? '') !== $eco || ($pkg['name'] ?? '') !== $src) {
                continue;
            }
            $found = true;
            $own   = [];
            foreach ((array) ($aff['ranges'] ?? []) as $range) {
                if (!is_array($range) || ($range['type'] ?? '') !== 'ECOSYSTEM') {
                    continue;
                }
                foreach (self::rangesOf((array) ($range['events'] ?? [])) as $r) {
                    $own[] = $r;
                }
            }
            if ($own === [] && !empty($aff['versions'])) {
                $own[] = ['0', null, null]; // only a version list: treated as "no fix known"
            }
            array_push($ranges, ...$own);
            if (is_array($aff['severity'] ?? null)) {
                array_push($severities, ...$aff['severity']);
            }
            $es = is_array($aff['ecosystem_specific'] ?? null) ? $aff['ecosystem_specific'] : [];
            $urgency = strtolower(trim((string) ($es['urgency'] ?? '')));
            if ($urgency === 'unimportant') {
                return [$cve, null, [], []]; // Debian: no security impact for Debian
            }
            if (in_array($urgency, ['low', 'medium', 'high'], true)) {
                $word = self::worse($word, $urgency);
            }
            if (stripos((string) ($es['availability'] ?? ''), 'pro') !== false) {
                $pro = 1;
            }
            $fixed = null;
            foreach ($own as $r) {
                $fixed = $r[1] ?? $fixed;
            }
            foreach ((array) ($es['binaries'] ?? []) as $b) {
                if (!is_array($b)) {
                    continue;
                }
                $name = (string) ($b['binary_name'] ?? '');
                if (preg_match('/^[a-z0-9][a-z0-9.+\-]{0,99}$/', $name) !== 1) {
                    continue;
                }
                $bins[] = $name;
                $ver = (string) ($b['binary_version'] ?? '');
                if ($fixed !== null && $ver !== '' && $ver !== $fixed && strlen($ver) <= self::MAX_TEXT && DpkgVersion::isValid($ver)) {
                    $bv[$name]  = $ver;
                    $mismatch[] = $name;
                }
            }
        }
        if (!$found) {
            return [$cve, null, [], []];
        }
        foreach ($severities as $s) {
            if (!is_array($s)) {
                continue;
            }
            $type = (string) ($s['type'] ?? '');
            $val  = (string) ($s['score'] ?? '');
            if ($type === 'Ubuntu') {
                $w = strtolower(trim($val));
                if (in_array($w, self::WORDS, true)) {
                    $word = self::worse($word, $w);
                }
            } elseif ($type === 'CVSS_V3') {
                $sc = Cvss::scoreFromVector($val);
                if ($sc !== null && ($score === null || $sc > $score)) {
                    $score = $sc;
                }
            }
        }
        if ($ranges === []) {
            $ranges[] = ['0', null, null]; // listed as affected without a range: no fix known
        }
        ksort($bv);
        return [$cve, [$ranges, $word, $score, $pro, $bv], array_values(array_unique($bins)), array_values(array_unique($mismatch))];
    }

    /**
     * OSV events (in order) => list of [introduced, fixed|null, last_affected|null].
     *
     * @param list<mixed> $events
     * @return list<array{0:string, 1:?string, 2:?string}>
     */
    public static function rangesOf(array $events): array
    {
        $out   = [];
        $intro = null;
        foreach ($events as $e) {
            if (!is_array($e)) {
                continue;
            }
            if (isset($e['introduced'])) {
                if ($intro !== null) {
                    $out[] = [$intro, null, null];
                }
                $intro = self::cleanVersion((string) $e['introduced']);
            } elseif (isset($e['fixed']) && $intro !== null) {
                $fixed = self::cleanVersion((string) $e['fixed']);
                if ($fixed !== null) {
                    $out[] = [$intro, $fixed, null];
                }
                $intro = null;
            } elseif (isset($e['last_affected']) && $intro !== null) {
                $last = self::cleanVersion((string) $e['last_affected']);
                if ($last !== null) {
                    $out[] = [$intro, null, $last];
                }
                $intro = null;
            }
        }
        if ($intro !== null) {
            $out[] = [$intro, null, null];
        }
        return $out;
    }

    /**
     * Two records for the same CVE (rare): ranges together, the worse word and score.
     *
     * @param list<mixed> $a
     * @param list<mixed> $b
     * @return list<mixed>
     */
    private static function mergeEntry(array $a, array $b): array
    {
        return [
            [...$a[0], ...$b[0]],
            self::worse($a[1], $b[1]),
            max($a[2] ?? -1, $b[2] ?? -1) >= 0 ? max($a[2] ?? -1, $b[2] ?? -1) : null,
            max((int) $a[3], (int) $b[3]),
            $a[4] + $b[4],
        ];
    }

    private static function worse(?string $a, ?string $b): ?string
    {
        if ($a === null) {
            return $b;
        }
        if ($b === null) {
            return $a;
        }
        return array_search($a, self::WORDS, true) >= array_search($b, self::WORDS, true) ? $a : $b;
    }

    /** "0" (all versions) or a valid Debian version, else null. */
    private static function cleanVersion(string $v): ?string
    {
        $v = trim($v);
        if ($v === '0') {
            return '0';
        }
        return strlen($v) <= self::MAX_TEXT && DpkgVersion::isValid($v) ? $v : null;
    }

    private static function cleanDate(mixed $v): string
    {
        $v = (string) $v;
        return preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/', $v) === 1 ? $v : '';
    }

    /** Page tokens are opaque; only harmless characters and a sane length are accepted. */
    private static function cleanToken(mixed $v): string
    {
        $v = (string) $v;
        return strlen($v) <= 2048 && preg_match('/^[A-Za-z0-9+\/=_.\-]+$/', $v) === 1 ? $v : '';
    }

    private static function cleanError(string $message): string
    {
        return mb_substr((string) preg_replace('/[^\x20-\x7E]+/', '?', $message), 0, 200);
    }

    // ------------------------------------------------------------------- files

    /**
     * @return array<string, mixed>
     */
    private function emptyState(): array
    {
        return [
            'v' => 1, 'phase' => 'idle', 'queue' => [], 'tokens' => [], 'acc' => [], 'jobs' => [], 'fp_next' => [],
            'cur_token' => '', 'cur_pages' => 0, 'partial' => null, 'fp' => [], 'loaded' => [], 'skipped' => [],
            'fetched_at' => 0, 'last_ok' => 0, 'last_attempt' => 0, 'last_error' => '', 'fails' => 0,
            'next_allowed' => 0, 'force' => false, 'full' => false, 'run_total' => 0, 'run_done' => 0,
            'stat_pairs' => 0, 'stat_cves' => 0,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function loadState(): array
    {
        $state = $this->emptyState();
        $file  = $this->path(self::STATE_FILE);
        $raw   = is_readable($file) ? json_decode((string) file_get_contents($file), true, 16) : null;
        if (!is_array($raw)) {
            return $state;
        }
        $valid = array_fill_keys(DistroCatalog::pairs(), true);
        $pairs = static fn (mixed $list): array => array_values(array_filter(
            array_map('strval', array_values((array) $list)),
            static fn (string $p): bool => isset($valid[$p])
        ));
        foreach (['fetched_at', 'last_ok', 'last_attempt', 'fails', 'next_allowed', 'run_total', 'run_done', 'cur_pages', 'stat_pairs', 'stat_cves'] as $k) {
            $state[$k] = max(0, (int) ($raw[$k] ?? 0));
        }
        $state['phase']      = in_array($raw['phase'] ?? '', ['check', 'fetch'], true) ? $raw['phase'] : 'idle';
        $state['force']      = !empty($raw['force']);
        $state['full']       = !empty($raw['full']);
        $state['last_error'] = self::cleanError((string) ($raw['last_error'] ?? ''));
        $state['queue']      = $pairs($raw['queue'] ?? []);
        $state['jobs']       = $pairs($raw['jobs'] ?? []);
        $state['cur_token']  = self::cleanToken($raw['cur_token'] ?? '');
        foreach ((array) ($raw['tokens'] ?? []) as $p => $t) {
            $t = self::cleanToken($t);
            if (isset($valid[(string) $p]) && $t !== '') {
                $state['tokens'][(string) $p] = $t;
            }
        }
        foreach ((array) ($raw['acc'] ?? []) as $p => $a) {
            if (isset($valid[(string) $p]) && is_array($a)) {
                $state['acc'][(string) $p] = [max(0, (int) ($a[0] ?? 0)), self::cleanDate($a[1] ?? ''), max(0, (int) ($a[2] ?? 0))];
            }
        }
        foreach (['fp', 'fp_next'] as $k) {
            foreach ((array) ($raw[$k] ?? []) as $p => $f) {
                if (isset($valid[(string) $p]) && preg_match('/^\d{1,7}\|[0-9TZ:.\-]{0,40}$/', (string) $f) === 1) {
                    $state[$k][(string) $p] = (string) $f;
                }
            }
        }
        foreach ((array) ($raw['loaded'] ?? []) as $p => $ts) {
            if (isset($valid[(string) $p])) {
                $state['loaded'][(string) $p] = max(0, (int) $ts);
            }
        }
        foreach ((array) ($raw['skipped'] ?? []) as $p => $msg) {
            if (isset($valid[(string) $p])) {
                $state['skipped'][(string) $p] = self::cleanError((string) $msg);
            }
        }
        if (is_array($raw['partial'] ?? null) && $state['phase'] === 'fetch') {
            $pa = $raw['partial'];
            $state['partial'] = [
                'c' => self::cleanEntries((array) ($pa['c'] ?? [])),
                'n' => max(0, (int) ($pa['n'] ?? 0)),
                'm' => self::cleanDate($pa['m'] ?? ''),
                'b' => array_filter((array) ($pa['b'] ?? []), static fn ($v, $k): bool => is_string($k) && preg_match('/^[a-z0-9][a-z0-9.+\-]{0,99}$/', $k) === 1, ARRAY_FILTER_USE_BOTH),
                'x' => array_filter((array) ($pa['x'] ?? []), static fn ($v, $k): bool => is_string($k) && preg_match('/^[a-z0-9][a-z0-9.+\-]{0,99}$/', $k) === 1, ARRAY_FILTER_USE_BOTH),
            ];
        }
        if (($state['phase'] === 'fetch' && $state['jobs'] === []) || ($state['phase'] === 'check' && $state['queue'] === [] && $state['tokens'] === [] && $state['jobs'] === [])) {
            $state['phase'] = 'idle';
        }
        return $state;
    }

    /**
     * @param array<string, mixed> $state
     */
    private function saveState(array $state): bool
    {
        return DataDir::write($this->path(self::STATE_FILE), (string) json_encode($state, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /**
     * @return array{pairs: array<string, array<string, list<mixed>>>, bins: array<string, array<string, string>>, mismatch: array<string, bool>}
     */
    private function loadData(): array
    {
        $out  = ['pairs' => [], 'bins' => [], 'mismatch' => []];
        $file = $this->path(self::DATA_FILE);
        $raw  = is_readable($file) ? json_decode((string) file_get_contents($file), true, 16) : null;
        if (!is_array($raw)) {
            return $out;
        }
        $valid   = array_fill_keys(DistroCatalog::pairs(), true);
        $sources = array_fill_keys(DistroCatalog::sources(), true);
        foreach ((array) ($raw['pairs'] ?? []) as $p => $entries) {
            if (isset($valid[(string) $p]) && is_array($entries)) {
                $out['pairs'][(string) $p] = self::cleanEntries($entries);
            }
        }
        foreach ((array) ($raw['bins'] ?? []) as $eco => $map) {
            // learned only from Ubuntu records (Debian records carry no binary names)
            if (!in_array((string) $eco, DistroCatalog::ECOSYSTEMS, true) || !str_starts_with((string) $eco, 'Ubuntu:') || !is_array($map)) {
                continue;
            }
            foreach ($map as $b => $src) {
                if (is_string($b) && preg_match('/^[a-z0-9][a-z0-9.+\-]{0,99}$/', $b) === 1 && isset($sources[(string) $src])) {
                    $out['bins'][(string) $eco][$b] = (string) $src;
                }
            }
        }
        foreach ((array) ($raw['mismatch'] ?? []) as $b => $flag) {
            if (is_string($b) && preg_match('/^[a-z0-9][a-z0-9.+\-]{0,99}$/', $b) === 1) {
                $out['mismatch'][$b] = true;
            }
        }
        return $out;
    }

    /**
     * Shape check of stored entries (own file, but robust against damage).
     *
     * @param array<mixed> $entries
     * @return array<string, list<mixed>>
     */
    private static function cleanEntries(array $entries): array
    {
        $out = [];
        foreach ($entries as $cve => $e) {
            if (!is_string($cve) || preg_match('/^CVE-\d{4}-\d{4,7}$/', $cve) !== 1 || !is_array($e) || !is_array($e[0] ?? null)) {
                continue;
            }
            $ranges = [];
            foreach ($e[0] as $r) {
                if (!is_array($r)) {
                    continue;
                }
                $intro = isset($r[0]) ? self::cleanVersion((string) $r[0]) : null;
                if ($intro === null) {
                    continue;
                }
                $ranges[] = [$intro, isset($r[1]) ? self::cleanVersion((string) $r[1]) : null, isset($r[2]) ? self::cleanVersion((string) $r[2]) : null];
            }
            if ($ranges === []) {
                continue;
            }
            $bv = [];
            foreach ((array) ($e[4] ?? []) as $b => $v) {
                if (is_string($b) && preg_match('/^[a-z0-9][a-z0-9.+\-]{0,99}$/', $b) === 1 && is_string($v) && DpkgVersion::isValid($v)) {
                    $bv[$b] = $v;
                }
            }
            $out[$cve] = [
                $ranges,
                in_array($e[1] ?? null, self::WORDS, true) ? $e[1] : null,
                Cvss::cleanScore($e[2] ?? null),
                !empty($e[3]) ? 1 : 0,
                $bv,
            ];
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $data
     */
    private function saveData(array $data): bool
    {
        return DataDir::write($this->path(self::DATA_FILE), (string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /**
     * @param array<string, mixed> $state
     * @return array{did:bool, busy:bool, pending:bool, wait:int, phase:string, done:int, total:int, error:string}
     */
    private function reply(array $state, bool $did, bool $busy, string $error = ''): array
    {
        $now = $this->now();
        return [
            'did'     => $did,
            'busy'    => $busy,
            'pending' => $this->isPending($state, $now),
            'wait'    => $busy ? self::PACE : max(0, $state['next_allowed'] - $now),
            'phase'   => $state['phase'],
            'done'    => $state['run_done'],
            'total'   => $state['run_total'],
            'error'   => $error !== '' ? $error : $state['last_error'],
        ];
    }

    private function now(): int
    {
        return (int) ($this->clock)();
    }

    private function path(string $file): string
    {
        return $this->dir . DIRECTORY_SEPARATOR . $file;
    }
}
