<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Local copy of the vulnerabilities (NVD API 2.0) of the catalogue products.
 *
 * Why step by step: the NVD allows about 5 requests per 30 seconds without an
 * API key and the first download takes many requests. A page view therefore
 * never waits for the NVD. Instead the browser asks "Feed/Step" in the
 * background; each call does AT MOST ONE request to the NVD and returns.
 * Nothing is written to the GLPI database and no GLPI cron is needed.
 *
 * Privacy: requests contain only fixed product names from the plugin's own
 * catalogue (see NvdCatalog) and dates - never anything from the inventory.
 *
 * Phases (state file nvd-state.json, data file nvd-cves.json):
 *   seed   first complete download: KEV list + one job per product
 *   add    additional products (e.g. new admin entries) while data exists
 *   delta  daily: everything changed since the last run (one global query)
 *   reseed after 30 days without success a complete rebuild, built beside the
 *          old data ("cves_new") and swapped in when finished
 *
 * Failure handling: every failure is counted, the wait time grows
 * (1, 2, 4 minutes); after MAX_FAILS the run is aborted, the old data stays
 * in use and the next attempt follows after RETRY_AFTER.
 */
final class NvdFeed
{
    public const BASE        = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    public const STATE_FILE  = 'nvd-state.json';
    public const DATA_FILE   = 'nvd-cves.json';
    public const LOCK_FILE   = 'nvd.lock';

    public const PACE              = 6;        // seconds between two NVD requests (limit: 5 per 30 s)
    public const TTL               = 86400;    // refresh once a day
    public const RETRY_AFTER       = 3600;     // wait after an aborted run
    public const MAX_AGE_FOR_DELTA = 2592000;  // 30 days: older data is rebuilt completely
    public const MAX_FAILS         = 4;
    public const OVERLAP           = 300;      // seconds of overlap between two delta windows
    public const MAX_RECORDS       = 150000;
    public const MAX_TOTAL_RESULTS = 120000;
    public const MAX_PAGES_PER_JOB = 800;
    public const MAX_BYTES         = 41943040; // 40 MB per response
    public const REQUEST_TIMEOUT   = 60;
    public const KEV_MARK          = '@kev';
    /**
     * Version of the record format / parser rules. Data built by an older
     * parser is rebuilt once in the background (mobile-only ranges
     * are dropped), beside the old data, which stays in use until the end.
     */
    public const PARSER_VERSION    = 2;

    /** @var callable(string, int, int, string &, ?int &): ?string */
    private $fetch;

    /** @var callable(): int */
    private $clock;

    /** @var array{records:array<string, array<string, mixed>>, loaded:list<string>, skipped:list<string>, kev_ok:bool, fetched_at:int}|null */
    private ?array $snapshot = null;

    /**
     * @param list<array{pattern:string, cpe:string}> $custom admin supplied products
     * @param callable|null $fetch replaceable for tests
     * @param callable|null $clock replaceable for tests
     */
    public function __construct(private string $dir, private array $custom = [], ?callable $fetch = null, ?callable $clock = null)
    {
        $this->fetch = $fetch ?? static function (string $url, int $maxBytes, int $timeout, string &$error, ?int &$status): ?string {
            return HttpFetcher::get($url, $maxBytes, $timeout, $error, $status);
        };
        $this->clock = $clock ?? static fn (): int => time();
    }

    public static function fromSettings(): self
    {
        $custom = [];
        foreach ((array) Settings::get('nvd_products') as $m) {
            if (is_array($m)) {
                $custom[] = ['pattern' => (string) ($m['pattern'] ?? ''), 'cpe' => (string) ($m['cpe'] ?? '')];
            }
        }
        return new self(Settings::getDataDir(), $custom);
    }

    // ------------------------------------------------------------------ reading

    /**
     * Data for matching (no network). "loaded" lists the products that are
     * completely available; only for those the result is exact.
     *
     * @return array{records:array<string, array<string, mixed>>, loaded:list<string>, skipped:list<string>, kev_ok:bool, fetched_at:int}
     */
    public function snapshot(): array
    {
        if ($this->snapshot !== null) {
            return $this->snapshot;
        }
        $state = $this->loadState();
        $data  = $state['loaded'] === [] && !is_file($this->path(self::DATA_FILE)) ? ['cves' => []] : $this->loadData();
        // products the NVD does not know ("skipped") count as NOT checked
        return $this->snapshot = [
            'records'    => $data['cves'],
            'loaded'     => array_values(array_diff($state['loaded'], $state['skipped'])),
            'skipped'    => $state['skipped'],
            'kev_ok'     => in_array(self::KEV_MARK, $state['loaded'], true),
            'fetched_at' => $state['fetched_at'],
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
        $loaded = array_values(array_diff($state['loaded'], [self::KEV_MARK]));
        return [
            'enabled'    => $enabled,
            'phase'      => $state['phase'],
            'pending'    => $enabled && $this->isPending($state, $now),
            'fetched_at' => $state['fetched_at'],
            'last_error' => $state['last_error'],
            'records'    => $state['records'],
            'loaded'     => count($loaded),
            'required'   => count(NvdCatalog::requiredKeys($this->custom)),
            'jobs_done'  => $state['jobs_done'],
            'jobs_total' => $state['jobs_total'],
            'skipped'    => $state['skipped'],
            'wait'       => max(0, $state['next_allowed'] - $now),
        ];
    }

    // ----------------------------------------------------------------- stepping

    /**
     * Does at most one NVD request. Safe to call from many browsers at once:
     * a lock makes the others return "busy".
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
            return $this->reply($this->loadState(), false, true);
        }
        try {
            @set_time_limit(120);
            $state = $this->loadState();
            $now   = $this->now();
            $this->plan($state, $now);
            if ($state['phase'] === 'idle' || $now < $state['next_allowed']) {
                $this->saveState($state);
                return $this->reply($state, false, false);
            }
            $did = $this->runOne($state, $now);
            $this->saveState($state);
            $this->snapshot = null;
            return $this->reply($state, $did, false);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /**
     * "Update now": the next steps fetch what changed (or build everything
     * when there is no data yet). Returns false when the state could not be saved.
     */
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
     * What should happen next? null = nothing to do.
     *
     * @param array<string, mixed> $state
     */
    private function nextAction(array $state, int $now): ?string
    {
        $required = NvdCatalog::requiredKeys($this->custom);
        $missing  = array_diff($required, $state['loaded']);
        $needKev  = !in_array(self::KEV_MARK, $state['loaded'], true);

        if ($state['fetched_at'] === 0) {
            return ($missing !== [] || $needKev) ? 'seed' : 'finish';
        }
        if ($missing !== []) {
            return 'add';
        }
        // data of an older parser: rebuild once (not while waiting after errors; the normal pace is fine)
        if ($state['pv'] < self::PARSER_VERSION && $state['next_allowed'] - $now <= self::PACE) {
            return 'reseed';
        }
        $age = $now - $state['fetched_at'];
        if ($state['force']) {
            return $age >= self::MAX_AGE_FOR_DELTA ? 'reseed' : 'delta';
        }
        if ($now < $state['next_allowed']) {
            return null;
        }
        if ($age >= self::MAX_AGE_FOR_DELTA) {
            return 'reseed';
        }
        return $age >= self::TTL ? 'delta' : null;
    }

    /**
     * @param array<string, mixed> $state
     */
    private function isPending(array $state, int $now): bool
    {
        return $state['phase'] !== 'idle' || $this->nextAction($state, $now) !== null;
    }

    /**
     * Starts the next run when the state is idle.
     *
     * @param array<string, mixed> $state
     */
    private function plan(array &$state, int $now): void
    {
        if ($state['phase'] !== 'idle') {
            return;
        }
        $action = $this->nextAction($state, $now);
        if ($action === null) {
            return;
        }
        $required = NvdCatalog::requiredKeys($this->custom);
        $cpeJobs  = static fn (array $keys): array => array_map(static fn (string $k): array => ['t' => 'cpe', 'k' => $k, 'full' => false], array_values($keys));

        switch ($action) {
            case 'finish': // nothing left to download (e.g. all products skipped)
                $state['fetched_at'] = $now;
                $state['delta_from'] = ($state['seed_started'] ?: $now) - self::OVERLAP;
                $state['force']      = false;
                return;
            case 'seed':
                $jobs = [];
                if (!in_array(self::KEV_MARK, $state['loaded'], true)) {
                    $jobs[] = ['t' => 'kev'];
                }
                $jobs = [...$jobs, ...$cpeJobs(array_diff($required, $state['loaded']))];
                $this->start($state, 'seed', $jobs, false);
                $state['seed_started'] = $state['seed_started'] ?: $now;
                return;
            case 'add':
                $this->start($state, 'add', $cpeJobs(array_diff($required, $state['loaded'])), false);
                return;
            case 'reseed':
                $this->start($state, 'seed', [['t' => 'kev'], ...$cpeJobs($required)], true);
                $state['seed_started'] = $now;
                return;
            case 'delta':
                $this->start($state, 'delta', [['t' => 'delta']], false);
                $state['delta_to'] = $now;
                if ($state['delta_from'] <= 0 || $now - $state['delta_from'] > self::MAX_AGE_FOR_DELTA) {
                    // window unknown or too old for the NVD limit of 120 days: rebuild
                    $this->start($state, 'seed', [['t' => 'kev'], ...$cpeJobs($required)], true);
                    $state['seed_started'] = $now;
                }
                return;
        }
    }

    /**
     * @param array<string, mixed> $state
     * @param list<array<string, mixed>> $jobs
     */
    private function start(array &$state, string $phase, array $jobs, bool $building): void
    {
        $state['phase']          = $phase;
        $state['jobs']           = $jobs;
        $state['jobs_total']     = count($jobs);
        $state['jobs_done']      = 0;
        $state['cursor']         = 0;
        $state['pages']          = 0;
        $state['building']       = $building;
        $state['building_loaded'] = [];
        $state['fails']          = 0;
        $state['force']          = false;
        $state['pv_run']         = self::PARSER_VERSION; // the records of this run come from the current parser
        if ($phase === 'seed') {
            $state['skipped'] = []; // a complete rebuild tries them again
        }
    }

    // ---------------------------------------------------------------- one request

    /**
     * Executes ONE request of the first job.
     *
     * @param array<string, mixed> $state
     */
    private function runOne(array &$state, int $now): bool
    {
        $job = $state['jobs'][0] ?? null;
        if ($job === null) {
            $state['phase'] = 'idle';
            return false;
        }
        $wanted = array_fill_keys(NvdCatalog::requiredKeys($this->custom), true);
        $url    = $this->url($job, $state);
        $state['last_attempt'] = $now;
        $state['next_allowed'] = $now + self::PACE;

        $error  = '';
        $status = 0;
        $body   = ($this->fetch)($url, self::MAX_BYTES, self::REQUEST_TIMEOUT, $error, $status);
        if ($body === null) {
            $this->fail($state, $now, $error !== '' ? $error : 'Download failed', (int) $status);
            return true;
        }
        $json = json_decode($body, true, 64);
        unset($body);
        $mode = match ($job['t']) {
            'kev'   => NvdParser::MODE_KEV,
            'delta' => NvdParser::MODE_DELTA,
            default => NvdParser::MODE_CPE,
        };
        $page = is_array($json) ? NvdParser::parsePage($json, $mode, $wanted) : null;
        unset($json);
        if ($page === null) {
            $this->fail($state, $now, 'Unexpected NVD response', 200);
            return true;
        }
        if ($page['total'] > self::MAX_TOTAL_RESULTS) {
            $this->abort($state, $now, 'NVD answer too large');
            return true;
        }

        $data   = $this->loadData();
        $target = $state['building'] ? 'cves_new' : 'cves';
        foreach ($page['upserts'] as $id => $record) {
            $data[$target][$id] = $record;
        }
        if (!$state['building']) {
            foreach ($page['deletes'] as $id) {
                unset($data['cves'][$id]);
            }
        }
        if (count($data[$target]) > self::MAX_RECORDS) {
            $this->abort($state, $now, 'Too many records');
            return true;
        }

        $state['fails']   = 0;
        $state['cursor'] += $page['count'];
        $state['pages']++;
        $jobDone = $page['count'] === 0 || $state['cursor'] >= $page['total'] || $state['pages'] >= self::MAX_PAGES_PER_JOB;
        if ($jobDone) {
            $this->finishJob($state, $data, $job, $now);
        }
        $state['records'] = count($data['cves']);
        if (!$this->saveData($data)) {
            $this->fail($state, $now, 'Data file not writable', 0);
            return true;
        }
        return true;
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $data
     * @param array<string, mixed> $job
     */
    private function finishJob(array &$state, array &$data, array $job, int $now): void
    {
        $mark = $job['t'] === 'kev' ? self::KEV_MARK : ($job['t'] === 'cpe' ? (string) $job['k'] : null);
        if ($mark !== null) {
            $field = $state['building'] ? 'building_loaded' : 'loaded';
            $state[$field] = array_values(array_unique([...$state[$field], $mark]));
        }
        array_shift($state['jobs']);
        $state['jobs_done']++;
        $state['cursor'] = 0;
        $state['pages']  = 0;
        if ($state['jobs'] !== []) {
            return;
        }

        // all jobs of this run are done
        if ($state['phase'] === 'seed') {
            if ($state['building']) {
                $data['cves']     = $data['cves_new'];
                $data['cves_new'] = [];
                $state['loaded']  = $state['building_loaded'];
            }
            $state['fetched_at'] = $now;
            $state['delta_from'] = $state['seed_started'] - self::OVERLAP;
            if ($state['building'] && $state['pv_run'] >= self::PARSER_VERSION) {
                // a complete rebuild started by this parser: every record is new
                $state['pv'] = self::PARSER_VERSION;
            }
        } elseif ($state['phase'] === 'delta') {
            $state['fetched_at'] = $now;
            $state['delta_from'] = $state['delta_to'] - self::OVERLAP;
        }
        $state['phase']           = 'idle';
        $state['building']        = false;
        $state['building_loaded'] = [];
        $state['last_error']      = '';
        $state['last_ok']         = $now;
    }

    // -------------------------------------------------------------------- failures

    /**
     * @param array<string, mixed> $state
     */
    private function fail(array &$state, int $now, string $message, int $httpStatus): void
    {
        $job = $state['jobs'][0] ?? null;
        $message = self::cleanError($message);

        if ($job !== null && $job['t'] === 'cpe' && in_array($httpStatus, [400, 404], true)) {
            if (empty($job['full'])) {
                // some NVD installations only accept the complete 13-field name
                $state['jobs'][0]['full'] = true;
                $state['next_allowed']    = $now + self::PACE;
                return;
            }
            // product unknown to the NVD: skip it, do not block the run
            $state['skipped'][]   = (string) $job['k'];
            $state['last_error']  = self::cleanError($job['k'] . ': ' . $message);
            $data  = $this->loadData();
            $this->finishJob($state, $data, $job, $now);
            $this->saveData($data);
            $state['records'] = count($data['cves']);
            return;
        }

        $state['fails']++;
        $state['last_error'] = $message;
        if ($state['fails'] >= self::MAX_FAILS) {
            $this->abort($state, $now, $message);
            return;
        }
        $state['next_allowed'] = $now + min(3600, 30 * (2 ** $state['fails'])); // 60, 120, 240 s
    }

    /**
     * Gives up for now: the old data stays in use, the next try follows later.
     *
     * @param array<string, mixed> $state
     */
    private function abort(array &$state, int $now, string $message): void
    {
        if ($state['building']) {
            $data = $this->loadData();
            $data['cves_new'] = [];
            $this->saveData($data);
        }
        $state['phase']           = 'idle';
        $state['jobs']            = [];
        $state['building']        = false;
        $state['building_loaded'] = [];
        $state['cursor']          = 0;
        $state['pages']           = 0;
        $state['fails']           = 0;
        $state['last_error']      = self::cleanError($message);
        $state['next_allowed']    = $now + self::RETRY_AFTER;
        $state['force']           = false;
    }

    private static function cleanError(string $message): string
    {
        return mb_substr((string) preg_replace('/[^\x20-\x7E]+/', '?', $message), 0, 200);
    }

    // ------------------------------------------------------------------------ URLs

    /**
     * @param array<string, mixed> $job
     * @param array<string, mixed> $state
     */
    private function url(array $job, array $state): string
    {
        $paging = 'resultsPerPage=' . $this->perPage() . '&startIndex=' . (int) $state['cursor'];
        switch ($job['t']) {
            case 'kev':
                return self::BASE . '?hasKev&noRejected&' . $paging;
            case 'delta':
                $from = self::nvdDate((int) $state['delta_from']);
                $to   = self::nvdDate((int) $state['delta_to']);
                return self::BASE . '?lastModStartDate=' . $from . '&lastModEndDate=' . $to . '&' . $paging;
            default:
                $key = (string) $job['k'];
                if (!NvdCatalog::isValidCpe($key)) {
                    return self::BASE . '?cveId=CVE-0000-0000'; // never reached: invalid keys are dropped on load
                }
                $cpe = 'cpe:2.3:a:' . NvdCatalog::escapeCpe($key) . (empty($job['full']) ? '' : ':*:*:*:*:*:*:*:*');
                return self::BASE . '?virtualMatchString=' . rawurlencode($cpe) . '&noRejected&' . $paging;
        }
    }

    private static function nvdDate(int $ts): string
    {
        return rawurlencode(gmdate('Y-m-d\TH:i:s', max(0, $ts)) . '.000+00:00');
    }

    /**
     * Smaller pages on small memory limits (a page is decoded completely).
     */
    private function perPage(): int
    {
        $limit = trim((string) ini_get('memory_limit'));
        if ($limit === '' || $limit === '-1') {
            return 200;
        }
        $bytes = (int) $limit;
        $unit  = strtolower(substr($limit, -1));
        $bytes *= match ($unit) {
            'g'     => 1073741824,
            'm'     => 1048576,
            'k'     => 1024,
            default => 1,
        };
        return $bytes < 201326592 ? 100 : 200; // < 192 MB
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

    /**
     * @return array<string, mixed>
     */
    private function emptyState(): array
    {
        return [
            'v' => 1, 'phase' => 'idle', 'jobs' => [], 'jobs_total' => 0, 'jobs_done' => 0,
            'cursor' => 0, 'pages' => 0, 'loaded' => [], 'building' => false, 'building_loaded' => [],
            'fetched_at' => 0, 'last_ok' => 0, 'last_attempt' => 0, 'last_error' => '', 'next_allowed' => 0,
            'fails' => 0, 'delta_from' => 0, 'delta_to' => 0, 'seed_started' => 0, 'force' => false,
            'skipped' => [], 'records' => 0, 'pv' => self::PARSER_VERSION, 'pv_run' => self::PARSER_VERSION,
        ];
    }

    /**
     * Reads and validates the state file (never trusts its content blindly).
     *
     * @return array<string, mixed>
     */
    private function loadState(): array
    {
        $state = $this->emptyState();
        $raw   = is_readable($this->path(self::STATE_FILE)) ? json_decode((string) file_get_contents($this->path(self::STATE_FILE)), true, 16) : null;
        if (!is_array($raw)) {
            return $state;
        }
        foreach (['cursor', 'pages', 'jobs_total', 'jobs_done', 'fetched_at', 'last_ok', 'last_attempt', 'next_allowed', 'fails', 'delta_from', 'delta_to', 'seed_started', 'records'] as $k) {
            $state[$k] = max(0, (int) ($raw[$k] ?? 0));
        }
        $state['phase']    = in_array($raw['phase'] ?? '', ['seed', 'add', 'delta'], true) ? $raw['phase'] : 'idle';
        $state['pv']       = min(self::PARSER_VERSION, max(1, (int) ($raw['pv'] ?? 1))); // files without "pv": parser 1
        $state['pv_run']   = min(self::PARSER_VERSION, max(0, (int) ($raw['pv_run'] ?? 0))); // a run started before "pv_run" existed: 0
        $state['building'] = !empty($raw['building']);
        $state['force']    = !empty($raw['force']);
        $state['last_error'] = self::cleanError((string) ($raw['last_error'] ?? ''));
        $keys = static fn (mixed $list): array => array_values(array_unique(array_filter(
            array_map('strval', (array) $list),
            static fn (string $k): bool => $k === self::KEV_MARK || NvdCatalog::isValidCpe($k)
        )));
        $state['loaded']          = $keys($raw['loaded'] ?? []);
        $state['building_loaded'] = $keys($raw['building_loaded'] ?? []);
        $state['skipped']         = array_slice($keys($raw['skipped'] ?? []), 0, 50);
        if ($state['loaded'] === [] && $state['building_loaded'] === []) {
            $state['pv'] = self::PARSER_VERSION; // no record stored yet, nothing to rebuild
        }
        foreach ((array) ($raw['jobs'] ?? []) as $job) {
            if (!is_array($job)) {
                continue;
            }
            if (($job['t'] ?? '') === 'kev' || ($job['t'] ?? '') === 'delta') {
                $state['jobs'][] = ['t' => $job['t']];
            } elseif (($job['t'] ?? '') === 'cpe' && NvdCatalog::isValidCpe((string) ($job['k'] ?? ''))) {
                $state['jobs'][] = ['t' => 'cpe', 'k' => (string) $job['k'], 'full' => !empty($job['full'])];
            }
        }
        if ($state['phase'] !== 'idle' && $state['jobs'] === []) {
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
     * @return array{cves:array<string, array<string, mixed>>, cves_new:array<string, array<string, mixed>>}
     */
    private function loadData(): array
    {
        $out = ['cves' => [], 'cves_new' => []];
        $file = $this->path(self::DATA_FILE);
        if (!is_readable($file)) {
            return $out;
        }
        $raw = json_decode((string) file_get_contents($file), true, 32);
        if (is_array($raw)) {
            $out['cves']     = is_array($raw['cves'] ?? null) ? $raw['cves'] : [];
            $out['cves_new'] = is_array($raw['cves_new'] ?? null) ? $raw['cves_new'] : [];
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
            'done'    => $state['jobs_done'],
            'total'   => $state['jobs_total'],
            'error'   => $error !== '' ? $error : $state['last_error'],
        ];
    }
}
