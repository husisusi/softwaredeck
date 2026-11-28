<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * A public data feed that is downloaded completely, reduced to what the
 * plugin needs and cached as JSON in GLPI_PLUGIN_DOC_DIR/softwaredeck.
 *
 * Privacy: only fixed public URLs are requested. All matching against the
 * inventory happens locally, so no inventory data ever leaves the server.
 *
 * Refresh: at most once per CACHE_TTL. After a failure the old cache stays in
 * use and the next attempt waits RETRY_AFTER. A file lock makes sure only one
 * request downloads at a time.
 *
 * Feeds that should never delay a page view use getCachedItems() (reads the
 * cache only) and are refreshed in the background by refreshIfDue().
 */
abstract class CachedFeed
{
    public const CACHE_TTL   = 86400; // 24 h
    public const RETRY_AFTER = 21600; // 6 h after a failed download

    /** @var array{fetched_at:int, last_error:string, last_attempt:int, items:array}|null */
    private ?array $data = null;

    /** @return list<string> URLs tried in order (first success wins) */
    abstract protected function urls(): array;

    /** File name inside the plugin data folder, e.g. "kev-cache.json". */
    abstract protected function cacheFile(): string;

    /** Reduces the raw response; null (and $error) when unusable. */
    abstract protected function parse(string $content, string &$error): ?array;

    /** Whether online downloads are allowed by the settings. */
    abstract protected function enabled(): bool;

    protected function maxBytes(): int
    {
        return 20 * 1024 * 1024;
    }

    protected function timeout(): int
    {
        return 20;
    }

    public function getItems(): array
    {
        return $this->load()['items'];
    }

    /**
     * Items from the cache file only - never starts a download.
     */
    public function getCachedItems(): array
    {
        return $this->readCache()['items'];
    }

    /**
     * @return array{fetched_at:int, last_error:string, last_attempt:int, count:int}
     */
    public function getStatus(): array
    {
        $data = $this->load();
        return [
            'fetched_at'   => $data['fetched_at'],
            'last_error'   => $data['last_error'],
            'last_attempt' => $data['last_attempt'],
            'count'        => count($data['items']),
        ];
    }

    /**
     * Status from the cache file only - never starts a download.
     *
     * @return array{fetched_at:int, last_error:string, last_attempt:int, count:int}
     */
    public function getCachedStatus(): array
    {
        $data = $this->readCache();
        return [
            'fetched_at'   => $data['fetched_at'],
            'last_error'   => $data['last_error'],
            'last_attempt' => $data['last_attempt'],
            'count'        => count($data['items']),
        ];
    }

    /**
     * True when a download is allowed and the cache is stale.
     */
    public function isDue(): bool
    {
        $data = $this->readCache();
        $now  = time();
        return $this->enabled()
            && ($now - $data['fetched_at']) > static::CACHE_TTL
            && ($now - $data['last_attempt']) > static::RETRY_AFTER;
    }

    /**
     * Downloads when due (background use). Returns true when a download was tried.
     */
    public function refreshIfDue(): bool
    {
        if (!$this->isDue()) {
            return false;
        }
        $this->data = null;
        $this->load();
        return true;
    }

    /**
     * Forces a download now (settings page button).
     */
    public function forceRefresh(): array
    {
        $this->data = null;
        $this->load(true);
        return $this->getStatus();
    }

    private function load(bool $force = false): array
    {
        if ($this->data !== null && !$force) {
            return $this->data;
        }
        $data     = $this->readCache();
        $now      = time();
        $stale    = ($now - $data['fetched_at']) > static::CACHE_TTL;
        $mayRetry = ($now - $data['last_attempt']) > static::RETRY_AFTER;
        if ($this->enabled() && ($force || ($stale && $mayRetry))) {
            $data = $this->refresh($data);
        }
        return $this->data = $data;
    }

    private function cachePath(): string
    {
        return Settings::getDataDir() . DIRECTORY_SEPARATOR . $this->cacheFile();
    }

    /**
     * Decoded cache files of this PHP request, path => [file signature, data].
     * A page reads every feed file several times (items, status, "due?");
     * decodes each file only once per request. The signature (time,
     * size, inode) changes with every write (DataDir::write renames a new
     * file into place), so a changed file is always read again.
     *
     * @var array<string, array{0:string, 1:array<string, mixed>}>
     */
    private static array $decoded = [];

    private function readCache(): array
    {
        $empty = ['fetched_at' => 0, 'last_error' => '', 'last_attempt' => 0, 'items' => []];
        $path  = $this->cachePath();
        clearstatcache(true, $path);
        $stat = is_readable($path) ? @stat($path) : false;
        if ($stat === false) {
            unset(self::$decoded[$path]);
            return $empty;
        }
        $sig = $stat['mtime'] . ':' . $stat['size'] . ':' . $stat['ino'];
        if (isset(self::$decoded[$path]) && self::$decoded[$path][0] === $sig) {
            return self::$decoded[$path][1];
        }
        $raw = json_decode((string) file_get_contents($path), true);
        if (!is_array($raw) || !is_array($raw['items'] ?? null)) {
            return $empty;
        }
        $data = [
            'fetched_at'   => (int) ($raw['fetched_at'] ?? 0),
            'last_error'   => (string) ($raw['last_error'] ?? ''),
            'last_attempt' => (int) ($raw['last_attempt'] ?? 0),
            'items'        => $raw['items'],
        ];
        self::$decoded[$path] = [$sig, $data];
        return $data;
    }

    private function writeCache(array $data): void
    {
        unset(self::$decoded[$this->cachePath()]);
        DataDir::write($this->cachePath(), (string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /** For tests: forget the decoded files of this request. */
    public static function forgetDecoded(): void
    {
        self::$decoded = [];
    }

    private function refresh(array $old): array
    {
        $dir = Settings::getDataDir();
        if (!DataDir::prepare($dir)) {
            return $old;
        }
        $lock = @fopen($this->cachePath() . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            return $old; // another request is already downloading
        }
        try {
            $old['last_attempt'] = time();
            $errors = [];
            foreach ($this->urls() as $url) {
                $error   = '';
                $content = HttpFetcher::get($url, $this->maxBytes(), $this->timeout(), $error);
                $parsed  = $content !== null ? $this->parse($content, $error) : null;
                if ($parsed !== null) {
                    $new = ['fetched_at' => time(), 'last_error' => '', 'last_attempt' => time(), 'items' => $parsed];
                    $this->writeCache($new);
                    return $new;
                }
                // host + file name, so that several files of one host can be told apart
                $label    = (parse_url($url, PHP_URL_HOST) ?: $url) . '/' . basename((string) parse_url($url, PHP_URL_PATH));
                $errors[] = $label . ': ' . ($error !== '' ? $error : 'Unknown error');
            }
            $old['last_error'] = mb_substr(implode(' | ', $errors), 0, 500);
            $this->writeCache($old);
            return $old;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }
}
