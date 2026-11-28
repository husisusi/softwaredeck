<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Official version lists of browser vendors.
 *
 * endoflife.date knows the release LINES of Chrome (158, 157 ...) but not the
 * exact newest build, and browsers ship security fixes as new builds every few
 * days. The vendors publish their versions themselves:
 *
 *  - Google Chrome:  VersionHistory API (versionhistory.googleapis.com), per
 *                    platform and channel (stable, extended), with the start
 *                    time of every release
 *  - Microsoft Edge: edgeupdates.microsoft.com/api/products, per channel,
 *                    platform and architecture, with the publishing time
 *
 * PRIVACY: every URL is a fixed constant of this class. No name, version,
 * host or any other value from the GLPI inventory is ever part of a request;
 * the complete public list is downloaded and compared locally.
 *
 * ROBUSTNESS: the answers are not trusted. Version numbers must look like
 * "158.0.8127.88", times must be real dates, list sizes are limited. An answer
 * that does not match the expected format is rejected as a whole (the error is
 * shown on the settings page) and the product falls back to the other rules:
 * no data never turns into a verdict.
 *
 * Every list is a separate small file (vendor-<id>.json), refreshed once a day
 * by the background step, one download per step. Page views read the cache only.
 *
 * CHROME ROLLOUT: Google gives a new version first to a small share of
 * the users ("Early Stable", about 1 % one week before the stable day; security
 * updates are also rolled out in steps). The Chrome Enterprise download (MSI)
 * and most managed computers still have the previous version then. Every
 * release of the list carries "fraction" (share of the users, 1 = 100 %), so
 * the plugin stores per version the first start AND the start of the full
 * rollout. VendorRating compares with the newest FULLY rolled out version.
 */
final class VendorFeed extends CachedFeed
{
    public const CHROME_URL = 'https://versionhistory.googleapis.com/v1/chrome/platforms/%s/channels/%s/versions/all/releases';
    public const EDGE_URL   = 'https://edgeupdates.microsoft.com/api/products?view=enterprise';

    /** Chrome lists that are used: [platform, channel]. Windows first. */
    public const CHROME_LISTS = [
        ['win64', 'stable'],
        ['mac', 'stable'],
        ['linux', 'stable'],
        ['win64', 'extended'],
        ['mac', 'extended'],
    ];

    /** Most versions kept per list (the newest ones). */
    public const MAX_VERSIONS = 400;

    /** From this share on a release counts as full rollout (API: "fraction=1 means 100 % of users"). */
    public const FULL_FRACTION = 0.999;

    /** Format of the Chrome cache data. Older cache files have no rollout data. */
    public const CHROME_FORMAT = 2;

    /** A Chrome cache file of an older format is downloaded again at most this often. */
    private const UPGRADE_RETRY = 1800;

    private const VERSION_RE = '/^\d{1,4}(?:\.\d{1,6}){3}$/';

    private function __construct(
        private string $id,
        private string $kind,
        /** @var list<string> */
        private array $urlList,
    ) {
    }

    /**
     * All vendor lists, id => feed. Ids: "chrome-win64-stable", ..., "edge".
     *
     * @return array<string, self>
     */
    public static function all(): array
    {
        $out = [];
        foreach (self::CHROME_LISTS as [$platform, $channel]) {
            $id  = 'chrome-' . $platform . '-' . $channel;
            $url = sprintf(self::CHROME_URL, $platform, $channel);
            // newest first, enough entries for several months; the plain URL is the fallback
            $out[$id] = new self($id, 'chrome', [$url . '?order_by=starttime%20desc&pageSize=300', $url]);
        }
        $out['edge'] = new self('edge', 'edge', [self::EDGE_URL]);
        return $out;
    }

    /**
     * Cached data of all lists (never downloads).
     *
     * @return array<string, array<string, mixed>> id => parsed items
     */
    public static function snapshot(): array
    {
        $out = [];
        foreach (self::all() as $id => $feed) {
            $items = $feed->getCachedItems();
            if ($items !== []) {
                $out[$id] = $items;
            }
        }
        return $out;
    }

    /**
     * Status of every list for the settings page (never downloads).
     *
     * @return array<string, array{fetched_at:int, last_error:string, last_attempt:int, count:int}>
     */
    public static function statusAll(): array
    {
        $out = [];
        foreach (self::all() as $id => $feed) {
            $out[$id] = $feed->getCachedStatus();
        }
        return $out;
    }

    /** True when any list should be downloaded now. */
    public static function anyDue(): bool
    {
        foreach (self::all() as $feed) {
            if ($feed->isDue()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Background step: downloads at most ONE due list. True when one was tried.
     */
    public static function refreshOneIfDue(): bool
    {
        foreach (self::all() as $feed) {
            if ($feed->refreshIfDue()) {
                return true;
            }
        }
        return false;
    }

    /** Settings page button: download every list now. */
    public static function forceRefreshAll(): void
    {
        foreach (self::all() as $feed) {
            $feed->forceRefresh();
        }
    }

    public function id(): string
    {
        return $this->id;
    }

    /** Due as usual - or a Chrome cache file of an older format (no rollout data yet). */
    public function isDue(): bool
    {
        return parent::isDue() || $this->needsUpgrade();
    }

    public function refreshIfDue(): bool
    {
        if ($this->needsUpgrade()) {
            $this->forceRefresh();
            return true;
        }
        return parent::refreshIfDue();
    }

    /**
     * After an update of the plugin the Chrome cache files of an older format have no
     * rollout data. VendorRating does not use them (no verdict), and the
     * background step downloads them again at once instead of after 24 hours.
     */
    private function needsUpgrade(): bool
    {
        if ($this->kind !== 'chrome' || !$this->enabled()) {
            return false;
        }
        $items = $this->getCachedItems();
        if ($items === [] || ($items['format'] ?? null) === self::CHROME_FORMAT) {
            return false;
        }
        return time() - $this->getCachedStatus()['last_attempt'] > self::UPGRADE_RETRY;
    }

    protected function urls(): array
    {
        return $this->urlList;
    }

    protected function cacheFile(): string
    {
        return 'vendor-' . $this->id . '.json';
    }

    protected function enabled(): bool
    {
        return (bool) Settings::get('online_lookup') && (bool) Settings::get('vendor_check');
    }

    protected function maxBytes(): int
    {
        return 4 * 1024 * 1024;
    }

    protected function timeout(): int
    {
        return 20;
    }

    protected function parse(string $content, string &$error): ?array
    {
        return $this->kind === 'edge' ? self::parseEdge($content, $error) : self::parseChrome($content, $error);
    }

    // ------------------------------------------------------------------ parsers

    /**
     * VersionHistory "releases" answer:
     *   {"releases": [{"name": "...", "serving": {"startTime": "2026-11-23T18:00:00Z", "endTime": "..."},
     *                  "fraction": 1, "version": "158.0.8127.88"}, ...], "nextPageToken": "..."}
     * A version may have several releases (rollout steps with growing "fraction").
     * Kept per version: the FIRST start, the start of the first release with
     * fraction >= FULL_FRACTION (full rollout, 0 = not yet) and the largest
     * share in per mille. Releases with fraction 0 were never served and are
     * ignored; a fraction that is not a number between 0 and 1 makes the
     * release invalid. Without the field (older answers) a release counts as full.
     *
     * @return array{format:int, versions: list<array{0:string, 1:int, 2:int, 3:int}>}|null
     *         newest version first: [version, first start, full rollout start or 0, share in per mille]
     */
    public static function parseChrome(string $content, string &$error = ''): ?array
    {
        $json = json_decode($content, true, 16);
        if (!is_array($json) || !is_array($json['releases'] ?? null)) {
            $error = 'Unexpected answer (no release list)';
            return null;
        }
        $first = [];
        $full  = [];
        $share = [];
        $seen  = 0;
        foreach ($json['releases'] as $rel) {
            if (++$seen > 5000) {
                break;
            }
            if (!is_array($rel)) {
                continue;
            }
            $version = is_string($rel['version'] ?? null) ? $rel['version'] : '';
            $start   = self::time(is_array($rel['serving'] ?? null) ? ($rel['serving']['startTime'] ?? null) : null);
            if (preg_match(self::VERSION_RE, $version) !== 1 || $start === null) {
                continue;
            }
            $fraction = 1.0;
            if (array_key_exists('fraction', $rel)) {
                $f = $rel['fraction'];
                if (!(is_int($f) || is_float($f) || (is_string($f) && strlen($f) <= 20 && is_numeric($f))) || !is_finite((float) $f)) {
                    continue;
                }
                $fraction = (float) $f;
                if ($fraction <= 0.0 || $fraction > 1.0001) {
                    continue;
                }
            }
            if (!isset($first[$version]) || $start < $first[$version]) {
                $first[$version] = $start;
            }
            $share[$version] = max($share[$version] ?? 0, (int) round(min(1.0, $fraction) * 1000));
            if ($fraction >= self::FULL_FRACTION && (!isset($full[$version]) || $start < $full[$version])) {
                $full[$version] = $start;
            }
        }
        if ($first === []) {
            $error = 'Unexpected answer (no valid release)';
            return null;
        }
        $out = [];
        foreach (self::newestFirst($first) as [$version, $time]) {
            $out[] = [$version, $time, $full[$version] ?? 0, $share[$version] ?? 0];
        }
        return ['format' => self::CHROME_FORMAT, 'versions' => $out];
    }

    /**
     * edgeupdates answer:
     *   [{"Product": "Stable", "Releases": [{"Platform": "Windows", "Architecture": "x64",
     *     "ProductVersion": "142.0.3595.90", "PublishedTime": "2025-11-18T21:33:00"}, ...]}, ...]
     * Kept: channels Stable and Extended Stable (if the list has it), platforms
     * Windows, MacOS and Linux.
     *
     * @return array<string, array<string, list<array{0:string, 1:int}>>>|null channel => platform => versions
     */
    public static function parseEdge(string $content, string &$error = ''): ?array
    {
        $json = json_decode($content, true, 16);
        if (!is_array($json) || !array_is_list($json)) {
            $error = 'Unexpected answer (no product list)';
            return null;
        }
        $platforms = ['windows' => 'win', 'macos' => 'mac', 'linux' => 'linux'];
        $lists     = [];
        foreach (array_slice($json, 0, 50) as $product) {
            if (!is_array($product) || !is_string($product['Product'] ?? null) || !is_array($product['Releases'] ?? null)) {
                continue;
            }
            $channel = match (strtolower(trim($product['Product']))) {
                'stable'                      => 'stable',
                'extended', 'extended stable' => 'extended',
                default                       => null,
            };
            if ($channel === null) {
                continue;
            }
            foreach (array_slice($product['Releases'], 0, 500) as $rel) {
                if (!is_array($rel)) {
                    continue;
                }
                $platform = $platforms[strtolower((string) ($rel['Platform'] ?? ''))] ?? null;
                $version  = is_string($rel['ProductVersion'] ?? null) ? $rel['ProductVersion'] : '';
                $time     = self::time($rel['PublishedTime'] ?? null);
                if ($platform === null || preg_match(self::VERSION_RE, $version) !== 1 || $time === null) {
                    continue;
                }
                $cur = $lists[$channel][$platform][$version] ?? null;
                if ($cur === null || $time < $cur) {
                    $lists[$channel][$platform][$version] = $time;
                }
            }
        }
        if (!isset($lists['stable']['win'])) {
            $error = 'Unexpected answer (no Stable version for Windows)';
            return null;
        }
        $out = [];
        foreach ($lists as $channel => $byPlatform) {
            foreach ($byPlatform as $platform => $versions) {
                $out[$channel][$platform] = self::newestFirst($versions);
            }
        }
        return $out;
    }

    /**
     * Accepts RFC 3339 ("2026-11-23T18:00:00Z", "...+01:00", "...T21:33:00") and
     * "MM/DD/YYYY HH:MM:SS". Times before 2008 or more than a day in the future are rejected.
     */
    public static function time(mixed $value): ?int
    {
        if (!is_string($value) || strlen($value) > 40) {
            return null;
        }
        $value = trim($value);
        if (preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})?$/', $value) === 1) {
            // without zone: UTC
            $ts = strtotime(preg_match('/(?:Z|[+-]\d{2}:\d{2})$/', $value) === 1 ? $value : $value . 'Z');
        } elseif (preg_match('#^(\d{2})/(\d{2})/(\d{4}) (\d{2}):(\d{2}):(\d{2})$#', $value, $m) === 1) {
            $ts = gmmktime((int) $m[4], (int) $m[5], (int) $m[6], (int) $m[1], (int) $m[2], (int) $m[3]);
        } else {
            return null;
        }
        if ($ts === false || $ts < 1199145600 || $ts > time() + 86400) {
            return null;
        }
        return $ts;
    }

    /**
     * @param array<string, int> $first version => time
     * @return list<array{0:string, 1:int}>
     */
    private static function newestFirst(array $first): array
    {
        uksort($first, static fn (string $a, string $b): int => version_compare($b, $a));
        $out = [];
        foreach (array_slice($first, 0, self::MAX_VERSIONS, true) as $version => $time) {
            $out[] = [(string) $version, (int) $time];
        }
        return $out;
    }
}
