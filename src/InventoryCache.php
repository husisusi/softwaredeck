<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Short-lived cache of the big inventory aggregates (page speed).
 *
 * The overview, the computer view and the computer tab all start with the
 * same aggregate "installations per software name and version" over every
 * visible computer. On a big GLPI this is the slowest query of the plugin.
 * It is kept for TTL seconds (5 minutes), then read again from the database.
 *
 * SECURITY / PRIVACY
 *  - Only AGGREGATES (software name, version, operating system, number of
 *    computers) are cached, never computer names, users or ids.
 *  - The files live in the plugin's own data folder (GLPI_PLUGIN_DOC_DIR,
 *    outside the web root, 0750/0640, web access denied), like the feeds.
 *    Nothing leaves the server. Not in APCu: that memory can be shared with
 *    other PHP applications of the same server.
 *  - The key contains everything that decides what a user may see: the
 *    active entities (sorted) - visibility of computers in GLPI depends on
 *    the entities only - plus every filter value and the plugin version.
 *    Users with other entities never share a cache file.
 *  - A file is only accepted when its kind and key match and the data has
 *    the expected shape; anything else is rebuilt from the database.
 *  - Old files are deleted while writing; uninstall removes the folder.
 */
final class InventoryCache
{
    public const TTL       = 300;
    public const MAX_FILES = 200;
    private const PREFIX   = 'inv-';
    private const OWN_RE   = '/^inv-[0-9a-f]{64}\.json$/';
    private const MAX_BYTES = 64 * 1024 * 1024;

    /** Result of the last remember() call: unix time the data was built. */
    private static int $builtAt = 0;

    /**
     * @param string                $kind      short name of the aggregate ("versions", "distro")
     * @param array<string, mixed>  $keyParts  filter values that change the result
     * @param callable(): list<array<string, mixed>> $build reads the database
     * @return list<array<string, mixed>>
     */
    public static function remember(string $kind, array $keyParts, callable $build, bool $refresh = false): array
    {
        $key  = self::key($kind, $keyParts);
        $path = self::path($key);
        $now  = time();
        if (!$refresh && Settings::get('inventory_cache') !== false) {
            $cached = self::read($path, $kind, $key, $now);
            if ($cached !== null) {
                return $cached;
            }
        }
        $rows = $build();
        self::$builtAt = $now;
        if (Settings::get('inventory_cache') !== false) {
            $json = json_encode(['kind' => $kind, 'key' => $key, 'built' => $now, 'rows' => $rows],
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
            if (is_string($json) && strlen($json) <= self::MAX_BYTES && DataDir::write($path, $json)) {
                self::cleanup($now, basename($path));
            }
        }
        return $rows;
    }

    /** When the data of the last remember() call was read from the database (for "as of"). */
    public static function builtAt(): int
    {
        return self::$builtAt;
    }

    /**
     * Cache key: kind, plugin version, the user's visibility and the filters.
     *
     * @param array<string, mixed> $keyParts
     */
    public static function key(string $kind, array $keyParts): string
    {
        $entities = array_values(array_unique(array_map('intval', (array) ($_SESSION['glpiactiveentities'] ?? []))));
        sort($entities);
        ksort($keyParts);
        return hash('sha256', (string) json_encode([
            'kind'     => $kind,
            'version'  => defined('PLUGIN_SOFTWAREDECK_VERSION') ? PLUGIN_SOFTWAREDECK_VERSION : '',
            'entities' => $entities,
            'filters'  => $keyParts,
        ]));
    }

    /** Deletes every cache file (settings page "refresh", tests). */
    public static function clear(): void
    {
        $dir = Settings::getDataDir();
        foreach (scandir($dir) ?: [] as $name) {
            DataDir::delete($dir, $name, self::OWN_RE);
        }
    }

    private static function path(string $key): string
    {
        return Settings::getDataDir() . DIRECTORY_SEPARATOR . self::PREFIX . $key . '.json';
    }

    /**
     * @return list<array<string, mixed>>|null
     */
    private static function read(string $path, string $kind, string $key, int $now): ?array
    {
        clearstatcache(true, $path);
        $mtime = @filemtime($path);
        $size  = @filesize($path);
        if ($mtime === false || $size === false || $size > self::MAX_BYTES || $mtime < $now - self::TTL || $mtime > $now + 60) {
            return null;
        }
        $raw = json_decode((string) @file_get_contents($path), true);
        if (!is_array($raw) || ($raw['kind'] ?? null) !== $kind || ($raw['key'] ?? null) !== $key
            || !is_int($raw['built'] ?? null) || !is_array($raw['rows'] ?? null) || !array_is_list($raw['rows'])) {
            return null;
        }
        foreach ($raw['rows'] as $row) {
            if (!is_array($row) || !is_string($row['software'] ?? null) || !is_string($row['version'] ?? null)
                || !is_int($row['computers'] ?? null)
                || (array_key_exists('os', $row) && !is_string($row['os']))
                || (array_key_exists('osversion', $row) && !is_string($row['osversion']))) {
                return null;
            }
        }
        self::$builtAt = $raw['built'];
        return $raw['rows'];
    }

    /** Removes cache files older than two TTLs and keeps at most MAX_FILES. */
    private static function cleanup(int $now, string $keep): void
    {
        $dir   = Settings::getDataDir();
        $files = [];
        foreach (scandir($dir) ?: [] as $name) {
            if (!self::isOwn($name) || $name === $keep) {
                continue;
            }
            $mtime = @filemtime($dir . DIRECTORY_SEPARATOR . $name);
            if ($mtime === false || $mtime < $now - 2 * self::TTL) {
                DataDir::delete($dir, $name, self::OWN_RE);
                continue;
            }
            $files[$name] = $mtime;
        }
        if (count($files) >= self::MAX_FILES) {
            asort($files);
            foreach (array_slice(array_keys($files), 0, count($files) - self::MAX_FILES + 1) as $name) {
                DataDir::delete($dir, $name, self::OWN_RE);
            }
        }
    }

    private static function isOwn(string $name): bool
    {
        return preg_match(self::OWN_RE, $name) === 1;
    }
}
