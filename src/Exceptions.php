<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Accepted risks ("exceptions").
 *
 * An administrator can accept a version (or all versions) of a software for a
 * limited time with a reason, e.g. "old Java needed by the payroll program,
 * replacement ordered". The version is then shown in blue "accepted until ...".
 *
 * Safety rules:
 *  - only users with the right Setup > Change may create or remove exceptions
 *  - stored as a JSON file in the plugin data folder, never in the GLPI database
 *  - every exception ends: at most MAX_DAYS days, expired ones have no effect
 *  - an exception never covers an actively exploited vulnerability (CISA KEV),
 *    and it becomes void when a more serious vulnerability (CVSS >= 7.0, higher
 *    than at the time of acceptance) appears: the risk that was accepted has changed
 *  - the file is validated on every read; a manipulated file cannot inject markup
 *    (Twig escapes) or unlimited data (size and count limits)
 */
final class Exceptions
{
    public const FILE       = 'exceptions.json';
    public const MAX        = 200;
    public const MAX_DAYS   = 180;
    public const MAX_REASON = 300;
    public const ALL_VERSIONS = '*';

    /**
     * Valid exceptions from the file (expired ones included, see active()).
     *
     * @return list<array{id:string, software:string, version:string, reason:string, until:string, max_cvss:?float, user:string, created:string}>
     */
    public static function load(?string $dir = null): array
    {
        $path = ($dir ?? Settings::getDataDir()) . DIRECTORY_SEPARATOR . self::FILE;
        if (!is_readable($path) || filesize($path) > 512 * 1024) {
            return [];
        }
        $raw = json_decode((string) file_get_contents($path), true);
        if (!is_array($raw)) {
            return [];
        }
        $out = [];
        foreach (array_slice($raw, 0, self::MAX) as $e) {
            $clean = is_array($e) ? self::clean($e) : null;
            if ($clean !== null) {
                $out[] = $clean;
            }
        }
        return $out;
    }

    /**
     * Exceptions that are still valid at $now.
     *
     * @param list<array<string, mixed>> $list
     * @return list<array<string, mixed>>
     */
    public static function active(array $list, int $now): array
    {
        $today = gmdate('Y-m-d', $now);
        return array_values(array_filter($list, static fn (array $e): bool => $e['until'] >= $today));
    }

    /**
     * Validates and stores a new exception. Returns the error text or '' on success.
     *
     * @param array{software?:mixed, version?:mixed, reason?:mixed, until?:mixed} $input
     */
    public static function add(array $input, string $user, ?float $maxCvss, int $now, ?string $dir = null): string
    {
        $software = self::text($input['software'] ?? '', 255);
        $version  = self::text($input['version'] ?? '', 100);
        $reason   = self::text($input['reason'] ?? '', self::MAX_REASON);
        $until    = is_string($input['until'] ?? null) ? trim($input['until']) : '';
        if ($software === '' || $version === '') {
            return __('Software or version missing.', 'softwaredeck');
        }
        if (mb_strlen($reason) < 5) {
            return __('Please give a reason (at least 5 characters).', 'softwaredeck');
        }
        if (!self::isDate($until) || $until < gmdate('Y-m-d', $now) || $until > gmdate('Y-m-d', $now + self::MAX_DAYS * 86400)) {
            return sprintf(__('The end date must be between today and %d days from now.', 'softwaredeck'), self::MAX_DAYS);
        }
        $entry = [
            'id'       => bin2hex(random_bytes(8)),
            'software' => $software,
            'version'  => $version,
            'reason'   => $reason,
            'until'    => $until,
            'max_cvss' => $maxCvss !== null ? round(max(0.0, min(10.0, $maxCvss)), 1) : null,
            'user'     => self::text($user, 100),
            'created'  => gmdate('Y-m-d H:i', $now),
        ];
        return self::change(static function (array $list) use ($entry, $now): array|string {
            // expired entries older than 90 days are cleaned up on the way
            $keep = array_values(array_filter($list, static fn (array $e): bool => $e['until'] >= gmdate('Y-m-d', $now - 90 * 86400)));
            if (count($keep) >= self::MAX) {
                return sprintf(__('At most %d exceptions are possible.', 'softwaredeck'), self::MAX);
            }
            $keep[] = $entry;
            return $keep;
        }, $dir);
    }

    /** Removes an exception. Returns the error text or '' on success. */
    public static function remove(string $id, ?string $dir = null): string
    {
        if (preg_match('/^[a-f0-9]{16}$/', $id) !== 1) {
            return __('Unknown exception.', 'softwaredeck');
        }
        return self::change(static function (array $list) use ($id): array|string {
            $new = array_values(array_filter($list, static fn (array $e): bool => $e['id'] !== $id));
            return count($new) === count($list) ? __('Unknown exception.', 'softwaredeck') : $new;
        }, $dir);
    }

    /**
     * The exception that applies to a version, or null.
     *
     * @param list<array<string, mixed>> $active
     * @return array<string, mixed>|null
     */
    public static function find(array $active, string $software, string $version): ?array
    {
        $exact = null;
        $all   = null;
        foreach ($active as $e) {
            // exact: "Git" (Windows) and "git" (Debian package) are different software
            if ($e['software'] !== $software) {
                continue;
            }
            if ($e['version'] === $version) {
                $exact = $e;
            } elseif ($e['version'] === self::ALL_VERSIONS) {
                $all = $e;
            }
        }
        return $exact ?? $all;
    }

    // ------------------------------------------------------------------ internals

    /**
     * Read-modify-write under a file lock (no lost update when two admins save at once).
     *
     * @param callable(list<array<string, mixed>>): (list<array<string, mixed>>|string) $fn
     */
    private static function change(callable $fn, ?string $dir): string
    {
        $dir ??= Settings::getDataDir();
        if (!DataDir::prepare($dir)) {
            return __('Unable to create the plugin data folder.', 'softwaredeck');
        }
        $lock = @fopen($dir . DIRECTORY_SEPARATOR . self::FILE . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            return __('The exception list is locked, please try again.', 'softwaredeck');
        }
        try {
            $result = $fn(self::load($dir));
            if (is_string($result)) {
                return $result;
            }
            $json = json_encode(array_values($result), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if ($json === false || !DataDir::write($dir . DIRECTORY_SEPARATOR . self::FILE, $json)) {
                return __('Unable to write the exception list.', 'softwaredeck');
            }
            return '';
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** @return array<string, mixed>|null */
    private static function clean(array $e): ?array
    {
        $id = is_string($e['id'] ?? null) ? $e['id'] : '';
        $software = self::text($e['software'] ?? '', 255);
        $version  = self::text($e['version'] ?? '', 100);
        $until    = is_string($e['until'] ?? null) ? $e['until'] : '';
        if (preg_match('/^[a-f0-9]{16}$/', $id) !== 1 || $software === '' || $version === '' || !self::isDate($until)) {
            return null;
        }
        $cvss = $e['max_cvss'] ?? null;
        return [
            'id'       => $id,
            'software' => $software,
            'version'  => $version,
            'reason'   => self::text($e['reason'] ?? '', self::MAX_REASON),
            'until'    => $until,
            'max_cvss' => is_int($cvss) || is_float($cvss) ? round(max(0.0, min(10.0, (float) $cvss)), 1) : null,
            'user'     => self::text($e['user'] ?? '', 100),
            'created'  => preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/', (string) ($e['created'] ?? '')) === 1 ? (string) $e['created'] : '',
        ];
    }

    private static function isDate(string $s): bool
    {
        if (preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $s, $m) !== 1) {
            return false;
        }
        return checkdate((int) $m[2], (int) $m[3], (int) $m[1]);
    }

    /** Single-line text without control characters, length limited. */
    private static function text(mixed $value, int $max): string
    {
        if (!is_string($value)) {
            return '';
        }
        $value = (string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $value);
        return mb_substr(trim($value), 0, $max);
    }
}
