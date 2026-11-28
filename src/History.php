<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * History of the overview KPIs: one point per day, so progress (or
 * the lack of it) becomes visible.
 *
 * - stored as a small JSON file in the plugin data folder, never in the GLPI database
 * - only counts, no software names, versions or computers
 * - one series per entity scope (users see different entities), recorded when
 *   the overview is opened WITHOUT filters; the last value of a day wins
 * - limits: MAX_POINTS points per scope, MAX_SCOPES scopes, validated on every read
 */
final class History
{
    public const FILE       = 'history.json';
    public const MAX_POINTS = 400;
    public const MAX_SCOPES = 30;

    /** KPI keys that are stored, shortest names to keep the file small. */
    public const FIELDS = ['n', 'cur', 'out', 'vuln', 'red', 'acc', 'unk', 'crit', 'kev'];

    /** Scope of the entities a user sees (no ids in clear text). */
    public static function scope(array $entityIds): string
    {
        $ids = array_values(array_unique(array_map('intval', $entityIds)));
        sort($ids);
        return substr(hash('sha256', 'sd|' . implode(',', $ids)), 0, 16);
    }

    /**
     * Stores today's values of the overview KPIs.
     *
     * @param array<string, int> $kpi ReportBuilder::buildOverview()['kpi']
     */
    public static function record(string $scope, array $kpi, int $now, ?string $dir = null): bool
    {
        if (preg_match('/^[a-f0-9]{16}$/', $scope) !== 1 || (int) ($kpi['installations'] ?? 0) <= 0) {
            return false;
        }
        $point = ['d' => date('Y-m-d', $now)] + self::point($kpi);
        $dir ??= Settings::getDataDir();
        if (!DataDir::prepare($dir)) {
            return false;
        }
        $lock = @fopen($dir . DIRECTORY_SEPARATOR . self::FILE . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            return false; // somebody else is writing; the next page view records it
        }
        try {
            $all  = self::loadAll($dir);
            $list = $all[$scope] ?? [];
            $last = $list[count($list) - 1] ?? null;
            if ($last !== null && $last === $point) {
                return true; // nothing changed
            }
            if ($last !== null && $last['d'] === $point['d']) {
                $list[count($list) - 1] = $point;
            } elseif ($last === null || $last['d'] < $point['d']) {
                $list[] = $point;
            } else {
                return false; // clock went backwards: never rewrite the past
            }
            $all[$scope] = array_slice($list, -self::MAX_POINTS);
            if (count($all) > self::MAX_SCOPES) {
                // drop the scopes that were not updated for the longest time
                uasort($all, static fn (array $a, array $b): int => strcmp($b[count($b) - 1]['d'], $a[count($a) - 1]['d']));
                $all = array_slice($all, 0, self::MAX_SCOPES, true);
            }
            $json = json_encode($all, JSON_UNESCAPED_SLASHES);
            return $json !== false && DataDir::write($dir . DIRECTORY_SEPARATOR . self::FILE, $json);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /**
     * Points of one scope within the last $days days, oldest first.
     *
     * @return list<array<string, int|string>>
     */
    public static function series(string $scope, int $days, int $now, ?string $dir = null): array
    {
        $from = date('Y-m-d', $now - max(1, $days) * 86400);
        $list = self::loadAll($dir ?? Settings::getDataDir())[$scope] ?? [];
        return array_values(array_filter($list, static fn (array $p): bool => $p['d'] >= $from));
    }

    /**
     * Small line chart for one measure (pure geometry, the template draws it).
     * x = real distance in days (gaps stay visible), y from 0 to a rounded maximum.
     *
     * @param list<array<string, int|string>> $points
     * @param callable(array<string, int|string>): float $value
     * @return array{path:string, dots:list<array{x:float, y:float, label:string}>, last:?array{x:float, y:float}, ymax:float,
     *               first_date:string, last_date:string, current:?float, delta:?float, table:list<array{0:string, 1:float}>}
     */
    public static function chart(array $points, callable $value, ?float $fixedMax = null): array
    {
        $w = 300.0; $h = 90.0; $left = 34.0; $right = 6.0; $top = 8.0; $bottom = 20.0;
        $out = ['path' => '', 'dots' => [], 'last' => null, 'ymax' => 0.0, 'first_date' => '', 'last_date' => '',
                'current' => null, 'delta' => null, 'table' => []];
        if ($points === []) {
            return $out;
        }
        $vals = [];
        foreach ($points as $p) {
            $vals[] = [(string) $p['d'], round($value($p), 1)];
        }
        $max = $fixedMax ?? self::niceMax(max(array_column($vals, 1)));
        $t0  = strtotime($vals[0][0] . ' 00:00:00') ?: 0;
        $t1  = strtotime($vals[count($vals) - 1][0] . ' 00:00:00') ?: $t0;
        $span = max(1, $t1 - $t0);
        $path = '';
        foreach ($vals as $k => [$d, $v]) {
            $t = strtotime($d . ' 00:00:00') ?: $t0;
            $x = count($vals) === 1 ? $w - $right : $left + ($t - $t0) / $span * ($w - $left - $right);
            $y = $top + (1 - ($max > 0 ? min($v, $max) / $max : 0)) * ($h - $top - $bottom);
            $x = round($x, 1);
            $y = round($y, 1);
            $path .= ($k === 0 ? 'M' : 'L') . $x . ' ' . $y;
            $out['dots'][] = ['x' => $x, 'y' => $y, 'label' => $d . ': ' . self::fmt($v)];
            $out['last'] = ['x' => $x, 'y' => $y];
        }
        $out['path']       = $path;
        $out['ymax']       = $max;
        $out['first_date'] = $vals[0][0];
        $out['last_date']  = $vals[count($vals) - 1][0];
        $out['current']    = $vals[count($vals) - 1][1];
        $out['delta']      = count($vals) > 1 ? round($vals[count($vals) - 1][1] - $vals[0][1], 1) : null;
        $out['table']      = $vals;
        return $out;
    }

    // ------------------------------------------------------------------ internals

    /** @return array<string, int> */
    private static function point(array $kpi): array
    {
        $n = static fn (string $k): int => max(0, min(1000000000, (int) ($kpi[$k] ?? 0)));
        return [
            'n'    => $n('installations'),
            'cur'  => $n('current'),
            'out'  => $n('outdated'),
            'vuln' => $n('current_vuln'),
            'red'  => $n('red'),
            'acc'  => $n('accepted'),
            'unk'  => $n('unknown'),
            'crit' => $n('cve_critical'),
            'kev'  => $n('cve_installations'),
        ];
    }

    /** @return array<string, list<array<string, int|string>>> */
    private static function loadAll(string $dir): array
    {
        $path = $dir . DIRECTORY_SEPARATOR . self::FILE;
        if (!is_readable($path) || filesize($path) > 4 * 1024 * 1024) {
            return [];
        }
        $raw = json_decode((string) file_get_contents($path), true);
        if (!is_array($raw)) {
            return [];
        }
        $out = [];
        foreach (array_slice($raw, 0, self::MAX_SCOPES, true) as $scope => $list) {
            if (!is_string($scope) || preg_match('/^[a-f0-9]{16}$/', $scope) !== 1 || !is_array($list)) {
                continue;
            }
            $clean = [];
            $prev  = '';
            foreach (array_slice($list, -self::MAX_POINTS) as $p) {
                if (!is_array($p) || !is_string($p['d'] ?? null) || preg_match('/^\d{4}-\d{2}-\d{2}$/', $p['d']) !== 1 || $p['d'] <= $prev) {
                    continue;
                }
                $pt = ['d' => $p['d']];
                foreach (self::FIELDS as $f) {
                    $pt[$f] = is_int($p[$f] ?? null) ? max(0, min(1000000000, $p[$f])) : 0;
                }
                $clean[] = $pt;
                $prev    = $p['d'];
            }
            if ($clean !== []) {
                $out[$scope] = $clean;
            }
        }
        return $out;
    }

    private static function niceMax(float $v): float
    {
        if ($v <= 0) {
            return 1.0;
        }
        $mag = 10 ** floor(log10($v));
        foreach ([1, 2, 5, 10] as $m) {
            if ($v <= $m * $mag) {
                return (float) ($m * $mag);
            }
        }
        return (float) (10 * $mag);
    }

    private static function fmt(float $v): string
    {
        return fmod($v, 1.0) === 0.0 ? (string) (int) $v : number_format($v, 1, '.', '');
    }
}
