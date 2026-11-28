<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * CVSS base score -> severity band (FIRST / NVD scale).
 *
 *   9.0 - 10.0  critical   (shown black, blinking)
 *   7.0 -  8.9  high
 *   4.0 -  6.9  medium
 *   0.1 -  3.9  low
 *
 * CVSS v2 has no "critical" band (10.0 is "high" there), so for v2 scores the
 * result is capped at "high".
 */
final class Cvss
{
    public const CRITICAL = 'critical';
    public const HIGH     = 'high';
    public const MEDIUM   = 'medium';
    public const LOW      = 'low';
    public const NONE     = 'none';

    /** Score from which an outdated version counts as "security update missing". */
    public const HIGH_FROM = 7.0;
    public const CRITICAL_FROM = 9.0;

    public static function severity(?float $score, string $version = '3.1'): string
    {
        if ($score === null || $score <= 0) {
            return self::NONE;
        }
        if ($score >= self::CRITICAL_FROM) {
            return str_starts_with($version, '2') ? self::HIGH : self::CRITICAL;
        }
        if ($score >= self::HIGH_FROM) {
            return self::HIGH;
        }
        return $score >= 4.0 ? self::MEDIUM : self::LOW;
    }

    /**
     * Accepts only numbers between 0 and 10 (data comes from a public feed).
     */
    public static function cleanScore(mixed $value): ?float
    {
        if (!is_int($value) && !is_float($value)) {
            return null;
        }
        $score = (float) $value;
        return ($score >= 0.0 && $score <= 10.0) ? round($score, 1) : null;
    }

    /**
     * CVSS 3.0 / 3.1 base score from a vector ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H").
     * Used for the Debian / Ubuntu data, which carries vectors but no scores.
     * null = not a complete 3.x vector (CVSS 2 and 4 vectors are not calculated).
     */
    public static function scoreFromVector(string $vector): ?float
    {
        if (strlen($vector) > 200 || preg_match('#^CVSS:3\.[01]/#', $vector) !== 1) {
            return null;
        }
        $m = [];
        foreach (array_slice(explode('/', $vector), 1) as $part) {
            [$k, $v] = array_pad(explode(':', $part, 2), 2, '');
            if (isset($m[$k])) {
                return null; // a metric twice: invalid
            }
            $m[$k] = $v;
        }
        $av = ['N' => 0.85, 'A' => 0.62, 'L' => 0.55, 'P' => 0.2][$m['AV'] ?? ''] ?? null;
        $ac = ['L' => 0.77, 'H' => 0.44][$m['AC'] ?? ''] ?? null;
        $ui = ['N' => 0.85, 'R' => 0.62][$m['UI'] ?? ''] ?? null;
        $s  = $m['S'] ?? '';
        $pr = match ($m['PR'] ?? '') {
            'N' => 0.85,
            'L' => $s === 'C' ? 0.68 : 0.62,
            'H' => $s === 'C' ? 0.5 : 0.27,
            default => null,
        };
        $cia = ['H' => 0.56, 'L' => 0.22, 'N' => 0.0];
        $c = $cia[$m['C'] ?? ''] ?? null;
        $i = $cia[$m['I'] ?? ''] ?? null;
        $a = $cia[$m['A'] ?? ''] ?? null;
        if ($av === null || $ac === null || $ui === null || $pr === null || $c === null || $i === null || $a === null || !in_array($s, ['U', 'C'], true)) {
            return null;
        }
        $iss    = 1 - ((1 - $c) * (1 - $i) * (1 - $a));
        $impact = $s === 'U' ? 6.42 * $iss : 7.52 * ($iss - 0.029) - 3.25 * (($iss - 0.02) ** 15);
        if ($impact <= 0) {
            return 0.0;
        }
        $expl = 8.22 * $av * $ac * $pr * $ui;
        $base = $s === 'U' ? min($impact + $expl, 10) : min(1.08 * ($impact + $expl), 10);
        return self::roundUp($base);
    }

    /** "Round up" of CVSS 3.1 (to one decimal, without floating point surprises). */
    private static function roundUp(float $value): float
    {
        $int = (int) round($value * 100000);
        if ($int % 10000 === 0) {
            return $int / 100000.0;
        }
        return (floor($int / 10000) + 1) / 10.0;
    }

    /**
     * Severity rank for sorting (higher = worse).
     */
    public static function rank(string $severity): int
    {
        return match ($severity) {
            self::CRITICAL => 4,
            self::HIGH     => 3,
            self::MEDIUM   => 2,
            self::LOW      => 1,
            default        => 0,
        };
    }
}
