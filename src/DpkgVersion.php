<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Version comparison exactly like dpkg (Debian Policy 5.6.12), used for the
 * Debian / Ubuntu packages.
 *
 *   [epoch:]upstream_version[-debian_revision]
 *
 * - the epoch is a number, missing = 0
 * - the revision is the part after the LAST hyphen, missing = "" (same as "0")
 * - letters sort before other characters, "~" sorts before everything,
 *   even before the end of the text: 1.0~rc1 < 1.0 < 1.0+deb12u1 < 1.0a
 *
 * Why not version_compare(): "1:8.9p1-3ubuntu0.18" vs "1:8.9p1-3ubuntu0.16"
 * or "2.36-9+deb12u10" vs "2.36-9+deb12u9" need the Debian rules.
 */
final class DpkgVersion
{
    /** Longest version text that is compared (GLPI field: 255). */
    public const MAX_LENGTH = 200;

    /**
     * Splits a version. null = not a valid Debian version.
     *
     * @return array{0:int, 1:string, 2:string}|null [epoch, upstream, revision]
     */
    public static function parse(string $version): ?array
    {
        $version = trim($version);
        if ($version === '' || strlen($version) > self::MAX_LENGTH) {
            return null;
        }
        if (preg_match('/^[A-Za-z0-9.+~:\-]+$/', $version) !== 1) {
            return null;
        }
        $epoch = 0;
        $colon = strpos($version, ':');
        if ($colon !== false) {
            $e = substr($version, 0, $colon);
            if ($e === '' || !ctype_digit($e) || strlen($e) > 9) {
                return null;
            }
            $epoch   = (int) $e;
            $version = substr($version, $colon + 1);
        }
        $revision = '';
        $dash     = strrpos($version, '-');
        if ($dash !== false) {
            $revision = substr($version, $dash + 1);
            $version  = substr($version, 0, $dash);
            if ($revision === '' || str_contains($revision, ':')) {
                return null;
            }
        }
        // the upstream version must start with a digit and has no colon left
        if ($version === '' || !ctype_digit($version[0]) || str_contains($version, ':')) {
            return null;
        }
        return [$epoch, $version, $revision];
    }

    public static function isValid(string $version): bool
    {
        return self::parse($version) !== null;
    }

    /**
     * <0 if $a is older than $b, 0 if equal, >0 if newer.
     * null when one of them is not a valid Debian version.
     */
    public static function compare(string $a, string $b): ?int
    {
        $pa = self::parse($a);
        $pb = self::parse($b);
        if ($pa === null || $pb === null) {
            return null;
        }
        if ($pa[0] !== $pb[0]) {
            return $pa[0] <=> $pb[0];
        }
        $c = self::verrevcmp($pa[1], $pb[1]);
        if ($c !== 0) {
            return $c;
        }
        return self::verrevcmp($pa[2], $pb[2]);
    }

    /**
     * The comparison loop of dpkg (lib/dpkg/version.c, verrevcmp).
     */
    private static function verrevcmp(string $a, string $b): int
    {
        $i = 0;
        $j = 0;
        $la = strlen($a);
        $lb = strlen($b);
        while ($i < $la || $j < $lb) {
            $firstDiff = 0;
            // non-digit part, character by character
            while (($i < $la && !ctype_digit($a[$i])) || ($j < $lb && !ctype_digit($b[$j]))) {
                $ac = self::order($i < $la ? $a[$i] : '');
                $bc = self::order($j < $lb ? $b[$j] : '');
                if ($ac !== $bc) {
                    return $ac <=> $bc;
                }
                $i++;
                $j++;
            }
            // digit part: leading zeros do not count
            while ($i < $la && $a[$i] === '0') {
                $i++;
            }
            while ($j < $lb && $b[$j] === '0') {
                $j++;
            }
            while ($i < $la && $j < $lb && ctype_digit($a[$i]) && ctype_digit($b[$j])) {
                if ($firstDiff === 0) {
                    $firstDiff = ord($a[$i]) - ord($b[$j]);
                }
                $i++;
                $j++;
            }
            if ($i < $la && ctype_digit($a[$i])) {
                return 1;  // more digits = bigger number
            }
            if ($j < $lb && ctype_digit($b[$j])) {
                return -1;
            }
            if ($firstDiff !== 0) {
                return $firstDiff <=> 0;
            }
        }
        return 0;
    }

    /** Sort weight of one character: "~" < end < digit < letters < other signs. */
    private static function order(string $c): int
    {
        if ($c === '') {
            return 0;
        }
        if (ctype_digit($c)) {
            return 0;
        }
        if (ctype_alpha($c)) {
            return ord($c);
        }
        if ($c === '~') {
            return -1;
        }
        return ord($c) + 256;
    }
}
