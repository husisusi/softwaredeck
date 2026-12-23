<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Version numbers as integer lists, for exact comparison with the version
 * ranges of the vulnerability database.
 *
 * PHP's version_compare() is not used on purpose: it treats "21" as older
 * than "21.0" and "21.0.0", which would give wrong results for ranges.
 * Here missing parts count as 0, so "21" == "21.0.0".
 *
 * Styles:
 *  - default: first dotted number, optional single trailing letter
 *             ("1.1.1w" -> [1,1,1,23], "9.2p1" -> [9,2], "128.5.0esr" -> [128,5,0]).
 *             A Debian/RPM epoch ("2:8.2.7-1") is removed first.
 *  - python:  like default, plus the Windows installer notation 3.12.1150.0 -> 3.12.1.
 *  - java:    major.minor.update, old and new notations are unified:
 *             "1.8.0_391", "8u391", "8.0.3910.11" (Oracle MSI), "8.0.392.8"
 *             (Temurin MSI) -> [8,0,391 or 392];  "17.0.9+9", "17.0.9.9" -> [17,0,9].
 *             Java 9 and newer can have a fourth number, the patch release
 *             (JEP 322: "17.0.21.1+2" = 17.0.21 patch 1, build 2) -> [17,0,21,1].
 *             It counts when a "+" follows it, or when the text comes from the
 *             vendor or the vulnerability data ($upstream). Without that it is
 *             read as an installer build number ("17.0.9.9" = 17.0.9 build 9, Temurin
 *             MSI), which errs on the safe side (older, so rather affected).
 */
final class VersionUtil
{
    public const STYLE_DEFAULT = 'default';
    public const STYLE_JAVA    = 'java';
    public const STYLE_PYTHON  = 'python';

    /**
     * @return list<int>|null null when the text contains no usable version
     */
    public static function parse(string $version, string $style = self::STYLE_DEFAULT, bool $upstream = false): ?array
    {
        $v = trim($version);
        if ($v === '' || strlen($v) > 120) {
            return null;
        }
        // Debian / RPM epoch: "1:2.39.2-1.1" -> "2.39.2-1.1"
        $v = (string) preg_replace('/^\d+:(?=\d)/', '', $v);

        if ($style === self::STYLE_JAVA) {
            return self::javaParts($v, $upstream)[0] ?? null;
        }

        if (preg_match('/\d+(?:\.\d+)*/', $v, $m, PREG_OFFSET_CAPTURE) !== 1) {
            return null;
        }
        $parts = self::ints($m[0][0], '.');
        if ($parts === null) {
            return null;
        }
        // Python MSI installers write 3.12.1150.0 for 3.12.1 (patch * 1000 + release level)
        if ($style === self::STYLE_PYTHON && isset($parts[2]) && $parts[2] >= 1000) {
            $parts[2] = intdiv($parts[2], 1000);
            $parts    = array_slice($parts, 0, 3);
        }
        // OpenSSL style: one trailing letter is one more part (1.1.1w > 1.1.1v)
        $rest = substr($v, $m[0][1] + strlen($m[0][0]));
        if (preg_match('/^([a-z])(?![a-z0-9])/i', $rest, $l) === 1) {
            $parts[] = ord(strtolower($l[1])) - 96;
        }
        return $parts;
    }

    /**
     * @param list<int> $a
     * @param list<int> $b
     */
    public static function compare(array $a, array $b): int
    {
        $n = max(count($a), count($b));
        for ($i = 0; $i < $n; $i++) {
            $x = $a[$i] ?? 0;
            $y = $b[$i] ?? 0;
            if ($x !== $y) {
                return $x <=> $y;
            }
        }
        return 0;
    }

    /**
     * Human readable form of parsed parts ("8u391" for old Java, else dotted).
     *
     * @param list<int> $parts
     */
    public static function format(array $parts, string $style = self::STYLE_DEFAULT): string
    {
        if ($style === self::STYLE_JAVA && ($parts[0] ?? 0) === 8 && ($parts[1] ?? 0) === 0 && isset($parts[2])) {
            return '8u' . $parts[2];
        }
        return implode('.', $parts);
    }

    /**
     * How many parts of the version were really written: "17" = 1,
     * "17.0.9" = 3, "8u391" = 3. Java versions are padded to three parts for
     * comparing, so their precision has to be counted separately: "17" must
     * not be treated as "17.0.0" when asking which vulnerabilities apply.
     */
    public static function precision(string $version, string $style = self::STYLE_DEFAULT): int
    {
        $parts = self::parse($version, $style);
        if ($parts === null) {
            return 0;
        }
        if ($style !== self::STYLE_JAVA) {
            return count($parts);
        }
        return self::javaParts((string) preg_replace('/^\d+:(?=\d)/', '', trim($version)))[1] ?? 0;
    }

    /** Java reading as dotted version ("8.0.2010.9" -> "8.0.201", "8u511" -> "8.0.511"), null if unreadable. */
    public static function javaDotted(string $version): ?string
    {
        $p = self::parse($version, self::STYLE_JAVA);
        return $p === null ? null : implode('.', $p);
    }

    /**
     * The installed version with the patch release taken from the software name.
     * Windows installers often write "17.0.21.1" or "17.0.21.2" as version, which can
     * not be told apart from a build number; the name "Microsoft Build of OpenJDK
     * 17.0.21.1+2 (x64)" can. Used only when the first three numbers are the same
     * and the version itself has no patch release; otherwise the version is returned.
     */
    public static function javaWithPatch(string $version, string $name): string
    {
        if (preg_match('/(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,4})\.(\d{1,4})\+\d{1,4}(?![\d.])/', $name, $m) !== 1
            || (int) $m[1] < 9) {
            return $version;
        }
        $own = self::parse($version, self::STYLE_JAVA);
        if ($own === null || count($own) !== 3 || $own !== [(int) $m[1], (int) $m[2], (int) $m[3]]) {
            return $version;
        }
        return $m[0];
    }

    /**
     * Java notations (see class comment). Result has 3 parts, or 4 with a patch release.
     *
     * @return array{0:list<int>, 1:int}|null padded parts and the number of parts that were written
     */
    private static function javaParts(string $v, bool $upstream = false): ?array
    {
        if (preg_match('/^(?:jdk|jre)?[-_ ]?(\d+)u(\d+)/i', $v, $m) === 1) {
            return [[(int) $m[1], 0, (int) $m[2]], 3];
        }
        if (preg_match('/\d+(?:[._]\d+)*/', $v, $m, PREG_OFFSET_CAPTURE) !== 1) {
            return null;
        }
        $parts = self::ints($m[0][0], '._');
        if ($parts === null) {
            return null;
        }
        $plus = substr($v, $m[0][1] + strlen($m[0][0]), 1) === '+';
        // legacy "1.8.0_391" means Java 8 update 391
        if ($parts[0] === 1 && count($parts) >= 2 && $parts[1] >= 5 && $parts[1] <= 8) {
            array_shift($parts);
        }
        // Oracle Windows installer: 8.0.<update * 10 + build digit>
        if ($parts[0] === 8 && isset($parts[2]) && $parts[2] >= 1000) {
            $parts[2] = intdiv($parts[2], 10);
        }
        // Java 8 has no minor versions: "8.121" / "1.8.121" means update 121 (8u121), not 8.121.0
        if ($parts[0] === 8 && isset($parts[1]) && $parts[1] >= 1) {
            $parts = [8, 0, $parts[1]];
        }
        $written = count($parts);
        // JEP 322 patch release ("17.0.21.1+2", or "17.0.21.1" in vendor / CVE data)
        if ($parts[0] >= 9 && $written >= 4 && ($plus || $upstream)) {
            return [array_slice($parts, 0, 4), $written];
        }
        return [array_slice(array_pad($parts, 3, 0), 0, 3), $written];
    }

    /**
     * @return list<int>|null
     */
    private static function ints(string $text, string $separators): ?array
    {
        $out = [];
        foreach (preg_split('/[' . preg_quote($separators, '/') . ']/', $text) ?: [] as $piece) {
            if ($piece === '' || strlen($piece) > 9) {
                return null;
            }
            $out[] = (int) $piece;
        }
        return $out === [] ? null : $out;
    }
}
