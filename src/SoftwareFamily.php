<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Groups software whose name contains its version, e.g.
 * "7-Zip 23.01 (x64)" and "7-Zip 24.09 (x64)" -> "7-Zip (x64)".
 *
 * Deliberately conservative: only tokens with at least one dot are removed
 * ("23.01", "v1.2.3", "128.5.0esr"), so "Office 2016" or "Java 8" stay apart.
 */
final class SoftwareFamily
{
    public static function of(string $name): string
    {
        // "Java 8 Update 201 (64-bit)" -> "Java 8 Update (64-bit)": every update of a Java line is one family
        $name   = preg_replace('/^(Java(?:\(TM\))?\s+\d+\s+Update)\s+\d+\b/iu', '$1', $name) ?? $name;
        // installer builds after the version: "OpenVPN 2.6.7-I001 amd64" -> "OpenVPN amd64"
        $family = preg_replace('/(?<=\s|^)v?\d+(?:\.\d+)+[a-z]*(?:-I\d{3})?(?=\s|$|\))/iu', '', $name) ?? $name;
        $family = preg_replace('/\(\s*\)/u', '', $family) ?? $family;
        $family = preg_replace('/\s{2,}/u', ' ', $family) ?? $family;
        $family = trim($family, " -");
        return $family !== '' ? $family : $name;
    }

    /** Architecture / installer words that make no other product ("(x64 edition)", "amd64", "64-bit"). */
    private const ARCH = '(?:x64|x86|x86[-_]64|amd64|arm64|aarch64|win64|win32|ia32|i386|(?:64|32)[- ]?bit)';

    /**
     * Product of a family without architecture / installer marks: the EXE installer of 7-Zip
     * is "7-Zip (x64)", the MSI "7-Zip (x64 edition)", both are 7-Zip ("7-zip"). Families of
     * one product share the newest version in GLPI as their reference. Lower case.
     */
    public static function product(string $family): string
    {
        $a = self::ARCH;
        $p = mb_strtolower($family);
        // "(x64 edition)", "(64-bit)", "(64-bit x64)", "(x86 en-US)"
        $p = preg_replace('/\(\s*' . $a . '(?:[\s,]+(?:' . $a . '|edition|version|installer|msi|exe|[a-z]{2}(?:-[a-z]{2})?))*\s*\)/u', ' ', $p) ?? $p;
        // trailing / standalone words: "OpenVPN amd64", "Wireshark 64-bit", "x64 edition"
        $p = preg_replace('/(?<=\s|^)' . $a . '(?:\s+edition)?(?=\s|$)/u', ' ', $p) ?? $p;
        $p = preg_replace('/\s{2,}/u', ' ', $p) ?? $p;
        $p = trim($p, " -");
        return $p !== '' ? $p : mb_strtolower($family);
    }

    /**
     * Version written in the name ("7-Zip 23.01 (x64)" -> "23.01"), or null.
     * Used when GLPI has no version for an installation.
     */
    public static function versionFromName(string $name): ?string
    {
        return preg_match('/(?<=\s|^)v?(\d+(?:\.\d+)+[a-z]*)(?=\s|$|\))/iu', $name, $m) === 1 ? $m[1] : null;
    }

    /**
     * Version to use for a row: GLPI's version, else the one in the name.
     */
    public static function effectiveVersion(string $name, string $version): string
    {
        $version = trim($version);
        return $version !== '' ? $version : (self::versionFromName($name) ?? '');
    }

    /**
     * First word of the family (before any parenthesis), used as a SQL LIKE prefix to
     * find all members of a family. Never empty.
     */
    public static function searchPrefix(string $family): string
    {
        // The version can sit in the MIDDLE of a name ("Wireshark 3.4.9 64-bit" -> family
        // "Wireshark 64-bit", "OpenVPN 2.6.7-I001 amd64" -> "OpenVPN amd64", "R 4.3.1 for Windows"
        // -> "R for Windows"): only the FIRST word is sure to come before it. The exact family
        // check afterwards (of() === family) keeps only the right names.
        $head   = trim(explode('(', $family, 2)[0]);
        $words  = preg_split('/\s+/u', $head, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $prefix = (string) ($words[0] ?? '');
        return $prefix !== '' ? $prefix : $family;
    }
}
