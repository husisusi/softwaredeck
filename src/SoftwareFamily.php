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
        $family = preg_replace('/(?<=\s|^)v?\d+(?:\.\d+)+[a-z]*(?=\s|$|\))/iu', '', $name) ?? $name;
        $family = preg_replace('/\(\s*\)/u', '', $family) ?? $family;
        $family = preg_replace('/\s{2,}/u', ' ', $family) ?? $family;
        $family = trim($family, " -");
        return $family !== '' ? $family : $name;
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
     * Text before the first removed version / parenthesis, used as a SQL
     * LIKE prefix to find all members of a family. Never empty.
     */
    public static function searchPrefix(string $family): string
    {
        $prefix = trim(explode('(', $family, 2)[0]);
        return $prefix !== '' ? $prefix : $family;
    }
}
