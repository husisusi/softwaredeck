<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Reads the version data of a CVE record (CVE JSON 5, github.com/CVEProject/cvelistV5)
 * into the range format of NvdParser.
 *
 * Used: containers.cna.affected[] and, when the CNA gives no usable
 * versions, containers.adp[] of CISA ("CISA-ADP", Vulnrichment). Only
 * entries whose product name (alone or with the vendor name) is one of the
 * catalogue names count; see ranges() for editions, platforms and maintenance lines.
 *
 * Version entries (status "affected" only):
 *   {"version": "8.9.1"}                               one version
 *   {"version": "0", "lessThan": "8.9.2"}              below 8.9.2
 *   {"version": "1.2", "lessThanOrEqual": "1.4"}       1.2 up to 1.4
 *   {"version": "< 8.9.2"} / ">= 1.0, < 1.4.3"         GitHub style
 * Not used (no verdict from them): "unaffected"/"unknown" entries, entries
 * with "changes", version type "git" (commit ids), unreadable values.
 *
 * Everything is untrusted: ids are compared with the requested id, values
 * are length limited and must look like version numbers.
 */
final class CnaParser
{
    public const MAX_RANGES = 60;
    private const VERSION_RE = '/^[0-9A-Za-z][0-9A-Za-z.+_\-~]{0,39}$/';

    /**
     * @param array<string, mixed>                 $json  decoded CVE record
     * @param array{products:list<string>}          $entry CnaCatalog entry
     * @return array{state:string, ranges:list<array{0:?string,1:?string,2:int}>, src:string, score:?float, cvss:?string}|null
     *         null = not the requested record; state: "ok", "none" (no usable versions), "rejected"
     */
    public static function parse(array $json, string $id, array $entry): ?array
    {
        $meta = is_array($json['cveMetadata'] ?? null) ? $json['cveMetadata'] : [];
        if (($meta['cveId'] ?? null) !== $id) {
            return null;
        }
        $out = ['state' => 'none', 'ranges' => [], 'src' => '', 'score' => null, 'cvss' => null];
        if (strtoupper((string) ($meta['state'] ?? '')) === 'REJECTED') {
            $out['state'] = 'rejected';
            return $out;
        }
        $containers = is_array($json['containers'] ?? null) ? $json['containers'] : [];
        $sources    = [];
        if (is_array($containers['cna'] ?? null)) {
            $sources[] = ['cna', $containers['cna']];
        }
        foreach (array_slice(is_array($containers['adp'] ?? null) ? $containers['adp'] : [], 0, 10) as $adp) {
            if (is_array($adp) && strtoupper((string) ($adp['providerMetadata']['shortName'] ?? '')) === 'CISA-ADP') {
                $sources[] = ['adp', $adp];
            }
        }
        foreach ($sources as [$src, $container]) {
            [$score, $cvss] = self::score($container['metrics'] ?? null);
            if ($out['score'] === null && $score !== null) {
                $out['score'] = $score;
                $out['cvss']  = $cvss;
            }
            if ($out['ranges'] !== []) {
                continue;
            }
            $ranges = self::ranges($container['affected'] ?? null, $entry);
            if ($ranges !== []) {
                $out['ranges'] = $ranges;
                $out['src']    = $src;
                $out['state']  = 'ok';
            }
        }
        return $out;
    }

    /**
     * Ranges of the matching entries of one container.
     *
     * Vendors such as TeamViewer list one product per edition and platform, each with
     * its own fixed build, and older maintenance lines with their own fix:
     *   Full Client  0 .. < 15.84.7          (all versions below the current fix)
     *   Full Client  15.64.0 .. < 15.64.12   (Windows 7/8 line, fixed in 15.64.12)
     *   Quick Support 0 .. < 15.84.419       (another platform, later build)
     * The plugin rates a version once for all computers (it does not know the platform
     * of each installation, see README), so these rows are reduced without inventing
     * a finding:
     *   1. rows for mobile systems only are skipped (as before);
     *   2. rows that name platforms, none of them Windows, are skipped when the record
     *      also has rows for Windows or without platform: a later macOS/Linux build
     *      must not make an up-to-date Windows version "vulnerable";
     *   3. of rows with the same start and the same version line of the fix, the lowest
     *      fix counts (the other fixes are later builds of other platforms/editions);
     *   4. a maintenance line with its own fix (15.64.0 .. < 15.64.12) is cut out of an
     *      open range (0 .. < 15.84.7): 15.64.12 is fixed, 15.63.x and 15.65+ stay affected.
     *
     * @return list<array{0:?string,1:?string,2:int}>
     */
    private static function ranges(mixed $affected, array $entry): array
    {
        if (!is_array($affected)) {
            return [];
        }
        $rows = []; // [range, platform class: "win" (Windows or not stated) | "other"]
        foreach (array_slice($affected, 0, 50) as $a) {
            if (!is_array($a) || !is_string($a['product'] ?? null)
                || !CnaCatalog::matchesProduct($entry, $a['product'], is_string($a['vendor'] ?? null) ? $a['vendor'] : '')) {
                continue;
            }
            if (self::mobileOnly($a['platforms'] ?? null)) {
                continue; // e.g. "platforms": ["Android"]
            }
            $class = self::windowsOrUnstated($a['platforms'] ?? null) ? 'win' : 'other';
            foreach (array_slice(is_array($a['versions'] ?? null) ? $a['versions'] : [], 0, 100) as $v) {
                $r = is_array($v) ? self::range($v) : null;
                if ($r !== null) {
                    $rows[] = [$r, $class];
                }
            }
        }
        $hasWin = in_array('win', array_column($rows, 1), true);
        $ranges = [];
        foreach ($rows as [$r, $class]) {
            if ($class === 'other' && $hasWin) {
                continue;
            }
            $ranges[] = $r;
        }
        $ranges = self::carveLines(self::lowestFix($ranges));
        $out = [];
        foreach ($ranges as $r) {
            if (!in_array($r, $out, true)) {
                $out[] = $r;
            }
            if (count($out) >= self::MAX_RANGES) {
                break;
            }
        }
        return $out;
    }

    /** Platforms not stated, or one of them is Windows. */
    private static function windowsOrUnstated(mixed $platforms): bool
    {
        if (!is_array($platforms) || $platforms === []) {
            return true;
        }
        foreach (array_slice($platforms, 0, 20) as $p) {
            if (is_string($p) && preg_match('/\bwin(dows)?\b|^win\d/i', $p) === 1) {
                return true;
            }
        }
        return false;
    }

    /** "15.84.7" -> "15.84" (first two numbers), null when unreadable. */
    private static function line(?string $v): ?string
    {
        if ($v === null) {
            return null;
        }
        $p = VersionUtil::parse($v);
        return $p === null ? null : ($p[0] . '.' . ($p[1] ?? 0));
    }

    private static function cmp(string $a, string $b): int
    {
        return VersionUtil::compare(VersionUtil::parse($a) ?? [], VersionUtil::parse($b) ?? []);
    }

    /**
     * Rule 3: same start, same flags, fix in the same version line -> only the lowest fix.
     *
     * @param list<array{0:?string,1:?string,2:int}> $ranges
     * @return list<array{0:?string,1:?string,2:int}>
     */
    private static function lowestFix(array $ranges): array
    {
        $best = [];
        $rest = [];
        foreach ($ranges as $r) {
            $line = self::line($r[1]);
            if ($r[1] === null || $line === null || ($r[2] & 4) !== 0) {
                $rest[] = $r;
                continue;
            }
            $key = ($r[0] ?? '') . '|' . $r[2] . '|' . $line;
            if (!isset($best[$key]) || self::cmp($r[1], (string) $best[$key][1]) < 0) {
                $best[$key] = $r;
            }
        }
        return array_merge(array_values($best), $rest);
    }

    /**
     * Rule 4: open ranges ("0 .. < 15.84.7") minus maintenance lines that have their own fix.
     *
     * @param list<array{0:?string,1:?string,2:int}> $ranges
     * @return list<array{0:?string,1:?string,2:int}>
     */
    private static function carveLines(array $ranges): array
    {
        // maintenance lines: start and fix in the same line, e.g. [15.64.0, 15.64.12)
        $lines = [];
        foreach ($ranges as $r) {
            if ($r[0] !== null && $r[1] !== null && ($r[2] & 4) === 0 && self::line($r[0]) !== null
                && self::line($r[0]) === self::line($r[1])) {
                $p = VersionUtil::parse((string) $r[0]) ?? [0];
                $lines[self::line($r[0])] = [$p[0], $p[1] ?? 0];
            }
        }
        if ($lines === []) {
            return $ranges;
        }
        uasort($lines, static fn (array $a, array $b): int => VersionUtil::compare($a, $b));
        $out = [];
        foreach ($ranges as $r) {
            if ($r[1] === null || ($r[2] & 4) !== 0 || self::line($r[0]) === self::line($r[1])) {
                $out[] = $r;
                continue;
            }
            // open or wide range: cut out every maintenance line inside it
            $from = $r[0];
            $fromFlag = $r[2] & 1;
            $cut = false;
            foreach ($lines as $line => [$maj, $min]) {
                $start = $maj . '.' . $min;            // line start "15.64"
                $next  = $maj . '.' . ($min + 1);      // next line "15.65"
                if ($line === self::line($r[1]) || self::cmp($start, (string) $r[1]) >= 0
                    || ($from !== null && self::cmp($next, $from) <= 0)) {
                    continue; // the line of the fix itself, or a line not inside this range
                }
                if ($from === null || self::cmp($start, $from) > 0) {
                    $out[] = [$from, $start, $fromFlag];   // below the line, "to" exclusive
                }
                $from = $next;                              // above the line, "from" inclusive
                $fromFlag = 0;
                $cut = true;
            }
            $out[] = $cut ? [$from, $r[1], $fromFlag | ($r[2] & 2)] : $r;
        }
        return $out;
    }

    /**
     * One "versions" entry as [from, to, flags] (flags as in NvdParser:
     * 1 = from exclusive, 2 = to inclusive, 4 = single version), or null.
     *
     * @param array<string, mixed> $v
     * @return array{0:?string,1:?string,2:int}|null
     */
    public static function range(array $v): ?array
    {
        if (($v['status'] ?? '') !== 'affected' || isset($v['changes']) || strtolower((string) ($v['versionType'] ?? '')) === 'git') {
            return null;
        }
        $version = is_string($v['version'] ?? null) ? trim($v['version']) : '';
        $lt      = is_string($v['lessThan'] ?? null) ? trim($v['lessThan']) : null;
        $lte     = is_string($v['lessThanOrEqual'] ?? null) ? trim($v['lessThanOrEqual']) : null;
        if (strlen($version) > 80) {
            return null;
        }
        if ($lt === null && $lte === null) {
            return self::fromExpression($version);
        }
        $from = in_array($version, ['', '0', '*', '0.0', '0.0.0'], true) ? null : $version;
        if ($from !== null && !self::isVersion($from)) {
            return null;
        }
        $upper = $lt ?? $lte;
        if ($upper === '*') {
            return [$from, null, 0]; // every version from "from" on: no fix known
        }
        if (!self::isVersion((string) $upper)) {
            return null;
        }
        return [$from, $upper, $lt === null ? 2 : 0];
    }

    /**
     * "8.9.1", "< 8.9.2", "<= 1.4", ">= 1.0, < 1.4.3", "> 1.0 < 2", "= 3.1".
     *
     * @return array{0:?string,1:?string,2:int}|null
     */
    private static function fromExpression(string $text): ?array
    {
        if (self::isVersion($text)) {
            return in_array($text, ['0', '*'], true) ? null : [$text, null, 4];
        }
        if (preg_match('/^(?:(>=|>)\s*([^\s,<]+)\s*,?\s*)?(?:(<=|<)\s*([^\s,]+))?$/', $text, $m) !== 1 || $text === '') {
            if (preg_match('/^=\s*(\S+)$/', $text, $e) === 1 && self::isVersion($e[1])) {
                return [$e[1], null, 4];
            }
            return null;
        }
        $from = ($m[2] ?? '') !== '' ? $m[2] : null;
        $to   = ($m[4] ?? '') !== '' ? $m[4] : null;
        if (($from === null && $to === null) || ($from !== null && !self::isVersion($from)) || ($to !== null && !self::isVersion($to))) {
            return null;
        }
        $flags = (($m[1] ?? '') === '>' ? 1 : 0) | (($m[3] ?? '') === '<=' ? 2 : 0);
        return [$from, $to, $flags];
    }

    /** "platforms" of an affected entry name mobile systems only. */
    private static function mobileOnly(mixed $platforms): bool
    {
        if (!is_array($platforms) || $platforms === []) {
            return false;
        }
        foreach (array_slice($platforms, 0, 20) as $p) {
            $n = strtolower((string) preg_replace('/[^A-Za-z]/', '', is_string($p) ? $p : ''));
            if (!in_array($n, ['android', 'ios', 'iphoneos', 'ipados', 'watchos', 'tvos', 'visionos', 'wearos', 'harmonyos'], true)) {
                return false;
            }
        }
        return true;
    }

    private static function isVersion(string $v): bool
    {
        return preg_match(self::VERSION_RE, $v) === 1 && preg_match('/\d/', $v) === 1;
    }

    /**
     * Base score of a CVE record container (CVSS 3.1, 4.0, 3.0 in this order).
     *
     * @return array{0:?float, 1:?string}
     */
    private static function score(mixed $metrics): array
    {
        if (!is_array($metrics)) {
            return [null, null];
        }
        foreach (['cvssV3_1' => '3.1', 'cvssV4_0' => '4.0', 'cvssV3_0' => '3.0'] as $field => $version) {
            foreach (array_slice($metrics, 0, 20) as $m) {
                $s = is_array($m) && is_array($m[$field] ?? null) ? ($m[$field]['baseScore'] ?? null) : null;
                if ((is_int($s) || is_float($s)) && $s >= 0 && $s <= 10) {
                    return [round((float) $s, 1), $version];
                }
            }
        }
        return [null, null];
    }

    /**
     * Path of a CVE record in cvelistV5: "cves/2026/25xxx/CVE-2026-25926.json".
     * Built from the validated id only.
     */
    public static function recordPath(string $id): ?string
    {
        if (preg_match('/^CVE-(\d{4})-(\d{4,7})$/', $id, $m) !== 1) {
            return null;
        }
        $bucket = intdiv((int) $m[2], 1000) . 'xxx';
        return 'cves/' . $m[1] . '/' . $bucket . '/' . $id . '.json';
    }
}
