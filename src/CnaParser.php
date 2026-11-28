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
 * entries whose product name is one of the catalogue names count.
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
     * @return list<array{0:?string,1:?string,2:int}>
     */
    private static function ranges(mixed $affected, array $entry): array
    {
        if (!is_array($affected)) {
            return [];
        }
        $out = [];
        foreach (array_slice($affected, 0, 50) as $a) {
            if (!is_array($a) || !is_string($a['product'] ?? null) || !CnaCatalog::matchesProduct($entry, $a['product'])) {
                continue;
            }
            if (self::mobileOnly($a['platforms'] ?? null)) {
                continue; // e.g. "platforms": ["Android"]
            }
            foreach (array_slice(is_array($a['versions'] ?? null) ? $a['versions'] : [], 0, 100) as $v) {
                $r = is_array($v) ? self::range($v) : null;
                if ($r !== null && !in_array($r, $out, true)) {
                    $out[] = $r;
                }
                if (count($out) >= self::MAX_RANGES) {
                    return $out;
                }
            }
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
