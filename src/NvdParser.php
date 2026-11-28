<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Reduces one page of the NVD API 2.0 ("CVE" endpoint) to compact records.
 *
 * Everything from the feed is treated as untrusted: ids, dates and scores are
 * validated, texts are length limited and stripped of control characters, and
 * nothing from the feed (links, markup) is kept.
 *
 * Compact record (one per CVE):
 *   s  CVSS base score (float) or null
 *   v  CVSS version of that score ("3.1", "4.0", "3.0", "2.0")
 *   p  published, YYYY-MM-DD
 *   d  description (English, max. 300 characters)
 *   k  1 = in the CISA KEV catalogue (actively exploited)
 *   r  affected ranges per CPE key: { "vendor:product": [[from, to, flags], ...] }
 *        from/to  version text or null (open end)
 *        flags    1 = "from" is exclusive, 2 = "to" is inclusive, 4 = single version
 *
 * Modes:
 *   cpe    page of one product: keep CVEs that have ranges for a wanted product
 *   kev    page of the KEV list: keep every CVE (the score is what we need)
 *   delta  page of recently changed CVEs: keep matching CVEs, delete the rest
 */
final class NvdParser
{
    public const MODE_CPE   = 'cpe';
    public const MODE_KEV   = 'kev';
    public const MODE_DELTA = 'delta';

    public const MAX_DESCRIPTION = 300;
    public const MAX_RANGES_PER_KEY = 60;

    /** Score sources in order of preference. */
    private const METRICS = ['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2'];

    /**
     * mobile platforms. GLPI inventories desktops and servers, so a
     * range that only applies on these platforms ("Chrome on Android",
     * cpe target_sw "iphone_os") is not used - like scanners that evaluate
     * the "running on" part of a configuration (Grype, OpenCVE).
     */
    public const MOBILE_OS = ['google:android', 'apple:iphone_os', 'apple:ipados', 'apple:ios', 'apple:watchos', 'apple:tvos',
                              'apple:visionos', 'google:wear_os', 'microsoft:windows_phone', 'microsoft:windows_mobile',
                              'blackberry:blackberry_os', 'blackberry:blackberry_10_os', 'huawei:harmonyos'];
    public const MOBILE_SW = ['android', 'iphone_os', 'ios', 'ipados', 'watchos', 'tvos', 'visionos', 'wear_os', 'android_wear',
                              'windows_phone', 'windows_mobile', 'blackberry', 'harmonyos'];

    /**
     * @param array<string, mixed> $json   decoded NVD response
     * @param array<string, true>  $wanted "vendor:product" => true
     * @return array{total:int, per_page:int, start:int, count:int, upserts:array<string, array<string, mixed>>, deletes:list<string>}|null
     */
    public static function parsePage(array $json, string $mode, array $wanted): ?array
    {
        if (!isset($json['vulnerabilities']) || !is_array($json['vulnerabilities'])
            || !isset($json['totalResults']) || !is_int($json['totalResults'])) {
            return null;
        }
        $upserts = [];
        $deletes = [];
        $count   = 0;
        foreach ($json['vulnerabilities'] as $item) {
            $count++;
            $cve = is_array($item) ? ($item['cve'] ?? null) : null;
            if (!is_array($cve)) {
                continue;
            }
            $id = (string) ($cve['id'] ?? '');
            if (preg_match('/^CVE-\d{4}-\d{4,7}$/', $id) !== 1) {
                continue;
            }
            $status = (string) ($cve['vulnStatus'] ?? '');
            if (in_array($status, ['Rejected', 'REJECT'], true)) {
                $deletes[] = $id;
                continue;
            }
            $record = self::buildRecord($cve, $wanted);
            $keep   = match ($mode) {
                self::MODE_KEV   => true,
                self::MODE_CPE   => $record['r'] !== [],
                default          => $record['r'] !== [] || $record['k'] === 1,
            };
            if ($keep) {
                $upserts[$id] = $record;
            } elseif ($mode === self::MODE_DELTA) {
                $deletes[] = $id;
            }
        }
        return [
            'total'    => $json['totalResults'],
            'per_page' => (int) ($json['resultsPerPage'] ?? 0),
            'start'    => (int) ($json['startIndex'] ?? 0),
            'count'    => $count,
            'upserts'  => $upserts,
            'deletes'  => $deletes,
        ];
    }

    /**
     * @param array<string, mixed> $cve
     * @param array<string, true>  $wanted
     * @return array{s:?float, v:?string, p:string, d:string, k:int, r:array<string, list<array{0:?string,1:?string,2:int}>>}
     */
    public static function buildRecord(array $cve, array $wanted): array
    {
        [$score, $version] = self::pickScore($cve['metrics'] ?? []);
        return [
            's' => $score,
            'v' => $version,
            'p' => self::cleanDate($cve['published'] ?? null),
            'd' => self::pickDescription($cve['descriptions'] ?? []),
            'k' => isset($cve['cisaExploitAdd']) ? 1 : 0,
            'r' => self::ranges($cve['configurations'] ?? [], $wanted),
        ];
    }

    /**
     * @return array{0:?float, 1:?string}
     */
    private static function pickScore(mixed $metrics): array
    {
        if (!is_array($metrics)) {
            return [null, null];
        }
        foreach (self::METRICS as $name) {
            $list = $metrics[$name] ?? null;
            if (!is_array($list) || $list === []) {
                continue;
            }
            // NVD's own ("Primary") score first, otherwise the first one
            $best = null;
            foreach ($list as $metric) {
                if (!is_array($metric) || !is_array($metric['cvssData'] ?? null)) {
                    continue;
                }
                $score = Cvss::cleanScore($metric['cvssData']['baseScore'] ?? null);
                if ($score === null) {
                    continue;
                }
                $cand = [$score, self::cleanCvssVersion($metric['cvssData']['version'] ?? null, $name)];
                if (($metric['type'] ?? '') === 'Primary') {
                    return $cand;
                }
                $best ??= $cand;
            }
            if ($best !== null) {
                return $best;
            }
        }
        return [null, null];
    }

    private static function cleanCvssVersion(mixed $value, string $metricName): string
    {
        $value = is_string($value) || is_float($value) || is_int($value) ? (string) $value : '';
        if (in_array($value, ['2.0', '3.0', '3.1', '4.0'], true)) {
            return $value;
        }
        return match ($metricName) {
            'cvssMetricV31' => '3.1',
            'cvssMetricV40' => '4.0',
            'cvssMetricV30' => '3.0',
            default         => '2.0',
        };
    }

    private static function pickDescription(mixed $descriptions): string
    {
        if (!is_array($descriptions)) {
            return '';
        }
        $text = '';
        foreach ($descriptions as $d) {
            if (is_array($d) && ($d['lang'] ?? '') === 'en' && is_string($d['value'] ?? null)) {
                $text = $d['value'];
                break;
            }
        }
        $text = (string) preg_replace('/[\x00-\x1f\x7f]+/u', ' ', $text);
        $text = trim((string) preg_replace('/\s{2,}/u', ' ', $text));
        return mb_strlen($text) > self::MAX_DESCRIPTION ? mb_substr($text, 0, self::MAX_DESCRIPTION - 1) . '…' : $text;
    }

    private static function cleanDate(mixed $value): string
    {
        if (is_string($value) && preg_match('/^(\d{4})-(\d{2})-(\d{2})/', $value, $m) === 1 && checkdate((int) $m[2], (int) $m[3], (int) $m[1])) {
            return $m[1] . '-' . $m[2] . '-' . $m[3];
        }
        return '';
    }

    /**
     * Affected ranges of the wanted products. Only entries marked "vulnerable"
     * and only applications (cpe part "a") count. Operating-system conditions
     * of AND-configurations ("running on") are not used to narrow the match
     * (the platform of an installation is not known), EXCEPT when they
     * name mobile platforms only, or the CPE itself is for a mobile platform
     * (target_sw): such ranges never apply to the computers GLPI inventories.
     *
     * @param array<string, true> $wanted
     * @return array<string, list<array{0:?string,1:?string,2:int}>>
     */
    private static function ranges(mixed $configurations, array $wanted): array
    {
        $out = [];
        if (!is_array($configurations)) {
            return $out;
        }
        foreach ($configurations as $conf) {
            if (self::onlyMobile($conf)) {
                continue;
            }
            foreach ((array) (is_array($conf) ? ($conf['nodes'] ?? []) : []) as $node) {
                foreach ((array) (is_array($node) ? ($node['cpeMatch'] ?? []) : []) as $m) {
                    if (!is_array($m) || ($m['vulnerable'] ?? false) !== true) {
                        continue;
                    }
                    $cpe = self::splitCpe((string) ($m['criteria'] ?? ''));
                    if ($cpe === null || $cpe['part'] !== 'a' || in_array($cpe['target_sw'], self::MOBILE_SW, true)) {
                        continue;
                    }
                    $key = $cpe['vendor'] . ':' . $cpe['product'];
                    if (!isset($wanted[$key])) {
                        continue;
                    }
                    $range = self::rangeOf($m, $cpe);
                    if ($range === null) {
                        continue;
                    }
                    if (!isset($out[$key])) {
                        $out[$key] = [];
                    }
                    if (count($out[$key]) < self::MAX_RANGES_PER_KEY && !in_array($range, $out[$key], true)) {
                        $out[$key][] = $range;
                    }
                }
            }
        }
        return $out;
    }

    /**
     * Is this configuration an AND ("running on") whose platform part names
     * mobile operating systems only?
     */
    private static function onlyMobile(mixed $conf): bool
    {
        if (!is_array($conf) || strtoupper((string) ($conf['operator'] ?? '')) !== 'AND') {
            return false;
        }
        $platforms = 0;
        foreach ((array) ($conf['nodes'] ?? []) as $node) {
            foreach ((array) (is_array($node) ? ($node['cpeMatch'] ?? []) : []) as $m) {
                if (!is_array($m) || ($m['vulnerable'] ?? false) === true) {
                    continue;
                }
                $cpe = self::splitCpe((string) ($m['criteria'] ?? ''));
                if ($cpe === null) {
                    continue;
                }
                if (!in_array($cpe['vendor'] . ':' . $cpe['product'], self::MOBILE_OS, true)) {
                    return false; // a desktop / server platform (or something else) is listed
                }
                $platforms++;
            }
        }
        return $platforms > 0;
    }

    /**
     * @param array<string, mixed> $match
     * @param array{part:string, vendor:string, product:string, version:string, update:string, target_sw:string} $cpe
     * @return array{0:?string,1:?string,2:int}|null
     */
    private static function rangeOf(array $match, array $cpe): ?array
    {
        $version = $cpe['version'];
        if ($version === '-') {
            return null; // "not applicable"
        }
        if ($version !== '*') {
            // one single affected version; Oracle writes the update separately
            $text = self::cleanVersion($version);
            if ($text === null) {
                return null;
            }
            if (preg_match('/^update_?(\d{1,4})$/', $cpe['update'], $u) === 1) {
                $text .= '_' . $u[1];
            }
            return [$text, $text, 4];
        }
        $flags = 0;
        $from  = null;
        $to    = null;
        if (isset($match['versionStartIncluding'])) {
            $from = self::cleanVersion((string) $match['versionStartIncluding']);
        } elseif (isset($match['versionStartExcluding'])) {
            $from  = self::cleanVersion((string) $match['versionStartExcluding']);
            $flags |= 1;
        }
        if (isset($match['versionEndIncluding'])) {
            $to     = self::cleanVersion((string) $match['versionEndIncluding']);
            $flags |= 2;
        } elseif (isset($match['versionEndExcluding'])) {
            $to = self::cleanVersion((string) $match['versionEndExcluding']);
        }
        // a range bound that could not be read: skip rather than guess
        $hasFrom = isset($match['versionStartIncluding']) || isset($match['versionStartExcluding']);
        $hasTo   = isset($match['versionEndIncluding']) || isset($match['versionEndExcluding']);
        if (($hasFrom && $from === null) || ($hasTo && $to === null)) {
            return null;
        }
        return [$from, $to, $flags];
    }

    private static function cleanVersion(string $v): ?string
    {
        $v = trim($v);
        return preg_match('/^[0-9][0-9A-Za-z._+\-]{0,40}$/', $v) === 1 ? $v : null;
    }

    /**
     * Splits "cpe:2.3:a:vendor:product:version:update:..." (escaped colons
     * "\:" are respected).
     *
     * @return array{part:string, vendor:string, product:string, version:string, update:string, target_sw:string}|null
     */
    public static function splitCpe(string $cpe): ?array
    {
        if (!str_starts_with($cpe, 'cpe:2.3:') || strlen($cpe) > 300) {
            return null;
        }
        $fields = preg_split('/(?<!\\\\):/', $cpe) ?: [];
        if (count($fields) < 7) {
            return null;
        }
        $vendor  = strtolower($fields[3]);
        $product = strtolower($fields[4]);
        if ($vendor === '' || $product === '' || preg_match('/[^a-z0-9_.\-+\\\\]/', $vendor . $product) === 1) {
            return null;
        }
        return [
            'part'    => $fields[2],
            'vendor'  => str_replace('\\', '', $vendor),
            'product' => str_replace('\\', '', $product),
            'version' => str_replace('\\', '', $fields[5]),
            'update'  => strtolower(str_replace('\\', '', $fields[6])),
            'target_sw' => strtolower(str_replace('\\', '', (string) ($fields[10] ?? '*'))),
        ];
    }
}
