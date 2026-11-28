<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Finds KEV entries (actively exploited vulnerabilities) for a GLPI software.
 *
 * Matching uses product names only, because KEV has no version data:
 *  - "exact":   the software name equals a KEV product (e.g. "Notepad++")
 *  - "similar": a KEV product starts with the software name
 *               (e.g. "Google Chrome" -> "Chrome Blink") or is related
 *               (e.g. "Chromium V8" -> Chrome, Edge), shown as uncertain
 *  - "manual":  mapping from the settings (regex => KEV product name)
 *
 * Only entries added within the configured time window count.
 */
final class KevMatcher
{
    public const EXACT   = 'exact';
    public const SIMILAR = 'similar';
    public const MANUAL  = 'manual';

    /**
     * KEV products that also affect other software. Found that way, a match
     * is always "similar" (uncertain). Example: Chromium V8 bugs hit Chrome and Edge.
     */
    private const RELATED = [
        'chromium' => ['chrome', 'google chrome', 'edge', 'microsoft edge'],
    ];

    /** @var array<string, list<int>> normalised product key => entry indexes */
    private array $exact = [];

    /** @var array<string, list<int>> related software key => entry indexes */
    private array $related = [];

    /** @var array<string, list<string>> keys grouped by first word (fast prefix lookup) */
    private array $byFirstWord = [];

    /** @var list<array{regex:string, key:string}> */
    private array $manual = [];

    /** @var array<string, array> */
    private array $memo = [];

    private string $since;

    /**
     * @param list<array<string, mixed>> $entries from KevClient
     * @param list<array{pattern:string, product:string}> $mappings
     */
    public function __construct(private array $entries, array $mappings = [], int $windowDays = 730, ?int $now = null)
    {
        $this->since = date('Y-m-d', ($now ?? time()) - max(1, $windowDays) * 86400);

        foreach ($mappings as $m) {
            if (Settings::isValidPattern($m['pattern'])) {
                $this->manual[] = ['regex' => Settings::toRegex($m['pattern']), 'key' => ProductMatcher::normalize($m['product'])];
            }
        }
        foreach ($entries as $i => $entry) {
            foreach (self::productKeys((string) $entry['vendor'], (string) $entry['product']) as $key) {
                if (!isset($this->exact[$key])) {
                    $this->byFirstWord[strtok($key, ' ')][] = $key;
                }
                $this->exact[$key][] = $i;
                foreach (self::RELATED as $prefix => $softwareKeys) {
                    if ($key === $prefix || str_starts_with($key, $prefix . ' ')) {
                        foreach ($softwareKeys as $softwareKey) {
                            $this->related[$softwareKey][] = $i;
                        }
                    }
                }
            }
        }
    }

    /**
     * KEV product strings often list several products:
     * "Firefox, Firefox ESR, and Thunderbird" -> firefox / firefox esr / thunderbird.
     *
     * @return list<string>
     */
    public static function productKeys(string $vendor, string $product): array
    {
        $keys  = [];
        $parts = preg_split('/\s*(?:,|&|\/|\band\b)\s*/iu', $product) ?: [];
        foreach ($parts as $part) {
            $norm = ProductMatcher::normalize($part);
            if ($norm === '') {
                continue;
            }
            $keys[] = $norm;
            $withVendor = ProductMatcher::normalize($vendor . ' ' . $part);
            if ($withVendor !== $norm) {
                $keys[] = $withVendor;
            }
        }
        return array_values(array_unique($keys));
    }

    /**
     * @return array{entries:list<array<string,mixed>>, confidence:?string, total_all_time:int}
     */
    public function match(string $softwareName): array
    {
        if (isset($this->memo[$softwareName])) {
            return $this->memo[$softwareName];
        }

        $exactIdx   = [];
        $similarIdx = [];
        $manual     = false;

        foreach ($this->manual as $m) {
            if (preg_match($m['regex'], $softwareName) === 1) {
                $exactIdx = $this->lookup($m['key'], true);
                $manual   = true;
                break;
            }
        }

        if (!$manual) {
            $norm       = ProductMatcher::normalize($softwareName);
            $candidates = array_values(array_unique(array_filter([$norm, ProductMatcher::stripVendor($norm)])));
            foreach ($candidates as $key) {
                array_push($exactIdx, ...($this->exact[$key] ?? []));
            }
            foreach ($candidates as $key) {
                array_push($similarIdx, ...$this->lookup($key, false), ...($this->related[$key] ?? []));
            }
        }
        $exactIdx   = array_values(array_unique($exactIdx));
        $similarIdx = array_values(array_diff(array_unique($similarIdx), $exactIdx));

        $inWindow = fn (array $idx): array => array_values(array_filter(
            array_map(fn (int $i) => $this->entries[$i], $idx),
            fn (array $e) => ($e['date_added'] ?? '') >= $this->since
        ));
        $exactEntries   = $inWindow($exactIdx);
        $similarEntries = $inWindow($similarIdx);

        // Confidence describes the entries that are shown: exact (or manual)
        // as soon as one directly matching entry is in the time window.
        $confidence = null;
        if ($exactEntries !== []) {
            $confidence = $manual ? self::MANUAL : self::EXACT;
        } elseif ($similarEntries !== []) {
            $confidence = self::SIMILAR;
        }

        $entries = array_merge($exactEntries, $similarEntries);
        usort($entries, static fn ($a, $b) => strcmp((string) $b['date_added'], (string) $a['date_added']));

        return $this->memo[$softwareName] = [
            'entries'        => $entries,
            'confidence'     => $confidence,
            'total_all_time' => count($exactIdx) + count($similarIdx),
        ];
    }

    /**
     * Exact key, or (when $exactOnly is false) KEV products that start with
     * the key as whole words. Keys shorter than 4 characters never prefix-match.
     *
     * @return list<int>
     */
    private function lookup(string $key, bool $exactOnly): array
    {
        if ($key === '') {
            return [];
        }
        if ($exactOnly || mb_strlen($key) < 4) {
            return $this->exact[$key] ?? [];
        }
        $out = [];
        foreach ($this->byFirstWord[strtok($key, ' ')] ?? [] as $k) {
            if (str_starts_with($k, $key . ' ')) {
                array_push($out, ...$this->exact[$k]);
            }
        }
        return $out;
    }
}
