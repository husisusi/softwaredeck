<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Product lifecycle data from the public endoflife.date API.
 *
 * The COMPLETE public product catalogue is downloaded in one request and all
 * matching is done locally (see CachedFeed). Cache file: eol-cache.json.
 */
final class EolClient extends CachedFeed
{
    public const API_FULL_URL = 'https://endoflife.date/api/v1/products/full';

    public static function isValidSlug(string $slug): bool
    {
        return (bool) preg_match('/^[a-z0-9][a-z0-9.+_-]{0,79}$/', $slug);
    }

    protected function urls(): array
    {
        return [self::API_FULL_URL];
    }

    protected function cacheFile(): string
    {
        return 'eol-cache.json';
    }

    protected function enabled(): bool
    {
        return (bool) Settings::get('online_lookup');
    }

    protected function maxBytes(): int
    {
        return 50 * 1024 * 1024;
    }

    protected function parse(string $content, string &$error): ?array
    {
        return self::parseCatalogue($content, $error);
    }

    /**
     * @return array<string, array<string, mixed>> slug => product
     */
    public function getProducts(): array
    {
        return $this->getItems();
    }

    public function getProduct(string $slug): ?array
    {
        return $this->getProducts()[$slug] ?? null;
    }

    /**
     * Reduces the API response to what the plugin needs. Unknown or malformed
     * entries are dropped. Public so it can be unit tested.
     *
     * Expected shape (endoflife.date API v1):
     *   { "result": [ { "name": "firefox", "label": "Firefox", "aliases": [...],
     *       "releases": [ { "name": "128", "isEol": false, "eolFrom": "2025-09-16",
     *       "isMaintained": true, "isLts": true, "releaseDate": "...",
     *       "latest": { "name": "128.5.0", "date": "..." } } ] } ] }
     *
     * @return array<string, array<string, mixed>>|null
     */
    public static function parseCatalogue(string $json, string &$error = ''): ?array
    {
        $raw = json_decode($json, true, 64);
        if (!is_array($raw)) {
            $error = 'Invalid JSON';
            return null;
        }
        $list = $raw['result'] ?? $raw;
        if (!is_array($list) || !array_is_list($list)) {
            $error = 'Unexpected JSON structure';
            return null;
        }
        $products = [];
        foreach ($list as $p) {
            if (!is_array($p)) {
                continue;
            }
            $slug = strtolower((string) ($p['name'] ?? ''));
            if (!self::isValidSlug($slug)) {
                continue;
            }
            $releases = [];
            foreach ((array) ($p['releases'] ?? []) as $r) {
                if (!is_array($r) || !isset($r['name'])) {
                    continue;
                }
                $latest = is_array($r['latest'] ?? null) ? ($r['latest']['name'] ?? null) : null;
                $releases[] = [
                    'name'         => mb_substr((string) $r['name'], 0, 40),
                    'label'        => mb_substr((string) ($r['label'] ?? $r['name']), 0, 80),
                    'isEol'        => (bool) ($r['isEol'] ?? false),
                    'eolFrom'      => self::cleanDate($r['eolFrom'] ?? null),
                    'isMaintained' => (bool) ($r['isMaintained'] ?? !($r['isEol'] ?? false)),
                    'isLts'        => (bool) ($r['isLts'] ?? false),
                    'releaseDate'  => self::cleanDate($r['releaseDate'] ?? null),
                    'latest'       => $latest !== null ? mb_substr((string) $latest, 0, 60) : null,
                    'latestDate'   => is_array($r['latest'] ?? null) ? self::cleanDate($r['latest']['date'] ?? null) : null,
                ];
            }
            $aliases = [];
            foreach ((array) ($p['aliases'] ?? []) as $a) {
                if (is_string($a) && $a !== '') {
                    $aliases[] = mb_substr($a, 0, 80);
                }
            }
            $products[$slug] = [
                'label'    => mb_substr((string) ($p['label'] ?? $slug), 0, 120),
                'aliases'  => $aliases,
                'releases' => $releases,
            ];
        }
        if ($products === []) {
            $error = 'No products in response';
            return null;
        }
        return $products;
    }

    private static function cleanDate(mixed $value): ?string
    {
        if (!is_string($value) || preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $value, $m) !== 1) {
            return null;
        }
        return checkdate((int) $m[2], (int) $m[3], (int) $m[1]) ? $value : null;
    }
}
