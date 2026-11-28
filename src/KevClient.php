<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * CISA "Known Exploited Vulnerabilities" (KEV) catalogue: vulnerabilities
 * that are actively exploited in the wild.
 *
 * The complete public catalogue (about 2 MB) is downloaded at most once a day
 * from cisa.gov, with CISA's official GitHub mirror as fallback. Matching
 * against the inventory is done locally (KevMatcher). Cache file: kev-cache.json.
 *
 * Note: KEV entries name vendor and product but NOT affected versions.
 */
final class KevClient extends CachedFeed
{
    public const URL_CISA   = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
    public const URL_GITHUB = 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json';

    protected function urls(): array
    {
        return [self::URL_CISA, self::URL_GITHUB];
    }

    protected function cacheFile(): string
    {
        return 'kev-cache.json';
    }

    protected function enabled(): bool
    {
        return (bool) Settings::get('online_lookup') && (bool) Settings::get('cve_check');
    }

    protected function parse(string $content, string &$error): ?array
    {
        return self::parseCatalogue($content, $error);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function getEntries(): array
    {
        return $this->getItems();
    }

    public static function isValidCve(string $id): bool
    {
        return (bool) preg_match('/^CVE-\d{4}-\d{4,7}$/', $id);
    }

    /**
     * Reduces the KEV JSON to the fields shown by the plugin. Every value is
     * validated or length limited; entries without a valid CVE id are dropped.
     * Links from the feed ("notes") are NOT kept: the plugin only builds links
     * to nvd.nist.gov from the validated CVE id.
     *
     * @return list<array<string, mixed>>|null
     */
    public static function parseCatalogue(string $json, string &$error = ''): ?array
    {
        $raw = json_decode($json, true, 16);
        if (!is_array($raw) || !is_array($raw['vulnerabilities'] ?? null)) {
            $error = 'Unexpected JSON structure';
            return null;
        }
        $out = [];
        foreach ($raw['vulnerabilities'] as $v) {
            if (!is_array($v)) {
                continue;
            }
            $cve = (string) ($v['cveID'] ?? '');
            if (!self::isValidCve($cve)) {
                continue;
            }
            $out[] = [
                'cve'        => $cve,
                'vendor'     => mb_substr(trim((string) ($v['vendorProject'] ?? '')), 0, 100),
                'product'    => mb_substr(trim((string) ($v['product'] ?? '')), 0, 150),
                'name'       => mb_substr(trim((string) ($v['vulnerabilityName'] ?? '')), 0, 250),
                'date_added' => self::cleanDate($v['dateAdded'] ?? null),
                'due_date'   => self::cleanDate($v['dueDate'] ?? null),
                'ransomware' => strtolower((string) ($v['knownRansomwareCampaignUse'] ?? '')) === 'known',
            ];
        }
        if ($out === []) {
            $error = 'No vulnerabilities in response';
            return null;
        }
        return $out;
    }

    private static function cleanDate(mixed $value): ?string
    {
        if (!is_string($value) || preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $value, $m) !== 1) {
            return null;
        }
        return checkdate((int) $m[2], (int) $m[3], (int) $m[1]) ? $value : null;
    }
}
