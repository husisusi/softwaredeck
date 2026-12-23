<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Version-exact vulnerability check, completely local.
 *
 * Input is the NVD copy of NvdFeed (compact records with affected version
 * ranges). For one product and one installed version it lists the CVEs whose
 * ranges contain that version - including CVSS score, "actively exploited"
 * (CISA KEV), ransomware use, EPSS exploit probability and the version that
 * fixes the problem.
 *
 * Honest limits (shown to the user, see README):
 *  - Linux distribution packages often get security fixes WITHOUT a new
 *    upstream version number (back-ports). Findings for them are marked.
 *  - Brand-new CVEs may not have version data in the NVD yet.
 */
final class VulnMatcher
{
    /** @var array<string, array<string, mixed>> */
    private array $records;

    /** @var list<string> */
    private array $loaded;

    /** @var array<string, bool> CVE id => ransomware use */
    private array $kev = [];

    /** @var array<string, list<string>>|null cpe key => CVE ids */
    private ?array $index = null;

    /** @var array<string, array<string, ?list<int>>> style => text => parsed */
    private array $parsed = [];

    /** @var list<string> products the NVD does not know */
    private array $skipped;

    private string $since;

    /**
     * @param array{records:array<string, array<string, mixed>>, loaded:list<string>, skipped?:list<string>, kev_ok?:bool, fetched_at?:int} $nvd snapshot of NvdFeed
     * @param array<string, float>                       $epss     CVE id => probability (only >= 1 %)
     * @param list<array<string, mixed>>                 $kevEntries entries of KevClient
     * @param list<array{pattern:string, cpe:string}>    $custom   admin products
     */
    public function __construct(
        array $nvd,
        private array $epss = [],
        array $kevEntries = [],
        private array $custom = [],
        int $windowDays = 1095,
        ?int $now = null,
    ) {
        $this->records = $nvd['records'];
        $this->loaded  = $nvd['loaded'];
        $this->skipped = array_values(array_map('strval', $nvd['skipped'] ?? []));
        $this->since   = date('Y-m-d', ($now ?? time()) - max(30, $windowDays) * 86400);
        foreach ($kevEntries as $e) {
            if (isset($e['cve'])) {
                $this->kev[(string) $e['cve']] = !empty($e['ransomware']);
            }
        }
    }

    /** Is there any NVD data at all? */
    public function active(): bool
    {
        return $this->records !== [] && $this->loaded !== [];
    }

    public function hasEpss(): bool
    {
        return $this->epss !== [];
    }

    /**
     * @return array{key:string, label:string, cpe:list<string>, style:string, exact:bool, min:int, custom:bool}|null
     */
    public function product(string $softwareName): ?array
    {
        return NvdCatalog::resolve($softwareName, $this->custom);
    }

    /**
     * True when every NVD list of this product has been downloaded completely.
     * Only then "no findings" really means "no known vulnerabilities".
     *
     * @param array{cpe:list<string>} $product
     */
    public function isComplete(array $product): bool
    {
        return array_diff($product['cpe'], $this->loaded) === [];
    }

    /**
     * The NVD answered "unknown" for (one of) the product names: it cannot be checked.
     *
     * @param array{cpe:list<string>} $product
     */
    public function isSkipped(array $product): bool
    {
        return array_intersect($product['cpe'], $this->skipped) !== [];
    }

    /**
     * Does the NVD copy hold version data of THIS product for the CVE?
     * False for CVEs the NVD has not analysed (no affected-version list): such a CVE
     * can never show up in scan(), so e.g. a CISA KEV entry for it stays a name hint.
     *
     * @param array{cpe:list<string>} $product
     */
    public function knowsCve(array $product, string $cve): bool
    {
        $ranges = $this->records[$cve]['r'] ?? null;
        if (!is_array($ranges)) {
            return false;
        }
        foreach ($product['cpe'] as $key) {
            if (isset($ranges[$key])) {
                return true;
            }
        }
        return false;
    }

    /**
     * What the vulnerability data knows about a CVE (for the CVE view):
     * "versions" = affected versions of at least one product, "no_versions" = the CVE
     * is in the data but without affected versions, "unknown" = not in the data.
     */
    public function recordState(string $cve): string
    {
        $rec = $this->records[$cve] ?? null;
        if (!is_array($rec)) {
            return 'unknown';
        }
        foreach (is_array($rec['r'] ?? null) ? $rec['r'] : [] as $ranges) {
            if (is_array($ranges) && $ranges !== []) {
                return 'versions';
            }
        }
        return 'no_versions';
    }

    /**
     * CVSS data of a CVE (e.g. a KEV entry), if the NVD copy has it.
     *
     * @return array{score:?float, severity:string}|null
     */
    public function scoreOf(string $cve): ?array
    {
        $r = $this->records[$cve] ?? null;
        if (!is_array($r) || !isset($r['s'])) {
            return null;
        }
        $score = Cvss::cleanScore($r['s']);
        return $score === null ? null : ['score' => $score, 'severity' => Cvss::severity($score, (string) ($r['v'] ?? '3.1'))];
    }

    /**
     * CVEs that affect the installed version.
     *
     * @param array{key:string, cpe:list<string>, style:string, exact:bool, min:int} $product
     * @return list<array<string, mixed>>|null null = version cannot be assessed (unreadable or not precise enough)
     */
    public function scan(array $product, string $version): ?array
    {
        $style = $product['style'];
        $parts = VersionUtil::parse($version, $style);
        if ($parts === null || VersionUtil::precision($version, $style) < $product['min']) {
            return null;
        }
        $this->buildIndex();

        $ids = [];
        foreach ($product['cpe'] as $key) {
            foreach ($this->index[$key] ?? [] as $id) {
                $ids[$id] = true;
            }
        }

        $out = [];
        foreach (array_keys($ids) as $id) {
            $rec = $this->records[$id];
            $pub = (string) ($rec['p'] ?? '');
            if ($pub !== '' && $pub < $this->since) {
                continue;
            }
            $hit = $this->affected($rec['r'] ?? [], $product, $parts);
            if ($hit === null) {
                continue;
            }
            $score = Cvss::cleanScore($rec['s'] ?? null);
            $cvss  = (string) ($rec['v'] ?? '3.1');
            $out[] = [
                'cve'        => $id,
                'score'      => $score,
                'cvss'       => $cvss,
                'severity'   => Cvss::severity($score, $cvss),
                'kev'        => !empty($rec['k']) || isset($this->kev[$id]),
                'ransomware' => $this->kev[$id] ?? false,
                'epss'       => isset($this->epss[$id]) ? (float) $this->epss[$id] : null,
                'published'  => $pub,
                'summary'    => (string) ($rec['d'] ?? ''),
                // version data from the CVE record (CNA / CISA ADP) instead of the NVD
                'source'     => !empty($rec['c']) ? (($rec['src'] ?? '') === 'adp' ? 'adp' : 'cna') : 'nvd',
                'fixed'      => $hit['text'],
                'fixed_parts' => $hit['parts'],
                'fixed_gt'   => $hit['gt'],
            ];
        }
        usort($out, static fn (array $a, array $b): int => [
            Cvss::rank($b['severity']), (int) $b['kev'], $b['score'] ?? -1, $b['cve'],
        ] <=> [
            Cvss::rank($a['severity']), (int) $a['kev'], $a['score'] ?? -1, $a['cve'],
        ]);
        return $out;
    }

    /**
     * The version that fixes ALL given findings (the highest "fixed in").
     *
     * @param list<array<string, mixed>> $findings
     * @return array{text:string, parts:list<int>, gt:bool}|null
     */
    public static function updateTarget(array $findings): ?array
    {
        $best = null;
        foreach ($findings as $f) {
            if (!isset($f['fixed_parts']) || !is_array($f['fixed_parts'])) {
                continue;
            }
            if ($best === null) {
                $best = $f;
                continue;
            }
            $cmp = VersionUtil::compare($f['fixed_parts'], $best['fixed_parts']);
            if ($cmp > 0 || ($cmp === 0 && !empty($f['fixed_gt']) && empty($best['fixed_gt']))) {
                $best = $f;
            }
        }
        return $best === null ? null : ['text' => (string) $best['fixed'], 'parts' => $best['fixed_parts'], 'gt' => !empty($best['fixed_gt'])];
    }

    // ------------------------------------------------------------------ internals

    private function buildIndex(): void
    {
        if ($this->index !== null) {
            return;
        }
        $this->index = [];
        foreach ($this->records as $id => $rec) {
            foreach (array_keys((array) ($rec['r'] ?? [])) as $key) {
                $this->index[$key][] = (string) $id;
            }
        }
    }

    /**
     * @param array<string, list<array{0:?string,1:?string,2:int}>> $ranges
     * @param array{style:string, exact:bool, cpe:list<string>} $product
     * @param list<int> $installed
     * @return array{text:?string, parts:?list<int>, gt:bool}|null null = not affected
     */
    private function affected(array $ranges, array $product, array $installed): ?array
    {
        $style   = $product['style'];
        $hit     = false;
        $fixed   = null; // lowest fixed-in version above the installed one
        $exacts  = [];

        foreach ($product['cpe'] as $key) {
            foreach ($ranges[$key] ?? [] as $range) {
                [$lo, $hi, $flags] = $range + [null, null, 0];
                $flags = (int) $flags;
                if (($flags & 4) !== 0) {
                    $p = $lo !== null ? $this->parse($lo, $style) : null;
                    if ($p !== null) {
                        $exacts[] = $p;
                    }
                    continue;
                }
                $from = null;
                $to   = null;
                if ($lo !== null) {
                    $from = $this->parse($lo, $style);
                    if ($from === null) {
                        continue;
                    }
                    $c = VersionUtil::compare($installed, $from);
                    if ($c < 0 || ($c === 0 && ($flags & 1) !== 0)) {
                        continue;
                    }
                }
                if ($hi !== null) {
                    $to = $this->parse($hi, $style);
                    if ($to === null) {
                        continue;
                    }
                    $c = VersionUtil::compare($installed, $to);
                    $inclusive = ($flags & 2) !== 0;
                    if ($c > 0 || ($c === 0 && !$inclusive)) {
                        continue;
                    }
                }
                $hit = true;
                if ($to !== null) {
                    $cand = ['parts' => $to, 'gt' => ($flags & 2) !== 0, 'raw' => $hi];
                    if ($fixed === null || VersionUtil::compare($cand['parts'], $fixed['parts']) < 0) {
                        $fixed = $cand;
                    }
                }
            }
        }

        if ($exacts !== []) {
            if ($product['exact']) {
                // Oracle style: single versions are listed per release line;
                // everything older in the same line is affected as well
                $max = null;
                foreach ($exacts as $p) {
                    if (($p[0] ?? -1) === ($installed[0] ?? -2) && ($max === null || VersionUtil::compare($p, $max) > 0)) {
                        $max = $p;
                    }
                }
                if ($max !== null && VersionUtil::compare($installed, $max) <= 0) {
                    $hit = true;
                    $cand = ['parts' => $max, 'gt' => true, 'raw' => null];
                    if ($fixed === null || VersionUtil::compare($cand['parts'], $fixed['parts']) < 0) {
                        $fixed = $cand;
                    }
                }
            } else {
                foreach ($exacts as $p) {
                    if (VersionUtil::compare($installed, $p) === 0) {
                        $hit = true;
                        break;
                    }
                }
            }
        }

        if (!$hit) {
            return null;
        }
        if ($fixed === null) {
            return ['text' => null, 'parts' => null, 'gt' => false];
        }
        // Java: the NVD names the LAST AFFECTED update ("21.0.13"). "> 21.0.13" is read as
        // "21.0.13 is the fix" by mistake, so the next possible version is shown instead.
        // Java 9+ can fix it in a patch release ("21.0.13.1", JEP 322): "≥ 21.0.13.1".
        // Java 8 has none: "≥ 8u392". Only the text changes, "parts" and "gt" (used to
        // order the fixes) stay as they are.
        if ($style === VersionUtil::STYLE_JAVA && $fixed['gt'] && $fixed['parts'] !== []) {
            $next = $fixed['parts'];
            if (($next[0] ?? 0) >= 9 && count($next) === 3) {
                $next[] = 1;
            } else {
                $next[count($next) - 1]++;
            }
            return [
                'text'  => '≥ ' . VersionUtil::format($next, $style),
                'parts' => $fixed['parts'],
                'gt'    => true,
            ];
        }
        // the NVD's own text is shown where possible ("1.1.1w" stays "1.1.1w")
        $shown = ($style === VersionUtil::STYLE_JAVA || $fixed['raw'] === null)
            ? VersionUtil::format($fixed['parts'], $style)
            : $fixed['raw'];
        return [
            'text'  => ($fixed['gt'] ? '> ' : '≥ ') . $shown,
            'parts' => $fixed['parts'],
            'gt'    => $fixed['gt'],
        ];
    }

    /**
     * @return list<int>|null
     */
    private function parse(string $text, string $style): ?array
    {
        if (!array_key_exists($text, $this->parsed[$style] ?? [])) {
            // versions from the CVE data: a fourth Java number is a patch release, never a build
            $this->parsed[$style][$text] = VersionUtil::parse($text, $style, true);
        }
        return $this->parsed[$style][$text];
    }
}
