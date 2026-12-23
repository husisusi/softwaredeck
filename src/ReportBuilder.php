<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Turns raw rows from SoftwareRepository into the view models used by the
 * templates (KPIs, status bar, version distribution, tables).
 * Contains no database or HTTP code, so it can be unit tested.
 *
 * Vulnerability data has two levels:
 *  - "nvd":  version-exact CVEs with CVSS score from the local NVD copy
 *            (only for products of the catalogue whose data is complete)
 *  - "kev":  name-based hint from the CISA KEV list (actively exploited CVEs,
 *            no version data) for everything else
 *
 * Rating rules ("no verdict without evidence"):
 *  - reference version: vendor list (Chrome, Edge) > endoflife.date with an
 *    exact version > newest version found in GLPI ("weak", never red)
 *  - red only with evidence: end of life, below the chosen minimum, a known
 *    serious (CVSS >= 7) or actively exploited vulnerability of exactly this
 *    version, or - for security relevant products - a newer version from a
 *    reliable source that has been available for at least grace_days
 *  - within the grace period an outdated version stays yellow ("rollout")
 *
 * Debian / Ubuntu packages: rated ONLY with the distribution's own fix
 * versions (DistroRating, data from OsvFeed), per release of the computer.
 * Never with the upstream version, endoflife.date, NVD ranges or KEV name
 * hints - back-ported fixes made those verdicts wrong. Without distro data
 * such a package stays grey ("can only be checked with distribution data").
 */
final class ReportBuilder
{
    /** Most CVEs listed per software (the table stays usable). */
    public const MAX_VULNS = 300;

    private NoiseFilter $noise;
    private ProductMatcher $matcher;
    private ?KevMatcher $kev = null;
    private ?VulnMatcher $vuln = null;
    private NoiseFilter $security;
    private ?VendorRating $vendor = null;
    /** @var array<string, string> CVE id => CISA KEV due date (YYYY-MM-DD) */
    private array $kevDue = [];
    private ?DistroRating $distro = null;

    /**
     * Names whose installations are split by release (overview query in blocks of 1000).
     * A few dozen Linux servers easily have tens of thousands of package names; a lower cut
     * would hit the names late in the alphabet (python3-*, ubuntu-*, ucf, update-*), which then
     * would be compared with versions of other releases.
     */
    public const MAX_SPLIT_NAMES = 60000;
    /** @var array<string, ?string> name => source package (memo) */
    private array $distroSourceMemo = [];
    private int $now;
    private int $grace;
    private int $pctGood;
    private int $pctWarn;
    /** @var list<array<string, mixed>> exceptions that are still valid */
    private array $exceptions = [];
    /** @var array<string, list<array{family:string, raw:string, version:string}>> product => installations of all its families */
    private array $siblings = [];

    /**
     * @param array<string, array<string, mixed>> $products   endoflife.date catalogue
     * @param list<array<string, mixed>>          $kevEntries CISA KEV entries (empty = KEV hint off)
     * @param array<string, mixed>|null           $nvd        NvdFeed::snapshot() (null = NVD off)
     * @param array<string, float>|null           $epss       CVE id => exploit probability
     * @param array<string, array<string, mixed>>|null $vendor VendorFeed::snapshot() (null = vendor lists off)
     * @param array<string, mixed>|null           $distro     OsvFeed::snapshot() (null = distribution check off)
     */
    public function __construct(
        private array $products,
        ?array $settings = null,
        array $kevEntries = [],
        ?int $now = null,
        ?array $nvd = null,
        ?array $epss = null,
        ?array $vendor = null,
        array $exceptions = [],
        ?array $distro = null,
        ?array $apt = null,
    ) {
        $settings      ??= Settings::all();
        $this->now     = $now ?? time();
        $this->grace   = max(0, min(60, (int) ($settings['grace_days'] ?? 7)));
        $this->pctGood = max(1, min(100, (int) ($settings['pct_good'] ?? 75)));
        $this->pctWarn = max(0, min($this->pctGood, (int) ($settings['pct_warn'] ?? 50)));
        $this->exceptions = Exceptions::active($exceptions, $this->now);
        if ($vendor !== null && $vendor !== [] && ($settings['vendor_check'] ?? true)) {
            $this->vendor = new VendorRating($vendor, $this->now);
        }
        $this->noise   = new NoiseFilter($settings['exclude_patterns']);
        $this->security = new NoiseFilter($settings['security_patterns'] ?? Settings::defaultSecurityPatterns());
        $this->matcher = new ProductMatcher($products, $settings['product_mappings'], (bool) $settings['auto_match_products']);
        if ($kevEntries !== [] && !empty($settings['cve_check'])) {
            $this->kev = new KevMatcher($kevEntries, $settings['cve_mappings'] ?? [], (int) ($settings['cve_window_days'] ?? 730), $now);
            // CISA due date per CVE (BOD 22-01) for the CVE list
            foreach ($kevEntries as $e) {
                if (is_array($e) && is_string($e['cve'] ?? null) && is_string($e['due_date'] ?? null)
                    && preg_match('/^\d{4}-\d{2}-\d{2}$/', $e['due_date']) === 1) {
                    $this->kevDue[$e['cve']] = $e['due_date'];
                }
            }
        }
        if ($nvd !== null && !empty($settings['nvd_check']) && ($nvd['records'] ?? []) !== []) {
            $matcher = new VulnMatcher(
                $nvd,
                $epss ?? [],
                $kevEntries,
                (array) ($settings['nvd_products'] ?? []),
                (int) ($settings['nvd_window_days'] ?? 1095),
                $now
            );
            $this->vuln = $matcher->active() ? $matcher : null;
        }
        if ($distro !== null && ($settings['distro_check'] ?? true)) {
            $vuln = $this->vuln;
            $this->distro = new DistroRating(
                $distro,
                $this->now,
                array_values(array_filter(array_map(static fn ($e): string => (string) ($e['cve'] ?? ''), $kevEntries))),
                static fn (string $cve): ?float => $vuln?->scoreOf($cve)['score'] ?? null,
                $apt ?? []
            );
        }
    }

    public function hasDistro(): bool
    {
        return $this->distro !== null;
    }

    /**
     * Names of the rows that are Debian / Ubuntu binary packages of the
     * catalogue: for these the overview needs the release of every computer
     * (SoftwareRepository::getDistroVersionCounts).
     *
     * @param list<array{software:string}> $rows
     * @return list<string>
     */
    public function distroNames(array $rows): array
    {
        $out   = [];
        $plain = [];
        foreach ($rows as $row) {
            $n = (string) ($row['software'] ?? '');
            if ($n === '' || isset($out[$n]) || $this->noise->isNoise($n)) {
                continue;
            }
            if (!$this->isSplitName($n)) {
                continue;
            }
            if ($this->distroSource($n) !== null
                && ($this->distro === null || $this->distro->sourceInfo($n)[1] !== 'repo' || $this->aptOnlyAllowed($n))) {
                // first the catalogue packages (they need the release most)
                $out[$n] = true;
                if (count($out) >= self::MAX_SPLIT_NAMES) {
                    break;
                }
            } else {
                // split even when a product (endoflife.date, vendor list, own mapping) knows the name: its
                // exact verdict stays, but a WEAK one must never use a version of another release
                // any Debian-like package name (apport-symptoms, init, ...): split by release, so that a
                // version of another release is never the reference ("0.24 -> 0.25" from Ubuntu 24.04)
                $plain[$n] = true;
            }
        }
        foreach (array_keys($plain) as $n) {
            if (count($out) >= self::MAX_SPLIT_NAMES) {
                break;
            }
            $out[$n] = true;
        }
        return array_map('strval', array_keys($out));
    }

    /**
     * Is the name split by the release of the computer? The SAME rule for the overview
     * (distroNames) and the report (buildDetail) - before, the report split only the
     * catalogue packages and rated e.g. "docker-ce" or "rclone" differently than the overview.
     */
    public function isSplitName(string $n): bool
    {
        if ($n === '' || $this->noise->isNoise($n)) {
            return false;
        }
        if ($this->distroSource($n) !== null
            && ($this->distro === null || $this->distro->sourceInfo($n)[1] !== 'repo' || $this->aptOnlyAllowed($n))) {
            return true;
        }
        return $this->distro !== null && preg_match('/^[a-z0-9][a-z0-9+.\-]{1,99}$/D', $n) === 1;
    }

    /**
     * a name known only from the package lists is rated per release
     * by the archive - unless endoflife.date or a vendor list knows the
     * product (those keep their own rating, e.g. ansible, firefox).
     */
    private function aptOnlyAllowed(string $name): bool
    {
        return $this->matcher->match($name) === null && VendorRating::productOf($name) === null;
    }

    /** Source package of a binary package name (catalogue + learned), null = not a known Debian package. */
    private function distroSource(string $name): ?string
    {
        if (!array_key_exists($name, $this->distroSourceMemo)) {
            if (count($this->distroSourceMemo) > 20000) {
                $this->distroSourceMemo = [];
            }
            $this->distroSourceMemo[$name] = $this->distro !== null ? $this->distro->sourceOf($name) : DistroCatalog::staticSourceOf($name);
        }
        return $this->distroSourceMemo[$name];
    }

    /**
     * Grouping key of the release: '' = no release information for this row
     * (not split), else the OSV ecosystem or "~family".
     *
     * @param array<string, mixed>|null $release
     */
    public static function ecoKey(bool $split, ?array $release): string
    {
        if (!$split) {
            return '';
        }
        if ($release === null) {
            return '~none';
        }
        return $release['key'] ?? ('~' . $release['family']);
    }

    /**
     * Is this version row a package of the Debian / Ubuntu archive?
     *
     * @param array<string, mixed> $v
     */
    private function isDistroRow(string $family, array $v): bool
    {
        $raw = (string) ($v['raw'] ?? $family);
        if ($raw === '') {
            $raw = $family;
        }
        if (DistroCatalog::isUpstreamTracking($raw)) {
            return false;
        }
        $version = (string) $v['version'];
        if (DistroCatalog::isThirdParty($version)) {
            return false; // Docker, NodeSource, PHP (sury), PostgreSQL (pgdg), ...: upstream versions
        }
        $archive = DistroCatalog::isArchiveVersion($version);
        if ($this->distroSource($raw) === null) {
            return $archive;
        }
        if ($this->distro !== null && !$archive && $this->distro->sourceInfo($raw)[1] === 'repo' && !$this->aptOnlyAllowed($raw)) {
            return false; // only the package list knows it, and endoflife.date / a vendor list rates it
        }
        $rel = $v['release'] ?? null;
        if (!empty($v['split']) && $rel !== null) {
            return in_array($rel['family'], ['ubuntu', 'debian', 'deblike'], true) || $archive;
        }
        // no release known: a Debian revision ("8.14.1-2") is enough for a catalogue package
        return $archive || preg_match('/^(?:\d+:)?\d[A-Za-z0-9.+~]*-\d[A-Za-z0-9.+~]*$/', $version) === 1;
    }

    /** Any vulnerability source in use? */
    public function hasCveCheck(): bool
    {
        return $this->kev !== null || $this->vuln !== null;
    }

    public function hasNvd(): bool
    {
        return $this->vuln !== null;
    }

    /** VulnMatcher::recordState(), "off" without version-exact data. */
    public function cveDataState(string $cve): string
    {
        return $this->vuln?->recordState($cve) ?? 'off';
    }

    public function hasEpss(): bool
    {
        return $this->vuln?->hasEpss() ?? false;
    }

    public function isNoise(string $name): bool
    {
        return $this->noise->isNoise($name);
    }

    /**
     * @param list<array{software:string, version:string, computers:int}> $rows
     * @param list<array{software:string, version:string, os:string, osversion:string, computers:int}>|null $osRows
     *        the same installations of distroNames() split by operating system
     * @param SearchTerms|null $search software search (words, -word): picks whole families; the rows are
     *        always the full selection, so a search never changes the rating of a family
     * @return array{items:list<array<string,mixed>>, kpi:array<string,int>, excluded:int}
     */
    public function buildOverview(array $rows, ?string $minVersion, string $show = 'all', ?array $osRows = null, ?string $cve = null, ?SearchTerms $search = null): array
    {
        $this->useInventory($rows, $osRows);
        if ($osRows !== null && $osRows !== []) {
            $split = [];
            foreach ($osRows as $o) {
                $split[(string) $o['software']] = true;
            }
            $rows = array_values(array_filter($rows, static fn (array $r): bool => !isset($split[(string) $r['software']])));
            foreach ($osRows as $o) {
                $rows[] = ['software' => (string) $o['software'], 'version' => (string) $o['version'], 'computers' => (int) $o['computers'],
                           'os' => (string) ($o['os'] ?? ''), 'osversion' => (string) ($o['osversion'] ?? '')];
            }
        }
        $bySoftware   = [];
        $excludedName = [];
        $rawNames     = [];
        foreach ($rows as $row) {
            if ($this->noise->isNoise($row['software'])) {
                $excludedName[$row['software']] = true;
                continue;
            }
            // "7-Zip 23.01 (x64)" and "7-Zip 24.09 (x64)" become one row
            $family = SoftwareFamily::of($row['software']);
            $rawNames[$family][(string) $row['software']] = true;
            $row['raw']     = $row['software']; // the family name has the version removed, the NVD check needs the full name, too
            $row['version'] = SoftwareFamily::effectiveVersion($row['software'], $row['version']);
            $isSplit = array_key_exists('os', $row);
            $release = $isSplit ? DistroCatalog::release((string) $row['os'], (string) ($row['osversion'] ?? '')) : null;
            $ek      = self::ecoKey($isSplit, $release);
            unset($row['os'], $row['osversion']);
            $key    = $family . "\0" . $row['version'] . "\0" . $ek;
            if (isset($bySoftware[$family][$key])) {
                $bySoftware[$family][$key]['computers'] += $row['computers'];
                self::addDerivative($bySoftware[$family][$key], $release);
            } else {
                $bySoftware[$family][$key] = ['software' => $family] + $row + ($isSplit ? ['split' => true, 'release' => $release, 'eco_key' => $ek, 'derivs' => []] : []);
                if ($isSplit) {
                    self::addDerivative($bySoftware[$family][$key], $release);
                }
            }
        }

        $items = [];
        $kpi   = [
            'software' => 0, 'installations' => 0, 'current' => 0, 'current_vuln' => 0, 'outdated' => 0, 'red' => 0, 'unknown' => 0, 'accepted' => 0,
            'eol_products' => 0, 'matched' => 0, 'cve_products' => 0, 'cve_installations' => 0,
            'cve_checked' => 0, 'cve_affected' => 0, 'cve_critical' => 0, 'cve_critical_products' => 0,
        ];
        if ($search !== null && ($search->words !== [] || $search->without !== [])) {
            // like the SQL LIKE of before, but per family: a family is shown when its name or one of
            // its GLPI names matches - always with ALL its versions
            $bySoftware = array_filter($bySoftware, static function (string|int $family) use ($search, $rawNames): bool {
                foreach ([(string) $family, ...array_map('strval', array_keys($rawNames[$family] ?? []))] as $text) {
                    if ($search->matches($text)) {
                        return true;
                    }
                }
                return false;
            }, ARRAY_FILTER_USE_KEY);
        }
        foreach ($bySoftware as $name => $versions) {
            $item    = $this->evaluateSoftware((string) $name, array_values($versions), $minVersion);
            $items[] = $item;

            $kpi['software']++;
            $kpi['installations'] += $item['total'];
            $kpi['current']       += $item['counts'][VersionEvaluator::CURRENT];
            $kpi['current_vuln']  += $item['counts'][VersionEvaluator::CURRENT_VULN];
            $kpi['outdated']      += $item['counts'][VersionEvaluator::OUTDATED];
            $kpi['red']           += $item['counts'][VersionEvaluator::EOL] + $item['counts'][VersionEvaluator::BELOW_MIN] + $item['counts'][VersionEvaluator::SECURITY];
            $kpi['unknown']       += $item['counts'][VersionEvaluator::UNKNOWN];
            $kpi['accepted']      += $item['counts'][VersionEvaluator::ACCEPTED];
            $kpi['eol_products']  += $item['counts'][VersionEvaluator::EOL] > 0 ? 1 : 0;
            $kpi['matched']       += $item['product'] !== null ? 1 : 0;
            $kpi['cve_products']  += $item['cve_risk'] > 0 ? 1 : 0;
            $kpi['cve_installations'] += $item['cve_risk'];
            $kpi['cve_checked']   += in_array($item['cve_mode'], ['nvd', 'distro'], true) ? 1 : 0;
            $kpi['cve_affected']  += $item['cve_affected'];
            $kpi['cve_critical']  += $item['cve_critical'];
            $kpi['cve_critical_products'] += $item['cve_critical'] > 0 ? 1 : 0;
        }

        $actions = self::actions($items);

        $items = array_values(array_filter($items, static fn ($i) => match ($show) {
            'problems'  => $i['problems'] > 0,
            'eol'       => $i['counts'][VersionEvaluator::EOL] > 0,
            'unmatched' => $i['product'] === null,
            'cve'       => $i['cve_risk'] > 0 || $i['cve_affected'] > 0,
            'critical'  => $i['cve_critical'] > 0,
            'unchecked' => !in_array($i['cve_mode'], ['nvd', 'distro'], true),
            default     => true,
        }));
        if ($cve !== null) {
            // search for a CVE number - only software with this CVE (NVD, CNA, KEV, distribution)
            $items = array_values(array_filter($items, static fn (array $i): bool => self::itemHasCve($i, $cve)));
        }

        // worst first: critical CVE, actively exploited, highest CVSS, red, outdated, size
        usort($items, static fn ($a, $b) => [$b['cve_critical'] > 0, $b['cve_risk'], $b['cve_max'] ?? -1, $b['red'], $b['problems'], $b['total']]
            <=> [$a['cve_critical'] > 0, $a['cve_risk'], $a['cve_max'] ?? -1, $a['red'], $a['problems'], $a['total']]);

        return ['items' => $items, 'kpi' => $kpi, 'excluded' => count($excludedName), 'actions' => $actions];
    }

    /**
     * Does this software have the CVE (any version: NVD/CNA list, KEV note, distribution fixes)?
     *
     * @param array<string, mixed> $item
     */
    public static function itemHasCve(array $item, string $cve): bool
    {
        $lists = [$item['vulns'] ?? [], $item['kev_extra'] ?? [], $item['kev'] ?? [], $item['distro_vulns'] ?? []];
        foreach ($item['versions'] ?? [] as $v) {
            $lists[] = $v['distro_missing'] ?? [];
            $lists[] = $v['distro_open'] ?? [];
            $lists[] = $v['vulns'] ?? [];
        }
        foreach ($lists as $list) {
            foreach ((array) $list as $e) {
                if (is_array($e) && strtoupper((string) ($e['cve'] ?? ($e['id'] ?? ''))) === $cve) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Linux Mint and LMDE use the packages of their base: one row, the names are kept for the display.
     *
     * @param array<string, mixed>      $row
     * @param array<string, mixed>|null $release
     */
    private static function addDerivative(array &$row, ?array $release): void
    {
        if ($release === null || ($release['based_on'] ?? null) === null) {
            return;
        }
        $name = (string) preg_replace('/\s*\(.*$/', '', (string) $release['label']);
        if (!in_array($name, $row['derivs'], true) && count($row['derivs']) < 5) {
            $row['derivs'][] = $name;
        }
    }

    /**
     * Versions of all installer variants of a product in GLPI ("7-Zip (x64)" = EXE installer,
     * "7-Zip (x64 edition)" = MSI installer): without other data (endoflife.date, vendor list)
     * they share the newest version found in GLPI as reference, so the rating of a family does
     * not depend on which installer the newest installation used. Only the version-count rows
     * (no computer data); distribution packages (rows split by operating system) are left out.
     *
     * @param list<array<string, mixed>> $rows   SoftwareRepository::getVersionCounts()
     * @param list<array<string, mixed>>|null $osRows names split by operating system (left out)
     */
    public function useInventory(array $rows, ?array $osRows = null): void
    {
        $split = [];
        foreach ($osRows ?? [] as $o) {
            $split[(string) $o['software']] = true;
        }
        $by = [];
        foreach ($rows as $r) {
            $raw = (string) ($r['software'] ?? '');
            if ($raw === '' || isset($split[$raw]) || array_key_exists('os', $r) || $this->noise->isNoise($raw)) {
                continue;
            }
            $version = SoftwareFamily::effectiveVersion($raw, (string) ($r['version'] ?? ''));
            if ($version === '' || VersionEvaluator::isDistroPackage($version)) {
                continue;
            }
            $family = SoftwareFamily::of($raw);
            $by[SoftwareFamily::product($family)][$family . "\0" . $raw . "\0" . $version] = ['family' => $family, 'raw' => $raw, 'version' => $version];
        }
        $this->siblings = [];
        foreach ($by as $product => $list) {
            $families = array_unique(array_column($list, 'family'));
            if (count($families) > 1) { // only products with more than one family need it
                $this->siblings[$product] = array_values($list);
            }
        }
    }

    /**
     * @param list<array<string, mixed>> $installations rows from SoftwareRepository::getInstallations()
     * @return array<string, mixed>
     */
    public function buildDetail(string $software, array $installations, ?string $minVersion, int $maxAgeDays, ?int $now = null): array
    {
        $now ??= time();
        $limit = $now - $maxAgeDays * 86400;

        $versionRows = [];
        $computers   = [];
        $splitName   = [];
        foreach ($installations as &$row) {
            $raw = (string) ($row['software'] ?? '');
            $row['version'] = SoftwareFamily::effectiveVersion($raw, (string) $row['version']);
            $version = (string) $row['version'];
            // same rule as the overview: catalogue packages are split by the release of the computer
            $isSplit = $splitName[$raw] ??= $this->isSplitName($raw);
            $release = $isSplit ? DistroCatalog::release((string) ($row['os'] ?? ''), (string) ($row['osversion'] ?? '')) : null;
            $ek      = self::ecoKey($isSplit, $release);
            $row['_ek'] = $ek;
            $k = $version . "\0" . $ek;
            if (!isset($versionRows[$k])) {
                $versionRows[$k] = ['software' => $software, 'version' => $version, 'computers' => 0, 'raw' => $raw]
                    + ($isSplit ? ['split' => true, 'release' => $release, 'eco_key' => $ek, 'derivs' => []] : []);
            }
            if ($isSplit) {
                self::addDerivative($versionRows[$k], $release);
            }
            $versionRows[$k]['computers']++;
            $computers[(int) $row['computers_id']] = true;
        }
        unset($row);

        $item = $this->evaluateSoftware($software, array_values($versionRows), $minVersion);

        $statusByVersion = [];
        foreach ($item['versions'] as $v) {
            $statusByVersion[$v['version'] . "\0" . ($v['eco_key'] ?? '')] = $v;
        }

        $old     = 0;
        $oldIds  = [];
        $machines = [];
        foreach ($installations as $row) {
            $ts    = !empty($row['last_inventory_update']) ? strtotime((string) $row['last_inventory_update']) : false;
            $isOld = $ts === false || $ts < $limit;
            if ($isOld && !isset($oldIds[(int) $row['computers_id']])) {
                $oldIds[(int) $row['computers_id']] = true;
                $old++;
            }
            $eval       = $statusByVersion[(string) $row['version'] . "\0" . ($row['_ek'] ?? '')] ?? null;
            $machines[] = [
                'id'             => (int) $row['computers_id'],
                'name'           => (string) $row['computer'],
                'version'        => (string) $row['version'],
                'version_id'     => (int) ($row['softwareversions_id'] ?? 0),
                'status'         => $eval['status'] ?? VersionEvaluator::UNKNOWN,
                'cve_risk'       => (bool) ($eval['cve_risk'] ?? false),
                'cve_hint'       => (bool) ($eval['cve_hint'] ?? false),
                'cve_count'      => (int) ($eval['cve_count'] ?? 0),
                'cve_max'        => $eval['cve_max'] ?? null,
                'cve_sev'        => (string) ($eval['cve_sev'] ?? Cvss::NONE),
                'cve_update_to'  => $eval['cve_update_to'] ?? null,
                'release'        => $eval['release'] ?? null,
                'color'          => $eval['color'] ?? 'secondary',
                'entity'         => (string) ($row['entity'] ?? ''),
                'user'           => self::userOf($row),
                'state'          => (string) ($row['state'] ?? ''),
                'type'           => (string) ($row['type'] ?? ''),
                'os'             => trim((string) ($row['os'] ?? '') . ' ' . (string) ($row['osversion'] ?? '')),
                'last_inventory' => $ts !== false ? date('Y-m-d H:i', $ts) : '',
                'inventory_old'  => $isOld,
            ];
            $machines[count($machines) - 1]['flags'] = self::machineFlags(
                (string) $machines[count($machines) - 1]['status'],
                (bool) ($eval['cve_risk'] ?? false),
                (int) ($eval['cve_count'] ?? 0),
                (string) ($eval['cve_sev'] ?? Cvss::NONE),
                $isOld
            );
        }
        // problems first (critical CVEs, exploited CVEs, red, yellow), then name
        $rank = [VersionEvaluator::EOL => 0, VersionEvaluator::BELOW_MIN => 0, VersionEvaluator::SECURITY => 0, VersionEvaluator::OUTDATED => 1, VersionEvaluator::CURRENT_VULN => 1, VersionEvaluator::ACCEPTED => 2, VersionEvaluator::UNKNOWN => 2, VersionEvaluator::CURRENT => 3];
        usort($machines, static fn ($a, $b) => [$a['cve_sev'] === Cvss::CRITICAL ? 0 : 1, $a['cve_risk'] ? 0 : 1, $rank[$a['status']], $a['name']]
            <=> [$b['cve_sev'] === Cvss::CRITICAL ? 0 : 1, $b['cve_risk'] ? 0 : 1, $rank[$b['status']], $b['name']]);

        $ids = static fn (callable $filter): int => count(array_unique(array_column(array_filter($machines, $filter), 'id')));

        $item['computers']     = count($computers);
        $item['installations'] = count($installations);
        $item['inventory_old'] = $old;
        $item['machines']      = $machines;
        $item['red_computers'] = $ids(static fn ($m) => in_array($m['status'], VersionEvaluator::RED, true));
        $item['problem_computers'] = $ids(static fn ($m) => in_array($m['status'], [...VersionEvaluator::RED, VersionEvaluator::OUTDATED], true));
        $item['cve_computers'] = $ids(static fn ($m) => $m['cve_risk']);
        $item['cve_critical_computers'] = $ids(static fn ($m) => $m['cve_sev'] === Cvss::CRITICAL);
        $item['cve_any_computers']      = $ids(static fn ($m) => $m['cve_count'] > 0 || $m['cve_risk']);
        $item['eol_computers'] = $ids(static fn ($m) => $m['status'] === VersionEvaluator::EOL);
        return $item;
    }

    /**
     * @param list<array{software:string, version:string, computers:int}> $versions
     * @return array<string, mixed>
     */
    private function evaluateSoftware(string $name, array $versions, ?string $minVersion): array
    {
        $slug    = $this->matcher->match($name);
        $product = $slug !== null ? ($this->products[$slug] ?? null) : null;
        if ($product === null) {
            $slug = null;
        }

        // Debian / Ubuntu archive packages are rated by the distribution data only
        foreach ($versions as $k => $v) {
            $versions[$k]['dpkg'] = $this->isDistroRow($name, $v);
            // MSI build number glued to the version ("OpenVPN 2.6.7-I001" installs as 2.6.701):
            // rated and scanned as the real release 2.6.7, shown as installed
            $versions[$k]['ev'] = self::installerVersion((string) ($v['raw'] ?? ''), (string) $v['version'])
                ?? self::installerVersion($name, (string) $v['version']) ?? (string) $v['version'];
            // installed by hand or from another source (glpi-agent .deb from GitHub): the package list of the
            // release does not have this version -> no archive verdict, compared like other software (one upstream
            // line for all releases, newest such version in GLPI, never red)
            $raw = (string) ($v['raw'] ?? '') !== '' ? (string) $v['raw'] : $name;
            $versions[$k]['outside'] = !empty($v['split']) && $this->distro !== null
                && $this->distro->outsideArchive($raw, (string) $v['version'], $v['release']['key'] ?? null);
            if ($versions[$k]['outside']) {
                $versions[$k]['dpkg'] = false;
            }
        }
        $upstreamRows = array_values(array_filter($versions, static fn (array $v): bool => !$v['dpkg']));
        $anyUpstream  = $upstreamRows !== [];

        // NVD: exact check, only when the whole data of the product is available
        $vulnProduct = $anyUpstream ? $this->resolveVulnProduct($name, $upstreamRows) : null;
        $precise     = $vulnProduct !== null && $this->vuln->isComplete($vulnProduct);

        // Java writes versions in its own way ("8.0.2010.9" Oracle MSI = 8u201, "8u511" at endoflife.date):
        // the lifecycle rating compares the Java reading ("8.0.201")
        $isJava = ($vulnProduct['style'] ?? '') === VersionUtil::STYLE_JAVA || self::looksLikeJava($name);
        $evalVersion = static fn (string $ver): string => $isJava ? (VersionUtil::javaDotted($ver) ?? $ver) : $ver;
        // Java patch release only visible in the name ("Microsoft Build of OpenJDK 17.0.21.1+2 (x64)",
        // version "17.0.21.1"): rated and scanned as 17.0.21.1, shown as installed
        if ($isJava) {
            foreach ($versions as $k => $v) {
                if (!$v['dpkg']) {
                    $versions[$k]['ev'] = VersionUtil::javaWithPatch((string) $v['ev'], (string) ($v['raw'] ?? '') !== '' ? (string) $v['raw'] : $name);
                }
            }
            $upstreamRows = array_values(array_filter($versions, static fn (array $v): bool => !$v['dpkg']));
        }

        // other installer variants of the same product (EXE / MSI): their versions count as seen, too
        $siblingRows = [];
        if ($anyUpstream) {
            foreach ($this->siblings[SoftwareFamily::product($name)] ?? [] as $s) {
                if ($s['family'] !== $name) {
                    $ev = self::installerVersion($s['raw'], $s['version']) ?? $s['version'];
                    $siblingRows[] = ['raw' => $s['raw'], 'version' => $s['version'],
                        'ev' => $isJava ? VersionUtil::javaWithPatch($ev, $s['raw']) : $ev];
                }
            }
        }
        $seenRows = array_merge($upstreamRows, $siblingRows);

        $newestSeen = null;
        foreach ($seenRows as $v) {
            $n = VersionEvaluator::normalize($evalVersion((string) $v['ev']));
            if ($n !== null && ($newestSeen === null || version_compare($n, $newestSeen, '>'))) {
                $newestSeen = $n;
            }
        }
        $evaluator = new VersionEvaluator($product, $newestSeen, $minVersion, array_map($evalVersion, array_map('strval', array_column($seenRows, 'ev'))));

        // vendor list (Chrome, Edge): the most exact reference there is
        $vendorKey = null;
        if ($this->vendor !== null) {
            $vendorKey = VendorRating::productOf($name);
            foreach ($versions as $v) {
                $vendorKey ??= VendorRating::productOf((string) ($v['raw'] ?? ''));
            }
            if ($vendorKey !== null && !$this->vendor->has($vendorKey)) {
                $vendorKey = null;
            }
        }

        $counts = array_fill_keys(array_keys(VersionEvaluator::COLORS), 0);
        $total  = 0;
        $rated  = [];
        $found  = []; // version text => findings
        $isSecurity = $this->security->isNoise($name);
        // a version in the name that is not the start of the installed version is a product line of
        // its own ("Microsoft UI Xaml 2.5" 2.52012.2002.0 beside "Microsoft UI Xaml 2.8" 8.2501.31001.0):
        // a weak comparison only within that line
        $lines = [];
        foreach ($seenRows as $u) {
            $lines[self::nameLine((string) ($u['raw'] ?? ''), (string) $u['version'])][] = $evalVersion((string) $u['ev']);
        }
        foreach ($versions as $v) {
            $line = self::nameLine((string) ($v['raw'] ?? ''), (string) $v['version']);
            $r = $evaluator->evaluate($evalVersion((string) $v['ev']), count($lines) > 1 ? ($lines[$line] ?? null) : null) + ['age_days' => null, 'rollout' => false, 'no_red' => false,
                                                         'evidence' => null, 'reason' => '', 'vendor' => null];
            if ($isJava) {
                // shown the Java way: "8u511", not "8.0.511"
                foreach (['latest', 'cycle_latest', 'line_latest'] as $k) {
                    if (is_string($r[$k] ?? null) && ($jp = VersionUtil::parse($r[$k], VersionUtil::STYLE_JAVA, true)) !== null) {
                        $r[$k] = VersionUtil::format($jp, VersionUtil::STYLE_JAVA);
                    }
                }
            }
            $common = [
                'version'   => $v['version'],
                'computers' => $v['computers'],
                'dpkg'      => $v['dpkg'],
                'eco_key'   => (string) ($v['eco_key'] ?? ''),
                'derivs'    => $v['derivs'] ?? [],
            ];
            if ($v['dpkg']) {
                $r = $this->applyDistro($r, $name, $v);
                $counts[$r['status']] += $v['computers'];
                $total  += $v['computers'];
                $rated[] = $r + $common;
                continue;
            }
            $r['release'] = null;
            if ($r['status'] === VersionEvaluator::UNKNOWN) {
                $r['reason'] = 'unreadable';
            }
            // the operating system itself ("Ubuntu LTS" 22.04.5 LTS) is rated by the support end
            // of its release - never against other software of the same name (WSL app "2404.1.31.0")
            $os = self::osRelease($name, $v);
            if ($os !== null) {
                $r = self::applyOsRelease($r, $os, gmdate('Y-m-d', $this->now));
                $r['upstream'] = (string) $v['version'];
                $r['suffix']   = '';
                $r['distro']   = false;
                $r['repo']     = null;
                $counts[$r['status']] += $v['computers'];
                $total  += $v['computers'];
                $rated[] = $r + ['cve_assessed' => false, 'cve_count' => 0, 'cve_max' => null, 'cve_sev' => Cvss::NONE, 'cve_kev' => 0,
                                 'cve_update_to' => null, 'cve_risk' => 0, 'cve_hint' => null, 'cve_open' => 0] + $common;
                continue;
            }
            if ($vendorKey !== null) {
                $r = $this->applyVendor($r, $vendorKey, $name, $v['version']);
            }
            // PHP by Ondřej Surý - compared with the newest version of his repository for that release
            if ($this->distro !== null && DistroCatalog::thirdPartyName((string) $v['version']) === 'Sury') {
                $r = $this->applySury($r, (string) ($v['raw'] ?? '') !== '' ? (string) $v['raw'] : $name, (string) $v['version']);
            }
            // Windows frameworks installed by apps side by side (UI Xaml, VCLibs, .NET Native, App Runtime):
            // GLPI often files versions of several of these packages under one name, and an old version
            // stays on purpose because an app needs it. A newest version in GLPI says nothing here.
            if (!empty($r['weak']) && in_array($r['status'], [VersionEvaluator::OUTDATED, VersionEvaluator::CURRENT], true)
                && (self::isWindowsFramework($name) || self::isWindowsFramework((string) ($v['raw'] ?? '')))) {
                $r['status'] = VersionEvaluator::UNKNOWN;
                $r['color']  = VersionEvaluator::COLORS[VersionEvaluator::UNKNOWN];
                $r['reason'] = 'win_framework';
                $r['latest'] = null;
            }
            // a Linux package version ("2.3.1-1") only compared with the newest version anywhere in
            // GLPI says nothing: 2.3.2 may come from Ubuntu 24.04 and never reach Ubuntu 22.04. Without data
            // of the distribution: no verdict (grey) instead of "update available". Third-party repositories
            // ship one version line for all releases, so the comparison stays for them.
            if (!empty($r['weak']) && $r['status'] === VersionEvaluator::OUTDATED && empty($v['outside'])
                && VersionEvaluator::isPackageVersion((string) $v['version']) && !DistroCatalog::isThirdParty((string) $v['version'])) {
                $r['status'] = VersionEvaluator::UNKNOWN;
                $r['color']  = VersionEvaluator::COLORS[VersionEvaluator::UNKNOWN];
                $r['reason'] = 'pkg_no_data';
            }
            // on a Debian / Ubuntu release, the newest version anywhere in GLPI (weak) is no
            // reference at all - it may come from another release. Only the package lists decide (above).
            if (!empty($r['weak']) && in_array($r['status'], [VersionEvaluator::OUTDATED, VersionEvaluator::CURRENT], true) && !empty($v['split'])
                && empty($v['outside']) && in_array($v['release']['family'] ?? '', ['ubuntu', 'debian', 'deblike'], true)
                && !DistroCatalog::isThirdParty((string) $v['version'])) {
                // the package list of exactly this release decides, if there is one
                $repo = $this->distro?->rateByRepo((string) ($v['raw'] ?? $name) !== '' ? (string) ($v['raw'] ?? $name) : $name, (string) $v['version'], $v['release']['key'] ?? null);
                if ($repo !== null && $repo['state'] !== 'newer') {
                    $r['status']       = $repo['state'] === 'current' ? VersionEvaluator::CURRENT : VersionEvaluator::OUTDATED;
                    $r['color']        = VersionEvaluator::COLORS[$r['status']];
                    $r['weak']         = false;
                    $r['no_red']       = true;
                    $r['source']       = 'repo';
                    $r['latest']       = $repo['state'] === 'update' ? $repo['newest'] : null;
                    $r['cycle_latest'] = $r['latest'];
                    $r['reason']       = 'repo_' . $repo['state'];
                    $r['repo_newest']  = $repo['newest'];
                    $r['repo_pocket']  = $repo['pocket'];
                    $r['release']      = DistroCatalog::RELEASES[$v['release']['key']][0] ?? ($v['release']['label'] ?? null);
                } elseif ($r['status'] === VersionEvaluator::OUTDATED) {
                    $r['status'] = VersionEvaluator::UNKNOWN;
                    $r['color']  = VersionEvaluator::COLORS[VersionEvaluator::UNKNOWN];
                    $r['reason'] = 'pkg_no_data';
                }
            }
            // a name with a version line ("php8.4-imap", "python3.11-venv") only fits versions of
            // that line. "php8.4-imap" 1.0.3 is the PECL extension, not PHP: no PHP CVEs, no PHP verdict.
            $fits = self::fitsNameLine($name, (string) $v['version']) && self::fitsNameLine((string) ($v['raw'] ?? ''), (string) $v['version']);
            if (!$fits && !$r['weak'] && $r['status'] !== VersionEvaluator::UNKNOWN && ($r['source'] ?? '') !== 'sury') {
                $r['status'] = VersionEvaluator::UNKNOWN;
                $r['color']  = VersionEvaluator::COLORS[VersionEvaluator::UNKNOWN];
                $r['reason'] = 'name_line';
            }
            $r = $this->applyAge($r, $isSecurity);
            $r['upstream'] = VersionEvaluator::normalize($v['version']) ?? $v['version'];
            $r['suffix']   = VersionEvaluator::suffix($v['version']);
            // third-party repositories (Sury, NodeSource, ...) ship the upstream version: no back-port caveat
            $r['repo']     = DistroCatalog::thirdPartyName($v['version']);
            $r['outside']  = !empty($v['outside']);
            $r['distro']   = VersionEvaluator::isDistroPackage($v['version']) && !DistroCatalog::isThirdParty($v['version']);

            $findings = $precise && $fits ? $this->vuln->scan($vulnProduct, (string) $v['ev']) : null;
            $sum      = self::summarize($findings);
            // Outdated and a serious (CVSS >= 7) or actively exploited known vulnerability of this
            // exact version = security update missing, at once (evidence, no grace period).
            // Not for distribution packages: their fixes are often back-ported without a new version.
            if ($precise && in_array($r['status'], [VersionEvaluator::OUTDATED, VersionEvaluator::SECURITY], true) && !$r['distro'] && (($sum['max'] ?? 0) >= Cvss::HIGH_FROM || $sum['kev'] > 0)) {
                $r = VersionEvaluator::applySecurity($r);
                $r['evidence'] = 'cve';
                $r['rollout']  = false;
            }
            // "Newest" only because GLPI has no newer installation (weak reference), but the
            // vulnerability data proves a newer release: a fixed version ("< 2.7.7"), or a last
            // affected version above the installed one (Java 8 Update 201 alone in GLPI, NVD: up
            // to 8u491 affected). Security update missing. A last affected version equal to the
            // installed one proves nothing (21.0.13 with "<= 21.0.13": stays orange).
            $target = $findings !== null && $findings !== [] ? VulnMatcher::updateTarget($findings) : null;
            $newer  = $target !== null && (!$target['gt'] || VersionUtil::compare((array) $target['parts'],
                VersionUtil::parse((string) $v['ev'], (string) ($vulnProduct['style'] ?? VersionUtil::STYLE_DEFAULT)) ?? []) > 0);
            if ($precise && $newer && !empty($r['weak']) && $r['status'] === VersionEvaluator::CURRENT && !$r['distro']
                && (($sum['max'] ?? 0) >= Cvss::HIGH_FROM || $sum['kev'] > 0)) {
                $r['status']   = VersionEvaluator::SECURITY;
                $r['color']    = VersionEvaluator::COLORS[VersionEvaluator::SECURITY];
                $r['evidence'] = 'cve';
                $r['rollout']  = false;
                $r['latest']   = $sum['update_to']; // the fix version ("≥ 8u492")
                $r['cycle_latest'] = null;
                $r['reason']   = 'fix_exists';
            }
            // Newest version, but a serious (CVSS >= 7) or actively exploited (CISA KEV)
            // vulnerability still affects it: "up to date, but vulnerable" (orange).
            // Applies to distribution packages as well, the hint in the report tells
            // that a back-ported fix may exist.
            if ($precise && $r['status'] === VersionEvaluator::CURRENT && (($sum['max'] ?? 0) >= Cvss::HIGH_FROM || $sum['kev'] > 0)) {
                $r = VersionEvaluator::applyOpenVuln($r);
            }
            if ($findings !== null) {
                $found[$v['version']] = $findings;
            }

            $counts[$r['status']] += $v['computers'];
            $total  += $v['computers'];
            $rated[] = $r + $common + [
                'cve_open'      => 0,
                'cve_assessed'  => $sum['assessed'],
                'cve_count'     => $sum['count'],
                'cve_max'       => $sum['max'],
                'cve_sev'       => $sum['severity'],
                'cve_kev'       => $sum['kev'],
                'cve_update_to' => $sum['update_to'],
            ];
        }
        // newest version first; distribution packages grouped by release
        usort($rated, static function ($a, $b) {
            if ($a['dpkg'] !== $b['dpkg']) {
                return $a['dpkg'] ? 1 : -1;
            }
            if ($a['dpkg']) {
                $byRelease = strcmp((string) ($a['release'] ?? '~'), (string) ($b['release'] ?? '~'));
                if ($byRelease !== 0) {
                    return $byRelease;
                }
                $c = DpkgVersion::compare($b['version'], $a['version']);
                if ($c !== null && $c !== 0) {
                    return $c;
                }
            }
            $na = VersionEvaluator::normalize($a['version']) ?? '0';
            $nb = VersionEvaluator::normalize($b['version']) ?? '0';
            return version_compare($nb, $na) ?: strcmp($a['version'], $b['version']);
        });

        // Actively exploited vulnerabilities (CISA KEV).
        //  - exact (NVD data): installed version lies in the affected range of a KEV CVE
        //  - hint (name only):  KEV has no version data, so every installation that
        //                       is not on the newest version counts as "possibly affected"
        // name hints are not used for distribution packages (exact data or no verdict)
        $kev     = $anyUpstream ? ($this->kev?->match($name) ?? ['entries' => [], 'confidence' => null, 'total_all_time' => 0])
                                : ['entries' => [], 'confidence' => null, 'total_all_time' => 0];
        $kevList = $kev['entries'];
        if ($this->vuln !== null) {
            foreach ($kevList as &$e) {
                $score = $this->vuln->scoreOf((string) $e['cve']);
                $e['score']    = $score['score'] ?? null;
                $e['severity'] = $score['severity'] ?? Cvss::NONE;
            }
            unset($e);
        }
        $hasKev  = $kevList !== [];
        $cveRisk = 0;

        // Safety net for the NVD mode: since 2026 the NVD adds affected-version data to
        // only part of the new CVEs. An actively exploited CVE (CISA KEV) that matches the
        // product by name but has NO version data of this product in the NVD copy would
        // otherwise be invisible ("0 CVE"). It stays a name hint, like in KEV mode: every
        // installation that is not on the newest version is "possibly affected".
        // Only exact or manual name matches, "similar" ones are too uncertain here.
        $kevExtra = [];
        if ($precise && in_array($kev['confidence'], [KevMatcher::EXACT, KevMatcher::MANUAL], true)) {
            foreach ($kevList as $e) {
                if (!$this->vuln->knowsCve($vulnProduct, (string) $e['cve'])) {
                    $kevExtra[] = $e;
                }
            }
        }
        $hasExtra = $kevExtra !== [];

        $max = max([1, ...array_column($rated, 'computers')]);
        $cveAffected = 0;
        $cveCritical = 0;
        $cveHigh     = 0;
        $cveUnrated  = 0;
        $anyDistro   = false;
        $distroAssessed = false;
        $distroPending  = false;
        foreach ($rated as &$r) {
            $r['percent']  = $total > 0 ? round($r['computers'] * 100 / $total, 1) : 0;
            $r['width']    = round($r['computers'] * 100 / $max, 1);
            if ($r['dpkg']) {
                $r['cve_hint'] = false;
                $r['cve_risk'] = $r['cve_kev'] > 0;
            } else {
                $r['cve_hint'] = $precise && $hasExtra
                    && !in_array($r['status'], [VersionEvaluator::CURRENT, VersionEvaluator::CURRENT_VULN], true);
                $r['cve_risk'] = $precise ? ($r['cve_kev'] > 0 || $r['cve_hint']) : ($hasKev && $r['status'] !== VersionEvaluator::CURRENT);
            }
            $cveRisk      += $r['cve_risk'] ? $r['computers'] : 0;
            $r = $this->applyException($r, $name, $counts);
            if ($r['dpkg']) {
                $distroPending  = $distroPending || ($r['distro_state'] ?? '') === DistroRating::PENDING;
                if ($r['cve_assessed']) {
                    $distroAssessed = true;
                    $cveAffected += $r['cve_count'] > 0 ? $r['computers'] : 0;
                    $cveCritical += $r['cve_sev'] === Cvss::CRITICAL ? $r['computers'] : 0;
                    $cveHigh     += $r['cve_sev'] === Cvss::HIGH ? $r['computers'] : 0;
                }
            } elseif ($precise) {
                $cveAffected += $r['cve_count'] > 0 ? $r['computers'] : 0;
                $cveCritical += $r['cve_sev'] === Cvss::CRITICAL ? $r['computers'] : 0;
                $cveHigh     += $r['cve_sev'] === Cvss::HIGH ? $r['computers'] : 0;
                $cveUnrated  += $r['cve_assessed'] ? 0 : $r['computers'];
                $anyDistro    = $anyDistro || ($r['distro'] && $r['cve_count'] > 0);
            }
        }
        unset($r);

        $distroVulns = self::unionDistro($rated, 'distro_missing');
        $distroOpen  = self::unionDistro($rated, 'distro_open');
        if ($precise && $anyUpstream) {
            $cveMode = 'nvd';
            $vulns   = $this->unionVulns(array_values(array_filter($rated, static fn (array $r): bool => !$r['dpkg'])), $found);
            [$cveMax, $cveMaxSev] = [self::bestOf([...$vulns, ...$distroVulns])['score'], self::bestOf([...$vulns, ...$distroVulns])['severity']];
            $cveTotal = count($vulns);
        } elseif ($distroAssessed || !$anyUpstream) {
            $cveMode   = $distroAssessed ? 'distro' : 'none';
            $vulns     = [];
            $best      = self::bestOf($distroVulns);
            $cveMax    = $best['score'];
            $cveMaxSev = $best['severity'];
            $cveTotal  = count($distroVulns);
        } else {
            $cveMode = $hasKev ? 'kev' : 'none';
            $vulns   = [];
            // hint mode: highest score among the listed KEV entries; only installations that
            // are "possibly affected" count
            $best     = self::bestOf($kevList);
            $cveMax   = $best['score'];
            $cveMaxSev = $best['severity'];
            $cveTotal = count($kevList);
            $cveAffected = $cveRisk;
            $cveCritical = $cveMaxSev === Cvss::CRITICAL ? $cveRisk : 0;
            $cveHigh     = $cveMaxSev === Cvss::HIGH ? $cveRisk : 0;
        }

        // Reference shown for the whole software, with its source.
        // Reference = newest release of the line the newest installation belongs to
        // (openjdk-11 -> 11.0.x, not 25.x); else overall newest.
        $vendorRef = $vendorKey !== null && $anyUpstream ? $this->vendor->reference($vendorKey, $name) : null;
        if ($rated === []) {
            // nothing installed (for these filters): no reference, no source to name
            $ref = ['version' => null, 'source' => 'none', 'date' => null, 'vendor' => null, 'platform' => null];
        } elseif (!$anyUpstream) {
            // only distribution packages: the reference is the fix version per release (in the rows)
            $ref = ['version' => null, 'source' => 'distro', 'date' => null, 'vendor' => null, 'platform' => null];
        } elseif ($vendorRef !== null) {
            $ref = ['version' => $vendorRef['version'], 'source' => 'vendor', 'date' => $vendorRef['date'],
                    'vendor' => VendorRating::PRODUCTS[$vendorKey]['vendor'], 'platform' => $vendorRef['platform'],
                    'full' => $vendorKey === 'chrome'];
        } else {
            $weak = ($rated[0]['weak'] ?? false) || $evaluator->getSource() === 'inventory';
            $ref  = ['version' => ($rated[0]['cycle_latest'] ?? null) ?: $evaluator->getLatest(),
                     'source' => $weak ? 'inventory' : 'endoflife',
                     'date' => $weak ? null : (($rated[0]['ref_date'] ?? null) ?: $evaluator->getLatestDate()),
                     'vendor' => null, 'platform' => null];
        }
        $rollout = 0;
        foreach ($rated as $rr) {
            $rollout += $rr['rollout'] ? $rr['computers'] : 0;
        }

        $red      = $counts[VersionEvaluator::EOL] + $counts[VersionEvaluator::BELOW_MIN] + $counts[VersionEvaluator::SECURITY];
        $problems = $red + $counts[VersionEvaluator::OUTDATED] + $counts[VersionEvaluator::CURRENT_VULN];

        if (!$anyUpstream) {
            $slug    = null; // endoflife.date plays no role for distribution packages
            $product = null;
        }
        return [
            'name'          => $name,
            'product'       => $slug,
            'product_label' => $product['label'] ?? null,
            'product_source' => $slug !== null ? $this->matcher->source($name) : null,
            'security_relevant' => $isSecurity,
            // upstream comparison of packages that look like distribution builds (RPM, ...): hint in the report
            'has_distro'    => in_array(true, array_column(array_filter($rated, static fn (array $r): bool => !$r['dpkg']), 'distro'), true),
            'os_split'      => in_array(true, array_map(static fn (array $v): bool => !empty($v['split']), $versions), true),
            'distro_rows'   => count(array_filter($rated, static fn (array $r): bool => $r['dpkg'])),
            'distro_only'   => !$anyUpstream,
            'distro_on'     => $this->distro !== null,
            'distro_pending' => $distroPending,
            'distro_vulns'  => array_slice($distroVulns, 0, self::MAX_VULNS),
            'distro_more'   => max(0, count($distroVulns) - self::MAX_VULNS),
            'distro_total'  => count($distroVulns),
            'distro_open'   => array_slice($distroOpen, 0, 100),
            'distro_open_total' => count($distroOpen),
            'distro_states' => array_count_values(array_map('strval', array_column(array_filter($rated, static fn (array $r): bool => $r['dpkg']), 'distro_state'))),
            // Reference = newest release of the line the newest installation
            // belongs to (openjdk-11 -> 11.0.x, not 25.x); else overall newest.
            'latest'        => $ref['version'],
            'source'        => $ref['source'],
            'ref_date'      => $ref['date'],
            'ref_vendor'    => $ref['vendor'],
            'ref_platform'  => $ref['platform'],
            'ref_full'      => (bool) ($ref['full'] ?? false),
            'rollout'       => $rollout,
            'accepted'      => $counts[VersionEvaluator::ACCEPTED],
            'grace_days'    => $this->grace,
            'versions'      => $rated,
            'version_count' => count($rated),
            'counts'        => $counts,
            'total'         => $total,
            'red'           => $red,
            'problems'      => $problems,
            'compliance'    => $compliance = $total > 0 ? (int) round($counts[VersionEvaluator::CURRENT] * 100 / $total) : 0,
            'grade'         => $this->grade($compliance),
            // installations in three groups (column "88 / 44 / 4"): up to date / update available or
            // vulnerability open / action required; not rated and accepted are counted apart
            'tally'         => self::tally($counts),
            'segments'      => self::segments($counts, $total),
            'kev'           => $kevList,
            'kev_confidence' => $kev['confidence'],
            'kev_count'     => count($kevList),
            'kev_ransomware' => count(array_filter($kevList, static fn ($e) => !empty($e['ransomware']))),
            'kev_latest'    => $kevList[0]['date_added'] ?? null,
            'cve_risk'      => $cveRisk,
            'kev_extra'     => $kevExtra,
            'kev_extra_count' => count($kevExtra),
            // vulnerabilities (CVSS)
            'cve_mode'      => $cveMode,
            'cve_product'   => $vulnProduct['label'] ?? null,
            'cve_java'      => ($vulnProduct['style'] ?? '') === VersionUtil::STYLE_JAVA,
            'cve_skipped'   => $vulnProduct !== null && $this->vuln->isSkipped($vulnProduct),
            'cve_affected'  => $cveAffected,
            'cve_critical'  => $cveCritical,
            'cve_high'      => $cveHigh,
            'cve_max'       => $cveMax,
            'cve_max_sev'   => $cveMaxSev,
            'cve_total'     => $cveTotal,
            'cve_unrated'   => $cveUnrated,
            'cve_distro'    => $anyDistro,
            'vulns'         => array_slice($vulns, 0, self::MAX_VULNS),
            'cve_cna'       => count(array_filter($vulns, static fn (array $v): bool => ($v['source'] ?? 'nvd') !== 'nvd')),
            'today'         => gmdate('Y-m-d', $this->now),
            'kev_overdue'   => count(array_filter($vulns, fn (array $v): bool => ($v['kev_due'] ?? null) !== null && $v['kev_due'] < gmdate('Y-m-d', $this->now))),
            'vulns_more'    => max(0, count($vulns) - self::MAX_VULNS),
        ];
    }

    /** Weights of the action list: exploited > critical > high > red > open vulnerability > outdated. */
    /**
     * Colour of an "up to date" percentage: success from pct_good, warning from pct_warn, else danger.
     */
    public function grade(int|float $percent): string
    {
        return $percent >= $this->pctGood ? 'success' : ($percent >= $this->pctWarn ? 'warning' : 'danger');
    }

    /**
     * @param array<string, int> $counts installations per status
     * @return array{ok:int, update:int, red:int, unknown:int, accepted:int}
     */
    public static function tally(array $counts): array
    {
        $n = static fn (string $s): int => (int) ($counts[$s] ?? 0);
        return [
            'ok'       => $n(VersionEvaluator::CURRENT),
            'update'   => $n(VersionEvaluator::OUTDATED) + $n(VersionEvaluator::CURRENT_VULN),
            'red'      => array_sum(array_map($n, VersionEvaluator::RED)),
            'unknown'  => $n(VersionEvaluator::UNKNOWN),
            'accepted' => $n(VersionEvaluator::ACCEPTED),
        ];
    }

    public const ACTION_WEIGHTS = ['kev' => 1000, 'critical' => 100, 'high' => 20, 'red' => 10, 'open' => 5, 'outdated' => 1];

    /**
     * "What to do first?": one action per software, ordered by risk.
     * Installations within the grace period and accepted risks do not count.
     *
     * @param list<array<string, mixed>> $items
     * @return list<array{name:string, latest:?string, score:int, update:int, kev:int, critical:int, high:int, red:int, eol:int, open:int, outdated:int, source:string}>
     */
    public static function actions(array $items): array
    {
        $w   = self::ACTION_WEIGHTS;
        $out = [];
        foreach ($items as $i) {
            $c        = $i['counts'];
            $outdated = max(0, $c[VersionEvaluator::OUTDATED] - (int) ($i['rollout'] ?? 0));
            $open     = $c[VersionEvaluator::CURRENT_VULN];
            $a = [
                'name'     => (string) $i['name'],
                'latest'   => $i['latest'] ?? null,
                'source'   => (string) ($i['source'] ?? ''),
                'kev'      => (int) $i['cve_risk'],
                'critical' => (int) $i['cve_critical'],
                'high'     => (int) ($i['cve_high'] ?? 0),
                'red'      => (int) $i['red'],
                'eol'      => $c[VersionEvaluator::EOL] + $c[VersionEvaluator::BELOW_MIN],
                'open'     => $open,
                'outdated' => $outdated,
                // installations that need a newer version (open = no newer version yet)
                'update'   => (int) $i['red'] + $outdated,
            ];
            $a['score'] = $a['kev'] * $w['kev'] + $a['critical'] * $w['critical'] + $a['high'] * $w['high']
                + $a['red'] * $w['red'] + $a['open'] * $w['open'] + $a['outdated'] * $w['outdated'];
            if ($a['score'] > 0) {
                $out[] = $a;
            }
        }
        usort($out, static fn (array $a, array $b): int => [$b['score'], $a['name']] <=> [$a['score'], $b['name']]);
        return $out;
    }

    /**
     * Computer view: which computers need what. $installations are rows of
     * SoftwareRepository::getInstallations() for the software families of $items.
     * Only problems are listed (red, orange, yellow, possibly exploited); accepted
     * risks and up-to-date versions are left out.
     *
     * @param list<array<string, mixed>> $installations
     * @param list<array<string, mixed>> $items          overview items (rated)
     * @return array{computers: list<array<string, mixed>>, kpi: array<string, int>}
     */
    public static function buildComputers(array $installations, array $items, int $maxAgeDays, int $now): array
    {
        $byName = [];
        foreach ($items as $i) {
            $versions = [];
            foreach ($i['versions'] as $v) {
                $versions[(string) $v['version'] . "\0" . (string) ($v['eco_key'] ?? '')] = $v;
            }
            $byName[(string) $i['name']] = ['item' => $i, 'versions' => $versions, 'split' => !empty($i['os_split'])];
        }
        $w    = self::ACTION_WEIGHTS;
        $pcs  = [];
        $seen = [];
        foreach ($installations as $row) {
            $raw     = (string) ($row['software'] ?? '');
            $family  = SoftwareFamily::of($raw);
            $version = SoftwareFamily::effectiveVersion($raw, (string) ($row['version'] ?? ''));
            $ek      = !empty($byName[$family]['split'])
                ? self::ecoKey(true, DistroCatalog::release((string) ($row['os'] ?? ''), (string) ($row['osversion'] ?? '')))
                : '';
            $v       = $byName[$family]['versions'][$version . "\0" . $ek] ?? null;
            if ($v === null) {
                continue;
            }
            $problem = in_array($v['status'], [VersionEvaluator::EOL, VersionEvaluator::BELOW_MIN, VersionEvaluator::SECURITY,
                VersionEvaluator::CURRENT_VULN, VersionEvaluator::OUTDATED], true) || !empty($v['cve_risk']);
            if (!$problem) {
                continue;
            }
            $id = (int) $row['computers_id'];
            if (isset($seen[$id . "\0" . $family . "\0" . $version])) {
                continue;
            }
            $seen[$id . "\0" . $family . "\0" . $version] = true;
            if (!isset($pcs[$id])) {
                $ts = !empty($row['last_inventory_update']) ? strtotime((string) $row['last_inventory_update']) : false;
                $pcs[$id] = [
                    'id' => $id, 'name' => (string) ($row['computer'] ?? ''), 'entity' => (string) ($row['entity'] ?? ''),
                    'user' => self::userOf($row),
                    'os' => trim((string) ($row['os'] ?? '') . ' ' . (string) ($row['osversion'] ?? '')), 'last_inventory' => $ts !== false ? date('Y-m-d H:i', $ts) : '',
                    'inventory_old' => $ts === false || $ts < $now - $maxAgeDays * 86400,
                    'score' => 0, 'kev' => 0, 'critical' => 0, 'red' => 0, 'open' => 0, 'outdated' => 0,
                    'cve_max' => null, 'cve_sev' => Cvss::NONE, 'problems' => [],
                ];
            }
            $red      = in_array($v['status'], VersionEvaluator::RED, true);
            $open     = $v['status'] === VersionEvaluator::CURRENT_VULN;
            $outdated = $v['status'] === VersionEvaluator::OUTDATED && empty($v['rollout']);
            $kev      = !empty($v['cve_risk']);
            $critical = ($v['cve_sev'] ?? Cvss::NONE) === Cvss::CRITICAL;
            $high     = ($v['cve_sev'] ?? Cvss::NONE) === Cvss::HIGH;
            $p = &$pcs[$id];
            $p['kev']      += $kev ? 1 : 0;
            $p['critical'] += $critical ? 1 : 0;
            $p['red']      += $red ? 1 : 0;
            $p['open']     += $open ? 1 : 0;
            $p['outdated'] += $outdated ? 1 : 0;
            $p['score']    += ($kev ? $w['kev'] : 0) + ($critical ? $w['critical'] : 0) + ($high ? $w['high'] : 0)
                + ($red ? $w['red'] : 0) + ($open ? $w['open'] : 0) + ($outdated ? $w['outdated'] : 0);
            if ($v['cve_max'] !== null && ($p['cve_max'] === null || Cvss::rank((string) $v['cve_sev']) > Cvss::rank($p['cve_sev'])
                    || (Cvss::rank((string) $v['cve_sev']) === Cvss::rank($p['cve_sev']) && (float) $v['cve_max'] > (float) $p['cve_max']))) {
                $p['cve_max'] = $v['cve_max'];
                $p['cve_sev'] = (string) $v['cve_sev'];
            }
            $p['problems'][] = [
                'software' => $family, 'version' => $version, 'status' => $v['status'], 'color' => $v['color'], 'release' => $v['release'] ?? null,
                'latest' => $v['cycle_latest'] ?? $v['latest'] ?? ($byName[$family]['item']['latest'] ?? null),
                'line_ended' => !empty($v['line_ended']),
                'cve_max' => $v['cve_max'], 'cve_sev' => (string) ($v['cve_sev'] ?? Cvss::NONE), 'kev' => $kev,
                'rollout' => !empty($v['rollout']), 'weight' => ($kev ? 3 : 0) + ($red ? 2 : 0) + ($open ? 1 : 0),
            ];
            unset($p);
        }
        foreach ($pcs as &$p) {
            usort($p['problems'], static fn (array $a, array $b): int => [$b['weight'], $a['software']] <=> [$a['weight'], $b['software']]);
            $p['text']  = implode(' ', array_unique(array_column($p['problems'], 'software')));
            $p['flags'] = self::computerFlags($p);
        }
        unset($p);
        $list = array_values($pcs);
        usort($list, static fn (array $a, array $b): int => [$b['score'], $a['name']] <=> [$a['score'], $b['name']]);

        return ['computers' => $list, 'kpi' => [
            'with_problems' => count($list),
            'red'           => count(array_filter($list, static fn ($p) => $p['red'] > 0)),
            'kev'           => count(array_filter($list, static fn ($p) => $p['kev'] > 0)),
            'critical'      => count(array_filter($list, static fn ($p) => $p['critical'] > 0)),
        ]];
    }

    /**
     * Filter flags of one row of a report's computer list (buttons above the list):
     * ok | update + notok | red + notok | accepted | unknown, and kev, cve, critical, old.
     *
     * @return list<string>
     */
    public static function machineFlags(string $status, bool $cveRisk, int $cveCount, string $cveSev, bool $old): array
    {
        if ($status === VersionEvaluator::CURRENT) {
            $f = ['ok'];
        } elseif (in_array($status, VersionEvaluator::RED, true)) {
            $f = ['red', 'notok'];
        } elseif (in_array($status, [VersionEvaluator::OUTDATED, VersionEvaluator::CURRENT_VULN], true)) {
            $f = ['update', 'notok'];
        } elseif ($status === VersionEvaluator::ACCEPTED) {
            $f = ['accepted'];
        } else {
            $f = ['unknown'];
        }
        if ($cveRisk) {
            $f[] = 'kev';
        }
        if ($cveRisk || $cveCount > 0) {
            $f[] = 'cve';
        }
        if ($cveSev === Cvss::CRITICAL) {
            $f[] = 'critical';
        }
        if ($old) {
            $f[] = 'old';
        }
        return $f;
    }

    /**
     * Filter flags of one row of the computer view: red, kev, critical, open, update, old.
     *
     * @param array<string, mixed> $pc
     * @return list<string>
     */
    public static function computerFlags(array $pc): array
    {
        $f = [];
        foreach (['red' => 'red', 'kev' => 'kev', 'critical' => 'critical', 'open' => 'open', 'outdated' => 'update'] as $field => $flag) {
            if ((int) ($pc[$field] ?? 0) > 0) {
                $f[] = $flag;
            }
        }
        if (!empty($pc['inventory_old'])) {
            $f[] = 'old';
        }
        return $f;
    }

    /**
     * Adds the public contact address (SoftwareRepository::getPublicAddresses()) to the
     * computer list of a report: field "ip", empty when GLPI has none.
     *
     * @param list<array<string, mixed>> $machines
     * @param array<int, string>         $addresses computer id => IP
     * @return list<array<string, mixed>>
     */
    public static function withAddresses(array $machines, array $addresses): array
    {
        foreach ($machines as $i => $m) {
            $machines[$i]['ip'] = $addresses[(int) ($m['id'] ?? 0)] ?? '';
        }
        return $machines;
    }

    /**
     * Adds the architecture of the installed version (SoftwareRepository::getVersionArchitectures())
     * to the computer list of a report: field "arch", empty when the inventory has none.
     *
     * @param list<array<string, mixed>> $machines
     * @param array<int, string>         $archs software version id => architecture
     * @return list<array<string, mixed>>
     */
    public static function withArchitectures(array $machines, array $archs): array
    {
        foreach ($machines as $i => $m) {
            $machines[$i]['arch'] = $archs[(int) ($m['version_id'] ?? 0)] ?? '';
        }
        return $machines;
    }

    /**
     * Display name of the computer's user: "First Last" of the GLPI user,
     * else the login, else the "Alternate username" (contact) of the inventory.
     *
     * @param array<string, mixed> $row
     */
    public static function userOf(array $row): string
    {
        $clean = static fn (mixed $v): string => mb_substr(trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', (string) $v)), 0, 100);
        $full  = trim($clean($row['user_firstname'] ?? '') . ' ' . $clean($row['user_realname'] ?? ''));
        foreach ([$full, $clean($row['user_login'] ?? ''), $clean($row['user_contact'] ?? '')] as $name) {
            if ($name !== '') {
                return $name;
            }
        }
        return '';
    }

    /**
     * Software of ONE computer with the rating of its versions (tab on the
     * computer). The ratings come from overview items built over ALL
     * visible installations of the same families, so the tab shows exactly
     * what the overview and the report show.
     *
     * @param list<array<string, mixed>> $installations rows of SoftwareRepository::getComputerInstallations()
     * @param list<array<string, mixed>> $items         overview items (buildOverview) of these families
     * @return array{problems: list<array<string, mixed>>, ok: list<array<string, mixed>>, unknown: list<array<string, mixed>>,
     *               kpi: array{total:int, problems:int, red:int, kev:int, critical:int, open:int, outdated:int, ok:int, unknown:int, hidden:int}}
     */
    public static function buildComputerSoftware(array $installations, array $items): array
    {
        $byName = [];
        foreach ($items as $i) {
            $versions = [];
            foreach ($i['versions'] as $v) {
                $versions[(string) $v['version'] . "\0" . (string) ($v['eco_key'] ?? '')] = $v;
            }
            $byName[(string) $i['name']] = ['item' => $i, 'versions' => $versions, 'split' => !empty($i['os_split'])];
        }
        $out  = ['problems' => [], 'ok' => [], 'unchecked' => [], 'unknown' => []];
        $kpi  = ['total' => 0, 'problems' => 0, 'red' => 0, 'kev' => 0, 'critical' => 0, 'open' => 0, 'outdated' => 0,
                 'ok' => 0, 'unchecked' => 0, 'unknown' => 0, 'hidden' => 0];
        $seen = [];
        foreach ($installations as $row) {
            $raw     = (string) ($row['software'] ?? '');
            $family  = SoftwareFamily::of($raw);
            $version = SoftwareFamily::effectiveVersion($raw, (string) ($row['version'] ?? ''));
            if (isset($seen[$family . "\0" . $version])) {
                continue;
            }
            $seen[$family . "\0" . $version] = true;
            $entry = $byName[$family] ?? null;
            $ek    = $entry !== null && $entry['split']
                ? self::ecoKey(true, DistroCatalog::release((string) ($row['os'] ?? ''), (string) ($row['osversion'] ?? '')))
                : '';
            $v = $entry['versions'][$version . "\0" . $ek] ?? null;
            if ($v === null) {
                $kpi['hidden']++; // update/KB pattern or not in the overview
                continue;
            }
            $kpi['total']++;
            $red      = in_array($v['status'], VersionEvaluator::RED, true);
            $open     = $v['status'] === VersionEvaluator::CURRENT_VULN;
            $outdated = $v['status'] === VersionEvaluator::OUTDATED;
            $kev      = !empty($v['cve_risk']);
            $critical = ($v['cve_sev'] ?? Cvss::NONE) === Cvss::CRITICAL;
            $line = [
                'software' => $family, 'raw' => $raw, 'version' => $version, 'v' => $v,
                'latest'   => $v['cycle_latest'] ?? $v['latest'] ?? ($entry['item']['latest'] ?? null),
                'weight'   => ($kev ? 1000 : 0) + ($critical ? 100 : 0) + ($red ? 10 : 0) + ($open ? 5 : 0) + ($outdated ? 1 : 0),
            ];
            if ($red || $open || $outdated || $kev) {
                $out['problems'][] = $line;
                $kpi['problems']++;
                $kpi['red']      += $red ? 1 : 0;
                $kpi['kev']      += $kev ? 1 : 0;
                $kpi['critical'] += $critical ? 1 : 0;
                $kpi['open']     += $open ? 1 : 0;
                $kpi['outdated'] += $outdated ? 1 : 0;
            } elseif ($v['status'] === VersionEvaluator::CURRENT && !empty($v['weak']) && self::isDebianLike($row)) {
                // Debian / Ubuntu package that only the newest version in GLPI vouches for (Docker,
                // Mozilla, Zentyal, backports, installed by hand): no package list of its source is
                // loaded, so "up to date" would only mean "no newer version in GLPI" - not checked
                $out['unchecked'][] = $line;
                $kpi['unchecked']++;
            } elseif (in_array($v['status'], [VersionEvaluator::CURRENT, VersionEvaluator::ACCEPTED], true)) {
                $out['ok'][] = $line;
                $kpi['ok']++;
            } else {
                $out['unknown'][] = $line;
                $kpi['unknown']++;
            }
        }
        usort($out['problems'], static fn (array $a, array $b): int => [$b['weight'], $a['software']] <=> [$a['weight'], $b['software']]);
        return $out + ['kpi' => $kpi];
    }

    /** Installation row of a Debian / Ubuntu (or Debian-like) computer? */
    private static function isDebianLike(array $row): bool
    {
        $rel = DistroCatalog::release((string) ($row['os'] ?? ''), (string) ($row['osversion'] ?? ''));
        return in_array($rel['family'] ?? '', ['ubuntu', 'debian', 'deblike'], true);
    }

    /**
     * Rating of a Debian / Ubuntu package row with the distribution data.
     *
     *  fix missing, serious (distribution priority high/critical, CVSS >= 7)
     *  or actively exploited  => red "security update missing" (evidence "distro")
     *  fix missing, otherwise => yellow "update available"
     *  no fix missing         => green; orange only for an open (unfixed),
     *                            actively exploited CVE
     *  release without support => red "end of life" (evidence "os_eol")
     *  everything else        => grey with the reason
     *
     * @param array<string, mixed> $r result of VersionEvaluator::evaluate()
     * @param array<string, mixed> $v version row
     * @return array<string, mixed>
     */
    private function applyDistro(array $r, string $family, array $v): array
    {
        $raw      = (string) ($v['raw'] ?? '') !== '' ? (string) $v['raw'] : $family;
        $release  = $v['release'] ?? null;
        $belowMin = $r['status'] === VersionEvaluator::BELOW_MIN;
        $d = $this->distro?->rate($raw, (string) $v['version'], $release);
        $state = $d['state'] ?? 'off';
        $kevMissing = $d !== null ? count(array_filter($d['missing'], static fn (array $m): bool => $m['kev'])) : 0;

        // no security data, but the package list of the release: is there a newer version?
        $repo = null;
        if ($d !== null && in_array($state, [DistroRating::NODATA, DistroRating::BINVER, DistroRating::PENDING], true)) {
            $repo = $this->distro->rateByRepo($raw, (string) $v['version'], $d['eco'] ?? null);
            if ($repo !== null) {
                $state = 'repo_' . $repo['state'];
            }
        }
        $status = match ($state) {
            'repo_current'        => VersionEvaluator::CURRENT,
            'repo_update'         => VersionEvaluator::OUTDATED, // yellow: never red without security data
            DistroRating::OK      => ($d['kev'] ?? 0) > 0 ? VersionEvaluator::CURRENT_VULN : VersionEvaluator::CURRENT,
            DistroRating::MISSING => (Cvss::rank((string) $d['severity']) >= Cvss::rank(Cvss::HIGH) || $kevMissing > 0)
                ? VersionEvaluator::SECURITY : VersionEvaluator::OUTDATED,
            DistroRating::EOL     => VersionEvaluator::EOL,
            // package of another (older) release: no CVE verdict from this release's data,
            // but yellow - this release gives it no security updates (never red without evidence)
            DistroRating::FOREIGN => !empty($d['older']) ? VersionEvaluator::OUTDATED : VersionEvaluator::UNKNOWN,
            default               => VersionEvaluator::UNKNOWN,
        };
        if ($belowMin) {
            $status = VersionEvaluator::BELOW_MIN; // the minimum version set by the user stays
        }
        $label = $d['label'] ?? ($release['label'] ?? null);
        if (($release['key'] ?? null) !== null && isset(DistroCatalog::RELEASES[$release['key']])) {
            $label = DistroCatalog::RELEASES[$release['key']][0];
        }
        return array_merge($r, [
            'status'        => $status,
            'color'         => VersionEvaluator::COLORS[$status],
            'latest'        => $d['update_to'] ?? ($state === 'repo_update' ? $repo['newest'] : null),
            'cycle'         => null,
            'cycle_latest'  => $d['update_to'] ?? ($state === 'repo_update' ? $repo['newest'] : null),
            'repo_newest'   => $repo['newest'] ?? ($d['repo_newest'] ?? null),
            'repo_pocket'   => $repo['pocket'] ?? ($d['repo_pocket'] ?? null),
            'cve_unpublished' => count(array_filter($d['open'] ?? [], static fn (array $o): bool => !empty($o['unpublished']))),
            'eol_from'      => $state === DistroRating::EOL ? ($d['eol'] ?? null) : null,
            'source'        => 'distro',
            'weak'          => false,
            'ref_date'      => null,
            'age_days'      => null,
            'rollout'       => false,
            'no_red'        => false,
            'vendor'        => null,
            'evidence'      => match ($status) {
                VersionEvaluator::SECURITY => 'distro',
                VersionEvaluator::EOL      => 'os_eol',
                default                    => null,
            },
            'reason'        => 'distro_' . $state,
            'upstream'      => (string) $v['version'],
            'suffix'        => '',
            'distro'        => false,
            'release'       => $label,
            'eco'           => $d['eco'] ?? ($release['key'] ?? null),
            'distro_state'  => $state,
            'distro_source' => $d['source'] ?? null,
            'distro_from'   => $d['from'] ?? null,
            'distro_foreign' => $d['foreign'] ?? null,
            'cve_assessed'  => in_array($state, [DistroRating::OK, DistroRating::MISSING], true),
            'cve_count'     => count($d['missing'] ?? []),
            'cve_max'       => $d['max'] ?? null,
            'cve_sev'       => $d['severity'] ?? Cvss::NONE,
            'cve_kev'       => (int) ($d['kev'] ?? 0),
            'cve_update_to' => $d['update_to'] ?? null,
            'cve_open'      => count($d['open'] ?? []),
            'distro_missing' => array_slice($d['missing'] ?? [], 0, self::MAX_VULNS),
            'distro_open'   => array_slice($d['open'] ?? [], 0, self::MAX_VULNS),
            'distro_unjudged' => (int) ($d['unjudged'] ?? 0),
        ]);
    }

    /**
     * One list of the distribution CVEs of all rows ("distro_missing" or
     * "distro_open"), with release, installed version, fix and computers.
     *
     * @param list<array<string, mixed>> $rated
     * @return list<array<string, mixed>>
     */
    private static function unionDistro(array $rated, string $field): array
    {
        $byCve = [];
        foreach ($rated as $r) {
            if (empty($r['dpkg'])) {
                continue;
            }
            foreach ($r[$field] ?? [] as $m) {
                $id = (string) $m['cve'];
                if (!isset($byCve[$id])) {
                    $byCve[$id] = ['cve' => $id, 'score' => $m['score'], 'severity' => $m['severity'], 'word' => $m['word'],
                                   'kev' => $m['kev'], 'pro' => $m['pro'], 'unpublished' => false, 'computers' => 0, 'rows' => []];
                }
                $e = &$byCve[$id];
                if (Cvss::rank((string) $m['severity']) > Cvss::rank((string) $e['severity'])) {
                    $e['severity'] = $m['severity'];
                }
                if ($m['score'] !== null && ($e['score'] === null || $m['score'] > $e['score'])) {
                    $e['score'] = $m['score'];
                }
                $e['computers'] += (int) $r['computers'];
                $e['unpublished'] = $e['unpublished'] || !empty($m['unpublished']);
                if (count($e['rows']) < 30) {
                    $e['rows'][] = ['release' => $r['release'] ?? null, 'version' => $r['version'], 'fixed' => $m['fixed'], 'computers' => (int) $r['computers'],
                                    'unpublished' => !empty($m['unpublished']), 'eco' => (string) ($r['eco_key'] ?? '')];
                }
                unset($e);
            }
        }
        $list = array_values($byCve);
        usort($list, static fn (array $a, array $b): int => [(int) $b['kev'], Cvss::rank((string) $b['severity']), $b['score'] ?? -1, $b['computers'], $b['cve']]
            <=> [(int) $a['kev'], Cvss::rank((string) $a['severity']), $a['score'] ?? -1, $a['computers'], $a['cve']]);
        return $list;
    }

    /**
     * Accepted risk (Exceptions): the version is shown as "accepted until ..."
     * (blue) instead of yellow/orange/red. Not when an actively exploited
     * vulnerability may affect it, and not when a more serious vulnerability
     * (CVSS >= 7.0, higher than at the time of acceptance) has appeared since.
     *
     * @param array<string, mixed> $r
     * @param array<string, int>   $counts updated in place
     * @return array<string, mixed>
     */
    private function applyException(array $r, string $name, array &$counts): array
    {
        $r['exception']      = null;
        $r['exception_void'] = null;
        if ($this->exceptions === []) {
            return $r;
        }
        $e = Exceptions::find($this->exceptions, $name, (string) $r['version']);
        if ($e === null || $r['status'] === VersionEvaluator::CURRENT) {
            return $r;
        }
        $r['exception'] = $e;
        $max = (float) ($r['cve_max'] ?? 0);
        if (!empty($r['cve_risk'])) {
            $r['exception_void'] = 'kev';
            return $r;
        }
        if ($max >= Cvss::HIGH_FROM && $max > (float) ($e['max_cvss'] ?? 0)) {
            $r['exception_void'] = 'new_cve';
            return $r;
        }
        $counts[$r['status']] -= $r['computers'];
        $counts[VersionEvaluator::ACCEPTED] += $r['computers'];
        $r['accepted_from'] = $r['status'];
        $r['status'] = VersionEvaluator::ACCEPTED;
        $r['color']  = VersionEvaluator::COLORS[VersionEvaluator::ACCEPTED];
        $r['rollout'] = false;
        return $r;
    }

    /**
     * Rating from the vendor list replaces the endoflife.date rating of the
     * version (the vendor knows every build, platform and channel).
     * Kept: "below minimum" (the user's own rule) and "end of life" once the
     * grace period is over (applyAge decides about the grace period).
     *
     * @param array<string, mixed> $r result of VersionEvaluator::evaluate()
     * @return array<string, mixed>
     */
    /**
     * Release of a Sury version: "+ubuntu22.04.1+deb.sury.org+1",
     * "+0~20260118.53+debian12~1.gbp…", "+debsuryorg12.1+1", "~bookworm".
     */
    public static function suryEco(string $version): ?string
    {
        if (preg_match('/\+ubuntu(22\.04|24\.04|26\.04)\b/', $version, $m) === 1) {
            return 'Ubuntu:' . $m[1] . ':LTS';
        }
        if (preg_match('/(?:\+debian|debsuryorg)(1[23])(?!\d)/', $version, $m) === 1) {
            return 'Debian:' . $m[1];
        }
        $names = ['jammy' => 'Ubuntu:22.04:LTS', 'noble' => 'Ubuntu:24.04:LTS', 'resolute' => 'Ubuntu:26.04:LTS', 'bookworm' => 'Debian:12', 'trixie' => 'Debian:13'];
        if (preg_match('/[~+.](jammy|noble|resolute|bookworm|trixie)\b/', $version, $m) === 1) {
            return $names[$m[1]];
        }
        return null;
    }

    /**
     * @param array<string, mixed> $r
     * @return array<string, mixed>
     */
    private function applySury(array $r, string $binary, string $version): array
    {
        if (in_array($r['status'], [VersionEvaluator::EOL, VersionEvaluator::BELOW_MIN, VersionEvaluator::SECURITY], true)) {
            return $r; // end of the PHP line (endoflife.date) or the minimum version of the user stays
        }
        $eco = self::suryEco($version);
        if ($eco === null || !$this->distro->hasSury($eco)) {
            return $r;
        }
        $newest = $this->distro->suryNewest($binary, $eco);
        $cmp    = $newest !== null ? DpkgVersion::compare($version, $newest) : null;
        if ($cmp === null) {
            return $r;
        }
        $status = $cmp >= 0 ? VersionEvaluator::CURRENT : VersionEvaluator::OUTDATED;
        return array_merge($r, [
            'status'       => $status,
            'color'        => VersionEvaluator::COLORS[$status],
            'source'       => 'sury',
            'weak'         => false,
            'no_red'       => true, // only an update of the repository, no evidence of a vulnerability
            'latest'       => $newest,
            'cycle_latest' => $newest,
            'ref_date'     => null,
            'age_days'     => null,
            'reason'       => $cmp >= 0 ? 'sury_current' : 'sury_update',
            'sury_release' => DistroCatalog::RELEASES[$eco][0] ?? $eco,
        ]);
    }

    private function applyVendor(array $r, string $key, string $family, string $version): array
    {
        $vr = $this->vendor?->rate($key, $family, $version);
        if ($vr === null) {
            return $r;
        }
        $before          = $r['status'];
        $r['vendor']     = $vr;
        $r['source']     = 'vendor';
        $r['weak']       = false;
        $r['latest']     = $vr['latest'];
        $r['cycle_latest'] = $vr['latest'];
        $r['ref_date']   = $vr['latest_date'];
        $r['age_days']   = $vr['days'];
        $r['no_red']     = $vr['no_red'];
        $r['reason']     = $vr['reason'];
        $status = match ($vr['status']) {
            VersionEvaluator::CURRENT  => VersionEvaluator::CURRENT,
            VersionEvaluator::OUTDATED => $before === VersionEvaluator::EOL ? VersionEvaluator::EOL : VersionEvaluator::OUTDATED,
            default                    => VersionEvaluator::UNKNOWN,
        };
        if ($before === VersionEvaluator::BELOW_MIN) {
            $status = VersionEvaluator::BELOW_MIN;
        }
        $r['status'] = $status;
        $r['color']  = VersionEvaluator::COLORS[$status];
        return $r;
    }

    /**
     * Grace period and the age rule:
     *  - "outdated" or "end of life" with a newer version that is younger than
     *    grace_days stays yellow ("rollout"): updates need some days to reach
     *    every computer
     *  - after the grace period: security relevant products turn red
     *    ("security update missing"), end of life stays red
     *  - a weak reference (newest version in GLPI) or an unclear Extended
     *    Stable case never turns red this way
     *
     * @param array<string, mixed> $r
     * @return array<string, mixed>
     */
    private function applyAge(array $r, bool $isSecurity): array
    {
        if (!in_array($r['status'], [VersionEvaluator::OUTDATED, VersionEvaluator::EOL], true)) {
            return $r;
        }
        if ($r['age_days'] === null && is_string($r['ref_date'] ?? null) && !$r['weak']) {
            $ts = strtotime($r['ref_date'] . ' 00:00:00 UTC');
            $r['age_days'] = $ts !== false ? max(0, intdiv($this->now - $ts, 86400)) : null;
        }
        $young = $r['age_days'] !== null && $r['age_days'] < $this->grace;

        if ($r['status'] === VersionEvaluator::EOL) {
            // only the vendor list knows when the successor came out (Chrome: every two weeks)
            if ($r['source'] === 'vendor' && $young) {
                $r['status']  = VersionEvaluator::OUTDATED;
                $r['color']   = VersionEvaluator::COLORS[VersionEvaluator::OUTDATED];
                $r['rollout'] = true;
            } else {
                $r['evidence'] = 'eol';
            }
            return $r;
        }
        if ($r['weak'] || $r['no_red']) {
            return $r;
        }
        if ($young) {
            $r['rollout'] = true;
            return $r;
        }
        if ($isSecurity) {
            // age unknown (no date in the source): treated as old - safe side
            $r = VersionEvaluator::applySecurity($r);
            $r['evidence'] = 'age';
        }
        return $r;
    }

    /**
     * Catalogue product of a software family. "PHP 8.2.12 (x64)" is grouped as
     * "PHP (x64)" (version removed), which the catalogue cannot recognise, so
     * the full names of the installations are tried as well.
     *
     * @param list<array<string, mixed>> $versions
     * @return array<string, mixed>|null
     */
    /**
     * the version line a package name carries ("php8.4-imap" => 8.4, "libapache2-mod-php8.1" => 8.1,
     * "python3.11-venv" => 3.11, "openjdk-17-jre" => 17, "postgresql-client-15" => 15) must fit the
     * installed version. Names without a line: always true.
     */
    /**
     * First two numbers of the version written in the installation name when the installed
     * version does not start with them ("Microsoft UI Xaml 2.8" with 8.2501.31001.0 -> "2.8"); '' otherwise
     * ("7-Zip 23.01 (x64)" with 23.01, "PHP 8.2.7" with 8.2.7).
     */
    /**
     * The real release of an MSI build ("OpenVPN 2.6.7-I001 amd64" installed as 2.6.701 or 2.6.7):
     * null when the name has no "x.y.z-Innn" mark or the installed version does not belong to it.
     */
    public static function installerVersion(string $raw, string $version): ?string
    {
        if (!preg_match('/(?<![\d.])(\d+\.\d+\.(\d+))-I\d{3}(?![\d])/', $raw, $m)) {
            return null;
        }
        $base = $m[1];
        $head = substr($base, 0, (int) strrpos($base, '.') + 1);
        if ($version === $base) {
            return $base;
        }
        if (preg_match('/^' . preg_quote($head, '/') . preg_quote($m[2], '/') . '\d{2}(?:\.0)?$/', $version)) {
            return $base;
        }
        return null;
    }

    public static function nameLine(string $raw, string $version): string
    {
        $inName = SoftwareFamily::versionFromName($raw);
        $v      = VersionEvaluator::normalize($version);
        if ($inName === null || $v === null) {
            return '';
        }
        // only the first two numbers count: installers write the same release differently
        // ("Python 3.12.10" is 3.12.10150.0 as MSI version)
        $n = array_slice(array_map('intval', explode('.', (string) VersionEvaluator::normalize($inName))), 0, 2);
        $i = array_map('intval', explode('.', $v));
        return array_slice($i, 0, count($n)) === $n ? '' : implode('.', $n);
    }

    /** Oracle Java / OpenJDK names ("Java 8 Update 201 (64-bit)", "Java(TM) SE Runtime Environment 8"). */
    public static function looksLikeJava(string $name): bool
    {
        return preg_match('/^(?:Java(?:\(TM\))?\s+(?:\d+\s+Update\b|SE\b)|Java\s+\d+\s*$|(?:Oracle\s+)?(?:JDK|JRE)\b)/i', trim($name)) === 1;
    }

    /** Windows app frameworks that apps install side by side (no update order between versions). */
    public const WIN_FRAMEWORKS = '/^(?:Microsoft[ .])?(?:UI[ .]Xaml\\b|VCLibs\\b|Visual C\\+\\+ 20\\d\\d UWP (?:Desktop )?Runtime Package\\b'
        . '|\\.NET[ .]Native[ .](?:Framework|Runtime)\\b|Windows ?App ?Runtime\\b|WinAppRuntime\\b|Engagement Framework\\b|Services[ .]Store[ .]Engagement\\b)/i';

    public static function isWindowsFramework(string $name): bool
    {
        return $name !== '' && preg_match(self::WIN_FRAMEWORKS, trim($name)) === 1;
    }

    public static function fitsNameLine(string $name, string $version): bool
    {
        $name = strtolower(trim($name));
        if (preg_match('/^(?:lib)?(?:php|python|ruby)(\d+\.\d+)(?:[-.]|t64$|$)/', $name, $m) !== 1
            && preg_match('/^libapache2-mod-php(\d+\.\d+)$/', $name, $m) !== 1
            && preg_match('/^openjdk-(\d+)-/', $name, $m) !== 1
            && preg_match('/^postgresql(?:-client)?-(\d+)$/', $name, $m) !== 1) {
            return true;
        }
        $v = VersionEvaluator::normalize($version);
        if ($v === null) {
            return true; // unreadable versions are graded "unknown" anyway
        }
        return $v === $m[1] || str_starts_with($v, $m[1] . '.');
    }

    /**
     * Release of an operating system entry in the software list ("Ubuntu LTS" / "Ubuntu 22.04.5 LTS",
     * version "22.04.5 LTS (Jammy Jellyfish)"), only when the release and its support end are known.
     *
     * @param array<string, mixed> $v
     * @return array{label:string, eol:string}|null
     */
    private static function osRelease(string $family, array $v): ?array
    {
        $raw = (string) ($v['raw'] ?? '') !== '' ? (string) $v['raw'] : $family;
        if (preg_match('/^(ubuntu|debian|linux mint|lmde)\b/i', $raw, $m) !== 1
            || preg_match('/^\d{1,2}(?:\.\d{1,2}){0,2}(?:\s|$)/', (string) $v['version']) !== 1) {
            return null;
        }
        $rel = DistroCatalog::release($m[1], (string) $v['version']);
        if ($rel === null || ($rel['key'] ?? null) === null || ($rel['eol'] ?? null) === null) {
            return null;
        }
        return ['label' => (string) $rel['label'], 'eol' => (string) $rel['eol']];
    }

    /**
     * @param array<string, mixed> $r
     * @param array{label:string, eol:string} $os
     * @return array<string, mixed>
     */
    private static function applyOsRelease(array $r, array $os, string $today): array
    {
        $eol = $today > $os['eol'];
        $status = $eol ? VersionEvaluator::EOL : VersionEvaluator::CURRENT;
        return array_merge($r, [
            'status' => $status, 'color' => VersionEvaluator::COLORS[$status], 'latest' => null, 'cycle' => null,
            'cycle_latest' => null, 'line_ended' => false, 'eol_from' => $os['eol'], 'source' => 'os', 'weak' => false,
            'ref_date' => null, 'evidence' => $eol ? 'os_eol' : null, 'reason' => 'os_release', 'release' => $os['label'],
            'rollout' => false, 'no_red' => false, 'vendor' => null, 'age_days' => null,
        ]);
    }

    private function resolveVulnProduct(string $family, array $versions): ?array
    {
        if ($this->vuln === null) {
            return null;
        }
        $product = $this->vuln->product($family);
        $tried   = [];
        foreach ($versions as $v) {
            if ($product !== null || count($tried) >= 20) {
                break;
            }
            $raw = (string) ($v['raw'] ?? '');
            if ($raw === '' || isset($tried[$raw])) {
                continue;
            }
            $tried[$raw] = true;
            $product     = $this->vuln->product($raw);
        }
        return $product;
    }

    /**
     * Summary of the CVEs of ONE installed version.
     *
     * @param list<array<string, mixed>>|null $findings null = version cannot be assessed
     * @return array{assessed:bool, count:int, max:?float, severity:string, kev:int, update_to:?string}
     */
    private static function summarize(?array $findings): array
    {
        if ($findings === null) {
            return ['assessed' => false, 'count' => 0, 'max' => null, 'severity' => Cvss::NONE, 'kev' => 0, 'update_to' => null];
        }
        $best   = self::bestOf($findings);
        $kev    = count(array_filter($findings, static fn ($f) => !empty($f['kev'])));
        $target = VulnMatcher::updateTarget($findings);
        return [
            'assessed'  => true,
            'count'     => count($findings),
            'max'       => $best['score'],
            'severity'  => $best['severity'],
            'kev'       => $kev,
            'update_to' => $target['text'] ?? null,
        ];
    }

    /**
     * Worst entry by severity band, then score.
     *
     * @param list<array<string, mixed>> $list entries with "score" and "severity"
     * @return array{score:?float, severity:string}
     */
    private static function bestOf(array $list): array
    {
        $best = ['score' => null, 'severity' => Cvss::NONE];
        foreach ($list as $e) {
            $score = isset($e['score']) ? (float) $e['score'] : null;
            $sev   = (string) ($e['severity'] ?? Cvss::NONE);
            if ([Cvss::rank($sev), $score ?? -1] > [Cvss::rank($best['severity']), $best['score'] ?? -1]) {
                $best = ['score' => $score, 'severity' => $sev];
            }
        }
        return $best;
    }

    /**
     * One list of all CVEs that affect any installed version, with the
     * installed versions and the number of computers per CVE.
     *
     * @param list<array<string, mixed>>                   $rated
     * @param array<string, list<array<string, mixed>>>    $found version => findings
     * @return list<array<string, mixed>>
     */
    private function unionVulns(array $rated, array $found): array
    {
        $byCve = [];
        foreach ($rated as $r) {
            foreach ($found[$r['version']] ?? [] as $f) {
                $id = $f['cve'];
                if (!isset($byCve[$id])) {
                    $byCve[$id] = $f + ['versions' => [], 'computers' => 0,
                        'kev_due' => !empty($f['kev']) ? ($this->kevDue[$id] ?? null) : null];
                    unset($byCve[$id]['fixed'], $byCve[$id]['fixed_parts'], $byCve[$id]['fixed_gt']);
                    $byCve[$id]['fixed_target'] = null;
                }
                $byCve[$id]['versions'][] = $r['version'];
                $byCve[$id]['computers'] += $r['computers'];
                $byCve[$id]['distro'] = ($byCve[$id]['distro'] ?? false) || $r['distro'];
                // the version that fixes it for ALL installed versions = the highest fix
                $cand = VulnMatcher::updateTarget([$f]);
                $cur  = $byCve[$id]['fixed_target'];
                if ($cand !== null && ($cur === null || VersionUtil::compare($cand['parts'], $cur['parts']) > 0
                        || (VersionUtil::compare($cand['parts'], $cur['parts']) === 0 && $cand['gt'] && !$cur['gt']))) {
                    $byCve[$id]['fixed_target'] = $cand;
                }
            }
        }
        foreach ($byCve as &$e) {
            $e['fixed'] = $e['fixed_target']['text'] ?? null;
            unset($e['fixed_target']);
            $e['distro'] = (bool) ($e['distro'] ?? false);
        }
        unset($e);

        $list = array_values($byCve);
        usort($list, static fn (array $a, array $b): int => [
            Cvss::rank($b['severity']), (int) $b['kev'], $b['score'] ?? -1, $b['cve'],
        ] <=> [
            Cvss::rank($a['severity']), (int) $a['kev'], $a['score'] ?? -1, $a['cve'],
        ]);
        return $list;
    }

    /**
     * Status bar segments in fixed order green, yellow, orange, red, grey.
     *
     * @return list<array{status:string, color:string, count:int, percent:float}>
     */
    public static function segments(array $counts, int $total): array
    {
        $out = [];
        $map = [
            VersionEvaluator::CURRENT  => $counts[VersionEvaluator::CURRENT] ?? 0,
            VersionEvaluator::OUTDATED => $counts[VersionEvaluator::OUTDATED] ?? 0,
            VersionEvaluator::CURRENT_VULN => $counts[VersionEvaluator::CURRENT_VULN] ?? 0,
            VersionEvaluator::SECURITY => $counts[VersionEvaluator::SECURITY] ?? 0,
            VersionEvaluator::EOL      => ($counts[VersionEvaluator::EOL] ?? 0) + ($counts[VersionEvaluator::BELOW_MIN] ?? 0),
            VersionEvaluator::ACCEPTED => $counts[VersionEvaluator::ACCEPTED] ?? 0,
            VersionEvaluator::UNKNOWN  => $counts[VersionEvaluator::UNKNOWN] ?? 0,
        ];
        foreach ($map as $status => $count) {
            if ($count > 0) {
                $out[] = [
                    'status'  => $status,
                    'color'   => VersionEvaluator::COLORS[$status],
                    'count'   => $count,
                    'percent' => $total > 0 ? round($count * 100 / $total, 1) : 0,
                ];
            }
        }
        return $out;
    }
}
