<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * CVE view: every CVE found in the inventory, one row per CVE, with
 * the software, versions and computers it affects. Built only from the rated
 * overview (no extra download, no database access).
 *
 * Sources per software: "nvd" / "cna" / "adp" (version-exact check),
 * "distro" (fix versions of Debian / Ubuntu), "hint" (CISA KEV by name only,
 * possibly affected).
 */
final class CveIndex
{
    public const MAX_ROWS     = 20000;
    public const MAX_SOFTWARE = 200;
    /** at most this many software families are read to count computers once per CVE */
    public const MAX_FAMILIES = 600;

    /**
     * @param list<array<string, mixed>> $items overview items
     * @return array<string, array<string, mixed>> CVE => entry, worst first
     */
    public static function build(array $items): array
    {
        $idx = [];
        foreach ($items as $item) {
            $name = (string) ($item['name'] ?? '');
            foreach ((array) ($item['vulns'] ?? []) as $v) {
                self::add($idx, $v, $name, (int) ($v['computers'] ?? 0), (string) ($v['source'] ?? 'nvd'),
                    array_map('strval', (array) ($v['versions'] ?? [])), $v['fixed'] ?? null, []);
            }
            foreach ((array) ($item['distro_vulns'] ?? []) as $v) {
                self::add($idx, $v, $name, (int) ($v['computers'] ?? 0), 'distro',
                    array_values(array_unique(array_map(static fn ($r) => (string) $r['version'], (array) ($v['rows'] ?? [])))), null,
                    (array) ($v['rows'] ?? []));
            }
            // KEV name hints (no version data): the versions the overview marks as "possibly affected"
            // (not the newest), so that such a CVE has computers, too (e.g. Apache HTTP Server on Windows)
            $hintVersions = [];
            $hintCount    = 0;
            $kevMode      = ($item['cve_mode'] ?? '') === 'kev';
            foreach ((array) ($item['versions'] ?? []) as $ver) {
                if (empty($ver['dpkg']) && (!empty($ver['cve_hint']) || ($kevMode && !empty($ver['cve_risk'])))) {
                    $hintVersions[] = (string) $ver['version'];
                    $hintCount     += (int) ($ver['computers'] ?? 0);
                }
            }
            $hints = (array) ($item['kev_extra'] ?? []);
            if ($kevMode) {
                $hints = array_merge($hints, (array) ($item['kev'] ?? []));
            }
            foreach ($hints as $v) {
                self::add($idx, $v + ['kev' => true], $name, $hintCount, 'hint', array_values(array_unique($hintVersions)), null, []);
            }
        }
        foreach ($idx as &$e) {
            usort($e['software'], static fn (array $a, array $b): int => [$b['computers'], $a['name']] <=> [$a['computers'], $b['name']]);
            $e['software'] = array_slice($e['software'], 0, self::MAX_SOFTWARE);
            $e['sources']  = array_keys($e['sources']);
        }
        unset($e);
        uasort($idx, static fn (array $a, array $b): int => [(int) $b['kev'], Cvss::rank((string) $b['severity']), $b['score'] ?? -1, $b['computers'], $a['cve']]
            <=> [(int) $a['kev'], Cvss::rank((string) $a['severity']), $a['score'] ?? -1, $a['computers'], $b['cve']]);
        return $idx;
    }

    /**
     * @param array<string, array<string, mixed>> $idx
     * @param array<string, mixed>                $v
     * @param list<string>                        $versions
     * @param list<array<string, mixed>>          $rows
     */
    private static function add(array &$idx, array $v, string $name, int $computers, string $kind, array $versions, mixed $fixed, array $rows): void
    {
        $id = strtoupper((string) ($v['cve'] ?? ''));
        if (preg_match(SearchTerms::CVE_RE, $id) !== 1) {
            return;
        }
        if (!isset($idx[$id])) {
            $idx[$id] = ['cve' => $id, 'score' => null, 'severity' => null, 'kev' => false, 'ransomware' => false, 'epss' => null,
                         'kev_due' => null, 'published' => null, 'summary' => '', 'sources' => [], 'computers' => 0, 'installations' => 0,
                         'unique' => false, 'software' => []];
        }
        $e = &$idx[$id];
        $score = isset($v['score']) && is_numeric($v['score']) ? (float) $v['score'] : null;
        if ($score !== null && ($e['score'] === null || $score > $e['score'])) {
            $e['score'] = $score;
        }
        $sev = isset($v['severity']) ? (string) $v['severity'] : null;
        if ($sev !== null && $sev !== '' && ($e['severity'] === null || Cvss::rank($sev) > Cvss::rank((string) $e['severity']))) {
            $e['severity'] = $sev;
        }
        $e['kev']        = $e['kev'] || !empty($v['kev']);
        $e['ransomware'] = $e['ransomware'] || !empty($v['ransomware']);
        if (isset($v['epss']) && is_numeric($v['epss'])) {
            $e['epss'] = max((float) $e['epss'], (float) $v['epss']);
        }
        $e['kev_due']   ??= isset($v['kev_due']) ? (string) $v['kev_due'] : null;
        $e['published'] ??= isset($v['published']) && $v['published'] !== '' ? (string) $v['published'] : null;
        if ($e['summary'] === '' && !empty($v['summary'])) {
            $e['summary'] = (string) $v['summary'];
        }
        $e['sources'][$kind] = true;
        $e['computers'] += $computers;
        $e['installations'] += $computers;
        $e['software'][] = ['name' => $name, 'computers' => $computers, 'kind' => $kind, 'versions' => $versions,
                            'fixed' => $fixed !== null ? (string) $fixed : null, 'rows' => $rows];
        unset($e);
    }

    /**
     * Software families whose installations are needed to count the computers per CVE.
     *
     * @param list<array<string, mixed>> $list filtered CVE entries
     * @return array<string, bool>
     */
    public static function families(array $list): array
    {
        $out = [];
        foreach ($list as $e) {
            foreach ($e['software'] as $s) {
                $out[(string) $s['name']] = true;
            }
        }
        return $out;
    }

    /**
     * computers per CVE counted ONCE, however many affected packages one computer has
     * (php7.4, php7.4-cli, libapache2-mod-php7.4 ... are one computer with CVE-2026-109618).
     * The installations are matched like the overview: family name, version (as shown) and, for
     * distribution packages, the release. Also per software (a computer with two php7.4 packages
     * counts once for "php7.4" as a family, too). KEV name hints (no version data) count the versions
     * the overview marks as "possibly affected".
     *
     * @param list<array<string, mixed>>       $list          filtered CVE entries (changed in place)
     * @param list<array<string, mixed>>       $installations SoftwareRepository::getInstallations rows
     */
    public static function countComputers(array &$list, array $installations): void
    {
        [$exact, $distro] = self::lookup($list);
        $perCve = [];
        $perSw  = [];
        foreach ($installations as $row) {
            foreach (self::hits($exact, $distro, $row) as [$i, $j]) {
                $id = (int) $row['computers_id'];
                $perCve[$i][$id] = true;
                $perSw[$i][$j][$id] = true;
            }
        }
        foreach ($list as $i => &$e) {
            $e['computers'] = count($perCve[$i] ?? []);
            $e['unique']    = true;
            foreach ($e['software'] as $j => &$s) {
                $s['computers'] = count($perSw[$i][$j] ?? []);
            }
            unset($s);
        }
        unset($e);
    }

    /**
     * the affected computers of ONE CVE (detail of the CVE view), one row per computer
     * with its affected software. "possibly" = only a CISA KEV name hint (no version data).
     *
     * @param array<string, mixed>       $entry
     * @param list<array<string, mixed>> $installations
     * @return list<array<string, mixed>>
     */
    public static function affectedComputers(array $entry, array $installations, int $max = 500): array
    {
        $list = [$entry];
        [$exact, $distro] = self::lookup($list);
        $out = [];
        foreach ($installations as $row) {
            $hits = self::hits($exact, $distro, $row);
            if ($hits === []) {
                continue;
            }
            $id = (int) $row['computers_id'];
            if (!isset($out[$id])) {
                if (count($out) >= $max) {
                    continue;
                }
                $out[$id] = [
                    'id'       => $id,
                    'name'     => mb_substr(trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', (string) ($row['computer'] ?? ''))), 0, 255),
                    'os'       => trim((string) ($row['os'] ?? '') . ' ' . (string) ($row['osversion'] ?? '')),
                    'entity'   => (string) ($row['entity'] ?? ''),
                    'user'     => ReportBuilder::userOf($row),
                    'software' => [],
                    'possibly' => true,
                ];
            }
            foreach ($hits as [, $j]) {
                $sw = $entry['software'][$j];
                $label = (string) $row['software'] . ' ' . (string) $row['version'];
                $out[$id]['software'][$label] = true;
                $out[$id]['possibly'] = $out[$id]['possibly'] && $sw['kind'] === 'hint';
            }
        }
        foreach ($out as &$c) {
            $c['software'] = array_keys($c['software']);
            sort($c['software']);
        }
        unset($c);
        $out = array_values($out);
        usort($out, static fn (array $a, array $b): int => [$a['possibly'], mb_strtolower($a['name'])] <=> [$b['possibly'], mb_strtolower($b['name'])]);
        return $out;
    }

    /**
     * @param list<array<string, mixed>> $list
     * @return array{0: array<string, array<string, list<array{0:int,1:int}>>>, 1: array<string, array<string, array<string, list<array{0:int,1:int}>>>>}
     */
    private static function lookup(array $list): array
    {
        $exact  = [];
        $distro = [];
        foreach ($list as $i => $e) {
            foreach ($e['software'] as $j => $s) {
                if ($s['kind'] === 'distro') {
                    foreach ($s['rows'] as $r) {
                        $distro[$s['name']][(string) $r['version']][(string) ($r['eco'] ?? '')][] = [$i, $j];
                    }
                } else {
                    foreach ($s['versions'] as $v) {
                        $exact[$s['name']][(string) $v][] = [$i, $j];
                    }
                }
            }
        }
        return [$exact, $distro];
    }

    /**
     * Which (entry, software) pairs does one installation row hit?
     *
     * @return list<array{0:int,1:int}>
     */
    private static function hits(array $exact, array $distro, array $row): array
    {
        $raw    = (string) ($row['software'] ?? '');
        $family = SoftwareFamily::of($raw);
        if ((int) ($row['computers_id'] ?? 0) <= 0 || (!isset($exact[$family]) && !isset($distro[$family]))) {
            return [];
        }
        $version = SoftwareFamily::effectiveVersion($raw, (string) ($row['version'] ?? ''));
        $hits    = $exact[$family][$version] ?? [];
        if (isset($distro[$family][$version])) {
            $eco = ReportBuilder::ecoKey(true, DistroCatalog::release((string) ($row['os'] ?? ''), (string) ($row['osversion'] ?? '')));
            foreach ($distro[$family][$version] as $k => $refs) {
                if ($k === '' || $k === $eco) {
                    array_push($hits, ...$refs);
                }
            }
        }
        return $hits;
    }

    /**
     * Filter the list: q = CVE number or words (CVE, description, software), sev = minimum severity, kev = only exploited.
     *
     * @param array<string, array<string, mixed>> $idx
     * @return list<array<string, mixed>>
     */
    public static function filter(array $idx, string $q, string $sev, bool $kev): array
    {
        $terms = SearchTerms::parse($q);
        $min   = $sev !== '' ? Cvss::rank($sev) : 0;
        $out   = [];
        foreach ($idx as $id => $e) {
            if ($terms->cve !== null && $id !== $terms->cve) {
                continue;
            }
            if ($kev && !$e['kev']) {
                continue;
            }
            if ($min > 0 && Cvss::rank((string) $e['severity']) < $min) {
                continue;
            }
            if ($terms->words !== [] || $terms->without !== []) {
                $text = $id . ' ' . $e['summary'] . ' ' . implode(' ', array_column($e['software'], 'name'));
                if (!$terms->matches($text)) {
                    continue;
                }
            }
            $out[] = $e;
            if (count($out) >= self::MAX_ROWS) {
                break;
            }
        }
        return $out;
    }
}
