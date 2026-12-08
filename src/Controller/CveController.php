<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck\Controller;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use GlpiPlugin\Softwaredeck\CnaFeed;
use GlpiPlugin\Softwaredeck\CveIndex;
use GlpiPlugin\Softwaredeck\Cvss;
use GlpiPlugin\Softwaredeck\SearchTerms;
use GlpiPlugin\Softwaredeck\SoftwareFamily;
use GlpiPlugin\Softwaredeck\SoftwareRepository;
use Session;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * CVE view: every CVE found in the inventory - search one CVE number,
 * words of the description or a software name; filter by severity and
 * "actively exploited". Read-only, same rights and filters as the overview
 * (Software > Read, active entities), nothing is downloaded on the page.
 */
final class CveController extends AbstractPageController
{
    #[Route('/Cves', name: 'softwaredeck_cves', methods: ['GET'])]
    public function __invoke(Request $request): Response
    {
        $this->checkReadRight();

        $filters = self::filters($request);
        $repo    = new SoftwareRepository();
        [$builder, $sources] = self::makeBuilder();
        [$overview, $rows, $asOf] = self::overview($builder, $repo, $filters, 'all', self::wantsRefresh($request));

        $q   = mb_substr(trim(preg_replace('/[\x00-\x1f\x7f]/u', ' ', $request->query->getString('q')) ?? ''), 0, 100);
        $sev = $request->query->getString('sev');
        $sev = in_array($sev, [Cvss::CRITICAL, Cvss::HIGH, Cvss::MEDIUM, Cvss::LOW], true) ? $sev : '';
        $kev = $request->query->getString('kev') === '1';

        $index = CveIndex::build($overview['items']);
        $list  = CveIndex::filter($index, $q, $sev, $kev);
        $cve   = SearchTerms::parse($q)->cve;

        // installations of these software families (read-only SELECT, same filters / entities, blocks of 100)
        $load = static function (array $families) use ($rows, $repo, $filters): array {
            $names = [];
            foreach ($rows as $row) {
                if (isset($families[SoftwareFamily::of((string) $row['software'])])) {
                    $names[(string) $row['software']] = true;
                }
            }
            $out = [];
            foreach (array_chunk(array_keys($names), 100) as $chunk) {
                foreach ($repo->getInstallations($filters, $chunk) as $r) {
                    $out[] = $r;
                }
            }
            return $out;
        };

        // computers counted ONCE per CVE - only for the rows of this page (fast), for all
        // rows only when the list is sorted by computers.
        $unique  = true;
        $byPcAll = $request->query->getString('sort') === 'computers';
        if ($byPcAll) {
            $wanted = CveIndex::families($list);
            $unique = count($wanted) <= CveIndex::MAX_FAMILIES;
            if ($unique && $wanted !== []) {
                CveIndex::countComputers($list, $load($wanted));
            }
        }
        $extra = array_filter(['q' => $q, 'sev' => $sev, 'kev' => $kev ? '1' : ''], static fn ($v) => $v !== '');
        [$page, $pager, $sorts] = self::pageAndSort($request, $list, [
            'cve'       => static fn (array $e): string => (string) $e['cve'],
            'cvss'      => static fn (array $e): ?float => $e['score'],
            'kev'       => static fn (array $e): ?array => $e['kev'] ? [1, (int) $e['ransomware']] : null,
            'epss'      => static fn (array $e): ?float => $e['epss'],
            'software'  => static fn (array $e): string => mb_strtolower((string) ($e['software'][0]['name'] ?? '')),
            'computers' => static fn (array $e): int => (int) $e['computers'],
        ], ['cve' => 'asc', 'software' => 'asc'], '/Cves', $filters->toQuery() + $extra);
        $installations = [];
        if (!$byPcAll) {
            $wanted = CveIndex::families($page);
            $unique = count($wanted) <= CveIndex::MAX_FAMILIES;
            if ($unique && $wanted !== []) {
                $installations = $load($wanted);
                CveIndex::countComputers($page, $installations);
            }
        }

        // one CVE: its affected computers (names only with Computer > Read, like the reports)
        $detail   = $cve !== null ? ($page[0] ?? null) : null;
        $affected = null;
        if ($detail !== null && Session::haveRight('computer', READ)) {
            if ($installations === []) {
                $installations = $load(CveIndex::families([$detail]));
            }
            $affected = CveIndex::affectedComputers($detail, $installations);
        }

        // no affected software: say what the data knows about the CVE, never "not affected" for
        // a CVE the plugin has no versions of (e.g. published yesterday, NVD analysis pending)
        $cveState = null;
        if ($cve !== null && $detail === null) {
            $cveState = $builder->cveDataState($cve);
            if ($cveState === 'unknown' && CnaFeed::enabledBySettings() && isset(CnaFeed::fromSettings()->withoutVersions()[$cve])) {
                $cveState = 'no_versions';
            }
        }

        $reportLinks = [];
        foreach ($page as $e) {
            foreach ($e['software'] as $s) {
                $reportLinks[$s['name']] ??= self::url('/Report', $filters->toQuery(['software' => $s['name'], 'search' => '', 'show' => '']));
            }
        }
        $counts = ['all' => count($index), 'kev' => 0, Cvss::CRITICAL => 0, Cvss::HIGH => 0];
        foreach ($index as $e) {
            $counts['kev'] += $e['kev'] ? 1 : 0;
            if (isset($counts[(string) $e['severity']])) {
                $counts[(string) $e['severity']]++;
            }
        }

        return $this->renderPage(__('Vulnerabilities (CVE)', 'softwaredeck'), '@softwaredeck/cves.html.twig', [
            'cves'         => $page,
            'cves_total'   => count($list),
            'pager'        => $pager,
            'sorts'        => $sorts,
            'detail'       => $detail,
            'affected'     => $affected,
            'max_affected' => 500,
            'computer_url' => ($GLOBALS['CFG_GLPI']['root_doc'] ?? '') . '/front/computer.form.php?id=',
            'unique'       => $unique,
            'cve_query'    => $cve,
            'cve_state'    => $cveState,
            'q'            => $q,
            'sev'          => $sev,
            'kev'          => $kev,
            'counts'       => $counts,
            'max_rows'     => CveIndex::MAX_ROWS,
            'can_computer' => $affected !== null,
            'report_links' => $reportLinks,
            'cve_url'      => self::url('/Cves', $filters->toQuery()),
            'filter_query' => $filters->toQuery(),
            'today'        => gmdate('Y-m-d'),
            'totals'       => self::totalsInfo($asOf, '/Cves', $filters->toQuery() + ['q' => $q]),
        ] + $sources + self::filterParams($filters, $repo->getFilterOptions()));
    }
}
