<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck\Controller;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Softwaredeck\CsvExport;
use GlpiPlugin\Softwaredeck\CveIndex;
use GlpiPlugin\Softwaredeck\History;
use GlpiPlugin\Softwaredeck\ReportFilters;
use GlpiPlugin\Softwaredeck\SoftwareRepository;
use GlpiPlugin\Softwaredeck\VersionEvaluator;
use Session;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Overview of all software (noise removed) with traffic light status.
 */
final class OverviewController extends AbstractPageController
{
    #[Route('/Overview', name: 'softwaredeck_overview', methods: ['GET'])]
    public function __invoke(Request $request): Response
    {
        $this->checkReadRight();

        $filters = self::filters($request);
        $repo    = new SoftwareRepository();
        [$builder, $sources] = self::makeBuilder();

        [$overview, , $asOf] = self::overview($builder, $repo, $filters, $filters->show, self::wantsRefresh($request));
        $items    = $overview['items'];

        // History: recorded for the unfiltered view of the user's entities (counts only)
        $now   = time();
        $scope = History::scope((array) ($_SESSION['glpiactiveentities'] ?? []));
        if (!$filters->isFiltered()) {
            History::record($scope, $overview['kpi'], $now);
        }
        $trendQ = $request->query->getString('trend');
        $days   = in_array($trendQ, ['30', '90', '365'], true) ? (int) $trendQ : 90;
        $trend  = self::trend($scope, $days, $now);

        // sorted on the server, 50 per page (the page renders only these rows)
        $total = count($items);
        [$items, $pager, $sorts] = self::pageAndSort($request, $items, [
            'name'       => static fn (array $i): string => mb_strtolower((string) $i['name']),
            'total'      => static fn (array $i): int => (int) $i['total'],
            'versions'   => static fn (array $i): int => (int) $i['version_count'],
            'latest'     => static fn (array $i): string => (string) ($i['latest'] ?? ''),
            'cve'        => static fn (array $i): array => [(int) ($i['cve_critical'] > 0), (int) ($i['cve_risk'] > 0), (float) ($i['cve_max'] ?? -1)],
            'status'     => static fn (array $i): array => [(int) $i['red'], (int) $i['problems']],
            'tally'      => static fn (array $i): array => [(int) $i['tally']['red'], (int) $i['tally']['update'], -(int) $i['tally']['ok']],
            'compliance' => static fn (array $i): float => (float) $i['compliance'],
        ], ['name' => 'asc', 'latest' => 'asc', 'compliance' => 'asc'], '/Overview', $filters->toQuery());

        // links for the rows of this page AND for "What to do first?" (its software is often on another page)
        $actions     = array_slice($overview['actions'], 0, 5);
        $reportLinks = [];
        foreach (array_merge(array_column($items, 'name'), array_column($actions, 'name')) as $name) {
            $reportLinks[(string) $name] ??= self::url('/Report', $filters->toQuery(['software' => (string) $name, 'search' => '', 'show' => '']));
        }

        return $this->renderPage(__('Software versions', 'softwaredeck'), '@softwaredeck/overview.html.twig', [
            'items'        => $items,
            'items_total'  => $total,
            'pager'        => $pager,
            'sorts'        => $sorts,
            'kpi'          => $overview['kpi'],
            'excluded'     => $overview['excluded'],
            'computers'    => $repo->countComputers($filters),
            'report_links' => $reportLinks,
            'csv_url'      => self::url('/Overview/Csv', $filters->toQuery()),
            'print_url'    => self::url('/Overview/Print', $filters->toQuery()),
            'actions'      => $actions,
            'actions_total' => count($overview['actions']),
            // keeps the other filters and remembers the choice like the form does
            'problems_url' => self::url('/Overview', $filters->toQuery(['show' => 'problems', 'sd_form' => 'overview'])),
            'trend'        => $trend,
            'can_computer' => (bool) Session::haveRight('computer', READ),
            'totals'       => self::totalsInfo($asOf, '/Overview', $filters->toQuery()),
        ] + $sources + self::filterParams($filters, $repo->getFilterOptions()));
    }


    /** rows of the software table in the PDF at most (whole inventory: "all=1") */
    public const PRINT_MAX_ROWS = 1500;

    /**
     * Management report of the start page as a print page ("Save as PDF" in the browser):
     * summary with the big "up to date" number, tiles, overall bar, history, what to do first,
     * the worst vulnerabilities and the software with something to do (or all software).
     * Same rights, filters and data as the overview; read-only, no download.
     */
    #[Route('/Overview/Print', name: 'softwaredeck_overview_print', methods: ['GET'])]
    public function print(Request $request): Response
    {
        $this->checkReadRight();

        $filters = self::filters($request);
        $repo    = new SoftwareRepository();
        [$builder, $sources] = self::makeBuilder();
        [$overview, , $asOf] = self::overview($builder, $repo, $filters, $filters->show);
        $items = $overview['items'];
        $all   = $request->query->getString('all') === '1';

        $rows = self::printRows($items, $all);
        $rowsTotal = count($rows);
        $rows      = array_slice($rows, 0, self::PRINT_MAX_ROWS);

        // the 10 worst vulnerabilities (exploited > severity > CVSS > computers), only from the rated overview
        $cves = [];
        if (!empty($sources['cve_check'])) {
            foreach (array_slice(CveIndex::build($items), 0, 10) as $e) {
                $cves[] = [
                    'cve'        => $e['cve'],
                    'score'      => $e['score'],
                    'severity'   => (string) ($e['severity'] ?? ''),
                    'kev'        => (bool) $e['kev'],
                    'ransomware' => (bool) $e['ransomware'],
                    'kev_due'    => $e['kev_due'],
                    'installations' => (int) $e['installations'],
                    'software'   => array_slice(array_column($e['software'], 'name'), 0, 3),
                    'more'       => max(0, count($e['software']) - 3),
                ];
            }
        }

        // history: recorded for the unfiltered view only, so only shown without filters
        $now   = time();
        $trend = $filters->isFiltered() ? null
            : self::trend(History::scope((array) ($_SESSION['glpiactiveentities'] ?? [])), 90, $now);

        $html = TemplateRenderer::getInstance()->render('@softwaredeck/print_overview.html.twig', [
            'kpi'          => $overview['kpi'],
            'computers'    => $repo->countComputers($filters),
            'excluded'     => $overview['excluded'],
            'actions'      => array_slice($overview['actions'], 0, 10),
            'actions_total' => count($overview['actions']),
            'rows'         => $rows,
            'rows_total'   => $rowsTotal,
            'rows_max'     => self::PRINT_MAX_ROWS,
            'all'          => $all,
            'cves'         => $cves,
            'trend'        => $trend,
            'filtered'     => $filters->isFiltered(),
            'entity'       => (string) ($_SESSION['glpiactive_entity_name'] ?? ''),
            'generated_at' => date('Y-m-d H:i', $now),
            'totals_as_of' => $asOf > 0 ? date('Y-m-d H:i', $asOf) : '',
            'toggle_url'   => self::url('/Overview/Print', $filters->toQuery($all ? [] : ['all' => '1'])),
        ] + $sources + self::filterParams($filters, $repo->getFilterOptions()) + self::printParams());
        return self::printResponse($html);
    }

    /**
     * Rows of the software table in the PDF: software with something to do (update or action
     * required), action required first, then updates, then by name; with $all every software by name.
     *
     * @param list<array<string, mixed>> $items overview items
     * @return list<array<string, mixed>>
     */
    public static function printRows(array $items, bool $all): array
    {
        $rows = $all ? $items : array_values(array_filter(
            $items,
            static fn (array $i): bool => (int) $i['tally']['red'] + (int) $i['tally']['update'] > 0
        ));
        usort($rows, $all
            ? static fn (array $a, array $b): int => strnatcasecmp((string) $a['name'], (string) $b['name'])
            : static fn (array $a, array $b): int => [(int) $b['tally']['red'], (int) $b['tally']['update'], mb_strtolower((string) $a['name'])]
                <=> [(int) $a['tally']['red'], (int) $a['tally']['update'], mb_strtolower((string) $b['name'])]);
        return $rows;
    }

    /**
     * History charts (counts only, see History) for the overview and its PDF.
     *
     * @return array<string, mixed>
     */
    private static function trend(string $scope, int $days, int $now): array
    {
        $points = History::series($scope, $days, $now);
        $trend  = [
            'days'   => $days,
            'points' => count($points),
            'links'  => array_combine([30, 90, 365], array_map(static fn (int $d): string => self::url('/Overview', ['trend' => $d]), [30, 90, 365])),
            'charts' => [
                ['label' => __('Up to date %', 'softwaredeck'), 'unit' => ' %', 'good' => 'up',
                 'c' => History::chart($points, static fn (array $p): float => $p['n'] > 0 ? $p['cur'] * 100 / $p['n'] : 0.0, 100.0)],
                ['label' => __('Action required (installations)', 'softwaredeck'), 'unit' => '', 'good' => 'down',
                 'c' => History::chart($points, static fn (array $p): float => (float) $p['red'])],
                ['label' => __('Actively exploited (installations)', 'softwaredeck'), 'unit' => '', 'good' => 'down',
                 'c' => History::chart($points, static fn (array $p): float => (float) $p['kev'])],
                ['label' => __('Critical vulnerability (installations)', 'softwaredeck'), 'unit' => '', 'good' => 'down',
                 'c' => History::chart($points, static fn (array $p): float => (float) $p['crit'])],
            ],
        ];
        // table view of the same numbers (accessibility, exact values)
        $trend['rows'] = [];
        foreach ($trend['charts'][0]['c']['table'] as $k => [$date]) {
            $trend['rows'][] = ['date' => $date, 'values' => array_map(
                static fn (array $ch): string => $ch['c']['table'][$k][1] . $ch['unit'],
                $trend['charts']
            )];
        }
        return $trend;
    }

    /**
     * Same data, same rights and same filters as the overview page, as CSV.
     */
    #[Route('/Overview/Csv', name: 'softwaredeck_overview_csv', methods: ['GET'])]
    public function csv(Request $request): Response
    {
        $this->checkReadRight();

        $filters = self::filters($request);
        [$builder] = self::makeBuilder();
        [$overview] = self::overview($builder, new SoftwareRepository(), $filters, $filters->show);

        $rows = [];
        foreach ($overview['items'] as $i) {
            $c = $i['counts'];
            $rows[] = [
                $i['name'],
                $i['product'] ?? '',
                $i['latest'] ?? '',
                match ($i['source']) {
                    'inventory' => 'GLPI', 'distro' => 'Debian/Ubuntu', 'os' => __('Release support', 'softwaredeck'), 'none' => '',
                    'vendor' => (string) $i['ref_vendor'] . ($i['ref_platform'] ? ' (' . $i['ref_platform'] . ')' : ''),
                    default => 'endoflife.date',
                },
                $i['total'],
                $i['version_count'],
                $c[VersionEvaluator::CURRENT],
                $c[VersionEvaluator::CURRENT_VULN],
                $c[VersionEvaluator::OUTDATED],
                $c[VersionEvaluator::SECURITY],
                $c[VersionEvaluator::EOL] + $c[VersionEvaluator::BELOW_MIN],
                $c[VersionEvaluator::UNKNOWN],
                $i['compliance'],
                $i['cve_max'] !== null ? number_format((float) $i['cve_max'], 1, '.', '') : '',
                self::severityLabel((string) $i['cve_max_sev']),
                $i['cve_total'],
                $i['cve_affected'],
                $i['cve_critical'],
                match ($i['cve_mode']) {
                    'nvd'    => __('exact (NVD)', 'softwaredeck'),
                    'distro' => __('distribution (Debian/Ubuntu)', 'softwaredeck'),
                    'kev'    => __('hint (CISA KEV)', 'softwaredeck'),
                    default  => __('not checked', 'softwaredeck'),
                },
                $i['cve_risk'],
                implode(', ', array_slice(array_column($i['kev'], 'cve'), 0, 20)),
                $i['ref_date'] ?? '',
                $i['rollout'],
                $i['accepted'],
            ];
        }

        return self::csvResponse(CsvExport::filename('overview'), CsvExport::build([
            __('Software', 'softwaredeck'),
            'endoflife.date',
            __('Latest', 'softwaredeck'),
            __('Reference', 'softwaredeck'),
            __('Installations', 'softwaredeck'),
            __('Versions', 'softwaredeck'),
            __('Up to date', 'softwaredeck'),
            __('Up to date, vulnerability open', 'softwaredeck'),
            __('Update available', 'softwaredeck'),
            __('Security update missing', 'softwaredeck'),
            __('End of life / too old', 'softwaredeck'),
            __('Unknown', 'softwaredeck'),
            __('Up to date %', 'softwaredeck'),
            __('CVSS max', 'softwaredeck'),
            __('Severity', 'softwaredeck'),
            __('CVEs', 'softwaredeck'),
            __('Installations with CVE', 'softwaredeck'),
            __('Installations with critical CVE', 'softwaredeck'),
            __('CVE check', 'softwaredeck'),
            __('Exploited (installations)', 'softwaredeck'),
            __('CVE (CISA KEV)', 'softwaredeck'),
            __('Reference released', 'softwaredeck'),
            __('Installations in grace period', 'softwaredeck'),
            __('Accepted (exception)', 'softwaredeck'),
        ], $rows));
    }
}
