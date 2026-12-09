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
use GlpiPlugin\Softwaredeck\ReportBuilder;
use GlpiPlugin\Softwaredeck\ReportFilters;
use GlpiPlugin\Softwaredeck\Settings;
use GlpiPlugin\Softwaredeck\SoftwareRepository;
use Session;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Report for one software: KPIs, compliance bar, version distribution and
 * the list of computers. Also provides the print/PDF view.
 */
final class ReportController extends AbstractPageController
{
    #[Route('/Report', name: 'softwaredeck_report', methods: ['GET'])]
    public function show(Request $request): Response
    {
        $this->checkReadRight();
        $filters = self::filters($request);
        if ($filters->software === '') {
            return new RedirectResponse(self::url('/Overview'));
        }
        $repo = new SoftwareRepository();

        return $this->renderPage(
            sprintf(__('Software report: %s', 'softwaredeck'), $filters->software),
            '@softwaredeck/report.html.twig',
            $this->buildParams($filters, $repo) + self::filterParams($filters, $repo->getFilterOptions()) + [
                'print_url' => self::url('/Report/Print', $filters->toQuery()),
                'csv_url'   => self::url('/Report/Csv', $filters->toQuery()),
            ]
        );
    }

    /**
     * Stand-alone, light, print optimised page. The browser's
     * "Save as PDF" creates the PDF, so no PDF library and no extra attack
     * surface is needed on the server.
     */
    #[Route('/Report/Print', name: 'softwaredeck_report_print', methods: ['GET'])]
    public function print(Request $request): Response
    {
        $this->checkReadRight();
        $filters = self::filters($request);
        if ($filters->software === '') {
            return new RedirectResponse(self::url('/Overview'));
        }
        $repo    = new SoftwareRepository();
        $options = $repo->getFilterOptions();

        global $CFG_GLPI;
        $html = TemplateRenderer::getInstance()->render('@softwaredeck/print.html.twig', $this->buildParams($filters, $repo) + [
            'filters'   => $filters,
            'options'   => $options,
            'user'      => (string) ($_SESSION['glpiname'] ?? ''),
            'lang'      => substr((string) ($_SESSION['glpilanguage'] ?? 'en'), 0, 2),
            'js_url'    => ($CFG_GLPI['root_doc'] ?? '') . self::BASE . '/js/print.js',
            'css_url'   => ($CFG_GLPI['root_doc'] ?? '') . self::BASE . '/css/softwaredeck.css',
        ]);

        $response = new Response($html);
        $response->headers->set('Content-Type', 'text/html; charset=UTF-8');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set('Referrer-Policy', 'no-referrer');
        // The print page is stand-alone: only its own script and style are allowed.
        $response->headers->set('Content-Security-Policy', "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'");
        $response->headers->set('X-Frame-Options', 'SAMEORIGIN');
        return $response;
    }

    /**
     * CSV of the report. Computer list only with the GLPI right to read
     * computers (same as the page), otherwise the version distribution.
     */
    #[Route('/Report/Csv', name: 'softwaredeck_report_csv', methods: ['GET'])]
    public function csv(Request $request): Response
    {
        $this->checkReadRight();
        $filters = self::filters($request);
        if ($filters->software === '') {
            return new RedirectResponse(self::url('/Overview'));
        }
        $params = $this->buildParams($filters, new SoftwareRepository());
        $r      = $params['report'];

        if ($params['can_computer']) {
            $rows = [];
            foreach ($r['machines'] as $m) {
                $rows[] = [
                    $m['name'], $r['name'], $m['version'], self::statusLabel($m['status']),
                    $m['cve_max'] !== null ? number_format((float) $m['cve_max'], 1, '.', '') : '',
                    self::severityLabel((string) $m['cve_sev']), $m['cve_count'] > 0 ? $m['cve_count'] : '',
                    $m['cve_risk'] ? 'CVE' : '', $m['os'], $m['entity'], $m['state'], $m['type'],
                    $m['last_inventory'], $m['inventory_old'] ? __('old', 'softwaredeck') : '',
                    (string) ($m['release'] ?? ''), (string) ($m['user'] ?? ''), (string) ($m['ip'] ?? ''),
                    (string) ($m['arch'] ?? ''),
                ];
            }
            $csv = CsvExport::build([
                __('Computer', 'softwaredeck'), __('Software', 'softwaredeck'), __('Version', 'softwaredeck'),
                __('Status', 'softwaredeck'), __('CVSS max', 'softwaredeck'), __('Severity', 'softwaredeck'), __('CVEs', 'softwaredeck'),
                __('Exploited', 'softwaredeck'), __('OS', 'softwaredeck'), __('Entity', 'softwaredeck'),
                __('State', 'softwaredeck'), __('Type', 'softwaredeck'), __('Last inventory', 'softwaredeck'),
                __('Inventory too old', 'softwaredeck'), __('Release', 'softwaredeck'), __('User', 'softwaredeck'),
                __('IP address', 'softwaredeck'), __('Architecture', 'softwaredeck'),
            ], $rows);
        } else {
            $rows = [];
            foreach ($r['versions'] as $v) {
                $rows[] = [
                    $r['name'], $v['version'], self::statusLabel($v['status']), $v['computers'], (float) $v['percent'],
                    $v['cve_max'] !== null ? number_format((float) $v['cve_max'], 1, '.', '') : '',
                    self::severityLabel((string) $v['cve_sev']), $v['cve_count'] > 0 ? $v['cve_count'] : '',
                    $v['cve_update_to'] ?? '', $v['cve_risk'] ? 'CVE' : '', (string) ($v['release'] ?? ''),
                ];
            }
            $csv = CsvExport::build([
                __('Software', 'softwaredeck'), __('Version', 'softwaredeck'), __('Status', 'softwaredeck'),
                __('Computers', 'softwaredeck'), '%', __('CVSS max', 'softwaredeck'), __('Severity', 'softwaredeck'),
                __('CVEs', 'softwaredeck'), __('Fixed in', 'softwaredeck'), __('Exploited', 'softwaredeck'), __('Release', 'softwaredeck'),
            ], $rows);
        }
        return self::csvResponse(CsvExport::filename($r['name']), $csv);
    }

    private function buildParams(ReportFilters $filters, SoftwareRepository $repo): array
    {
        [$builder, $sources] = self::makeBuilder();
        [$totals, $osTotals] = self::inventoryTotals($builder, $repo, $filters);
        $builder->useInventory($totals, $osTotals); // other installer variants (EXE / MSI) of the product
        $detail  = $builder->buildDetail(
            $filters->software,
            $repo->getInstallations($filters, $repo->getFamilyNames($filters)),
            $filters->minVersion,
            (int) Settings::get('inventory_max_age_days')
        );

        // Computer names are only shown to users who may read computers in
        // GLPI. Stripped on the server, so the print page is covered as well.
        $canComputer = (bool) Session::haveRight('computer', READ);
        if (!$canComputer) {
            $detail['machines'] = [];
        } else {
            // public contact address of the GLPI agent, one per computer
            $detail['machines'] = ReportBuilder::withAddresses(
                $detail['machines'],
                $repo->getPublicAddresses(array_column($detail['machines'], 'id'))
            );
            $detail['machines'] = ReportBuilder::withArchitectures(
                $detail['machines'],
                $repo->getVersionArchitectures(array_column($detail['machines'], 'version_id'))
            );
        }

        global $CFG_GLPI;
        $computerUrl = ($CFG_GLPI['root_doc'] ?? '') . '/front/computer.form.php?id=';

        return [
            'report'       => $detail,
            'is_noise'     => $builder->isNoise($filters->software),
            'max_age'      => (int) Settings::get('inventory_max_age_days'),
            'computer_url' => $computerUrl,
            'can_computer' => $canComputer,
            'generated_at' => date('Y-m-d H:i'),
            'sd_admin'     => self::exceptionAdmin(),
        ] + $sources;
    }
}
