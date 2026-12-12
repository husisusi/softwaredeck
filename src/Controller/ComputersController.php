<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck\Controller;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use GlpiPlugin\Softwaredeck\AnsibleInventory;
use GlpiPlugin\Softwaredeck\ReportBuilder;
use GlpiPlugin\Softwaredeck\Settings;
use GlpiPlugin\Softwaredeck\SoftwareFamily;
use GlpiPlugin\Softwaredeck\SoftwareRepository;
use Session;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Computer view: the computers with the most urgent updates first.
 *
 * Rights: Software > Read and Computer > Read (computer names).
 * Database load: only the software families WITH problems are queried for
 * their installations (at most MAX_FAMILIES, the most urgent first), in
 * chunks of CHUNK names; read-only SELECTs as everywhere in the plugin.
 */
final class ComputersController extends AbstractPageController
{
    public const MAX_FAMILIES = 80;
    public const CHUNK        = 100;
    public const MAX_SHOWN    = 500;

    /**
     * The computer view data: only the families WITH problems are queried for their installations.
     *
     * @return array{0: \GlpiPlugin\Softwaredeck\ReportFilters, 1: SoftwareRepository, 2: array<string, mixed>, 3: array<string, mixed>, 4: list<array<string, mixed>>, 5: array<string, bool>, 6: int}
     */
    private function compute(Request $request): array
    {
        $this->checkReadRight();
        if (!Session::haveRight('computer', READ)) {
            throw new AccessDeniedHttpException();
        }
        $filters = self::filters($request);
        $repo    = new SoftwareRepository();
        [$builder, $sources] = self::makeBuilder();

        [$overview, $rows, $asOf] = self::overview($builder, $repo, $filters, 'all', self::wantsRefresh($request));

        // families with something to do, most urgent first
        $wanted = [];
        foreach (array_slice($overview['actions'], 0, self::MAX_FAMILIES) as $a) {
            $wanted[$a['name']] = true;
        }
        foreach ($overview['items'] as $i) {
            if (count($wanted) >= self::MAX_FAMILIES) {
                break;
            }
            if ($i['cve_risk'] > 0) {
                $wanted[$i['name']] = true;
            }
        }
        $names = [];
        foreach ($rows as $row) {
            if (isset($wanted[SoftwareFamily::of((string) $row['software'])])) {
                $names[(string) $row['software']] = true;
            }
        }
        $installations = [];
        foreach (array_chunk(array_keys($names), self::CHUNK) as $chunk) {
            foreach ($repo->getInstallations($filters, $chunk) as $r) {
                $installations[] = $r;
            }
        }
        $items = array_values(array_filter($overview['items'], static fn (array $i): bool => isset($wanted[$i['name']])));
        $view  = ReportBuilder::buildComputers($installations, $items, (int) Settings::get('inventory_max_age_days'), time());
        return [$filters, $repo, $sources, $view, $items, $wanted, $asOf];
    }

    /**
     * Ansible inventory (INI) of the same computers, groups by priority and per
     * software. Same rights and filters as the page; only valid host names are written.
     */
    #[Route('/Computers/Ansible', name: 'softwaredeck_computers_ansible', methods: ['GET'])]
    public function ansible(Request $request): Response
    {
        [, , , $view] = $this->compute($request);
        $inv = AnsibleInventory::build($view['computers'], date('Y-m-d H:i'));
        $response = new Response($inv['text']);
        $response->headers->set('Content-Type', 'text/plain; charset=UTF-8');
        $response->headers->set('Content-Disposition', $response->headers->makeDisposition('attachment', 'softwaredeck-inventory.ini'));
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Cache-Control', 'no-store, private');
        return $response;
    }

    #[Route('/Computers', name: 'softwaredeck_computers', methods: ['GET'])]
    public function index(Request $request): Response
    {
        [$filters, $repo, $sources, $view, $items, $wanted, $asOf] = $this->compute($request);

        global $CFG_GLPI;
        $reportLinks = [];
        foreach ($items as $i) {
            $reportLinks[$i['name']] = self::url('/Report', $filters->toQuery(['software' => $i['name'], 'search' => '', 'show' => '']));
        }

        // public contact address of the GLPI agent (only for the computers shown, read-only)
        $shown = array_slice($view['computers'], 0, self::MAX_SHOWN);
        $shown = ReportBuilder::withAddresses($shown, $repo->getPublicAddresses(array_column($shown, 'id')));

        return $this->renderPage(__('Computers to update', 'softwaredeck'), '@softwaredeck/computers.html.twig', [
            'computers'    => $shown,
            'total'        => count($view['computers']),
            'pc_kpi'       => $view['kpi'],
            'families'     => count($wanted),
            'max_families' => self::MAX_FAMILIES,
            'report_links' => $reportLinks,
            'computer_url' => ($CFG_GLPI['root_doc'] ?? '') . '/front/computer.form.php?id=',
            'max_age'      => (int) Settings::get('inventory_max_age_days'),
            'totals'       => self::totalsInfo($asOf, '/Computers', $filters->toQuery()),
            'ansible_url'  => self::url('/Computers/Ansible', $filters->toQuery()),
        ] + $sources + self::filterParams($filters, $repo->getFilterOptions()));
    }
}
