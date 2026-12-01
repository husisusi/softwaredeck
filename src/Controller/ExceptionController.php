<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck\Controller;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use GlpiPlugin\Softwaredeck\Exceptions;
use GlpiPlugin\Softwaredeck\ReportFilters;
use GlpiPlugin\Softwaredeck\Settings;
use GlpiPlugin\Softwaredeck\SoftwareRepository;
use Session;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Accept a risk for a limited time / remove an exception.
 *
 * Security:
 *  - POST only, the right Software > Read AND Setup > Change are required
 *  - CSRF: the forms carry GLPI's token (GLPI 11); GLPI 12 checks Fetch metadata
 *  - nothing is written to the GLPI database; the list is a JSON file in the
 *    plugin data folder (Exceptions, with lock, limits and validation)
 *  - the CVSS score at the time of acceptance is computed here on the server,
 *    never taken from the form
 *  - redirects only to fixed plugin pages (no open redirect)
 */
final class ExceptionController extends AbstractPageController
{
    #[Route('/Exception', name: 'softwaredeck_exception_add', methods: ['POST'])]
    public function add(Request $request): Response
    {
        $this->checkReadRight();
        $this->checkConfigRight();
        $post     = $request->request;
        $software = mb_substr(trim($post->getString('software')), 0, 255);
        $version  = $post->getString('scope') === 'all' ? Exceptions::ALL_VERSIONS : mb_substr(trim($post->getString('version')), 0, 100);

        // The software must exist in the user's inventory; the risk of today is stored with it.
        [$found, $maxCvss] = self::currentRisk($software, $version);
        if (!$found) {
            Session::addMessageAfterRedirect(htmlspecialchars(__('This software version was not found in the inventory.', 'softwaredeck')), false, ERROR);
            return new RedirectResponse(self::url('/Report', ['software' => $software]));
        }
        $error = Exceptions::add([
            'software' => $software,
            'version'  => $version,
            'reason'   => $post->getString('reason'),
            'until'    => $post->getString('until'),
        ], (string) ($_SESSION['glpiname'] ?? ('#' . (int) Session::getLoginUserID())), $maxCvss, time());

        if ($error !== '') {
            Session::addMessageAfterRedirect(htmlspecialchars($error), false, ERROR);
        } else {
            Session::addMessageAfterRedirect(__('Exception saved.', 'softwaredeck'));
        }
        return new RedirectResponse(self::url('/Report', ['software' => $software]));
    }

    #[Route('/Exception/Delete', name: 'softwaredeck_exception_delete', methods: ['POST'])]
    public function delete(Request $request): Response
    {
        $this->checkReadRight();
        $this->checkConfigRight();
        $post  = $request->request;
        $error = Exceptions::remove($post->getString('id'));
        if ($error !== '') {
            Session::addMessageAfterRedirect(htmlspecialchars($error), false, ERROR);
        } else {
            Session::addMessageAfterRedirect(__('Exception removed.', 'softwaredeck'));
        }
        if ($post->getString('back') === 'report') {
            return new RedirectResponse(self::url('/Report', ['software' => mb_substr(trim($post->getString('software')), 0, 255)]));
        }
        return new RedirectResponse(self::url('/Config'));
    }

    /**
     * Does the software (version) exist for this user, and what is its highest CVSS score now?
     *
     * @return array{0: bool, 1: ?float}
     */
    private static function currentRisk(string $software, string $version): array
    {
        if ($software === '' || $version === '') {
            return [false, null];
        }
        $filters = ReportFilters::fromArray(['software' => $software]);
        $repo    = new SoftwareRepository();
        [$builder] = self::makeBuilder();
        [$totals, $osTotals] = self::inventoryTotals($builder, $repo, $filters);
        $builder->useInventory($totals, $osTotals); // other installer variants (EXE / MSI) of the product
        $detail  = $builder->buildDetail(
            $software,
            $repo->getInstallations($filters, $repo->getFamilyNames($filters)),
            null,
            (int) Settings::get('inventory_max_age_days')
        );
        $found = false;
        $max   = null;
        foreach ($detail['versions'] as $v) {
            if ($version !== Exceptions::ALL_VERSIONS && (string) $v['version'] !== $version) {
                continue;
            }
            $found = true;
            if ($v['cve_max'] !== null && ($max === null || (float) $v['cve_max'] > $max)) {
                $max = (float) $v['cve_max'];
            }
        }
        return [$found, $max];
    }
}
