<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use CommonGLPI;
use Computer;
use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Softwaredeck\Controller\AbstractPageController;
use Session;
use Software;
use Throwable;
use Toolbox;

/**
 * Tab "Softwaredeck" on a GLPI software and on a GLPI computer.
 *
 * READ ONLY: the tab only shows what the plugin already computes for its
 * pages. It does not change software.php, the GLPI forms or the database;
 * GLPI itself asks every registered class for its tabs (Plugin::registerClass
 * with "addtabon" in setup.php).
 *
 * Rights (checked here again, on top of GLPI's own check of the item):
 *  - the tab exists only for users with Software: read (same as the menu)
 *  - computer names only with Computer: read; the computer tab only then
 *  - every query is limited to the user's active entities
 *  - GLPI's tab loader (ajax/common.tabs.php) has checked READ on the item
 *
 * Speed: the tab title costs nothing (no query, no number); the content is
 * only built when the tab is opened (GLPI loads tabs on demand).
 *
 * Compatibility: CommonGLPI::$rightname is typed in GLPI 12 and untyped in
 * GLPI 11, so it is NOT redeclared here (see Menu).
 */
final class ItemTab extends CommonGLPI
{
    /** Most computers listed in the software tab (the full report has all). */
    public const MAX_MACHINES = 200;

    public static function getTypeName($nb = 0)
    {
        return 'Softwaredeck';
    }

    public static function getIcon()
    {
        return Menu::getIcon();
    }

    /** May the current user see the tab on this item? No database access. */
    public static function canShowFor(CommonGLPI $item): bool
    {
        if (!Menu::canView() || !(bool) Settings::get('item_tabs')) {
            return false;
        }
        if ($item instanceof Software) {
            return !$item->isNewItem();
        }
        if ($item instanceof Computer) {
            return !$item->isNewItem() && Session::haveRight('computer', READ);
        }
        return false;
    }

    public function getTabNameForItem(CommonGLPI $item, $withtemplate = 0)
    {
        if ((int) $withtemplate > 0 || !self::canShowFor($item)) {
            return '';
        }
        return self::createTabEntry(self::getTypeName(), 0, null, self::getIcon());
    }

    public static function displayTabContentForItem(CommonGLPI $item, $tabnum = 1, $withtemplate = 0)
    {
        if ((int) $withtemplate > 0 || !self::canShowFor($item)) {
            return false;
        }
        try {
            if ($item instanceof Software) {
                self::showSoftware($item);
            } elseif ($item instanceof Computer) {
                self::showComputer($item);
            }
        } catch (Throwable $e) {
            // never break the GLPI form: short message, details only in the GLPI log
            Toolbox::logInFile('php-errors', 'Softwaredeck tab: ' . $e->getMessage() . "\n", false, false);
            echo '<div class="sd-page"><div class="sd-alert">'
                . htmlspecialchars(__('The Softwaredeck tab could not be built. Details are in the GLPI log.', 'softwaredeck'), ENT_QUOTES)
                . '</div></div>';
        }
        return true;
    }

    /**
     * Software: rating of the versions of THIS software record, the computers
     * that need an update and a link to the full report of the family.
     */
    private static function showSoftware(Software $item): void
    {
        $name   = (string) ($item->fields['name'] ?? '');
        $family = SoftwareFamily::of($name);
        $repo   = new SoftwareRepository();
        [$builder, $sources] = AbstractPageController::makeBuilder(false);
        $maxAge = (int) Settings::get('inventory_max_age_days');

        $rows   = $repo->getInstallations(new ReportFilters(software: $family), [$name], (int) $item->getID());
        // the other installer variants of the product (EXE / MSI) count for the reference, too
        [$totals, $osTotals] = AbstractPageController::inventoryTotals($builder, $repo, new ReportFilters());
        $builder->useInventory($totals, $osTotals);
        $detail = $builder->buildDetail($family, $rows, null, $maxAge);

        $canComputer = (bool) Session::haveRight('computer', READ);
        $allMachines = count($detail['machines']);
        if ($canComputer) {
            $detail['machines'] = self::machinesToUpdate($detail['machines']);
            $detail['machines'] = ReportBuilder::withAddresses(
                $detail['machines'],
                $repo->getPublicAddresses(array_column($detail['machines'], 'id'))
            );
            $detail['machines'] = ReportBuilder::withArchitectures(
                $detail['machines'],
                $repo->getVersionArchitectures(array_column($detail['machines'], 'version_id'))
            );
        } else {
            $detail['machines'] = [];
        }

        global $CFG_GLPI;
        TemplateRenderer::getInstance()->display('@softwaredeck/tab_software.html.twig', [
            'report'         => $detail,
            'software_name'  => $name,
            'is_noise'       => $builder->isNoise($name),
            'max_age'        => $maxAge,
            'computer_url'   => ($CFG_GLPI['root_doc'] ?? '') . '/front/computer.form.php?id=',
            'can_computer'   => $canComputer,
            'machines_all'   => $allMachines,
            'machines_max'   => self::MAX_MACHINES,
            'generated_at'   => date('Y-m-d H:i'),
            'report_url'     => AbstractPageController::url('/Report', ['software' => $family]),
            'sd_admin'       => null,
            'sd_blink'       => (bool) Settings::get('cve_blink'),
            'in_tab'         => true,
        ] + $sources);
    }

    /**
     * Computer: its programs with the rating, the ones that need something first.
     */
    private static function showComputer(Computer $item): void
    {
        $repo = new SoftwareRepository();
        $own  = $repo->getComputerInstallations((int) $item->getID());
        [$builder, $sources] = AbstractPageController::makeBuilder(false);

        $items = [];
        $asOf  = 0;
        if ($own !== []) {
            $families = [];
            foreach ($own as $row) {
                $families[SoftwareFamily::product(SoftwareFamily::of((string) $row['software']))] = true;
            }
            // ratings from ALL visible installations of these products, all installer variants
            // (EXE / MSI) included (same result as the overview)
            [$rows, $osRows, $asOf] = AbstractPageController::inventoryTotals($builder, $repo, new ReportFilters());
            $inFamilies = static fn (array $r): bool => isset($families[SoftwareFamily::product(SoftwareFamily::of((string) $r['software']))]);
            $rows   = array_values(array_filter($rows, $inFamilies));
            $osRows = $osRows !== null ? array_values(array_filter($osRows, $inFamilies)) : null;
            $items  = $builder->buildOverview($rows, null, 'all', $osRows)['items'];
        }
        $view = ReportBuilder::buildComputerSoftware($own, $items);

        $links = [];
        foreach (array_merge($view['problems'], $view['ok'], $view['unchecked'], $view['unknown']) as $line) {
            $links[$line['software']] = AbstractPageController::url('/Report', ['software' => $line['software']]);
        }
        $first = $own[0] ?? [];
        $rel   = DistroCatalog::release((string) ($first['os'] ?? ''), (string) ($first['osversion'] ?? ''));
        // say it when the package lists of this release are not loaded (yet): results are provisional
        $aptMissing = false;
        if (($rel['key'] ?? null) !== null && isset(AptCatalog::REPOS[$rel['key']]) && AptFeed::enabled()) {
            $aptMissing = (AptFeed::fromSettings()->snapshot()['ecos'][$rel['key']]['at'] ?? 0) === 0;
        }
        // age of the inventory: the ratings are only as fresh as the last inventory of this computer
        $invAt   = null;
        foreach (['last_inventory_update', 'date_mod'] as $field) {
            $t = strtotime((string) ($item->fields[$field] ?? ''));
            if ($t !== false && $t > 0) {
                $invAt = $t;
                break;
            }
        }
        TemplateRenderer::getInstance()->display('@softwaredeck/tab_computer.html.twig', [
            'inventory'    => $invAt !== null ? [
                'date' => date('Y-m-d H:i', $invAt),
                'days' => max(0, intdiv(time() - $invAt, 86400)),
                // same limit as "inventory too old" in the report (setting, default 30 days)
                'old'  => time() - $invAt > max(1, (int) Settings::get('inventory_max_age_days')) * 86400,
            ] : null,
            'apt_missing'  => $aptMissing,
            'view'         => $view,
            'links'        => $links,
            'os'           => trim((string) ($first['os'] ?? '') . ' ' . (string) ($first['osversion'] ?? '')),
            'release'      => $rel['label'] ?? null,
            'generated_at' => date('Y-m-d H:i'),
            'totals_as_of' => $asOf > 0 && $asOf < time() - 5 ? date('H:i', $asOf) : '',
            'computers_url' => AbstractPageController::url('/Computers'),
            'report'       => ['grace_days' => (int) Settings::get('grace_days')],
            'sd_blink'     => (bool) Settings::get('cve_blink'),
            'in_tab'       => true,
        ] + $sources);
    }

    /**
     * Computers of the software tab: only those that need something, the most
     * urgent first, at most MAX_MACHINES.
     *
     * @param list<array<string, mixed>> $machines
     * @return list<array<string, mixed>>
     */
    public static function machinesToUpdate(array $machines): array
    {
        $problem = [VersionEvaluator::EOL, VersionEvaluator::BELOW_MIN, VersionEvaluator::SECURITY,
                    VersionEvaluator::CURRENT_VULN, VersionEvaluator::OUTDATED];
        $list = array_values(array_filter($machines, static fn (array $m): bool =>
            in_array($m['status'] ?? '', $problem, true) || !empty($m['cve_risk'])));
        $rank = static fn (array $m): array => [
            !empty($m['cve_risk']) ? 1 : 0,
            in_array($m['status'] ?? '', VersionEvaluator::RED, true) ? 1 : 0,
            (float) ($m['cve_max'] ?? 0),
            ($m['status'] ?? '') === VersionEvaluator::CURRENT_VULN ? 1 : 0,
        ];
        usort($list, static fn (array $a, array $b): int => [$rank($b), (string) $a['name']] <=> [$rank($a), (string) $b['name']]);
        return array_slice($list, 0, self::MAX_MACHINES);
    }
}
