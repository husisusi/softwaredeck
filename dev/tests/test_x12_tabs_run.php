<?php
// runs the two tab views end to end with stand-ins (GLPI controller base class, TemplateRenderer, DB answers).
// Catches runtime errors (undefined keys, wrong types) in code that the GLPI tab loader calls. Twig is NOT run.
namespace Glpi\Controller {
    if (!class_exists(AbstractController::class, false)) {
        abstract class AbstractController {}
    }
}
namespace Glpi\Application\View {
    if (!class_exists(TemplateRenderer::class, false)) {
        final class TemplateRenderer
        {
            public static array $shown = [];
            public static function getInstance(): self { return new self(); }
            public function display(string $tpl, array $params): void { self::$shown[] = [$tpl, $params]; }
            public function render(string $tpl, array $params): string { self::$shown[] = [$tpl, $params]; return ''; }
        }
    }
}
namespace {
    if (!class_exists('Toolbox', false)) {
        class Toolbox { public static array $log = []; public static function logInFile($n, $t, $f = false, $o = true) { self::$log[] = $t; return true; } }
    }
    use Glpi\Application\View\TemplateRenderer;
    use GlpiPlugin\Softwaredeck\{InventoryCache, ItemTab, Settings, VersionEvaluator};

    T::test('tabs run end to end (stand-ins): software and computer, no download, right params', function () {
        global $DB, $CFG_GLPI;
        Settings::reset();
        Settings::save(['online_lookup' => false] + Settings::defaults());
        InventoryCache::clear();
        $_SESSION['glpiactiveentities'] = [0];
        Session::$rights = ['software' => READ, 'computer' => READ];
        $CFG_GLPI = ['root_doc' => '/glpi'];
        $DB = new DBmysql();
        $inst = static fn (int $id, string $v): array => ['computers_id' => $id, 'computer' => "PC-$id", 'last_inventory_update' => '2026-11-20 10:00:00',
            'version' => $v, 'software' => 'Mystery Tool', 'state' => 'Prod', 'type' => 'Laptop', 'entity' => 'Root', 'os' => 'Windows', 'osversion' => '11'];
        // software tab: installations of this record, then the inventory totals (other installer variants)
        $DB->answer = [[$inst(1, '2.0'), $inst(2, '1.0'), $inst(3, '1.0')],
                       [['software' => 'Mystery Tool', 'version' => '2.0', 'computers' => 1], ['software' => 'Mystery Tool', 'version' => '1.0', 'computers' => 2]]];
        $sw = new Software();
        $sw->fields = ['id' => 7, 'name' => 'Mystery Tool'];
        TemplateRenderer::$shown = [];
        T::eq(ItemTab::displayTabContentForItem($sw), true);
        T::eq(Toolbox::$log, [], 'no error: ' . implode(' | ', Toolbox::$log));
        [$tpl, $p] = TemplateRenderer::$shown[0] ?? ['', []];
        T::eq($tpl, '@softwaredeck/tab_software.html.twig');
        T::eq($p['report']['computers'], 3);
        T::eq($p['machines_all'], 3);
        T::eq(array_column($p['report']['machines'], 'name'), ['PC-2', 'PC-3'], 'only computers that need something');
        T::eq($p['report_url'], '/glpi/plugins/softwaredeck/Report?software=Mystery+Tool');
        T::eq($p['in_tab'], true);
        T::eq($p['sd_admin'], null, 'no exception form in the tab');
        T::eq($DB->seen[0]['WHERE']['glpi_softwares.id'], 7);
        // without Computer: read no names
        Session::$rights = ['software' => READ];
        $DB->answer = [[$inst(1, '2.0'), $inst(2, '1.0')]];
        TemplateRenderer::$shown = [];
        ItemTab::displayTabContentForItem($sw);
        T::eq(TemplateRenderer::$shown[0][1]['report']['machines'], [], 'names removed on the server');
        T::eq(TemplateRenderer::$shown[0][1]['can_computer'], false);

        // computer tab: own installations, then the cached totals
        InventoryCache::clear();
        Session::$rights = ['software' => READ, 'computer' => READ];
        $DB->seen = [];
        $DB->answer = [
            [$inst(2, '1.0')],                                                      // this computer
            [['software' => 'Mystery Tool', 'version' => '2.0', 'computers' => 1], ['software' => 'Mystery Tool', 'version' => '1.0', 'computers' => 2],
             ['software' => 'Other', 'version' => '9', 'computers' => 5]],          // totals (all visible computers)
        ];
        $pc = new Computer();
        $pc->fields = ['id' => 2, 'name' => 'PC-2'];
        TemplateRenderer::$shown = [];
        T::eq(ItemTab::displayTabContentForItem($pc), true);
        T::eq(Toolbox::$log, [], 'no error: ' . implode(' | ', Toolbox::$log));
        [$tpl, $p] = TemplateRenderer::$shown[0] ?? ['', []];
        T::eq($tpl, '@softwaredeck/tab_computer.html.twig');
        T::eq($p['view']['kpi']['total'], 1);
        T::eq($p['view']['problems'][0]['software'], 'Mystery Tool');
        T::eq($p['view']['problems'][0]['v']['status'], VersionEvaluator::OUTDATED, 'compared with all installations (2.0 exists)');
        T::eq($p['links']['Mystery Tool'], '/glpi/plugins/softwaredeck/Report?software=Mystery+Tool');
        T::eq($p['report']['grace_days'], 7);
        T::eq(count($DB->seen), 2, 'two queries');
        // second computer within 5 minutes: the totals come from the cache
        $DB->seen = [];
        $DB->answer = [[$inst(3, '1.0')]];
        TemplateRenderer::$shown = [];
        ItemTab::displayTabContentForItem($pc);
        T::eq(count($DB->seen), 1, 'only the own installations are read');
        T::eq(TemplateRenderer::$shown[0][1]['view']['kpi']['total'], 1);
        // a computer without software
        $DB->answer = [[]];
        TemplateRenderer::$shown = [];
        ItemTab::displayTabContentForItem($pc);
        T::eq(TemplateRenderer::$shown[0][1]['view']['kpi']['total'], 0);
        // an exception inside never breaks the GLPI form
        $DB->answer = [];
        $DB2 = $DB;
        $DB = new class () extends DBmysql { public function request(array $criteria): array { throw new RuntimeException('db gone'); } };
        ob_start();
        ItemTab::displayTabContentForItem($pc);
        $out = (string) ob_get_clean();
        T::contains($out, 'could not be built');
        T::no(str_contains($out, 'db gone'), 'no details on the page');
        T::contains(implode('', Toolbox::$log), 'db gone', 'details in the GLPI log');
        $DB = $DB2;
        InventoryCache::clear();
        unset($_SESSION['glpiactiveentities']);
        Session::$rights = [];
    });
}
