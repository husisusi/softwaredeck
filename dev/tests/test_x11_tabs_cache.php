<?php
// tab "Softwaredeck" on software and computers, inventory totals cache, decoded feed files.
// GLPI classes are replaced by small stand-ins (no GLPI here): this checks the plugin's own logic and the criteria it
// builds, NOT the real GLPI tab loader, Twig rendering or MySQL. Runs after test_x07_distro_repo.php (DB stand-ins).
namespace {
    if (!defined('READ')) {
        define('READ', 1);
    }
    if (!defined('UPDATE')) {
        define('UPDATE', 2);
    }
    if (!class_exists('CommonGLPI', false)) {
        class CommonGLPI
        {
            public array $fields = [];
            public static function createTabEntry($text, $nb = 0, ?string $form_itemtype = null, string $icon = '', ?int $total_nb = null)
            {
                return '<span>' . htmlspecialchars((string) $text) . '|' . $icon . '</span>';
            }
            public function isNewItem() { return ($this->fields['id'] ?? 0) <= 0; }
            public function getID() { return (int) ($this->fields['id'] ?? -1); }
        }
    }
    if (!class_exists('Software', false)) {
        class Software extends CommonGLPI {}
    }
    if (!class_exists('Computer', false)) {
        class Computer extends CommonGLPI {}
    }
    if (!class_exists('Monitor', false)) {
        class Monitor extends CommonGLPI {}
    }
    if (!class_exists('Session', false)) {
        class Session
        {
            /** @var array<string, int> */
            public static array $rights = [];
            public static function haveRight($module, $right): bool { return ((self::$rights[$module] ?? 0) & $right) === $right; }
        }
    }
}

namespace {
    use GlpiPlugin\Softwaredeck\{CachedFeed, DataDir, InventoryCache, ItemTab, KevClient, ReportBuilder, ReportFilters, Settings,
        SoftwareRepository, VersionEvaluator};

    function tab_settings(array $over = []): void
    {
        Settings::reset();
        Settings::save($over + ['online_lookup' => false] + Settings::defaults());
    }

    T::test('tab: only for users with Software: read, computers only with Computer: read, never on new items', function () {
        tab_settings();
        $sw = new Software();
        $sw->fields = ['id' => 12, 'name' => 'Google Chrome'];
        $pc = new Computer();
        $pc->fields = ['id' => 5, 'name' => 'PC-0815'];
        $tab = new ItemTab();

        Session::$rights = [];
        T::eq($tab->getTabNameForItem($sw), '', 'no software right: no tab');
        T::eq($tab->getTabNameForItem($pc), '');

        Session::$rights = ['software' => READ];
        T::contains($tab->getTabNameForItem($sw), 'Softwaredeck');
        T::contains($tab->getTabNameForItem($sw), 'ti ti-chart-histogram', 'icon of the menu');
        T::eq($tab->getTabNameForItem($pc), '', 'computer tab needs Computer: read');
        T::eq($tab->getTabNameForItem($sw, 1), '', 'not on templates');
        $new = new Software();
        T::eq($tab->getTabNameForItem($new), '', 'not on a new (unsaved) software');
        T::eq($tab->getTabNameForItem(new Monitor()), '', 'other item types: nothing');

        Session::$rights = ['software' => READ, 'computer' => READ];
        T::contains($tab->getTabNameForItem($pc), 'Softwaredeck');
        T::eq(ItemTab::displayTabContentForItem($pc, 1, 1), false, 'templates: no content');

        tab_settings(['item_tabs' => false]);
        T::eq($tab->getTabNameForItem($sw), '', 'switched off in the settings');
        tab_settings();
        Session::$rights = [];
        T::eq(ItemTab::displayTabContentForItem($sw), false, 'content is checked again (direct call without rights)');
    });

    T::test('tab code: read only, no own right name, registered for Software and Computer only', function () {
        $root = $GLOBALS['SD_ROOT'];
        $src  = (string) file_get_contents($root . '/src/ItemTab.php');
        T::eq(preg_match('/(public|protected|private|static|var)\s[^;]*\$rightname/', $src), 0, 'CommonGLPI::$rightname is not redeclared (typed in GLPI 12)');
        foreach (['->update(', '->add(', '->delete(', 'INSERT', 'UPDATE glpi', 'DELETE FROM', '$DB->', '$_GET', '$_POST', '$_REQUEST'] as $bad) {
            T::no(str_contains($src, $bad), "ItemTab has no $bad");
        }
        T::ok(str_contains($src, 'makeBuilder(false)'), 'the tab never waits for a download');
        T::ok(str_contains($src, "Session::haveRight('computer', READ)"));
        $setup = (string) file_get_contents($root . '/setup.php');
        T::contains($setup, "Plugin::registerClass(ItemTab::class, ['addtabon' => ['Software', 'Computer']]);");
        // the method signatures are the ones of GLPI 11 and 12 (CommonGLPI)
        T::contains($src, 'public function getTabNameForItem(CommonGLPI $item, $withtemplate = 0)');
        T::contains($src, 'public static function displayTabContentForItem(CommonGLPI $item, $tabnum = 1, $withtemplate = 0)');
        $tpl = (string) file_get_contents($root . '/templates/tab_computer.html.twig') . (string) file_get_contents($root . '/templates/tab_software.html.twig');
        T::no(str_contains($tpl, '<form'), 'no forms in the tabs');
        T::no(str_contains($tpl, '|raw'), 'no raw output');
    });

    T::test('repository: tab queries are read only, one software record / one computer, visible entities', function () {
        $db = new DBmysql();
        $repo = new SoftwareRepository($db);
        $db->answer = [[
            ['computers_id' => 5, 'computer' => 'PC', 'last_inventory_update' => null, 'version' => '1.0', 'software' => 'Tool A', 'os' => 'Windows', 'osversion' => '11'],
            ['computers_id' => 5, 'computer' => 'PC', 'last_inventory_update' => null, 'version' => '1.0', 'software' => 'Tool A', 'os' => 'Windows', 'osversion' => '11'],
            ['computers_id' => 5, 'computer' => 'PC', 'last_inventory_update' => null, 'version' => '1.0', 'software' => 'Tool B', 'os' => 'Windows', 'osversion' => '11'],
        ]];
        $rows = $repo->getComputerInstallations(5);
        T::eq(count($rows), 2, 'double OS row removed, but two programs with the same version stay (fixed)');
        $c = $db->seen[0];
        T::eq($c['WHERE']['glpi_computers.id'], 5);
        T::eq($c['WHERE']['glpi_computers.entities_id'], [0, 3], 'only visible entities');
        T::eq($c['WHERE']['glpi_computers.is_deleted'], 0);
        T::eq($c['WHERE']['glpi_items_softwareversions.is_deleted'], 0);
        T::eq(array_values(array_diff(array_keys($c), ['SELECT', 'FROM', 'INNER JOIN', 'LEFT JOIN', 'WHERE', 'ORDER'])), [], 'only SELECT criteria');
        T::eq($repo->getComputerInstallations(0), [], 'invalid id: no query');
        T::eq($repo->getComputerInstallations(-3), []);
        T::eq(count($db->seen), 1);

        $db->seen = [];
        $repo->getInstallations(new ReportFilters(software: 'Google Chrome'), ['Google Chrome'], 12);
        T::eq($db->seen[0]['WHERE']['glpi_softwares.id'], 12, 'only this software record');
        T::eq($db->seen[0]['WHERE']['glpi_softwares.name'], ['Google Chrome']);
        T::eq($repo->getInstallations(new ReportFilters(), ['X'], 0), [], 'invalid record id: no query');
        $db->seen = [];
        $repo->getInstallations(new ReportFilters(), ['X']);
        T::no(isset($db->seen[0]['WHERE']['glpi_softwares.id']), 'the report itself is unchanged (all records of the name)');
    });

    T::test('computer tab: ratings from all installations, problems first, hidden updates counted', function () {
        $b = new ReportBuilder(chrome_eol_products(), Settings::defaults(), [], V3_NOW, null, null, early_stable_snapshot());
        // ALL visible installations of the families on the computer
        $rows = [
            ['software' => 'Google Chrome', 'version' => '158.0.8127.88', 'computers' => 40],
            ['software' => 'Google Chrome', 'version' => '157.0.8100.75', 'computers' => 3],
            ['software' => 'Security Update for Windows (KB5031234)', 'version' => '1', 'computers' => 9],
            ['software' => 'Mystery Tool', 'version' => '2.0', 'computers' => 4],
            ['software' => 'Mystery Tool', 'version' => '1.0', 'computers' => 1],
        ];
        $items = $b->buildOverview($rows, null, 'all')['items'];
        $own = [
            ['computers_id' => 5, 'software' => 'Google Chrome', 'version' => '157.0.8100.75', 'os' => 'Windows', 'osversion' => '11'],
            ['computers_id' => 5, 'software' => 'Mystery Tool', 'version' => '1.0', 'os' => 'Windows', 'osversion' => '11'],
            ['computers_id' => 5, 'software' => 'Security Update for Windows (KB5031234)', 'version' => '1', 'os' => 'Windows', 'osversion' => '11'],
        ];
        $view = ReportBuilder::buildComputerSoftware($own, $items);
        T::eq($view['kpi']['total'], 2);
        T::eq($view['kpi']['hidden'], 1, 'KB update is hidden like in the overview');
        T::eq($view['problems'][0]['software'], 'Google Chrome');
        T::ok(in_array($view['problems'][0]['v']['status'], [VersionEvaluator::EOL, VersionEvaluator::OUTDATED, VersionEvaluator::SECURITY], true));
        T::eq($view['problems'][0]['latest'], '158.0.8127.89', 'update to the Enterprise version');
        T::eq($view['kpi']['problems'], 2, 'like the overview: a weak "update available" (newest version in GLPI) counts');
        T::eq($view['problems'][1]['software'], 'Mystery Tool');
        T::eq($view['problems'][1]['v']['weak'], true, 'weak reference: marked, never red');
        T::eq($view['problems'][1]['v']['status'], VersionEvaluator::OUTDATED);
        T::eq($view['kpi']['red'], 1, 'only Chrome is red');
        // same version twice (two OS rows) is one line
        $view2 = ReportBuilder::buildComputerSoftware(array_merge($own, $own), $items);
        T::eq($view2['kpi']['total'], 2);
        T::eq(ReportBuilder::buildComputerSoftware([], $items)['kpi']['total'], 0);
    });

    T::test('software tab: only computers that need something, most urgent first, at most 200', function () {
        $m = [];
        for ($i = 0; $i < 250; $i++) {
            $m[] = ['name' => sprintf('PC-%03d', $i), 'status' => VersionEvaluator::OUTDATED, 'cve_risk' => false, 'cve_max' => null];
        }
        $m[] = ['name' => 'OK-1', 'status' => VersionEvaluator::CURRENT, 'cve_risk' => false, 'cve_max' => null];
        $m[] = ['name' => 'ZZ-KEV', 'status' => VersionEvaluator::OUTDATED, 'cve_risk' => true, 'cve_max' => 7.5];
        $m[] = ['name' => 'YY-RED', 'status' => VersionEvaluator::SECURITY, 'cve_risk' => false, 'cve_max' => 9.8];
        $m[] = ['name' => 'XX-OPEN', 'status' => VersionEvaluator::CURRENT_VULN, 'cve_risk' => false, 'cve_max' => 8.1];
        $list = ItemTab::machinesToUpdate($m);
        T::eq(count($list), ItemTab::MAX_MACHINES);
        T::eq(array_column(array_slice($list, 0, 3), 'name'), ['ZZ-KEV', 'YY-RED', 'XX-OPEN']);
        T::no(in_array('OK-1', array_column($list, 'name'), true), 'up to date computers are not listed');
        T::eq($list[3]['name'], 'PC-000', 'then by name');
    });

    T::test('inventory totals cache: per entity set, 5 minutes, refresh, bad files rebuilt, cleanup', function () {
        tab_settings();
        InventoryCache::clear();
        $calls = 0;
        $rows  = [['software' => 'A', 'version' => '1', 'computers' => 3]];
        $build = static function () use (&$calls, &$rows): array { $calls++; return $rows; };
        $_SESSION['glpiactiveentities'] = [3, 0];
        T::eq(InventoryCache::remember('versions', ['state' => 0], $build), $rows);
        T::eq(InventoryCache::remember('versions', ['state' => 0], $build), $rows);
        T::eq($calls, 1, 'second page within 5 minutes: no database query');
        // entity order does not matter, other entities never share
        $_SESSION['glpiactiveentities'] = [0, 3];
        InventoryCache::remember('versions', ['state' => 0], $build);
        T::eq($calls, 1);
        $_SESSION['glpiactiveentities'] = [0];
        InventoryCache::remember('versions', ['state' => 0], $build);
        T::eq($calls, 2, 'other entities: own query');
        T::ok(InventoryCache::key('versions', []) !== InventoryCache::key('distro', []), 'kind is part of the key');
        T::ok(InventoryCache::key('versions', ['state' => 1]) !== InventoryCache::key('versions', ['state' => 2]), 'filters are part of the key');
        // refresh
        InventoryCache::remember('versions', ['state' => 0], $build, true);
        T::eq($calls, 3, '"read again" bypasses the cache');
        // expired
        $dir  = Settings::getDataDir();
        $file = $dir . '/inv-' . InventoryCache::key('versions', ['state' => 0]) . '.json';
        T::ok(is_file($file));
        T::eq(substr(sprintf('%o', fileperms($file)), -3), '640', 'restrictive file permissions');
        touch($file, time() - InventoryCache::TTL - 1);
        InventoryCache::remember('versions', ['state' => 0], $build);
        T::eq($calls, 4, 'older than 5 minutes: read again');
        // manipulated / broken file
        foreach ([
            'not json',
            json_encode(['kind' => 'distro', 'key' => InventoryCache::key('versions', ['state' => 0]), 'built' => time(), 'rows' => []]),
            json_encode(['kind' => 'versions', 'key' => 'x', 'built' => time(), 'rows' => []]),
            json_encode(['kind' => 'versions', 'key' => InventoryCache::key('versions', ['state' => 0]), 'built' => time(), 'rows' => [['software' => 'A', 'version' => 1, 'computers' => 1]]]),
            json_encode(['kind' => 'versions', 'key' => InventoryCache::key('versions', ['state' => 0]), 'built' => time(), 'rows' => [['software' => 'A', 'version' => '1', 'computers' => '1']]]),
            json_encode(['kind' => 'versions', 'key' => InventoryCache::key('versions', ['state' => 0]), 'built' => time(), 'rows' => [['software' => 'A', 'version' => '1', 'computers' => 1, 'os' => ['x']]]]),
            json_encode(['kind' => 'versions', 'key' => InventoryCache::key('versions', ['state' => 0]), 'built' => time(), 'rows' => ['a' => ['software' => 'A', 'version' => '1', 'computers' => 1]]]),
        ] as $i => $bad) {
            file_put_contents($file, $bad);
            $before = $calls;
            T::eq(InventoryCache::remember('versions', ['state' => 0], $build), $rows, "bad file $i is not used");
            T::eq($calls, $before + 1);
        }
        // switched off: always the database, no file
        tab_settings(['inventory_cache' => false]);
        InventoryCache::clear();
        InventoryCache::remember('versions', ['state' => 0], $build);
        InventoryCache::remember('versions', ['state' => 0], $build);
        T::no(is_file($file), 'nothing written when switched off');
        tab_settings();
        // cleanup: old files are removed while writing, other files of the folder are never touched
        file_put_contents($dir . '/inv-' . str_repeat('a', 64) . '.json', '{}');
        touch($dir . '/inv-' . str_repeat('a', 64) . '.json', time() - 3 * InventoryCache::TTL);
        file_put_contents($dir . '/inv-keep-me.json', '{}');
        InventoryCache::remember('versions', ['state' => 9], $build);
        T::no(is_file($dir . '/inv-' . str_repeat('a', 64) . '.json'), 'expired cache file removed');
        T::ok(is_file($dir . '/inv-keep-me.json'), 'a file with another name pattern is not touched');
        T::ok(is_file($dir . '/settings.json'));
        InventoryCache::clear();
        T::eq(count(glob($dir . '/inv-*.json')), 1, 'clear() removes only the cache files');
        unlink($dir . '/inv-keep-me.json');
        unset($_SESSION['glpiactiveentities']);
    });

    T::test('inventory totals cache: only totals - no computer names, ids or users in the stored file', function () {
        $src = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/InventoryCache.php');
        T::no(str_contains($src, 'apcu_'), 'not in shared memory');
        $ctl = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/Controller/AbstractPageController.php');
        T::contains($ctl, "InventoryCache::remember('versions', \$key, static fn (): array => \$repo->getVersionCounts(\$filters), \$refresh)");
        T::contains($ctl, "InventoryCache::remember('distro'");
        T::eq(substr_count($ctl, 'InventoryCache::remember('), 2, 'only the two aggregates are cached');
        foreach (['getInstallations', 'getComputerInstallations'] as $m) {
            T::no(preg_match('/remember\([^;]*' . $m . '/s', $ctl . (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/ItemTab.php')) === 1, "$m (computer names) is never cached");
        }
        $uninstall = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/src/DataDir.php');
        T::contains($uninstall, "'*.json'", 'uninstall removes the cache files (*.json)');
    });

    T::test('feed files are decoded once per request, a new file is read again', function () {
        tab_settings(['online_lookup' => false, 'cve_check' => true]);
        CachedFeed::forgetDecoded();
        $dir  = Settings::getDataDir();
        $kev  = new KevClient();
        $path = $dir . '/' . (new ReflectionMethod(KevClient::class, 'cacheFile'))->invoke($kev);
        DataDir::write($path, (string) json_encode(['fetched_at' => 100, 'last_error' => '', 'last_attempt' => 100, 'items' => [['cveID' => 'CVE-2026-0001']]]));
        T::eq(count($kev->getCachedItems()), 1);
        $kev->getCachedStatus();
        $kev->isDue();
        // a background step writes a new file (new inode via rename): read again at once
        DataDir::write($path, (string) json_encode(['fetched_at' => 200, 'last_error' => '', 'last_attempt' => 200, 'items' => [['cveID' => 'CVE-2026-0001'], ['cveID' => 'CVE-2026-0002']]]));
        T::eq(count($kev->getCachedItems()), 2, 'changed file is not served from memory');
        T::eq($kev->getCachedStatus()['fetched_at'], 200);
        unlink($path);
        T::eq($kev->getCachedItems(), [], 'deleted file: empty');
        tab_settings();
    });

    T::test('pages and tabs no longer wait for endoflife.date / CISA KEV (background step)', function () {
        $root = $GLOBALS['SD_ROOT'];
        $ctl  = (string) file_get_contents($root . '/src/Controller/AbstractPageController.php');
        T::contains($ctl, '$eolItems = $eol->getCachedItems();');
        T::contains($ctl, 'if ($eolItems === [] && $mayDownload) {');
        T::contains($ctl, '$eolStatus  = $eol->getCachedStatus();');
        T::no(str_contains($ctl, '$eol->getStatus()'), 'status without download');
        $feed = (string) (file_get_contents($root . '/src/Controller/FeedController.php') . file_get_contents($root . '/src/BackgroundRunner.php'));
        T::contains($feed, '$dailyRan = $eol->refreshIfDue()');
        T::contains($feed, '|| ($kev !== null && $kev->refreshIfDue())');
        $cfg = (string) file_get_contents($root . '/src/Controller/ConfigController.php');
        T::no(str_contains($cfg, '(new EolClient())->getStatus()'), 'settings page shows the status without a download');
    });
}

namespace {
    use GlpiPlugin\Softwaredeck\{ReportBuilder as RB053, VersionEvaluator as VE053};

    T::test('computer tab: Debian / Ubuntu packages are rated for the release of THIS computer', function () {
        $b     = distro_builder(osv_snapshot(openssh_records()));
        $items = $b->buildOverview(openssh_rows(), null, 'all', openssh_os_rows())['items'];
        $line  = static function (string $version, string $os, string $osv) use ($items): array {
            $own = [['computers_id' => 9, 'software' => 'openssh-client', 'version' => $version, 'os' => $os, 'osversion' => $osv]];
            $v   = RB053::buildComputerSoftware($own, $items);
            return array_merge($v['problems'], $v['ok'], $v['unknown'])[0] ?? [];
        };
        $ok = $line('1:8.9p1-3ubuntu0.18', 'Ubuntu', '22.04.5 LTS (Jammy Jellyfish)');
        T::eq($ok['v']['status'], VE053::CURRENT, 'Ubuntu 22.04 with the fix: green');
        T::contains((string) $ok['v']['release'], '22.04');
        $old = $line('1:9.2p1-2+deb12u2', 'Debian GNU/Linux', '12 (bookworm)');
        T::ok(in_array($old['v']['status'], [VE053::OUTDATED, VE053::SECURITY], true), 'Debian 12 without the fix: to update');
        T::contains((string) $old['v']['release'], 'Debian 12');
    });
}
