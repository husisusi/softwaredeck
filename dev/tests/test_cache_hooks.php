<?php
use GlpiPlugin\Softwaredeck\{EpssClient, Settings, DataDir};

T::test('EpssClient: cache is read without any download; stale/fresh; tampered file', function () {
    Settings::reset();
    $dir = Settings::getDataDir();
    DataDir::prepare($dir);
    $file = $dir . '/epss-cache.json';
    @unlink($file);
    $feed = new EpssClient();
    T::eq(EpssClient::getScores($feed), [], 'no cache = no scores, and no download');
    T::eq($feed->isDue(), true, 'never downloaded = due');

    $items = ['CVE-2026-0001' => 0.42, 'bad id' => 0.9, 'CVE-2026-0002' => 'x'];
    DataDir::write($file, json_encode(['fetched_at' => time() - 100, 'last_attempt' => time() - 100, 'last_error' => '', 'items' => $items]));
    $feed = new EpssClient();
    T::eq(EpssClient::getScores($feed), ['CVE-2026-0001' => 0.42, 'bad id' => 0.9], 'only numbers are kept (ids are validated where they are used)');
    T::eq($feed->isDue(), false, 'fresh cache: nothing to do');
    T::eq($feed->getCachedStatus()['count'], 3);

    DataDir::write($file, json_encode(['fetched_at' => time() - 90000, 'last_attempt' => time() - 90000, 'last_error' => 'x', 'items' => $items]));
    T::eq((new EpssClient())->isDue(), true, 'older than a day = due');
    DataDir::write($file, json_encode(['fetched_at' => time() - 90000, 'last_attempt' => time() - 60, 'last_error' => 'x', 'items' => []]));
    T::eq((new EpssClient())->isDue(), false, 'a failed attempt a minute ago: wait');

    file_put_contents($file, '{{{ broken');
    T::eq(EpssClient::getScores(new EpssClient()), [], 'broken cache file is ignored');
    file_put_contents($file, json_encode(['items' => 'not-a-list', 'fetched_at' => 'abc']));
    T::eq(EpssClient::getScores(new EpssClient()), [], 'wrong types are ignored');
    @unlink($file);

    // switched off: never due
    $s = Settings::defaults();
    $s['epss_check'] = false;
    Settings::save($s);
    Settings::reset();
    T::eq((new EpssClient())->isDue(), false, 'switched off = never downloads');
    Settings::save(Settings::defaults());
    Settings::reset();
});

T::test('hook.php: install creates the protected folder, uninstall removes only own files', function () {
    require_once $GLOBALS['SD_ROOT'] . '/hook.php';
    $dir = Settings::getDataDir();
    DataDir::remove($dir);
    T::eq(plugin_softwaredeck_install(), true);
    T::ok(is_dir($dir));
    T::ok(is_file($dir . '/.htaccess'));
    foreach (['settings.json', 'nvd-state.json', 'nvd-cves.json', 'kev-cache.json', 'eol-cache.json', 'epss-cache.json', 'nvd.lock', 'x.tmp'] as $f) {
        file_put_contents($dir . '/' . $f, '{}');
    }
    file_put_contents($dir . '/foreign.txt', 'not ours');
    T::eq(plugin_softwaredeck_uninstall(), true);
    T::eq(glob($dir . '/*.json') ?: [], []);
    T::eq(glob($dir . '/*.lock') ?: [], []);
    T::eq(glob($dir . '/*.tmp') ?: [], []);
    T::ok(is_file($dir . '/foreign.txt'), 'a foreign file is left alone');
    @unlink($dir . '/foreign.txt');
    @rmdir($dir);
});
