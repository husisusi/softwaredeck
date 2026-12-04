<?php
// Column "88 / 44 / 4" (installations up to date / update / action required) and the colour of
// "up to date %" by thresholds (green from 75 %, amber from 50 %, red below; settings).
use GlpiPlugin\Softwaredeck\{ReportBuilder, Settings, VersionEvaluator as VE};

T::test('tally: three groups, not rated and accepted apart', function () {
    $t = ReportBuilder::tally([VE::CURRENT => 88, VE::OUTDATED => 40, VE::CURRENT_VULN => 4, VE::EOL => 3, VE::SECURITY => 1,
        VE::BELOW_MIN => 0, VE::UNKNOWN => 5, VE::ACCEPTED => 2]);
    T::eq($t, ['ok' => 88, 'update' => 44, 'red' => 4, 'unknown' => 5, 'accepted' => 2]);
    T::eq(ReportBuilder::tally([]), ['ok' => 0, 'update' => 0, 'red' => 0, 'unknown' => 0, 'accepted' => 0]);
});

T::test('grade: green from 75 %, amber from 50 %, red below; thresholds from the settings', function () {
    $b = new ReportBuilder([], Settings::defaults(), [], NOW);
    T::eq([$b->grade(100), $b->grade(75), $b->grade(74), $b->grade(50), $b->grade(49), $b->grade(0)],
          ['success', 'success', 'warning', 'warning', 'danger', 'danger']);
    $b = new ReportBuilder([], ['pct_good' => 90, 'pct_warn' => 60] + Settings::defaults(), [], NOW);
    T::eq([$b->grade(89), $b->grade(60), $b->grade(59)], ['warning', 'warning', 'danger']);
    // an item: 1 of 10 up to date (10 %) with nothing red is red now (before: amber, because nothing was red)
    $rows = [['software' => 'Tool 1.0', 'version' => '1.0', 'computers' => 9], ['software' => 'Tool 2.0', 'version' => '2.0', 'computers' => 1]];
    $it = (new ReportBuilder([], Settings::defaults(), [], NOW))->buildOverview($rows, null)['items'][0];
    T::eq($it['compliance'], 10);
    T::eq($it['grade'], 'danger');
    T::eq($it['tally']['ok'] . '/' . $it['tally']['update'] . '/' . $it['tally']['red'], '1/9/0');
});

T::test('settings: thresholds kept in range, amber never above green', function () {
    $m = new ReflectionMethod(Settings::class, 'sanitize');
    $m->setAccessible(true);
    $sanitize = static fn (array $raw): array => $m->invoke(null, $raw);
    $clean = $sanitize(['pct_good' => 200, 'pct_warn' => 300] + Settings::defaults());
    T::eq([$clean['pct_good'], $clean['pct_warn']], [100, 100]);
    $clean = $sanitize(['pct_good' => 60, 'pct_warn' => 80] + Settings::defaults());
    T::eq([$clean['pct_good'], $clean['pct_warn']], [60, 60]);
    $clean = $sanitize(['pct_good' => -5, 'pct_warn' => -1] + Settings::defaults());
    T::eq([$clean['pct_good'], $clean['pct_warn']], [1, 0]);
    T::eq([Settings::defaults()['pct_good'], Settings::defaults()['pct_warn']], [75, 50]);
});

T::test('templates: column left of the bar, colours by grade', function () {
    $root = $GLOBALS['SD_ROOT'];
    $o = (string) file_get_contents($root . '/templates/overview.html.twig');
    T::ok(strpos($o, '{{ sd.tally(item.tally) }}') < strpos($o, "{{ sd.compliance_bar(item.segments, 'small') }}"), 'tally before the bar');
    T::ok(str_contains($o, 'sd-text-{{ item.grade }}'), 'percentage coloured by grade');
    T::ok(!str_contains($o, "item.red > 0 ? 'danger'"), 'old colour rule gone');
    T::ok(str_contains($o, "key: 'tally'"), 'column sortable');
    T::ok(str_contains((string) file_get_contents($root . '/templates/partials/report_body.html.twig'), 'sd.tally(r.tally)'), 'report shows it, too');
    T::ok(str_contains((string) file_get_contents($root . '/src/Controller/OverviewController.php'), "'tally'      => static fn"), 'server sort key');
});
