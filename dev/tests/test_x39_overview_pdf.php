<?php
// PDF report of the start page (/Overview/Print): rows, template contract, print rules.
namespace Glpi\Controller {
    // GLPI's base controller is not here; the plugin controller only needs the class to exist
    if (!class_exists(AbstractController::class, false)) {
        abstract class AbstractController {}
    }
}
namespace {
    use GlpiPlugin\Softwaredeck\Controller\OverviewController;

    function x39_item(string $name, int $ok, int $update, int $red): array
    {
        return ['name' => $name, 'tally' => ['ok' => $ok, 'update' => $update, 'red' => $red, 'unknown' => 0, 'accepted' => 0]];
    }

    T::test('PDF report: software with something to do, action required first', function () {
        $items = [x39_item('Zip', 10, 0, 0), x39_item('chrome', 79, 24, 9), x39_item('Java', 3, 0, 19),
                  x39_item('VLC', 35, 6, 0), x39_item('Bing', 2, 6, 0), x39_item('7-Zip', 41, 15, 8)];
        T::eq(array_column(OverviewController::printRows($items, false), 'name'), ['Java', 'chrome', '7-Zip', 'Bing', 'VLC'],
            'red desc, then update desc, then name; nothing to do = not listed');
        T::eq(array_column(OverviewController::printRows($items, true), 'name'), ['7-Zip', 'Bing', 'chrome', 'Java', 'VLC', 'Zip'],
            'all=1: everything by name');
        T::eq(OverviewController::printRows([], false), []);
        T::ok(OverviewController::PRINT_MAX_ROWS >= 1000);
    });

    T::test('PDF report: template contract', function () {
        $root = $GLOBALS['SD_ROOT'];
        $t = (string) file_get_contents($root . '/templates/print_overview.html.twig');
        foreach ([
            "{{ source('@softwaredeck/partials/print.css')|raw }}",
            '<script src="{{ js_url }}"></script>',
            "<div class=\"sd-rep-score sd-rep-score--{{ grade }}\">",
            "{{ sd.compliance_bar(overall_segments) }}",
            "{{ sd.tally(item.tally) }}",
            "{% if trend and trend.points >= 2 %}",
            "<a class=\"sd-toolbar__link\" href=\"{{ toggle_url }}\">",
            "content: \"{{ __('Page', 'softwaredeck')|e('css') }} \" counter(page) \" / \" counter(pages);",
            "{{ __('Internal document: contains inventory data of your GLPI.', 'softwaredeck') }}",
            "{% if filtered %}{{ sd.filter_chips(filters, options, null) }}{% endif %}",
        ] as $needle) {
            T::contains($t, $needle);
        }
        T::no(str_contains($t, 'report_links'), 'no links into GLPI in the PDF');
        T::eq(preg_match_all('/<script/', $t), 1, 'only the print script');
        T::no((bool) preg_match('/\|raw(?!\s*\}\})/', str_replace("source('@softwaredeck/partials/print.css')|raw", '', $t)), 'no other |raw');
        // the overview links to it, in a new tab, with the same filters
        $ov = (string) file_get_contents($root . '/templates/overview.html.twig');
        T::contains($ov, '<a class="btn btn-outline-secondary" href="{{ print_url }}" target="_blank" rel="noopener"');
        $oc = (string) file_get_contents($root . '/src/Controller/OverviewController.php');
        T::contains($oc, "'print_url'    => self::url('/Overview/Print', \$filters->toQuery()),");
        T::contains($oc, "\$trend = \$filters->isFiltered() ? null", 'history only without filters (it is recorded unfiltered)');
    });

    T::test('PDF report: print rules (page numbers, page break, icons)', function () {
        $css = (string) file_get_contents($GLOBALS['SD_ROOT'] . '/templates/partials/print.css');
        T::contains($css, '@bottom-right { content: counter(page) " / " counter(pages);');
        T::contains($css, '.sd-print--overview .sd-rep-break { break-before: page; }');
        T::contains($css, '.sd-print .sd-flame .ti-flame::before { content: "KEV";', 'exploited stays visible without the icon font');
    });
}
