<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck\Controller;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use Glpi\Application\View\TemplateRenderer;
use Glpi\Controller\AbstractController;
use GlpiPlugin\Softwaredeck\AptFeed;
use GlpiPlugin\Softwaredeck\CnaFeed;
use GlpiPlugin\Softwaredeck\Cvss;
use GlpiPlugin\Softwaredeck\EolClient;
use GlpiPlugin\Softwaredeck\EpssClient;
use GlpiPlugin\Softwaredeck\Exceptions;
use GlpiPlugin\Softwaredeck\FilterState;
use GlpiPlugin\Softwaredeck\InventoryCache;
use GlpiPlugin\Softwaredeck\KevClient;
use GlpiPlugin\Softwaredeck\NvdFeed;
use GlpiPlugin\Softwaredeck\Menu;
use GlpiPlugin\Softwaredeck\Pager;
use GlpiPlugin\Softwaredeck\OsvFeed;
use GlpiPlugin\Softwaredeck\SoftwareRepository;
use GlpiPlugin\Softwaredeck\ReportBuilder;
use GlpiPlugin\Softwaredeck\Settings;
use GlpiPlugin\Softwaredeck\ReportFilters;
use GlpiPlugin\Softwaredeck\VendorFeed;
use GlpiPlugin\Softwaredeck\VersionEvaluator;
use Html;
use Session;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/**
 * Shared helpers: rights check and rendering inside the normal GLPI layout.
 */
abstract class AbstractPageController extends AbstractController
{
    protected const BASE = '/plugins/softwaredeck';

    protected function checkReadRight(): void
    {
        if (!Session::haveRight(Menu::RIGHT, READ)) {
            throw new AccessDeniedHttpException();
        }
    }

    protected function checkConfigRight(): void
    {
        if (!Session::haveRight('config', UPDATE)) {
            throw new AccessDeniedHttpException();
        }
    }

    /**
     * Filters from the URL, or the ones remembered in this user's session.
     */
    protected static function filters(Request $request): ReportFilters
    {
        if (!isset($_SESSION) || !is_array($_SESSION)) {
            $none = [];
            return ReportFilters::fromArray(FilterState::resolve($request->query->all(), $none));
        }
        return ReportFilters::fromArray(FilterState::resolve($request->query->all(), $_SESSION));
    }

    /**
     * Absolute URL path of a plugin route, honouring GLPI's root_doc.
     */
    public static function url(string $route, array $query = []): string
    {
        global $CFG_GLPI;
        $url = ($CFG_GLPI['root_doc'] ?? '') . self::BASE . $route;
        return $query !== [] ? $url . '?' . http_build_query($query) : $url;
    }

    /**
     * Renders a template inside the GLPI page (menu, header, theme, footer).
     */
    protected function renderPage(string $title, string $template, array $params): Response
    {
        $params += [
            'sd_urls' => [
                'overview' => self::url('/Overview'),
                'report'   => self::url('/Report'),
                'print'    => self::url('/Report/Print'),
                'overview_print' => self::url('/Overview/Print'),
                'config'   => self::url('/Config'),
                'computers' => self::url('/Computers'),
                'cves'      => self::url('/Cves'),
                'exception_delete' => self::url('/Exception/Delete'),
            ],
            'sd_can_config' => Session::haveRight('config', UPDATE),
            'sd_blink'      => (bool) Settings::get('cve_blink'),
        ];
        return new StreamedResponse(static function () use ($title, $template, $params) {
            Html::header($title, '', 'tools', Menu::class);
            TemplateRenderer::getInstance()->display($template, $params);
            Html::footer();
        });
    }

    /**
     * Stand-alone print page (PDF via the print dialog of the browser): no GLPI frame, only the
     * plugin's own script and style are allowed (Content-Security-Policy), not cached, not framed
     * by other sites.
     */
    protected static function printResponse(string $html): Response
    {
        $response = new Response($html);
        $response->headers->set('Content-Type', 'text/html; charset=UTF-8');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set('Referrer-Policy', 'no-referrer');
        $response->headers->set('Content-Security-Policy', "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'");
        $response->headers->set('X-Frame-Options', 'SAMEORIGIN');
        return $response;
    }

    /** @return array{user:string, lang:string, js_url:string, css_url:string} common values of the print pages */
    protected static function printParams(): array
    {
        global $CFG_GLPI;
        return [
            'user'    => (string) ($_SESSION['glpiname'] ?? ''),
            'lang'    => substr((string) ($_SESSION['glpilanguage'] ?? 'en'), 0, 2),
            'js_url'  => ($CFG_GLPI['root_doc'] ?? '') . self::BASE . '/js/print.js',
            'css_url' => ($CFG_GLPI['root_doc'] ?? '') . self::BASE . '/css/softwaredeck.css',
        ];
    }

    /**
     * GLPI 11 needs a token in every POST form; GLPI 12 protects forms with
     * Fetch metadata headers and may not provide the token helper any more.
     */
    protected static function csrfToken(): ?string
    {
        return method_exists(Session::class, 'getNewCSRFToken') ? (string) Session::getNewCSRFToken() : null;
    }

    /**
     * Form data for "accept risk" (administrators with Setup > Change only), null for everybody else.
     *
     * @return array<string, mixed>|null
     */
    protected static function exceptionAdmin(): ?array
    {
        if (!Session::haveRight('config', UPDATE)) {
            return null;
        }
        $now = time();
        return [
            'can'          => true,
            'csrf'         => self::csrfToken(),
            'add_url'      => self::url('/Exception'),
            'delete_url'   => self::url('/Exception/Delete'),
            'today'        => gmdate('Y-m-d', $now),
            'default_date' => gmdate('Y-m-d', $now + 90 * 86400),
            'max_date'     => gmdate('Y-m-d', $now + Exceptions::MAX_DAYS * 86400),
        ];
    }

    /**
     * Builder with lifecycle data, the vulnerability sources (NVD with CVSS,
     * EPSS, CISA KEV) and the status of all sources for the page footer.
     *
     * Page views never wait for the NVD or EPSS: they only read what the
     * background step (FeedController) has downloaded so far.
     *
     * the same for endoflife.date and CISA KEV - a page view reads the
     * cache file, also when it is older than a day; the background step
     * downloads the new file. Only when there is no file at all (first use)
     * does a page wait once for the download - never the GLPI tab
     * ($mayDownload = false), which then shows "still being downloaded".
     *
     * @return array{0: ReportBuilder, 1: array<string, mixed>}
     */
    public static function makeBuilder(bool $mayDownload = true): array
    {
        $settings = Settings::all();
        $online   = (bool) $settings['online_lookup'];
        $eol      = new EolClient();
        $kev      = $settings['cve_check'] ? new KevClient() : null;
        $nvd      = $settings['nvd_check'] ? NvdFeed::fromSettings() : null;
        $epss     = $settings['epss_check'] ? new EpssClient() : null;
        $osv      = $settings['distro_check'] ? OsvFeed::fromSettings() : null;
        $apt      = $osv !== null && !empty($settings['apt_check']) ? AptFeed::fromSettings() : null;

        $eolItems = $eol->getCachedItems();
        if ($eolItems === [] && $mayDownload) {
            $eolItems = $eol->getProducts();
        }
        $kevItems = $kev?->getCachedItems() ?? [];
        if ($kev !== null && $kevItems === [] && $mayDownload) {
            $kevItems = $kev->getEntries();
        }

        $builder = new ReportBuilder(
            $eolItems,
            null,
            $kevItems,
            null,
            $nvd !== null && $settings['cna_check'] ? CnaFeed::merge($nvd->snapshot(), CnaFeed::fromSettings()->snapshot()) : $nvd?->snapshot(),
            $epss !== null ? EpssClient::getScores($epss) : null,
            $settings['vendor_check'] ? VendorFeed::snapshot() : null,
            Exceptions::load(),
            $osv?->snapshot(),
            $apt?->snapshot()
        );

        $eolStatus  = $eol->getCachedStatus();
        $kevStatus  = $kev?->getCachedStatus();
        $nvdStatus  = $nvd?->status($online);
        $epssStatus = $epss?->getCachedStatus();
        $osvStatus  = $osv?->status($online);
        // Error texts (proxy, TLS, host names) only for administrators.
        if (!Session::haveRight('config', UPDATE)) {
            $generic = __('Download failed', 'softwaredeck');
            foreach ([&$eolStatus, &$kevStatus, &$nvdStatus, &$epssStatus, &$osvStatus] as &$status) {
                if (is_array($status) && ($status['last_error'] ?? '') !== '') {
                    $status['last_error'] = $generic;
                }
            }
            unset($status);
        }
        $pending = (bool) ($nvdStatus['pending'] ?? false) || ($online && $epss !== null && $epss->isDue())
            || $eol->isDue() || ($kev?->isDue() ?? false)
            || ($nvd !== null && CnaFeed::enabledBySettings() && CnaFeed::fromSettings()->isDue())
            || ($online && $settings['vendor_check'] && VendorFeed::anyDue())
            || (bool) ($osvStatus['pending'] ?? false)
            || ($apt !== null && $apt->isDue(AptFeed::enabled($settings)));
        $vendorStatus = $settings['vendor_check'] ? VendorFeed::statusAll() : null;
        $vendorFetched = 0;
        $vendorErrors  = 0;
        foreach ((array) $vendorStatus as $st) {
            $vendorFetched = max($vendorFetched, (int) $st['fetched_at']);
            $vendorErrors += $st['last_error'] !== '' ? 1 : 0;
        }

        return [$builder, [
            'eol_status'  => $eolStatus,
            'kev_status'  => $kevStatus,
            'nvd_status'  => $nvdStatus,
            'epss_status' => $epssStatus,
            'osv_status'  => $osvStatus,
            'vendor_status' => $vendorStatus === null ? null : ['fetched_at' => $vendorFetched, 'errors' => $vendorErrors, 'lists' => count($vendorStatus)],
            'grace_days'  => (int) $settings['grace_days'],
            // colour of "up to date %" (green / amber / red)
            'pct_good'    => (int) $settings['pct_good'],
            'pct_warn'    => (int) $settings['pct_warn'],
            'cve_check'   => $builder->hasCveCheck(),
            'epss_known'  => $builder->hasEpss(),
            'sd_feed'     => [
                'url'     => self::url('/Feed/Step'),
                'pending' => $pending,
                'status'  => $nvdStatus,
            ],
        ]];
    }

    /**
     * Overview of the visible installations. Debian / Ubuntu packages of the
     * catalogue are split by the release of the computer.
     *
     * the two aggregates are kept for 5 minutes (InventoryCache, only
     * totals, per set of entities and filters). $refresh reads the database.
     *
     * @return array{0: array<string, mixed>, 1: list<array<string, mixed>>, 2: int} [overview, rows, data as of]
     */
    public static function overview(ReportBuilder $builder, SoftwareRepository $repo, ReportFilters $filters, string $show, bool $refresh = false): array
    {
        [$rows, $osRows, $asOf] = self::inventoryTotals($builder, $repo, $filters, $refresh);
        $terms = $filters->searchTerms();
        return [$builder->buildOverview($rows, $filters->minVersion, $show, $osRows, $terms->cve, $terms), $rows, $asOf];
    }

    /**
     * Installations per software and version (and per operating system for the
     * Debian / Ubuntu packages), from the short cache or the database.
     *
     * @return array{0: list<array<string, mixed>>, 1: list<array<string, mixed>>|null, 2: int} [rows, osRows, as of]
     */
    public static function inventoryTotals(ReportBuilder $builder, SoftwareRepository $repo, ReportFilters $filters, bool $refresh = false): array
    {
        // always ALL software of the selection: the search is applied to the families afterwards
        // (ReportBuilder::buildOverview), so it never changes a rating
        $filters = $filters->withoutSearch();
        $key  = self::totalsKey($filters);
        $rows = InventoryCache::remember('versions', $key, static fn (): array => $repo->getVersionCounts($filters), $refresh);
        $asOf = InventoryCache::builtAt();
        $names  = $builder->distroNames($rows);
        $osRows = null;
        if ($names !== []) {
            $osRows = InventoryCache::remember('distro', $key + ['names' => hash('sha256', implode("\0", $names))],
                static fn (): array => $repo->getDistroVersionCounts($filters, $names), $refresh);
            $asOf = min($asOf, InventoryCache::builtAt());
        }
        return [$rows, $osRows, $asOf];
    }

    /**
     * Filter values that change the aggregates (the software name, the
     * minimum version and the "show" choice are applied later).
     *
     * @return array<string, mixed>
     */
    private static function totalsKey(ReportFilters $f): array
    {
        return ['entity' => $f->entityId, 'sub' => $f->withSubEntities, 'state' => $f->stateId,
                'type' => $f->typeId, 'os' => $f->osId, 'ostext' => $f->os];
    }

    /** "?refresh=1": read the inventory totals from the database again. */
    protected static function wantsRefresh(Request $request): bool
    {
        return $request->query->getString('refresh') === '1';
    }

    /**
     * Template values for the "as of" line of the inventory totals.
     *
     * @param array<string, mixed> $query current query (filters)
     * @return array{as_of:string, cached:bool, refresh_url:string}
     */
    protected static function totalsInfo(int $asOf, string $route, array $query): array
    {
        return [
            'as_of'       => $asOf > 0 ? date('H:i', $asOf) : '',
            'cached'      => $asOf > 0 && $asOf < time() - 5,
            'refresh_url' => self::url($route, $query + ['refresh' => '1']),
        ];
    }

    /**
     * Download response for a CSV file (never cached, never rendered inline).
     */
    protected static function csvResponse(string $filename, string $csv): Response
    {
        $response = new Response($csv);
        $response->headers->set('Content-Type', 'text/csv; charset=UTF-8');
        $response->headers->set('Content-Disposition', $response->headers->makeDisposition('attachment', $filename));
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Cache-Control', 'no-store, private');
        return $response;
    }

    protected static function statusLabel(string $status): string
    {
        return match ($status) {
            VersionEvaluator::CURRENT   => __('Up to date', 'softwaredeck'),
            VersionEvaluator::CURRENT_VULN => __('Up to date, vulnerability open', 'softwaredeck'),
            VersionEvaluator::OUTDATED  => __('Update available', 'softwaredeck'),
            VersionEvaluator::EOL       => __('End of life', 'softwaredeck'),
            VersionEvaluator::BELOW_MIN => __('Below minimum', 'softwaredeck'),
            VersionEvaluator::SECURITY  => __('Security update missing', 'softwaredeck'),
            VersionEvaluator::ACCEPTED  => __('Accepted (exception)', 'softwaredeck'),
            default                     => __('Unknown', 'softwaredeck'),
        };
    }

    protected static function severityLabel(string $severity): string
    {
        return match ($severity) {
            Cvss::CRITICAL => __('Critical', 'softwaredeck'),
            Cvss::HIGH     => __('High', 'softwaredeck'),
            Cvss::MEDIUM   => __('Medium', 'softwaredeck'),
            Cvss::LOW      => __('Low', 'softwaredeck'),
            default        => '',
        };
    }

    /**
     * Common template variables for the filter bar.
     */
    /**
     * server-side sort and pages of a long list (like GLPI: 50 per page).
     *
     * @param list<array<string, mixed>>   $list
     * @param array<string, callable>      $keys    sort key => value of a row
     * @param array<string, string>        $asc     keys that sort A-Z / small-large first ('asc')
     * @param array<string, int|string>    $query   the other parameters of the page (kept in every link)
     * @return array{0: list<array<string, mixed>>, 1: array<string, mixed>, 2: array<string, array{url:string, dir:?string}>}
     */
    protected static function pageAndSort(Request $request, array $list, array $keys, array $asc, string $route, array $query): array
    {
        $sort = $request->query->getString('sort');
        $sort = isset($keys[$sort]) ? $sort : '';
        $dir  = Pager::dir($request->query->getString('dir'), isset($asc[$sort]) ? 'asc' : 'desc');
        if ($sort !== '') {
            $list = Pager::sort($list, $sort, $dir, $keys);
        }
        $per   = $request->query->getString('per');
        $pager = Pager::make($request->query->getString('page'), $per, count($list));
        $base  = $query + ($sort !== '' ? ['sort' => $sort, 'dir' => $dir] : []) + ($pager->per !== Pager::DEFAULT ? ['per' => $pager->per] : []);
        $view  = $pager->view(static fn (array $o): string => self::url($route, array_filter($o + $base, static fn ($v) => $v !== '' && $v !== null)));
        $sorts = [];
        foreach (array_keys($keys) as $k) {
            $next = $k === $sort ? ($dir === 'asc' ? 'desc' : 'asc') : (isset($asc[$k]) ? 'asc' : 'desc');
            $q    = ['sort' => $k, 'dir' => $next, 'page' => 1] + $base;
            $q['sort'] = $k;
            $q['dir']  = $next;
            $sorts[$k] = ['url' => self::url($route, $q), 'dir' => $k === $sort ? ($dir === 'asc' ? 'ascending' : 'descending') : null];
        }
        return [$pager->slice($list), $view, $sorts];
    }

    protected static function filterParams(ReportFilters $filters, array $options): array
    {
        return [
            'filters' => $filters,
            'options' => $options,
        ];
    }
}
