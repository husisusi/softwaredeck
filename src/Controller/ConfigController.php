<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck\Controller;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use GlpiPlugin\Softwaredeck\AptCatalog;
use GlpiPlugin\Softwaredeck\AptFeed;
use GlpiPlugin\Softwaredeck\CnaCatalog;
use GlpiPlugin\Softwaredeck\CnaFeed;
use GlpiPlugin\Softwaredeck\DistroCatalog;
use GlpiPlugin\Softwaredeck\EolClient;
use GlpiPlugin\Softwaredeck\EpssClient;
use GlpiPlugin\Softwaredeck\Exceptions;
use GlpiPlugin\Softwaredeck\HttpFetcher;
use GlpiPlugin\Softwaredeck\InventoryCache;
use GlpiPlugin\Softwaredeck\KevClient;
use GlpiPlugin\Softwaredeck\NvdCatalog;
use GlpiPlugin\Softwaredeck\NvdFeed;
use GlpiPlugin\Softwaredeck\OsvFeed;
use GlpiPlugin\Softwaredeck\Settings;
use GlpiPlugin\Softwaredeck\VendorFeed;
use GlpiPlugin\Softwaredeck\SoftwareRepository;
use GlpiPlugin\Softwaredeck\NoiseFilter;
use GlpiPlugin\Softwaredeck\ReportFilters;
use Session;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Settings page (GLPI "config" UPDATE right required).
 *
 * POST requests are protected by GLPI's CSRF check: token field on GLPI 11,
 * Fetch metadata headers on GLPI 12. Settings are written to a JSON file in the
 * plugin data folder, never to the database.
 */
final class ConfigController extends AbstractPageController
{
    // GET and POST on one route: works around a routing issue with
    // POST-only routes in GLPI < 11.0.7 (see GLPI developer docs).
    #[Route('/Config', name: 'softwaredeck_config', methods: ['GET', 'POST'])]
    public function __invoke(Request $request): Response
    {
        $this->checkConfigRight();

        if ($request->isMethod('POST')) {
            return $this->handlePost($request);
        }

        $settings  = Settings::all();
        $nvdStatus = NvdFeed::fromSettings()->status((bool) $settings['online_lookup'] && (bool) $settings['nvd_check']);

        // Preview: which software names the current patterns hide.
        $noise    = new NoiseFilter($settings['exclude_patterns']);
        $excluded = [];
        $names    = [];
        foreach ((new SoftwareRepository())->getVersionCounts(new ReportFilters()) as $row) {
            $names[$row['software']] = true;
        }
        foreach (array_keys($names) as $name) {
            if ($noise->isNoise((string) $name)) {
                $excluded[] = (string) $name;
            }
        }
        sort($excluded, SORT_NATURAL | SORT_FLAG_CASE);

        return $this->renderPage(__('Software versions settings', 'softwaredeck'), '@softwaredeck/config.html.twig', [
            'settings'       => $settings,
            'defaults'       => Settings::defaultExcludePatterns(),
            'excluded'       => array_slice($excluded, 0, 300),
            'excluded_total' => count($excluded),
            'kept_total'     => count($names) - count($excluded),
            'eol_status'     => (new EolClient())->getCachedStatus(),
            'api_url'        => EolClient::API_FULL_URL,
            'kev_status'     => (new KevClient())->getCachedStatus(),
            'kev_urls'       => [KevClient::URL_CISA, KevClient::URL_GITHUB],
            'nvd_status'     => $nvdStatus,
            'epss_status'    => (new EpssClient())->getCachedStatus(),
            'cna_status'     => CnaFeed::fromSettings()->status(CnaFeed::enabledBySettings()),
            'cna_products'   => array_values(array_map(static fn (array $p): string => $p['keyword'], CnaCatalog::all())),
            'cna_urls'       => [NvdFeed::BASE . '?keywordSearch=…', CnaFeed::RECORD_URL . 'cves/…'],
            'nvd_catalog'    => array_values(array_map(static fn (array $p): string => $p['label'], NvdCatalog::builtIn())),
            'nvd_hosts'      => HttpFetcher::ALLOWED_HOSTS,
            'vendor_lists'   => self::vendorLists(),
            'osv_status'     => OsvFeed::fromSettings()->status((bool) $settings['online_lookup'] && (bool) $settings['distro_check']),
            'osv_urls'       => [OsvFeed::BATCH_URL, OsvFeed::QUERY_URL],
            'apt_status'     => AptFeed::fromSettings()->status(AptFeed::enabled($settings)),
            'apt_hosts'      => AptCatalog::hosts(),
            'distro_releases' => array_map(static fn (string $e): string => DistroCatalog::RELEASES[$e][0] ?? $e, DistroCatalog::ECOSYSTEMS),
            'distro_sources' => count(DistroCatalog::sources()),
            'vendor_urls'    => array_merge(array_map(static fn (array $l): string => sprintf(VendorFeed::CHROME_URL, $l[0], $l[1]), VendorFeed::CHROME_LISTS), [VendorFeed::EDGE_URL]),
            'sd_feed'        => [
                'url'     => self::url('/Feed/Step'),
                'pending' => (bool) $nvdStatus['pending'] || ((bool) $settings['online_lookup'] && VendorFeed::anyDue())
                    || OsvFeed::fromSettings()->isDue(OsvFeed::enabled($settings))
                    || AptFeed::fromSettings()->isDue(AptFeed::enabled($settings)),
                'status'  => $nvdStatus,
            ],
            'csrf_value'     => self::csrfToken(),
            'exceptions'     => Exceptions::load(),
            'today'          => gmdate('Y-m-d'),
        ]);
    }

    /**
     * Control view of the vendor version lists: what was downloaded, when, and
     * the newest version of every list (cache only, never downloads).
     *
     * @return list<array{id:string, product:string, platform:string, channel:string, url:string, version:?string, date:?string, fetched_at:int, last_error:string, count:int}>
     */
    private static function vendorLists(): array
    {
        $status = VendorFeed::statusAll();
        $snap   = VendorFeed::snapshot();
        $rows   = [];
        foreach (VendorFeed::CHROME_LISTS as [$platform, $channel]) {
            $id    = 'chrome-' . $platform . '-' . $channel;
            $first = $snap[$id]['versions'][0] ?? null;
            $rows[] = [
                'id' => $id, 'product' => 'Google Chrome', 'platform' => $platform, 'channel' => $channel,
                'url' => sprintf(VendorFeed::CHROME_URL, $platform, $channel),
                'version' => is_array($first) ? (string) $first[0] : null,
                'date' => is_array($first) ? gmdate('Y-m-d', (int) $first[1]) : null,
            ] + $status[$id];
        }
        foreach (['stable', 'extended'] as $channel) {
            foreach (['win', 'mac', 'linux'] as $platform) {
                $first = $snap['edge'][$channel][$platform][0] ?? null;
                if ($first === null && $channel === 'extended') {
                    continue;
                }
                $rows[] = [
                    'id' => 'edge', 'product' => 'Microsoft Edge', 'platform' => $platform, 'channel' => $channel,
                    'url' => VendorFeed::EDGE_URL,
                    'version' => is_array($first) ? (string) $first[0] : null,
                    'date' => is_array($first) ? gmdate('Y-m-d', (int) $first[1]) : null,
                ] + $status['edge'];
            }
        }
        return $rows;
    }

    private function handlePost(Request $request): Response
    {
        $post = $request->request;

        if ($post->has('refresh_nvd')) {
            // The download itself runs step by step in the background (Feed/Step).
            $ok = NvdFeed::fromSettings()->requestRefresh();
            Session::addMessageAfterRedirect(
                $ok ? __('NVD update started. It runs in the background while this page is open.', 'softwaredeck') : __('Unable to start the NVD update.', 'softwaredeck'),
                false,
                $ok ? INFO : ERROR
            );
            return new RedirectResponse(self::url('/Config'));
        }

        if ($post->has('refresh_distro')) {
            $ok = OsvFeed::fromSettings()->requestRefresh();
            $ok = AptFeed::fromSettings()->requestRefresh() && $ok;
            Session::addMessageAfterRedirect(
                $ok ? __('Update of the Debian / Ubuntu data started. It runs in the background while this page is open.', 'softwaredeck') : __('Unable to start the update of the Debian / Ubuntu data.', 'softwaredeck'),
                false,
                $ok ? INFO : ERROR
            );
            return new RedirectResponse(self::url('/Config'));
        }

        if ($post->has('refresh_vendor')) {
            VendorFeed::forceRefreshAll();
            $failed = array_filter(VendorFeed::statusAll(), static fn (array $st): bool => $st['last_error'] !== '');
            Session::addMessageAfterRedirect(
                $failed === [] ? __('Vendor version lists loaded.', 'softwaredeck')
                    : htmlspecialchars(sprintf(__('Download failed: %s', 'softwaredeck'), implode(' | ', array_map(
                        static fn (string $id, array $st): string => $id . ': ' . $st['last_error'], array_keys($failed), $failed)))),
                false,
                $failed === [] ? INFO : ERROR
            );
            return new RedirectResponse(self::url('/Config'));
        }

        if ($post->has('refresh_eol') || $post->has('refresh_kev') || $post->has('refresh_epss')) {
            $status = match (true) {
                $post->has('refresh_kev')  => (new KevClient())->forceRefresh(),
                $post->has('refresh_epss') => (new EpssClient())->forceRefresh(),
                default                    => (new EolClient())->forceRefresh(),
            };
            if ($status['last_error'] !== '') {
                Session::addMessageAfterRedirect(
                    htmlspecialchars(sprintf(__('Download failed: %s', 'softwaredeck'), $status['last_error'])),
                    false,
                    ERROR
                );
            } else {
                Session::addMessageAfterRedirect(
                    htmlspecialchars(sprintf(__('%d entries loaded.', 'softwaredeck'), $status['count']))
                );
            }
            return new RedirectResponse(self::url('/Config'));
        }

        $lines = static fn (string $text): array => array_values(array_filter(
            array_map('trim', preg_split('/\R/u', $text) ?: []),
            static fn ($l) => $l !== '' && !str_starts_with($l, '#')
        ));

        $patterns = $lines($post->getString('exclude_patterns'));
        if ($post->has('reset_patterns')) {
            $patterns = Settings::defaultExcludePatterns();
        }

        // one mapping per line: "<regex> => <product-slug>"
        $mappings = [];
        foreach ($lines($post->getString('product_mappings')) as $line) {
            $pos = strrpos($line, '=>');
            $mappings[] = $pos === false
                ? ['pattern' => $line, 'product' => '']
                : ['pattern' => trim(substr($line, 0, $pos)), 'product' => strtolower(trim(substr($line, $pos + 2)))];
        }

        $cveMappings = [];
        foreach ($lines($post->getString('cve_mappings')) as $line) {
            $pos = strrpos($line, '=>');
            $cveMappings[] = $pos === false
                ? ['pattern' => $line, 'product' => '']
                : ['pattern' => trim(substr($line, 0, $pos)), 'product' => trim(substr($line, $pos + 2))];
        }

        // one product per line: "<regex> => <vendor:product>" (NVD name, e.g. "videolan:vlc_media_player")
        $nvdProducts = [];
        foreach ($lines($post->getString('nvd_products')) as $line) {
            $pos = strrpos($line, '=>');
            $nvdProducts[] = $pos === false
                ? ['pattern' => $line, 'cpe' => '']
                : ['pattern' => trim(substr($line, 0, $pos)), 'cpe' => strtolower(trim(substr($line, $pos + 2)))];
        }

        $errors = Settings::save([
            'exclude_patterns'       => array_slice($patterns, 0, Settings::MAX_PATTERNS),
            'product_mappings'       => array_slice($mappings, 0, Settings::MAX_MAPPINGS),
            'auto_match_products'    => $post->getBoolean('auto_match_products'),
            'online_lookup'          => $post->getBoolean('online_lookup'),
            'inventory_max_age_days' => (int) (ctype_digit($post->getString('inventory_max_age_days')) ? $post->getString('inventory_max_age_days') : 30),
            'cve_check'              => $post->getBoolean('cve_check'),
            'security_patterns'      => array_slice($lines($post->getString('security_patterns')), 0, Settings::MAX_PATTERNS),
            'cve_window_days'        => (int) (ctype_digit($post->getString('cve_window_days')) ? $post->getString('cve_window_days') : 730),
            'cve_mappings'           => array_slice($cveMappings, 0, Settings::MAX_MAPPINGS),
            'nvd_check'              => $post->getBoolean('nvd_check'),
            'nvd_window_days'        => (int) (ctype_digit($post->getString('nvd_window_days')) ? $post->getString('nvd_window_days') : 1095),
            'nvd_products'           => array_slice($nvdProducts, 0, Settings::MAX_NVD_PRODUCTS),
            'epss_check'             => $post->getBoolean('epss_check'),
            'cve_blink'              => $post->getBoolean('cve_blink'),
            'vendor_check'           => $post->getBoolean('vendor_check'),
            'grace_days'             => (int) (ctype_digit($post->getString('grace_days')) ? $post->getString('grace_days') : 7),
            'pct_good'               => (int) (ctype_digit($post->getString('pct_good')) ? $post->getString('pct_good') : 75),
            'pct_warn'               => (int) (ctype_digit($post->getString('pct_warn')) ? $post->getString('pct_warn') : 50),
            'distro_check'           => $post->getBoolean('distro_check'),
            'apt_check'              => $post->getBoolean('apt_check'),
            'cna_check'              => $post->getBoolean('cna_check'),
            'item_tabs'              => $post->getBoolean('item_tabs'),
            'inventory_cache'        => $post->getBoolean('inventory_cache'),
        ]);
        InventoryCache::clear();

        if ($errors !== []) {
            foreach ($errors as $error) {
                Session::addMessageAfterRedirect(htmlspecialchars($error), false, ERROR);
            }
        } else {
            Session::addMessageAfterRedirect(__('Settings saved.', 'softwaredeck'));
        }
        return new RedirectResponse(self::url('/Config'));
    }
}
