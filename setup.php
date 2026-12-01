<?php

/**
 * -------------------------------------------------------------------------
 * Softwaredeck plugin for GLPI
 * -------------------------------------------------------------------------
 *
 * Read-only software version, end-of-life and vulnerability report for GLPI 11 / 12.
 *
 * @copyright 2026 Husisusi
 * @license   GPL-3.0-or-later
 * @link      https://github.com/husisusi/softwaredeck
 * -------------------------------------------------------------------------
 */

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use Glpi\Plugin\Hooks;
use GlpiPlugin\Softwaredeck\ItemTab;
use GlpiPlugin\Softwaredeck\Menu;

define('PLUGIN_SOFTWAREDECK_VERSION', '1.1.0');

// Minimal GLPI version, inclusive
define('PLUGIN_SOFTWAREDECK_MIN_GLPI', '11.0.0');
// Maximum GLPI version, exclusive (target versions: 11.3 and 12.0)
define('PLUGIN_SOFTWAREDECK_MAX_GLPI', '12.0.99');

/**
 * Plugin initialisation. Only registers UI hooks, never touches the database.
 */
function plugin_init_softwaredeck(): void
{
    /** @var array $PLUGIN_HOOKS */
    global $PLUGIN_HOOKS;

    // Needed by GLPI 11 (token based CSRF). Ignored by GLPI 12, which checks
    // Fetch metadata headers instead.
    $PLUGIN_HOOKS['csrf_compliant']['softwaredeck'] = true;

    // Menu entry under "Tools". Menu::getMenuContent() returns false when the
    // current user may not read software, so the entry is hidden for them.
    $PLUGIN_HOOKS[Hooks::MENU_TOADD]['softwaredeck'] = ['tools' => Menu::class];

    // Assets are served from the plugin "public" directory.
    $PLUGIN_HOOKS[Hooks::ADD_CSS]['softwaredeck']        = ['css/softwaredeck.css'];
    $PLUGIN_HOOKS[Hooks::ADD_JAVASCRIPT]['softwaredeck'] = ['js/softwaredeck.js'];

    // read-only tab "Softwaredeck" on software and computers. GLPI asks
    // ItemTab for the tab title; ItemTab hides the tab for users without the
    // rights and builds the content only when the tab is opened.
    Plugin::registerClass(ItemTab::class, ['addtabon' => ['Software', 'Computer']]);
}

/**
 * Plugin metadata.
 *
 * @return array<string, mixed>
 */
function plugin_version_softwaredeck(): array
{
    return [
        'name'         => 'Softwaredeck',
        'version'      => PLUGIN_SOFTWAREDECK_VERSION,
        'author'       => 'Husisusi',
        'license'      => 'GPL-3.0-or-later',
        'homepage'     => 'https://github.com/husisusi/softwaredeck',
        'requirements' => [
            'glpi' => [
                'min' => PLUGIN_SOFTWAREDECK_MIN_GLPI,
                'max' => PLUGIN_SOFTWAREDECK_MAX_GLPI,
            ],
            'php' => [
                'min'  => '8.2',
                'exts' => [
                    'json' => ['required' => true, 'function' => 'json_encode'],
                    'curl' => ['required' => true, 'function' => 'curl_init'],
                ],
            ],
        ],
    ];
}

function plugin_softwaredeck_check_prerequisites(): bool
{
    return true;
}

function plugin_softwaredeck_check_config($verbose = false): bool
{
    return true;
}
