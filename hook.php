<?php

/**
 * -------------------------------------------------------------------------
 * Softwaredeck plugin for GLPI
 * -------------------------------------------------------------------------
 *
 * Install / uninstall.
 *
 * Security note: this plugin does NOT create tables, does NOT add profile
 * rights and does NOT write to the GLPI database at all (also no automatic
 * action: the downloads without an open page run with the console command
 * "plugins:softwaredeck:update" from the crontab of the web server user). Install only creates
 * the plugin's own folder under GLPI_PLUGIN_DOC_DIR (files/_plugins/softwaredeck)
 * for the settings file and the downloaded feeds (endoflife.date, CISA KEV,
 * NVD, EPSS). The folder gets restrictive permissions and a web access ban.
 * Uninstall removes everything the plugin created there.
 *
 * @license   GPL-3.0-or-later
 * -------------------------------------------------------------------------
 */

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use GlpiPlugin\Softwaredeck\DataDir;
use GlpiPlugin\Softwaredeck\Settings;

function plugin_softwaredeck_install(): bool
{
    return DataDir::prepare(Settings::getDataDir());
}

function plugin_softwaredeck_uninstall(): bool
{
    DataDir::remove(Settings::getDataDir());
    return true;
}
