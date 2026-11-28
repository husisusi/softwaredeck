<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use CommonGLPI;
use Session;

/**
 * Menu entry "Tools > Software versions".
 *
 * Rights: the plugin reuses GLPI's own "Software" right (READ). Whoever may
 * read software in GLPI may see the report, restricted to their entities.
 * No extra profile rights are created, so nothing is written to the database.
 *
 * Compatibility: CommonGLPI::$rightname is untyped in GLPI 11 but typed
 * (string) in GLPI 12. Redeclaring it fails on one of the two versions, so
 * this class does NOT redeclare it and uses its own constant instead.
 */
final class Menu extends CommonGLPI
{
    public const RIGHT = 'software';

    public static function getTypeName($nb = 0)
    {
        return __('Software versions', 'softwaredeck');
    }

    public static function getMenuName()
    {
        return self::getTypeName();
    }

    public static function getIcon()
    {
        return 'ti ti-chart-histogram';
    }

    public static function canView(): bool
    {
        return Session::haveRight(self::RIGHT, READ);
    }

    public static function getMenuContent()
    {
        if (!self::canView()) {
            return false;
        }
        $base = '/plugins/softwaredeck';
        $menu = [
            'title' => self::getMenuName(),
            'page'  => $base . '/Overview',
            'icon'  => self::getIcon(),
        ];
        if (Session::haveRight('config', UPDATE)) {
            $menu['links'] = [
                'config' => $base . '/Config',
            ];
        }
        return $menu;
    }
}
