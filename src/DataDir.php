<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * The plugin data folder (GLPI_PLUGIN_DOC_DIR/softwaredeck): settings and
 * downloaded feeds as JSON files. The folder is outside the web root in a
 * normal GLPI installation; as a second line of defence it is created with
 * restrictive permissions (0750 / files 0640) and with an .htaccess that
 * denies web access, plus an empty index.html.
 */
final class DataDir
{
    private const HTACCESS = "# Softwaredeck: no direct web access\n"
        . "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n"
        . "<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n";

    /** File name patterns the plugin creates (and removes on uninstall). */
    private const OWN_FILES = ['*.json', '*.lock', '*.tmp', 'apt-*.tsv'];

    /**
     * Creates the folder (if needed) and its web protection.
     */
    public static function prepare(string $dir): bool
    {
        if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
            return false;
        }
        foreach (['.htaccess' => self::HTACCESS, 'index.html' => ''] as $name => $content) {
            $path = $dir . DIRECTORY_SEPARATOR . $name;
            if (!is_file($path) && @file_put_contents($path, $content) !== false) {
                @chmod($path, 0640);
            }
        }
        return true;
    }

    /**
     * Atomic write (temporary file + rename) with restrictive permissions.
     */
    public static function write(string $path, string $content): bool
    {
        if (!self::prepare(dirname($path))) {
            return false;
        }
        $tmp = $path . '.' . bin2hex(random_bytes(4)) . '.tmp';
        if (@file_put_contents($tmp, $content, LOCK_EX) === false) {
            @unlink($tmp);
            return false;
        }
        @chmod($tmp, 0640);
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            return false;
        }
        return true;
    }

    /**
     * Deletes one file of the plugin folder (old cache files). Only
     * plain files directly inside $dir whose name matches $pattern.
     */
    public static function delete(string $dir, string $name, string $pattern): bool
    {
        if (preg_match($pattern, $name) !== 1 || str_contains($name, '/') || str_contains($name, '\\')) {
            return false;
        }
        $path = $dir . DIRECTORY_SEPARATOR . $name;
        return is_file($path) && !is_link($path) && @unlink($path);
    }

    /**
     * Uninstall: removes everything the plugin created in the folder.
     */
    public static function remove(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        // scandir + fnmatch (not glob): the folder path itself may contain special characters
        foreach (scandir($dir) ?: [] as $name) {
            foreach (self::OWN_FILES as $pattern) {
                if (fnmatch($pattern, $name) && is_file($dir . DIRECTORY_SEPARATOR . $name)) {
                    @unlink($dir . DIRECTORY_SEPARATOR . $name);
                }
            }
        }
        foreach (['.htaccess', 'index.html'] as $name) {
            @unlink($dir . DIRECTORY_SEPARATOR . $name);
        }
        @rmdir($dir); // only succeeds when the folder is empty
    }
}
