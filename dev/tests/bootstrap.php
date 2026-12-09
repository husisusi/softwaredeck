<?php
// Test environment for the Softwaredeck plugin (plain PHP, no GLPI needed).
// Usage: php tests/run.php [plugin-dir]
error_reporting(E_ALL);
ini_set('display_errors', '1');
set_error_handler(static function (int $no, string $msg, string $file, int $line): bool {
    if ((error_reporting() & $no) === 0) {
        return false; // silenced with @ in the plugin on purpose
    }
    throw new ErrorException($msg, 0, $no, $file, $line); // warnings/notices fail the test
});

$GLOBALS['SD_ROOT'] = realpath($argv[1] ?? dirname(__DIR__, 2));
define('GLPI_ROOT', '/tmp/glpi-test-root');
define('GLPI_PLUGIN_DOC_DIR', sys_get_temp_dir() . '/sd-test-docs-' . getmypid());
define('PLUGIN_SOFTWAREDECK_VERSION', '1.4.4');
@mkdir(GLPI_PLUGIN_DOC_DIR, 0777, true);
$CFG_GLPI = [];

function __(string $msg, string $domain = 'core'): string { return $msg; }

spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\Softwaredeck\\';
    if (str_starts_with($class, $prefix)) {
        $file = $GLOBALS['SD_ROOT'] . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
        if (is_file($file)) {
            require $file;
        }
    }
});

register_shutdown_function(static function (): void {
    $rm = static function (string $d) use (&$rm): void {
        foreach (glob($d . '/{,.}*', GLOB_BRACE) ?: [] as $f) {
            if (in_array(basename($f), ['.', '..'], true)) { continue; }
            is_dir($f) ? $rm($f) : @unlink($f);
        }
        @rmdir($d);
    };
    $rm(GLPI_PLUGIN_DOC_DIR);
});
