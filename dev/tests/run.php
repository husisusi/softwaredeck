<?php
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/lib.php';
require __DIR__ . '/fixtures.php';
$only = $argv[2] ?? null;
foreach (glob(__DIR__ . '/test_*.php') as $file) {
    if ($only !== null && !str_contains($file, $only)) { continue; }
    require $file;
}
echo "\n", T::$pass, ' passed, ', T::$fail, " failed\n";
foreach (T::$failures as $f) { echo "  FAIL ", $f, "\n"; }
exit(T::$fail === 0 ? 0 : 1);
