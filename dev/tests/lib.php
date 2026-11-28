<?php
// Tiny test helper.
final class T
{
    public static int $pass = 0;
    public static int $fail = 0;
    public static array $failures = [];
    public static string $current = '';

    public static function test(string $name, callable $fn): void
    {
        self::$current = $name;
        try {
            $fn();
        } catch (Throwable $e) {
            self::bad('EXCEPTION ' . get_class($e) . ': ' . $e->getMessage() . ' @' . basename($e->getFile()) . ':' . $e->getLine());
        }
    }

    public static function eq(mixed $actual, mixed $expected, string $label = ''): void
    {
        if ($actual === $expected) { self::$pass++; return; }
        self::bad(($label !== '' ? $label . ': ' : '') . 'expected ' . self::dump($expected) . ' got ' . self::dump($actual));
    }

    public static function ok(mixed $cond, string $label = ''): void
    {
        if ($cond === true) { self::$pass++; return; }
        self::bad(($label !== '' ? $label : 'expected true') . ' (got ' . self::dump($cond) . ')');
    }

    public static function no(mixed $cond, string $label = ''): void
    {
        if ($cond === false) { self::$pass++; return; }
        self::bad(($label !== '' ? $label : 'expected false') . ' (got ' . self::dump($cond) . ')');
    }

    public static function contains(string $haystack, string $needle, string $label = ''): void
    {
        if (str_contains($haystack, $needle)) { self::$pass++; return; }
        self::bad(($label !== '' ? $label . ': ' : '') . 'missing ' . self::dump($needle) . ' in ' . self::dump(substr($haystack, 0, 200)));
    }

    private static function bad(string $msg): void
    {
        self::$fail++;
        self::$failures[] = '[' . self::$current . '] ' . $msg;
    }

    private static function dump(mixed $v): string
    {
        return is_string($v) ? var_export($v, true) : str_replace("\n", '', var_export($v, true));
    }
}
