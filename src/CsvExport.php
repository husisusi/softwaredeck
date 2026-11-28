<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * CSV for German Excel: UTF-8 with BOM, semicolon, CRLF, every field quoted.
 *
 * Security: software and computer names come from the inventory, i.e. from
 * the endpoints. A name like "=HYPERLINK(...)" would be run as a formula by
 * Excel/LibreOffice (CSV injection). Text cells that start with a formula
 * character are therefore prefixed with an apostrophe (OWASP recommendation).
 */
final class CsvExport
{
    public const SEPARATOR = ';';

    /** characters that make spreadsheet programs treat a cell as formula */
    private const FORMULA_START = ['=', '+', '-', '@', "\t", "\r", "\n", '|', '%'];

    public static function cell(mixed $value): string
    {
        if ($value === null) {
            return '';
        }
        if (is_bool($value)) {
            return $value ? '1' : '0';
        }
        if (is_int($value)) {
            return (string) $value;
        }
        if (is_float($value)) {
            // German Excel expects a decimal comma
            return str_replace('.', ',', (string) round($value, 2));
        }
        $text = is_scalar($value) ? (string) $value : '';
        // drop invisible control characters (except tab), and line breaks, so every row stays one line
        $text = (string) preg_replace('/[\x00-\x08\x0A-\x1F\x7F]/u', ' ', $text);
        $trimmed = ltrim($text, " \u{00A0}");
        if ($trimmed !== '' && in_array($trimmed[0], self::FORMULA_START, true)) {
            $text = "'" . $text;
        }
        return $text;
    }

    /**
     * @param list<string> $header
     * @param iterable<list<mixed>> $rows
     */
    public static function build(array $header, iterable $rows): string
    {
        $out = "\u{FEFF}" . self::line($header);
        foreach ($rows as $row) {
            $out .= self::line($row);
        }
        return $out;
    }

    /**
     * Safe ASCII file name: "softwaredeck-<part>-<date>.csv".
     */
    public static function filename(string $part, ?int $now = null): string
    {
        $slug = strtolower(trim((string) preg_replace('/[^A-Za-z0-9]+/', '-', $part), '-'));
        $slug = substr($slug, 0, 60) ?: 'export';
        return 'softwaredeck-' . $slug . '-' . date('Y-m-d', $now ?? time()) . '.csv';
    }

    private static function line(array $fields): string
    {
        $cells = array_map(
            static fn ($v) => '"' . str_replace('"', '""', self::cell($v)) . '"',
            $fields
        );
        return implode(self::SEPARATOR, $cells) . "\r\n";
    }
}
