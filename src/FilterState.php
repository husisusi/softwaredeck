<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Remembers the filters of the current user in the PHP session (never in the
 * database) until "Reset" is clicked.
 *
 * - Submitting a filter form (hidden field sd_form) stores its fields.
 * - Filter values in the URL win over the stored ones (links, bookmarks).
 * - Without filter values in the URL the stored ones are used.
 * - reset=1 deletes the stored filters.
 *
 * Only whitelisted keys with short string values are kept; the result is
 * validated again by ReportFilters::fromArray() like any user input. Rights
 * and entity restrictions are applied later, exactly as before.
 */
final class FilterState
{
    public const SESSION_KEY = 'plugin_softwaredeck_filters';

    public const KEYS = [
        'entities_id', 'sub_entities', 'states_id',
        'computertypes_id', 'min_version', 'search', 'show', 'os',
    ];

    /** fields each filter form contains (the report form has no search/show) */
    private const FORM_KEYS = [
        'overview' => self::KEYS,
        'report'   => ['entities_id', 'sub_entities', 'states_id', 'computertypes_id', 'min_version', 'os'],
    ];

    /**
     * @param array<mixed> $query   URL parameters
     * @param array<mixed> $session usually $_SESSION
     * @return array<string, string> parameters for ReportFilters::fromArray()
     */
    public static function resolve(array $query, array &$session): array
    {
        $software = is_string($query['software'] ?? null) ? $query['software'] : '';
        $stored   = self::clean($session[self::SESSION_KEY] ?? []);

        if (($query['reset'] ?? null) === '1') {
            unset($session[self::SESSION_KEY]);
            return ['software' => $software];
        }

        $form = $query['sd_form'] ?? null;
        if (is_string($form) && isset(self::FORM_KEYS[$form])) {
            foreach (self::FORM_KEYS[$form] as $key) {
                $stored[$key] = is_string($query[$key] ?? null) ? $query[$key] : '';
            }
            $stored = self::clean($stored);
            $session[self::SESSION_KEY] = $stored;
            return $stored + ['software' => $software];
        }

        foreach (self::KEYS as $key) {
            if (array_key_exists($key, $query)) {
                return self::clean($query) + ['software' => $software];
            }
        }
        return $stored + ['software' => $software];
    }

    /**
     * @param mixed $values
     * @return array<string, string>
     */
    private static function clean(mixed $values): array
    {
        $out = [];
        if (!is_array($values)) {
            return $out;
        }
        foreach (self::KEYS as $key) {
            $v = $values[$key] ?? null;
            if (is_string($v) && $v !== '' && strlen($v) <= 255) {
                $out[$key] = $v;
            }
        }
        return $out;
    }
}
