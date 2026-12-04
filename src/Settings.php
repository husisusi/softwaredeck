<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Plugin settings, stored as a JSON file in the plugin data folder
 * (GLPI_PLUGIN_DOC_DIR/softwaredeck/settings.json).
 *
 * A file is used on purpose so the plugin never writes to the GLPI database.
 */
final class Settings
{
    public const FILE = 'settings.json';

    /** Hard limits for user supplied values. */
    public const MAX_PATTERNS        = 100;
    public const MAX_PATTERN_LENGTH  = 200;
    public const MAX_MAPPINGS        = 200;
    public const MAX_NVD_PRODUCTS    = 50;

    /**
     * Test strings for the "slow pattern" check: long runs of one character
     * and typical software names. A pattern that needs more than a few
     * thousand steps for them is rejected (catastrophic backtracking).
     */
    private const PROBES = [
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!',
        'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx!',
        '0000000000000000000000000000000000000000z',
        '1111111111111111111111111111111111111111a',
        '                                        !',
        'a a a a a a a a a a a a a a a a a a a a !',
        'abababababababababababababababababababab!',
        'AaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa!',
        '........................................x',
        '7-Zip 23.01.00.0 (x64) 7-Zip 23.01 (x64)!',
        'Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33135',
        '-----------------------------------------!',
    ];

    /**
     * Appended to every probe. PCRE skips a match at once when a letter the
     * pattern needs does not occur in the text at all ("(a+)+b" on "aaaa!").
     * With all letters and digits present at the end, the pattern really has
     * to try - and a catastrophic one runs into the backtracking limit.
     */
    private const PROBE_TAIL = ' abcdefghijklmnopqrstuvwxyz0123456789';

    /** @var array<string, mixed>|null */
    private static ?array $cache = null;

    /**
     * Default regular expressions (case-insensitive, without delimiters) that
     * remove Windows updates, KBs and similar noise from the reports.
     *
     * @return list<string>
     */
    public static function defaultExcludePatterns(): array
    {
        return [
            '\bKB\d{6,8}\b',
            '^(Security\s+)?Update\s+for\s',
            '^Hotfix\s+for\s',
            '^(Definition|Cumulative|Servicing\s+Stack|Feature)\s+Update',
            '^Windows\s+Malicious\s+Software\s+Removal\s+Tool',
            '^Service\s+Pack\s+\d+\s+for\s',
            '\bLanguage\s+Pack\b',
            '\b(MUI|Proofing\s+Tools)\b',
            '^Microsoft\s+Update\s+Health\s+Tools',
            '^Update\s+(Rollup|Assistant)',
            '^\{?[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}?$',
        ];
    }

    /**
     * Products where EVERY newer version ships security fixes, so an outdated
     * installation is a missing security update (red instead of yellow).
     *
     * @return list<string>
     */
    public static function defaultSecurityPatterns(): array
    {
        return [
            '\\b(java|jre|jdk|openjdk|temurin|corretto|zulu)\\b',
            '\\b(chrome|chromium|firefox|thunderbird|edge|opera|brave|vivaldi)\\b',
            '\\bwebview2\\b',
            '\\b(acrobat|adobe reader|foxit)\\b',
            '\\b(teamviewer|anydesk|screenconnect|rustdesk)\\b',
            '\\b(forticlient|anyconnect|secure client|globalprotect|openvpn)\\b',
            '\\b(openssl|openssh)\\b',
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function defaults(): array
    {
        return [
            'exclude_patterns'       => self::defaultExcludePatterns(),
            // list of ['pattern' => regex on software name, 'product' => endoflife.date slug]
            'product_mappings'       => [],
            'auto_match_products'    => true,
            'online_lookup'          => true,
            'inventory_max_age_days' => 30,
            // CISA KEV: actively exploited vulnerabilities (name based hint)
            'cve_check'              => true,
            'cve_window_days'        => 730,
            'security_patterns'      => self::defaultSecurityPatterns(),
            // list of ['pattern' => regex on software name, 'product' => KEV product name]
            'cve_mappings'           => [],
            // NVD: version-exact vulnerabilities with CVSS score
            'nvd_check'              => true,
            'nvd_window_days'        => 1095,
            // list of ['pattern' => regex on software name, 'cpe' => "vendor:product"]
            'nvd_products'           => [],
            // EPSS: probability that a CVE is exploited
            'epss_check'             => true,
            // critical CVEs: black badge that pulses
            'cve_blink'              => true,
            // official version lists of browser vendors (Chrome, Edge)
            'vendor_check'           => true,
            // days a newer version may need to reach every computer before it counts as missing
            'grace_days'             => 7,
            // colour of "up to date %": green from pct_good, amber from pct_warn, red below
            'pct_good'               => 75,
            'pct_warn'               => 50,
            // Debian / Ubuntu: the distribution's own fix versions (api.osv.dev)
            'distro_check'           => true,
            'apt_check'              => true,
            // versions from the CVE record (CNA / CISA) when the NVD has none
            'cna_check'              => true,
            // tab "Softwaredeck" on software and computers (read only)
            'item_tabs'              => true,
            // keep the big inventory aggregates for 5 minutes (faster pages)
            'inventory_cache'        => true,
        ];
    }

    public static function getDataDir(): string
    {
        return rtrim(GLPI_PLUGIN_DOC_DIR, '/\\') . DIRECTORY_SEPARATOR . 'softwaredeck';
    }

    /**
     * @return array<string, mixed>
     */
    public static function all(): array
    {
        if (self::$cache !== null) {
            return self::$cache;
        }
        $settings = self::defaults();
        $file     = self::getDataDir() . DIRECTORY_SEPARATOR . self::FILE;
        if (is_readable($file)) {
            $raw = json_decode((string) file_get_contents($file), true);
            if (is_array($raw)) {
                $settings = self::sanitize($raw + $settings);
            }
        }
        return self::$cache = $settings;
    }

    public static function get(string $key): mixed
    {
        return self::all()[$key] ?? null;
    }

    /** For tests: forget the in-memory copy. */
    public static function reset(): void
    {
        self::$cache = null;
    }

    /**
     * Validates and stores settings. Returns a list of validation errors
     * (empty list on success). Invalid or slow patterns are rejected, not stored.
     *
     * @param array<string, mixed> $input
     * @return list<string>
     */
    public static function save(array $input): array
    {
        $errors = [];
        $check  = static function (string $pattern) use (&$errors): void {
            if (!self::isSafePattern($pattern)) {
                $errors[] = sprintf(__('Invalid pattern: %s', 'softwaredeck'), mb_substr($pattern, 0, 80));
            }
        };
        foreach ((array) ($input['exclude_patterns'] ?? []) as $pattern) {
            $check((string) $pattern);
        }
        foreach ((array) ($input['product_mappings'] ?? []) as $mapping) {
            $check((string) ($mapping['pattern'] ?? ''));
            if (!EolClient::isValidSlug((string) ($mapping['product'] ?? ''))) {
                $errors[] = sprintf(__('Invalid endoflife.date product: %s', 'softwaredeck'), mb_substr((string) ($mapping['product'] ?? ''), 0, 80));
            }
        }
        foreach ((array) ($input['security_patterns'] ?? []) as $pattern) {
            $check((string) $pattern);
        }
        foreach ((array) ($input['cve_mappings'] ?? []) as $mapping) {
            $check((string) ($mapping['pattern'] ?? ''));
            if (!self::isValidKevProduct((string) ($mapping['product'] ?? ''))) {
                $errors[] = sprintf(__('Invalid KEV product name: %s', 'softwaredeck'), mb_substr((string) ($mapping['product'] ?? ''), 0, 80));
            }
        }
        foreach ((array) ($input['nvd_products'] ?? []) as $mapping) {
            $check((string) ($mapping['pattern'] ?? ''));
            if (!NvdCatalog::isValidCpe(strtolower(trim((string) ($mapping['cpe'] ?? ''))))) {
                $errors[] = sprintf(__('Invalid NVD product name: %s', 'softwaredeck'), mb_substr((string) ($mapping['cpe'] ?? ''), 0, 80));
            }
        }
        if ($errors !== []) {
            return array_values(array_unique($errors));
        }

        $clean = self::sanitize($input + self::defaults());
        $dir   = self::getDataDir();
        if (!DataDir::prepare($dir)) {
            return [__('Unable to create the plugin data folder.', 'softwaredeck')];
        }
        $json = json_encode($clean, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($json === false || !DataDir::write($dir . DIRECTORY_SEPARATOR . self::FILE, $json)) {
            return [__('Unable to write the settings file.', 'softwaredeck')];
        }
        self::$cache = $clean;
        return [];
    }

    /**
     * A pattern is valid when it is short, non-empty and compiles.
     */
    public static function isValidPattern(string $pattern): bool
    {
        if ($pattern === '' || mb_strlen($pattern) > self::MAX_PATTERN_LENGTH) {
            return false;
        }
        return @preg_match(self::toRegex($pattern), '') !== false;
    }

    /**
     * Valid AND not slow: the pattern is tried on test strings with a very low
     * backtracking limit. Patterns like "(a+)+b" that could block the server
     * on long software names are rejected. Used when saving only; patterns
     * that are already stored are not re-checked on every page view.
     */
    public static function isSafePattern(string $pattern): bool
    {
        if (!self::isValidPattern($pattern)) {
            return false;
        }
        $regex = self::toRegex($pattern);
        $old   = ini_get('pcre.backtrack_limit');
        @ini_set('pcre.backtrack_limit', '50000');
        try {
            foreach (['', self::PROBE_TAIL] as $tail) {
                foreach (self::PROBES as $probe) {
                    $start  = microtime(true);
                    $result = @preg_match($regex, $probe . $tail);
                    if ($result === false && in_array(preg_last_error(), [PREG_BACKTRACK_LIMIT_ERROR, PREG_JIT_STACKLIMIT_ERROR, PREG_RECURSION_LIMIT_ERROR], true)) {
                        return false;
                    }
                    if (microtime(true) - $start > 0.05) {
                        return false;
                    }
                }
            }
        } finally {
            if ($old !== false) {
                @ini_set('pcre.backtrack_limit', (string) $old);
            }
        }
        return true;
    }

    /**
     * @return list<string>
     */
    private static function cleanPatterns(mixed $list): array
    {
        $out = [];
        foreach ((array) $list as $p) {
            $p = trim((string) $p);
            if (self::isValidPattern($p)) {
                $out[] = $p;
            }
        }
        return array_slice(array_values(array_unique($out)), 0, self::MAX_PATTERNS);
    }

    /**
     * KEV product names: letters, digits, spaces and a few separators.
     */
    public static function isValidKevProduct(string $name): bool
    {
        return (bool) preg_match('/^[\p{L}\p{N}][\p{L}\p{N} .+&()_-]{0,99}$/u', $name);
    }

    /**
     * Wraps a user pattern with safe delimiters and flags.
     */
    public static function toRegex(string $pattern): string
    {
        return '~' . str_replace('~', '\~', $pattern) . '~iu';
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private static function sanitize(array $raw): array
    {
        $patterns = [];
        foreach ((array) ($raw['exclude_patterns'] ?? []) as $p) {
            $p = trim((string) $p);
            if (self::isValidPattern($p)) {
                $patterns[] = $p;
            }
        }
        $mappings = [];
        foreach ((array) ($raw['product_mappings'] ?? []) as $m) {
            if (!is_array($m)) {
                continue;
            }
            $pattern = trim((string) ($m['pattern'] ?? ''));
            $product = strtolower(trim((string) ($m['product'] ?? '')));
            if (self::isValidPattern($pattern) && EolClient::isValidSlug($product)) {
                $mappings[] = ['pattern' => $pattern, 'product' => $product];
            }
        }
        $age = (int) ($raw['inventory_max_age_days'] ?? 30);
        $cveMappings = [];
        foreach ((array) ($raw['cve_mappings'] ?? []) as $m) {
            if (!is_array($m)) {
                continue;
            }
            $pattern = trim((string) ($m['pattern'] ?? ''));
            $product = trim((string) ($m['product'] ?? ''));
            if (self::isValidPattern($pattern) && self::isValidKevProduct($product)) {
                $cveMappings[] = ['pattern' => $pattern, 'product' => $product];
            }
        }
        $nvdProducts = [];
        foreach ((array) ($raw['nvd_products'] ?? []) as $m) {
            if (!is_array($m)) {
                continue;
            }
            $pattern = trim((string) ($m['pattern'] ?? ''));
            $cpe     = strtolower(trim((string) ($m['cpe'] ?? '')));
            if (self::isValidPattern($pattern) && NvdCatalog::isValidCpe($cpe)) {
                $nvdProducts[] = ['pattern' => $pattern, 'cpe' => $cpe];
            }
        }
        $window    = (int) ($raw['cve_window_days'] ?? 730);
        $nvdWindow = (int) ($raw['nvd_window_days'] ?? 1095);

        return [
            'exclude_patterns'       => array_slice(array_values(array_unique($patterns)), 0, self::MAX_PATTERNS),
            'product_mappings'       => array_slice($mappings, 0, self::MAX_MAPPINGS),
            'auto_match_products'    => (bool) ($raw['auto_match_products'] ?? true),
            'online_lookup'          => (bool) ($raw['online_lookup'] ?? true),
            'inventory_max_age_days' => max(1, min(3650, $age)),
            'cve_check'              => (bool) ($raw['cve_check'] ?? true),
            'security_patterns'      => self::cleanPatterns($raw['security_patterns'] ?? self::defaultSecurityPatterns()),
            'cve_window_days'        => max(30, min(3650, $window)),
            'cve_mappings'           => array_slice($cveMappings, 0, self::MAX_MAPPINGS),
            'nvd_check'              => (bool) ($raw['nvd_check'] ?? true),
            'nvd_window_days'        => max(30, min(3650, $nvdWindow)),
            'nvd_products'           => array_slice($nvdProducts, 0, self::MAX_NVD_PRODUCTS),
            'epss_check'             => (bool) ($raw['epss_check'] ?? true),
            'cve_blink'              => (bool) ($raw['cve_blink'] ?? true),
            'vendor_check'           => (bool) ($raw['vendor_check'] ?? true),
            'grace_days'             => max(0, min(60, (int) ($raw['grace_days'] ?? 7))),
            'pct_good'               => $good = max(1, min(100, (int) ($raw['pct_good'] ?? 75))),
            'pct_warn'               => max(0, min($good, (int) ($raw['pct_warn'] ?? 50))),
            'distro_check'           => (bool) ($raw['distro_check'] ?? true),
            'apt_check'              => (bool) ($raw['apt_check'] ?? true),
            'cna_check'              => (bool) ($raw['cna_check'] ?? true),
            'item_tabs'              => (bool) ($raw['item_tabs'] ?? true),
            'inventory_cache'        => (bool) ($raw['inventory_cache'] ?? true),
        ];
    }
}
