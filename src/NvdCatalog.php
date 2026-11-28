<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Which software is checked against the NVD, and under which CPE name.
 *
 * Privacy by design: this list ships with the plugin. The NVD data for ALL of
 * these products is downloaded, whether or not they are installed - so the
 * requests never reveal what is in the inventory. Matching happens locally.
 *
 * Admins can add own products in the settings (regex => "vendor:product");
 * those are downloaded in addition.
 *
 * Each entry:
 *   label    name shown in the report
 *   cpe      NVD "vendor:product" names (cpe:2.3:a:<vendor>:<product>)
 *   match    regex on the GLPI software name (case-insensitive)
 *   exclude  optional regex; names that match it are NOT this product
 *   style    version notation, see VersionUtil
 *   exact    true: NVD lists single affected versions per release line (Oracle
 *            style). Then "installed <= newest listed version of its line"
 *            counts as affected.
 *   min      minimum number of version parts that make an assessment reliable
 *            ("8.2" is no patch level, so PHP 8.2 cannot be rated)
 *
 * Deliberately NOT included: Firefox/Thunderbird (ESR and normal releases
 * have different fix versions), MySQL, Zulu (names are not unambiguous in the
 * NVD). They are still covered by the CISA KEV hint.
 *
 * Names with special characters ("Notepad++" is "notepad-plus-plus:notepad\+\+"
 * in the NVD) are kept in plain form here and escaped for the NVD query only
 * (escapeCpe); the parser removes the escapes again when it reads the answers.
 */
final class NvdCatalog
{
    /** Pattern for admin supplied CPE names. */
    public const CPE_PATTERN = '/^[a-z0-9_.\-+]{1,60}:[a-z0-9_.\-+]{1,80}$/';

    private const PRODUCTS = [
        'php' => [
            'label'   => 'PHP',
            'cpe'     => ['php:php'],
            // imap / pspell belong to PHP only up to 8.3 (PECL extensions with an own version since 8.4)
            'match'   => '^(?:php\d\.\d(?:-(?:cli|fpm|cgi|common|curl|gd|intl|mbstring|mysql|mysqlnd|opcache|readline|xml|zip|bcmath|bz2|ldap|pgsql|soap|sqlite3|snmp|odbc|gmp|tidy|xsl|dev|phpdbg|enchant))?|php(?:[5-7]\.\d|8\.[0-3])-(?:imap|pspell)|libapache2-mod-php\d\.\d|php\s+\d+(?:\.\d+)+.*)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'java' => [
            'label'   => 'Java',
            'cpe'     => ['oracle:jdk', 'oracle:jre'],
            'match'   => '^(?:openjdk-\d+-(?:jre|jdk)(?:-headless|-zero)?|java-\d+-openjdk(?:-(?:headless|devel|jmods|src|demo|javadoc))?|java(?:\(tm\))?\s+(?:\d|se\b|platform\b|development\b|runtime\b|jdk\b|jre\b).*|(?:oracle\s+)?(?:jdk|jre)\b.*|(?:eclipse\s+)?(?:temurin|adoptium)\b.*|temurin-\d+-(?:jre|jdk)|amazon\s+corretto\b.*|java-\d+-amazon-corretto.*|microsoft\s+build\s+of\s+openjdk\b.*|openjdk\b.*)$',
            'exclude' => '\b(?:updater|launcher|web\s+start|ca-certificates)\b',
            'style'   => VersionUtil::STYLE_JAVA,
            'exact'   => true,
            'min'     => 3,
        ],
        'python' => [
            'label'   => 'Python',
            'cpe'     => ['python:python'],
            'match'   => '^(?:(?:lib)?python\d\.\d+(?:-(?:minimal|stdlib|dev|venv))?|python\s+\d+(?:\.\d+)+\b.*)$',
            'style'   => VersionUtil::STYLE_PYTHON,
            'min'     => 3,
        ],
        'nodejs' => [
            'label'   => 'Node.js',
            'cpe'     => ['nodejs:node.js'],
            'match'   => '^(?:node\.js|nodejs)(?:\s+(?:v?\d[\d.]*|\(.*\)).*)?$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'openssl' => [
            'label'   => 'OpenSSL',
            'cpe'     => ['openssl:openssl'],
            'match'   => '^(?:openssl|libssl\d+(?:\.\d+)?(?:-dev)?|libssl-dev|openssl\s+(?:light\s+)?v?\d.*)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'openssh' => [
            'label'   => 'OpenSSH',
            'cpe'     => ['openbsd:openssh'],
            'match'   => '^(?:openssh(?:-(?:server|client|sftp-server))?|openssh\s+.+)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 2,
        ],
        'httpd' => [
            'label'   => 'Apache HTTP Server',
            'cpe'     => ['apache:http_server'],
            'match'   => '^(?:apache2(?:-(?:bin|data|utils))?|httpd|apache\s+http\s+server\b.*)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'nginx' => [
            'label'   => 'nginx',
            'cpe'     => ['f5:nginx', 'nginx:nginx'],
            'match'   => '^(?:nginx(?:-(?:core|common|full|light|extras))?|nginx\s+\d.*)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'tomcat' => [
            'label'   => 'Apache Tomcat',
            'cpe'     => ['apache:tomcat'],
            'match'   => '^(?:tomcat\d*|apache\s+tomcat\b.*)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        '7zip' => [
            'label'   => '7-Zip',
            'cpe'     => ['7-zip:7-zip'],
            'match'   => '^(?:7-zip\b.*|7zip)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 2,
        ],
        'winrar' => [
            'label'   => 'WinRAR',
            'cpe'     => ['rarlab:winrar'],
            'match'   => '^winrar\b.*$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 2,
        ],
        'vlc' => [
            'label'   => 'VLC media player',
            'cpe'     => ['videolan:vlc_media_player'],
            'match'   => '^(?:vlc(?:-bin)?|libvlc\d*|vlc\s+media\s+player\b.*)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'obs' => [
            'label'   => 'OBS Studio',
            'cpe'     => ['obsproject:obs_studio'],
            'match'   => '^obs[\s-]studio(?:\s+v?\d[\d.]*)?(?:\s*\([^)]*\))?$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 2,
        ],
        'git' => [
            'label'   => 'Git',
            'cpe'     => ['git-scm:git'],
            'match'   => '^git(?:\s+(?:version|for\s+windows)\b.*)?$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'curl' => [
            'label'   => 'curl',
            'cpe'     => ['haxx:curl', 'curl:curl'],
            'match'   => '^(?:curl|libcurl\d*(?:-gnutls|-openssl)?|libcurl\d*-(?:openssl|gnutls)-dev|libcurl-dev)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'putty' => [
            'label'   => 'PuTTY',
            'cpe'     => ['putty:putty'],
            'match'   => '^putty(?:-tools)?\b.*$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 2,
        ],
        'filezilla' => [
            'label'   => 'FileZilla Client',
            'cpe'     => ['filezilla-project:filezilla_client'],
            'match'   => '^filezilla(?:\s+client)?\b.*$',
            'exclude' => '\bserver\b',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'winscp' => [
            'label'   => 'WinSCP',
            'cpe'     => ['winscp:winscp'],
            'match'   => '^winscp\b.*$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 2,
        ],
        'wireshark' => [
            'label'   => 'Wireshark',
            'cpe'     => ['wireshark:wireshark'],
            'match'   => '^(?:wireshark(?:-(?:common|qt|gtk))?\b.*|tshark)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'openvpn' => [
            'label'   => 'OpenVPN',
            'cpe'     => ['openvpn:openvpn'],
            'match'   => '^openvpn(?:\s+.*)?$',
            'exclude' => '\b(?:connect|gui)\b',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'mariadb' => [
            'label'   => 'MariaDB',
            'cpe'     => ['mariadb:mariadb'],
            'match'   => '^(?:mariadb-(?:server|client|common)(?:-core)?(?:-\d+(?:\.\d+)*)?|mariadb\s+\d.*)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'postgresql' => [
            'label'   => 'PostgreSQL',
            'cpe'     => ['postgresql:postgresql'],
            'match'   => '^(?:postgresql-(?:client-)?\d+|postgresql\s+\d.*)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 2,
        ],
        'ruby' => [
            'label'   => 'Ruby',
            'cpe'     => ['ruby-lang:ruby'],
            'match'   => '^(?:ruby\d\.\d+|libruby\d\.\d+|ruby\s+\d.*)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'chrome' => [
            'label'   => 'Google Chrome',
            'cpe'     => ['google:chrome'],
            'match'   => '^(?:google\s+chrome|google-chrome(?:-stable)?)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'edge' => [
            'label'   => 'Microsoft Edge',
            'cpe'     => ['microsoft:edge_chromium'],
            'match'   => '^(?:microsoft[\s-]edge(?:-stable)?(?:\s+\(.*\))?)$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'teamviewer' => [
            'label'   => 'TeamViewer',
            'cpe'     => ['teamviewer:teamviewer'],
            'match'   => '^teamviewer\b.*$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        'anydesk' => [
            'label'   => 'AnyDesk',
            'cpe'     => ['anydesk:anydesk'],
            'match'   => '^anydesk\b.*$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 3,
        ],
        // "Notepad++ (64-bit x64)", "Notepad++", "Notepad++ 8.6.2 (64-bit x64)"; plug-ins and plain "Notepad" are not matched.
        // Release numbers like "8.8" are real releases (= 8.8.0), so two parts are enough.
        'notepadpp' => [
            'label'   => 'Notepad++',
            'cpe'     => ['notepad-plus-plus:notepad++'],
            'match'   => '^notepad\+\+(?:\s+v?\d[\d.]*)?(?:\s*\([^)]*\))?$',
            'style'   => VersionUtil::STYLE_DEFAULT,
            'min'     => 2,
        ],
    ];

    /** @var array<string, array{match:string, exclude:?string}>|null compiled regexes */
    private static ?array $compiled = null;

    /**
     * @return array<string, array<string, mixed>>
     */
    public static function builtIn(): array
    {
        return self::PRODUCTS;
    }

    public static function isValidCpe(string $cpe): bool
    {
        return preg_match(self::CPE_PATTERN, $cpe) === 1;
    }

    /**
     * "vendor:product" in the CPE 2.3 notation the NVD uses: every character except
     * letters, digits, ".", "-" and "_" gets a backslash ("notepad++" -> "notepad\+\+").
     * Only for a validated name (see isValidCpe); vendor and product are escaped separately,
     * the colon between them stays.
     */
    public static function escapeCpe(string $cpe): string
    {
        return implode(':', array_map(
            static fn (string $part): string => (string) preg_replace('/[^a-z0-9_.\-]/', '\\\\$0', $part),
            explode(':', $cpe, 2)
        ));
    }

    /**
     * Every "vendor:product" that has to be downloaded (built-in + admin).
     *
     * @param list<array{pattern:string, cpe:string}> $custom
     * @return list<string>
     */
    public static function requiredKeys(array $custom = []): array
    {
        $keys = [];
        foreach (self::PRODUCTS as $p) {
            foreach ($p['cpe'] as $k) {
                $keys[$k] = true;
            }
        }
        foreach ($custom as $c) {
            $cpe = (string) ($c['cpe'] ?? '');
            if (self::isValidCpe($cpe)) {
                $keys[$cpe] = true;
            }
        }
        return array_keys($keys);
    }

    /**
     * Finds the product for a (family) software name. Admin entries win over
     * the built-in list.
     *
     * @param list<array{pattern:string, cpe:string}> $custom
     * @return array{key:string, label:string, cpe:list<string>, style:string, exact:bool, min:int, custom:bool}|null
     */
    public static function resolve(string $name, array $custom = []): ?array
    {
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > 300) {
            return null;
        }
        foreach ($custom as $c) {
            $cpe     = (string) ($c['cpe'] ?? '');
            $pattern = (string) ($c['pattern'] ?? '');
            if (!self::isValidCpe($cpe) || !Settings::isValidPattern($pattern)) {
                continue;
            }
            if (preg_match(Settings::toRegex($pattern), $name) === 1) {
                return [
                    'key'    => 'x:' . $cpe,
                    'label'  => explode(':', $cpe, 2)[1],
                    'cpe'    => [$cpe],
                    'style'  => VersionUtil::STYLE_DEFAULT,
                    'exact'  => false,
                    'min'    => 2,
                    'custom' => true,
                ];
            }
        }
        $compiled = self::compiled();
        foreach (self::PRODUCTS as $key => $p) {
            if (preg_match($compiled[$key]['match'], $name) !== 1) {
                continue;
            }
            if ($compiled[$key]['exclude'] !== null && preg_match($compiled[$key]['exclude'], $name) === 1) {
                continue;
            }
            return [
                'key'    => $key,
                'label'  => $p['label'],
                'cpe'    => $p['cpe'],
                'style'  => $p['style'],
                'exact'  => (bool) ($p['exact'] ?? false),
                'min'    => (int) ($p['min'] ?? 2),
                'custom' => false,
            ];
        }
        return null;
    }

    /**
     * @return array<string, array{match:string, exclude:?string}>
     */
    private static function compiled(): array
    {
        if (self::$compiled === null) {
            self::$compiled = [];
            foreach (self::PRODUCTS as $key => $p) {
                self::$compiled[$key] = [
                    'match'   => '~' . $p['match'] . '~iu',
                    'exclude' => isset($p['exclude']) ? '~' . $p['exclude'] . '~iu' : null,
                ];
            }
        }
        return self::$compiled;
    }
}
