<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use GLPIKey;

/**
 * Minimal, hardened HTTPS GET for public data feeds.
 *
 * - only hosts from a fixed allow-list (see ALLOWED_HOSTS), HTTPS on port 443,
 *   no user name/password in the URL: even a bug elsewhere cannot make the
 *   plugin talk to a different server
 * - certificate checked, TLS 1.2 or newer
 * - redirects (301/302/303/307/308) are followed BY HAND, never by cURL: at
 *   most MAX_REDIRECTS hops, and every hop must pass isAllowedUrl() again, so a
 *   redirect can never lead the plugin to a server outside the allow-list and
 *   never from https to http
 * - connect timeout 3 s, total timeout configurable (one budget for all hops)
 * - response size limit (download aborted when exceeded)
 * - uses the proxy configured in GLPI (Setup > General > Proxy)
 * - sends nothing but the fixed URL and a generic user agent
 *
 * Own implementation on purpose: Toolbox::callCurl() exists in GLPI 11 but
 * no longer in GLPI 12.
 */
final class HttpFetcher
{
    /** The ONLY servers the plugin may contact. */
    public const ALLOWED_HOSTS = [
        'endoflife.date',             // end-of-life dates
        'www.cisa.gov',               // CISA KEV (actively exploited)
        'raw.githubusercontent.com',  // CISA KEV mirror (fallback)
        'services.nvd.nist.gov',      // NVD vulnerability database
        'epss.empiricalsecurity.com', // EPSS exploit probability
        'epss.cyentia.com',           // EPSS (older address, fallback)
        'versionhistory.googleapis.com', // Google Chrome: official version list
        'edgeupdates.microsoft.com',  // Microsoft Edge: official version list
        'api.osv.dev',                // Ubuntu/Debian security data via OSV
        'archive.ubuntu.com',         // Ubuntu package lists: release + updates
        'security.ubuntu.com',        // Ubuntu package lists: security
        'deb.debian.org',             // Debian package lists: release + updates
        'security.debian.org',        // Debian package lists: security
        'packages.sury.org',          // PHP by Ondřej Surý for Debian
        'ppa.launchpadcontent.net',   // PHP by Ondřej Surý for Ubuntu (PPA)
    ];

    /** Largest request body for postJson(). */
    public const MAX_POST_BYTES = 65536;

    /**
     * True when the URL is https, on port 443, has no credentials and points to
     * an allowed host.
     */
    public static function isAllowedUrl(string $url): bool
    {
        if (strlen($url) > 2048 || preg_match('/[\x00-\x20\x7f\\\\]/', $url) === 1) {
            return false;
        }
        $parts = parse_url($url);
        if (!is_array($parts)) {
            return false;
        }
        if (($parts['scheme'] ?? '') !== 'https' || isset($parts['user']) || isset($parts['pass'])) {
            return false;
        }
        if (isset($parts['port']) && (int) $parts['port'] !== 443) {
            return false;
        }
        return in_array(strtolower((string) ($parts['host'] ?? '')), self::ALLOWED_HOSTS, true);
    }

    /** Redirects followed at most (301 -> 302 -> final file needs 2). */
    public const MAX_REDIRECTS = 3;

    private const REDIRECT_CODES = [301, 302, 303, 307, 308];

    /**
     * Turns the Location header of an answer into an absolute URL.
     *
     * Only syntax is handled here (absolute URL, "//host/path", "/path",
     * "?query", "path"); whether the target may be contacted is decided by
     * isAllowedUrl(). Relative paths with "." or ".." segments are refused.
     */
    public static function absoluteLocation(string $base, string $location): ?string
    {
        $location = trim($location);
        if ($location === '' || strlen($location) > 2048 || preg_match('/[\x00-\x20\x7f\\\\]/', $location) === 1) {
            return null;
        }
        $hash = strpos($location, '#');
        if ($hash !== false) {
            $location = substr($location, 0, $hash); // fragments are never sent
        }
        if ($location === '') {
            return null;
        }
        $b = parse_url($base);
        if (!is_array($b) || ($b['scheme'] ?? '') !== 'https' || ($b['host'] ?? '') === '') {
            return null;
        }
        $origin = 'https://' . $b['host'];
        $path   = (string) ($b['path'] ?? '/');
        if (preg_match('#^[A-Za-z][A-Za-z0-9+.\-]*:#', $location) === 1) {
            return $location;                       // absolute (isAllowedUrl insists on https)
        }
        if (str_starts_with($location, '//')) {
            return 'https:' . $location;            // same scheme as before: https
        }
        if ($location[0] === '/') {
            return $origin . $location;
        }
        if ($location[0] === '?') {
            return $origin . $path . $location;
        }
        if (preg_match('#(^|/)\.\.?(/|$|\?)#', $location) === 1) {
            return null;
        }
        return $origin . substr($path, 0, (int) strrpos($path, '/') + 1) . $location;
    }

    /**
     * GET with manual, checked redirect handling. Separate from the cURL code so
     * that it can be tested with a fake request function.
     *
     * @param callable(string): array{0:int, 1:?string, 2:string, 3:string} $request
     *        url => [HTTP status, body or null, Location header, error text ('' = ok)]
     * @param string   $error  set to a short message on failure
     * @param int|null $status HTTP status of the last answer (0 when there was none)
     * @param int      $hops   number of redirects that were followed
     */
    public static function followRedirects(callable $request, string $url, string &$error, ?int &$status = null, int &$hops = 0): ?string
    {
        $status = 0;
        $hops   = 0;
        $seen   = [];
        for (;;) {
            if (!self::isAllowedUrl($url)) {
                $error = $hops === 0 ? 'URL not allowed' : 'Redirect to a server that is not allowed: ' . self::safeHost($url);
                return null;
            }
            if (isset($seen[$url])) {
                $error = 'Redirect loop';
                return null;
            }
            $seen[$url] = true;

            [$code, $body, $location, $err] = $request($url);
            $status = (int) $code;
            if ($err !== '') {
                $error = $err;
                return null;
            }
            if (in_array($status, self::REDIRECT_CODES, true)) {
                if ($hops >= self::MAX_REDIRECTS) {
                    $error = 'Too many redirects';
                    return null;
                }
                $next = self::absoluteLocation($url, (string) $location);
                if ($next === null) {
                    $error = 'HTTP ' . $status . ' without a usable Location';
                    return null;
                }
                $url = $next;
                $hops++;
                continue;
            }
            if ($status !== 200) {
                $error = 'HTTP ' . $status;
                return null;
            }
            if ($body === null || $body === '') {
                $error = 'Empty response';
                return null;
            }
            return $body;
        }
    }

    /**
     * @param string   $error  set to a short message on failure
     * @param int|null $status HTTP status of the answer (0 when there was none)
     */
    public static function get(string $url, int $maxBytes, int $timeout, string &$error, ?int &$status = null): ?string
    {
        $deadline = microtime(true) + $timeout; // one time budget for all hops
        return self::followRedirects(
            static fn (string $u): array => self::requestOnce($u, $maxBytes, $deadline),
            $url,
            $error,
            $status
        );
    }

    /**
     * POST of a JSON body (OSV API). Same checks as get(): allowed host,
     * https, port 443, TLS. Redirects are NOT followed for POST (an answer 3xx is
     * an error). The body is built by the caller from fixed values only.
     *
     * @param string   $error  set to a short message on failure
     * @param int|null $status HTTP status of the answer (0 when there was none)
     */
    public static function postJson(string $url, string $json, int $maxBytes, int $timeout, string &$error, ?int &$status = null): ?string
    {
        $status = 0;
        if (!self::isAllowedUrl($url)) {
            $error = 'URL not allowed';
            return null;
        }
        if (strlen($json) > self::MAX_POST_BYTES || json_decode($json) === null) {
            $error = 'Invalid request body';
            return null;
        }
        [$code, $body, , $err] = self::requestOnce($url, $maxBytes, microtime(true) + $timeout, $json);
        $status = (int) $code;
        if ($err !== '') {
            $error = $err;
            return null;
        }
        if ($status !== 200) {
            $error = 'HTTP ' . $status;
            return null;
        }
        if ($body === null || $body === '') {
            $error = 'Empty response';
            return null;
        }
        return $body;
    }

    /** Host name of a URL for an error message: letters, digits, dot, hyphen only. */
    private static function safeHost(string $url): string
    {
        $host = parse_url($url, PHP_URL_HOST);
        if (!is_string($host) || $host === '') {
            return '?';
        }
        return substr((string) preg_replace('/[^a-z0-9.\-]/i', '?', $host), 0, 80);
    }

    /**
     * One request, redirects are NOT followed (that is done by followRedirects).
     *
     * @return array{0:int, 1:?string, 2:string, 3:string} status, body, Location header, error
     */
    private static function requestOnce(string $url, int $maxBytes, float $deadline, ?string $postJson = null): array
    {
        global $CFG_GLPI;

        $left = (int) ceil($deadline - microtime(true));
        if ($left < 1) {
            return [0, null, '', 'Timeout'];
        }
        $ch = curl_init($url);
        if ($ch === false) {
            return [0, null, '', 'cURL init failed'];
        }
        $body     = '';
        $location = '';
        $opts = [
            CURLOPT_RETURNTRANSFER  => false,
            CURLOPT_FOLLOWLOCATION  => false,
            CURLOPT_PROTOCOLS       => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER  => true,
            CURLOPT_SSL_VERIFYHOST  => 2,
            CURLOPT_CONNECTTIMEOUT  => 3,
            CURLOPT_TIMEOUT         => $left,
            CURLOPT_HTTPHEADER      => ['Accept: application/json, text/plain, application/gzip'],
            CURLOPT_USERAGENT       => 'GLPI-Softwaredeck/' . PLUGIN_SOFTWAREDECK_VERSION,
            CURLOPT_ENCODING        => '',
            // remember only the Location header of the last answer (a proxy may
            // send its own "HTTP/1.1 200 Connection established" block first)
            CURLOPT_HEADERFUNCTION  => static function ($ch, string $line) use (&$location): int {
                if (str_starts_with($line, 'HTTP/')) {
                    $location = '';
                } elseif (strlen($line) < 4096 && stripos($line, 'location:') === 0) {
                    $location = trim(substr($line, 9));
                }
                return strlen($line);
            },
            // stream into memory and abort when the response gets too large
            CURLOPT_WRITEFUNCTION   => static function ($ch, string $chunk) use (&$body, $maxBytes): int {
                if (strlen($body) + strlen($chunk) > $maxBytes) {
                    return 0; // makes cURL abort with a write error
                }
                $body .= $chunk;
                return strlen($chunk);
            },
        ];
        if ($postJson !== null) {
            $opts[CURLOPT_POST]       = true;
            $opts[CURLOPT_POSTFIELDS] = $postJson;
            $opts[CURLOPT_HTTPHEADER] = ['Accept: application/json', 'Content-Type: application/json'];
        }
        if (defined('CURL_SSLVERSION_TLSv1_2')) {
            $opts[CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_2; // minimum version
        }
        if (!empty($CFG_GLPI['proxy_name'])) {
            $opts[CURLOPT_PROXY]     = (string) $CFG_GLPI['proxy_name'];
            $opts[CURLOPT_PROXYPORT] = (int) ($CFG_GLPI['proxy_port'] ?? 0);
            $opts[CURLOPT_PROXYTYPE] = CURLPROXY_HTTP;
            if (!empty($CFG_GLPI['proxy_user'])) {
                $password = '';
                if (!empty($CFG_GLPI['proxy_passwd']) && class_exists(GLPIKey::class)) {
                    $password = (string) (new GLPIKey())->decrypt($CFG_GLPI['proxy_passwd']);
                }
                // separate options, taken literally by cURL: CURLOPT_PROXYUSERPWD does not decode
                // URL escapes, so "p@ss" sent as "p%40ss" made the proxy login fail
                $opts[CURLOPT_PROXYUSERNAME] = (string) $CFG_GLPI['proxy_user'];
                $opts[CURLOPT_PROXYPASSWORD] = $password;
            }
        }
        curl_setopt_array($ch, $opts);
        $ok     = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $cerr   = curl_error($ch);
        curl_close($ch);

        if ($ok === false) {
            $error = strlen($body) >= $maxBytes - 65536 ? 'Response too large' : ($cerr !== '' ? $cerr : 'Download failed');
            return [$status, null, '', $error];
        }
        return [$status, $body, $location, ''];
    }
}
