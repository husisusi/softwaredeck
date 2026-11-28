<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Search text of the filters, like a search box:
 *
 *   java 17          all words must match (AND)
 *   -mint            word must NOT match
 *   "visual c++"     words in quotes = one term
 *   php*-fpm         * = any text
 *   linux            (OS field) group: every Linux distribution, also those without "Linux" in the name
 *   CVE-2026-1234    (software field) software with this CVE in the report
 *
 * The terms only ever reach the database as bound LIKE values (GLPI query
 * builder); % and _ typed by the user are escaped, only * becomes a wildcard.
 */
final class SearchTerms
{
    public const MAX_TERMS = 8;
    public const CVE_RE    = '/^CVE-\d{4}-\d{4,7}$/D';

    /** OS groups: word => name parts (lower case) of the operating systems in it */
    public const OS_GROUPS = [
        'linux'   => ['linux', 'ubuntu', 'debian', 'mint', 'lmde', 'red hat', 'redhat', 'rhel', 'centos', 'rocky', 'alma',
                      'fedora', 'suse', 'sles', 'raspbian', 'pop!_os', 'zorin', 'elementary', 'proxmox', 'kali', 'manjaro',
                      'gentoo', 'arch', 'oracle linux', 'amazon linux', 'devuan', 'mx linux', 'kubuntu', 'xubuntu', 'lubuntu'],
        'windows' => ['windows'],
        'macos'   => ['macos', 'mac os', 'os x', 'osx', 'darwin'],
        'mac'     => ['macos', 'mac os', 'os x', 'osx', 'darwin'],
        'bsd'     => ['freebsd', 'openbsd', 'netbsd', 'dragonfly'],
        'unix'    => ['aix', 'hp-ux', 'solaris', 'illumos', 'freebsd', 'openbsd', 'netbsd'],
    ];

    /**
     * @param list<string> $words
     * @param list<string> $without
     */
    private function __construct(public readonly array $words, public readonly array $without, public readonly ?string $cve)
    {
    }

    public static function parse(string $text): self
    {
        $text = mb_substr(trim(preg_replace('/[\x00-\x1f\x7f]/u', ' ', $text) ?? ''), 0, 100);
        preg_match_all('/(-?)(?:"([^"]*)"|(\S+))/u', $text, $m, PREG_SET_ORDER);
        $words = [];
        $without = [];
        $cve     = null;
        foreach ($m as $part) {
            $term = mb_strtolower(trim(($part[2] ?? '') !== '' ? $part[2] : ($part[3] ?? '')));
            if ($term === '' || $term === '-' || trim($term, '*') === '') {
                continue;
            }
            if ($part[1] === '' && $cve === null && preg_match(self::CVE_RE, strtoupper($term)) === 1) {
                $cve = strtoupper($term);
                continue;
            }
            if ($part[1] === '-') {
                $without[] = $term;
            } else {
                $words[] = $term;
            }
        }
        return new self(array_values(array_unique(array_slice($words, 0, self::MAX_TERMS))),
            array_values(array_unique(array_slice($without, 0, self::MAX_TERMS))), $cve);
    }

    public function isEmpty(): bool
    {
        return $this->words === [] && $this->without === [] && $this->cve === null;
    }

    /** "php*-fpm" => "%php%-fpm%" (user % and _ escaped) */
    public static function like(string $term): string
    {
        return '%' . str_replace('*', '%', addcslashes($term, '%_\\')) . '%';
    }

    /** OS group words of a term, or the term itself */
    public static function osAlternatives(string $term): array
    {
        return self::OS_GROUPS[$term] ?? [$term];
    }

    /** Does a text match all terms (the same rules in PHP, e.g. for the computer view)? */
    public function matches(string $text, bool $osGroups = false): bool
    {
        $text = mb_strtolower($text);
        $hit  = static function (string $term) use ($text, $osGroups): bool {
            foreach ($osGroups ? self::osAlternatives($term) : [$term] as $alt) {
                $re = '/' . str_replace('\*', '.*', preg_quote($alt, '/')) . '/u';
                if (preg_match($re, $text) === 1) {
                    return true;
                }
            }
            return false;
        };
        foreach ($this->words as $t) {
            if (!$hit($t)) {
                return false;
            }
        }
        foreach ($this->without as $t) {
            if ($hit($t)) {
                return false;
            }
        }
        return true;
    }
}
