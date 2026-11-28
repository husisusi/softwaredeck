<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Fixed list of the package repositories whose package lists are read.
 *
 * Only these URLs are ever requested - nothing in them depends on the
 * inventory. The lists are public files ("Packages" of a component); the
 * comparison with the inventory happens locally. Hosts approved by the user
 * on 2026-11-28 (see HttpFetcher::ALLOWED_HOSTS).
 *
 * Architecture amd64 only: the amd64 lists also contain the packages of
 * architecture "all".
 */
final class AptCatalog
{
    public const ARCH = 'amd64';

    /** Pocket codes: r = release, u = updates, s = security. */
    public const POCKETS = ['r', 'u', 's'];

    /**
     * Distribution archives per OSV ecosystem (same keys as DistroCatalog::RELEASES):
     * list of [base URL, distribution, components, pocket].
     */
    public const REPOS = [
        'Ubuntu:22.04:LTS' => [
            ['https://archive.ubuntu.com/ubuntu', 'jammy', ['main', 'universe'], 'r'],
            ['https://archive.ubuntu.com/ubuntu', 'jammy-updates', ['main', 'universe'], 'u'],
            ['https://security.ubuntu.com/ubuntu', 'jammy-security', ['main', 'universe'], 's'],
        ],
        'Ubuntu:24.04:LTS' => [
            ['https://archive.ubuntu.com/ubuntu', 'noble', ['main', 'universe'], 'r'],
            ['https://archive.ubuntu.com/ubuntu', 'noble-updates', ['main', 'universe'], 'u'],
            ['https://security.ubuntu.com/ubuntu', 'noble-security', ['main', 'universe'], 's'],
        ],
        'Ubuntu:26.04:LTS' => [
            ['https://archive.ubuntu.com/ubuntu', 'resolute', ['main', 'universe'], 'r'],
            ['https://archive.ubuntu.com/ubuntu', 'resolute-updates', ['main', 'universe'], 'u'],
            ['https://security.ubuntu.com/ubuntu', 'resolute-security', ['main', 'universe'], 's'],
        ],
        'Debian:12' => [
            ['https://deb.debian.org/debian', 'bookworm', ['main'], 'r'],
            ['https://deb.debian.org/debian', 'bookworm-updates', ['main'], 'u'],
            ['https://security.debian.org/debian-security', 'bookworm-security', ['main'], 's'],
        ],
        'Debian:13' => [
            ['https://deb.debian.org/debian', 'trixie', ['main'], 'r'],
            ['https://deb.debian.org/debian', 'trixie-updates', ['main'], 'u'],
            ['https://security.debian.org/debian-security', 'trixie-security', ['main'], 's'],
        ],
    ];

    /** PHP by Ondřej Surý per ecosystem: [base URL, distribution, components]. */
    public const SURY = [
        'Debian:12'        => ['https://packages.sury.org/php', 'bookworm', ['main']],
        'Debian:13'        => ['https://packages.sury.org/php', 'trixie', ['main']],
        'Ubuntu:22.04:LTS' => ['https://ppa.launchpadcontent.net/ondrej/php/ubuntu', 'jammy', ['main']],
        'Ubuntu:24.04:LTS' => ['https://ppa.launchpadcontent.net/ondrej/php/ubuntu', 'noble', ['main']],
        'Ubuntu:26.04:LTS' => ['https://ppa.launchpadcontent.net/ondrej/php/ubuntu', 'resolute', ['main']],
    ];

    /**
     * Every distribution of the catalogue with a stable key.
     *
     * @return array<string, array{repo:string, eco:string, base:string, dist:string, comps:list<string>, pocket:string}>
     *         key "<repo>|<eco>|<dist>" (repo = "distro" or "sury")
     */
    public static function dists(): array
    {
        $out = [];
        foreach (self::REPOS as $eco => $list) {
            foreach ($list as [$base, $dist, $comps, $pocket]) {
                $out['distro|' . $eco . '|' . $dist] = ['repo' => 'distro', 'eco' => $eco, 'base' => $base, 'dist' => $dist, 'comps' => $comps, 'pocket' => $pocket];
            }
        }
        foreach (self::SURY as $eco => [$base, $dist, $comps]) {
            $out['sury|' . $eco . '|' . $dist] = ['repo' => 'sury', 'eco' => $eco, 'base' => $base, 'dist' => $dist, 'comps' => $comps, 'pocket' => 'r'];
        }
        return $out;
    }

    /** URL of the InRelease file of a distribution of the catalogue. */
    public static function inReleaseUrl(string $key): ?string
    {
        $d = self::dists()[$key] ?? null;
        return $d === null ? null : $d['base'] . '/dists/' . $d['dist'] . '/InRelease';
    }

    /**
     * URL of a package list. Only paths of the form "<component>/binary-amd64/Packages[.gz|.xz]"
     * of a component of this distribution are accepted.
     */
    public static function listUrl(string $key, string $path): ?string
    {
        $d = self::dists()[$key] ?? null;
        // also ".../by-hash/SHA256/<hash>" (immutable copy, Acquire-By-Hash) - no race with a mirror update
        if ($d === null || preg_match('#^([a-z]+)/binary-' . self::ARCH . '/(?:Packages(?:\.gz|\.xz)?|by-hash/SHA256/[0-9a-f]{64})$#D', $path, $m) !== 1
            || !in_array($m[1], $d['comps'], true)) {
            return null;
        }
        return $d['base'] . '/dists/' . $d['dist'] . '/' . $path;
    }

    /** Every host used by the catalogue (for the security gate and the documentation). */
    public static function hosts(): array
    {
        $hosts = [];
        foreach (self::dists() as $d) {
            $hosts[(string) parse_url($d['base'], PHP_URL_HOST)] = true;
        }
        return array_keys($hosts);
    }
}
