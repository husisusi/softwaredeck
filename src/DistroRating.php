<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Rating of ONE installed Debian / Ubuntu package version on ONE release
 * with the distribution's own fix versions (OsvFeed data).
 *
 *  missing  the release has a fix for a CVE and the installed version is
 *           older than the fix => an update of the distribution is missing
 *  open     the CVE affects the installed version, but the release has no
 *           fix yet (shown, but no "update missing")
 *  ok       no missing fix - "1:8.9p1-3ubuntu0.18" on Ubuntu 22.04 is fixed
 *           for CVE-2026-60002 because the fix came with ...ubuntu0.16
 *
 * Everything else is "cannot be rated" with a reason (no data for the
 * package, release unknown or not covered, release without support, ...).
 * The comparison follows dpkg exactly (DpkgVersion).
 */
final class DistroRating
{
    public const OK        = 'ok';
    public const MISSING   = 'missing';
    public const NODATA    = 'nodata';    // package not in the catalogue / no records for this release
    public const PENDING   = 'pending';   // data for this release is still being downloaded
    public const EOL       = 'eol';       // release without free security support
    public const ESM       = 'esm';       // Ubuntu Pro (ESM) packages on an old release: not covered
    public const RELEASE   = 'release';   // release recognised, but no data is downloaded for it
    public const OS        = 'os';        // operating system unknown / not Debian or Ubuntu
    public const BINVER    = 'binver';    // binary package with an own version: no reliable comparison
    public const UNREADABLE = 'unreadable';
    /**
     * the installed package is not a package of this release (left over
     * after an upgrade, e.g. libssl1.1 1.1.1n-0+deb11u5 on Debian 12, or from
     * another source). The fix versions of this release say nothing about it,
     * and the release gives it no security updates.
     */
    public const FOREIGN   = 'foreign';
    public const NOFIT     = 'nofit';     // the version cannot come from the source of its name

    /** Ubuntu priority / Debian urgency => severity band. */
    private const WORD_BAND = ['negligible' => Cvss::LOW, 'low' => Cvss::LOW, 'medium' => Cvss::MEDIUM, 'high' => Cvss::HIGH, 'critical' => Cvss::CRITICAL];

    /** @var array<string, bool> */
    private array $kev;

    /** @var callable(string): ?float */
    private $score;

    /** @var array<string, string> binary => source, learned from all Ubuntu releases */
    private array $learnedAll = [];

    /** @var array<string, bool> source packages the OSV data is downloaded for */
    private array $known;

    /** AptFeed::snapshot(); empty = no package lists */
    private array $apt;

    /**
     * @param array<string, mixed>  $data   OsvFeed::snapshot()
     * @param list<string>          $kevIds CVE ids of the CISA KEV list
     * @param callable|null         $score  CVE => CVSS score from the local NVD copy (fallback)
     */
    public function __construct(private array $data, private int $now, array $kevIds = [], ?callable $score = null, array $apt = [])
    {
        $this->apt   = $apt;
        $this->known = array_fill_keys(DistroCatalog::sources(), true);
        $this->kev   = array_fill_keys($kevIds, true);
        $this->score = $score ?? static fn (string $cve): ?float => null;
        foreach ((array) ($data['bins'] ?? []) as $map) {
            foreach ((array) $map as $b => $src) {
                $this->learnedAll[(string) $b] ??= (string) $src;
            }
        }
    }

    /** Has any data been downloaded yet? */
    public function hasData(): bool
    {
        return ($this->data['checked'] ?? []) !== [];
    }

    /**
     * Source package of a binary package on a release: what Ubuntu itself
     * listed for this release first, then the fixed list, then what any
     * Ubuntu release listed.
     */
    public function sourceOf(string $binary, ?string $eco = null): ?string
    {
        return $this->sourceInfo($binary, $eco)[0];
    }

    /**
     * Source package and where it is known from: 'repo' (package list of this
     * release), 'release' (Ubuntu's fix data of this release), 'static'
     * (fixed list), 'other' (fix data of ANOTHER release - a binary may come
     * from another source there, e.g. gir1.2-glib-2.0: gobject-introspection
     * in 22.04, glib2.0 in 24.04).
     *
     * @return array{0:?string, 1:string}
     */
    public function sourceInfo(string $binary, ?string $eco = null): array
    {
        if (DistroCatalog::isUpstreamTracking($binary) || preg_match('/^[a-z0-9][a-z0-9.+\-]{0,99}$/', $binary) !== 1) {
            return [null, ''];
        }
        if ($eco !== null && isset($this->apt['ecos'][$eco]['b'][$binary])) {
            return [$this->apt['ecos'][$eco]['b'][$binary][2], 'repo'];
        }
        if ($eco !== null && isset($this->data['bins'][$eco][$binary])) {
            return [(string) $this->data['bins'][$eco][$binary], 'release'];
        }
        $static = DistroCatalog::staticSourceOf($binary);
        if ($static !== null) {
            return [$static, 'static'];
        }
        if (isset($this->learnedAll[$binary])) {
            return [$this->learnedAll[$binary], 'other'];
        }
        if ($eco === null) {
            // no release given (overview: which names are Debian packages at all)
            foreach ((array) ($this->apt['ecos'] ?? []) as $e) {
                if (isset($e['b'][$binary])) {
                    return [$e['b'][$binary][2], 'repo'];
                }
            }
        }
        return [null, ''];
    }

    /** Do the package lists of this release exist? */
    public function hasRepo(?string $eco): bool
    {
        return $eco !== null && ($this->apt['ecos'][$eco]['at'] ?? 0) > 0;
    }

    /**
     * Newest version of a binary package in the archive of a release: [version, pocket] or null.
     *
     * @return array{0:string, 1:string}|null
     */
    public function repoNewest(string $binary, ?string $eco): ?array
    {
        $row = $eco !== null ? ($this->apt['ecos'][$eco]['b'][$binary] ?? null) : null;
        return $row === null ? null : [$row[0], $row[1]];
    }

    /**
     * Is the package NOT in the package lists of this release? Only certain
     * when the lists are complete and the name was in the filter when they
     * were reduced (names of GLPI). Ubuntu: only main and universe are loaded.
     */
    public function repoAbsent(string $binary, ?string $eco): bool
    {
        return $eco !== null && !empty($this->apt['ecos'][$eco]['complete']) && isset($this->apt['names'][$binary])
            && !isset($this->apt['ecos'][$eco]['b'][$binary]);
    }

    /**
     * Is this installed version NOT from the archive of the release? True when the
     * package lists of the release are loaded and the package is not in them (lists complete,
     * name filtered), or the installed version is newer than the newest of the archive, or has
     * another epoch - e.g. glpi-agent installed by hand from GitHub. Such a package gets no
     * archive verdict; it is compared like other software (never red).
     */
    public function outsideArchive(string $binary, string $version, ?string $eco): bool
    {
        if (!$this->hasRepo($eco) || !DpkgVersion::isValid($version)) {
            return false;
        }
        $own    = self::ecoRelease((string) $eco);
        $marker = DistroCatalog::releaseMarker($version);
        if ($own !== null && $marker !== null && $marker['family'] === $own['family']) {
            return false; // the version names a release of this family: handled as left-over / own package
        }
        $row = $this->repoNewest($binary, $eco);
        if ($row === null) {
            return $this->repoAbsent($binary, $eco);
        }
        if (self::epoch($version) !== self::epoch($row[0])) {
            return true;
        }
        return (DpkgVersion::compare($version, $row[0]) ?? 0) > 0;
    }

    /** Newest version in Ondřej Surý's repository for this release, null = unknown. */
    public function suryNewest(string $binary, string $eco): ?string
    {
        return $this->apt['sury'][$eco]['b'][$binary] ?? null;
    }

    /** Has the Sury list of this release been loaded? */
    public function hasSury(string $eco): bool
    {
        return ($this->apt['sury'][$eco]['at'] ?? 0) > 0 && isset($this->apt['names']) && $this->apt['names'] !== [];
    }

    /** Is the name known to any package list (for the overview split)? */
    public function repoKnows(string $binary): bool
    {
        foreach ((array) ($this->apt['ecos'] ?? []) as $e) {
            if (isset($e['b'][$binary])) {
                return true;
            }
        }
        return false;
    }

    /**
     * Rating by the package list alone - for packages without security
     * data: is there a newer version in the archive of the release?
     * 'current' = installed is the newest; 'update' = newer one exists;
     * 'newer' = installed is newer than the archive (another source);
     * null = no list / not in it / other epoch.
     *
     * @return array{state:string, newest:string, pocket:string}|null
     */
    public function rateByRepo(string $binary, string $version, ?string $eco): ?array
    {
        $row = $this->repoNewest($binary, $eco);
        if ($row === null || !DpkgVersion::isValid($version) || self::epoch($version) !== self::epoch($row[0])) {
            return null;
        }
        $c = DpkgVersion::compare($version, $row[0]);
        if ($c === null) {
            return null;
        }
        return ['state' => $c === 0 ? 'current' : ($c < 0 ? 'update' : 'newer'), 'newest' => $row[0], 'pocket' => $row[1]];
    }

    /**
     * @param array{family:string, key:?string, label:string, eol:?string, based_on:?string}|null $release DistroCatalog::release()
     * @return array<string, mixed>
     */
    public function rate(string $binary, string $version, ?array $release): array
    {
        $eco = $release['key'] ?? null;
        $out = [
            'state' => self::OS, 'source' => null, 'eco' => $eco, 'label' => $release['label'] ?? null, 'eol' => $release['eol'] ?? null,
            'missing' => [], 'open' => [], 'severity' => Cvss::NONE, 'max' => null, 'kev' => 0, 'update_to' => null, 'unjudged' => 0,
        ];
        if ($release === null || !in_array($release['family'], ['ubuntu', 'debian'], true)) {
            return $out;
        }
        $esm = str_starts_with((string) $eco, 'Ubuntu:') && preg_match('/esm\d/i', $version) === 1;
        if ($eco === null) {
            $out['state'] = self::RELEASE;
            return $out;
        }
        if ($release['eol'] !== null && $this->today() > $release['eol']) {
            $out['state'] = $esm ? self::ESM : self::EOL;
            return $out;
        }
        if (!DistroCatalog::isCoveredEcosystem($eco)) {
            $out['state'] = self::RELEASE;
            return $out;
        }
        if (!DpkgVersion::isValid($version)) {
            $out['state'] = self::UNREADABLE;
            return $out;
        }
        [$src, $how] = $this->sourceInfo($binary, $eco);
        $out['source'] = $src;
        $repoRow = $this->repoNewest($binary, $eco);
        if ($repoRow !== null) {
            $out['repo_newest'] = $repoRow[0];
            $out['repo_pocket'] = $repoRow[1];
        }
        // not in the package lists of this release at all
        if ($this->repoAbsent($binary, $eco)) {
            $own    = self::ecoRelease($eco);
            $marker = DistroCatalog::releaseMarker($version);
            if ($own === null || $marker === null || $marker['family'] !== $own['family'] || $marker['num'] !== $own['num']) {
                $out['state']   = self::FOREIGN;
                $out['from']    = $marker['label'] ?? null;
                $out['older']   = $own !== null && $marker !== null && $marker['family'] === $own['family'] && version_compare($marker['num'], $own['num'], '<');
                $out['foreign'] = 'repo';
                return $out;
            }
        }
        if ($src === null) {
            $out['state'] = self::NODATA;
            return $out;
        }
        if (!DistroCatalog::fitsSource($src, $version)) {
            $out['state'] = self::NOFIT; // e.g. APCu 5.1.28 named "php8.2-apcu": never the PHP 8.2 fixes
            return $out;
        }
        $pair = $eco . '|' . $src;
        if (!isset($this->data['checked'][$pair])) {
            // a source only the package lists name is never downloaded: no data, not "pending"
            $out['state'] = isset($this->data['skipped'][$pair]) || !isset($this->known[$src]) ? self::NODATA : self::PENDING;
            return $out;
        }
        $entries = $this->data['pairs'][$pair] ?? null;
        if ($entries === null || $entries === []) {
            // no record at all: either no CVE ever, or the package is built
            // from another source in this release - not provable, so no verdict
            $out['state'] = self::NODATA;
            return $out;
        }
        $ownVersion = isset($this->data['mismatch'][$binary]);
        if ($how === 'other' && ($ownVersion || !$this->lineFits($version, $entries))) {
            // the source is only known from ANOTHER release (libtalloc2: samba in 24.04, own
            // source talloc in 22.04). Without a fitting version line it says nothing about this
            // package here - no verdict, and never "not built here" (that rule needs this release's data).
            $out['state'] = self::NODATA;
            return $out;
        }
        if ($ownVersion && !str_starts_with($eco, 'Ubuntu:')) {
            $out['state'] = self::BINVER;
            return $out;
        }
        $foreign = $this->foreign($binary, $version, $eco, $src, $entries, $ownVersion, $repoRow !== null, $how);
        if ($foreign !== null) {
            $out['state']   = self::FOREIGN;
            $out['from']    = $foreign['from'];
            $out['older']   = $foreign['older'];
            $out['foreign'] = $foreign['why'];
            return $out;
        }

        $judged = 0;
        foreach ($entries as $cve => $e) {
            [$ranges, $word, $score, $pro, $bv] = $e;
            $score ??= ($this->score)((string) $cve);
            $hit = $this->affected($binary, $version, $ranges, $bv, $ownVersion);
            if ($hit === null) {
                $out['unjudged']++;
                continue;
            }
            $judged++;
            if ($hit === false) {
                continue;
            }
            $band  = self::band($word, $score);
            $isKev = isset($this->kev[$cve]);
            $row   = ['cve' => (string) $cve, 'fixed' => $hit === true ? null : $hit, 'word' => $word, 'score' => $score,
                      'severity' => $band, 'kev' => $isKev, 'pro' => (bool) $pro];
            // "missing" only when the archive of this release really offers the fix
            $unpublished = $hit !== true && $repoRow !== null && !$ownVersion && (DpkgVersion::compare($repoRow[0], $hit) ?? 0) < 0;
            $row['unpublished'] = $unpublished;
            if ($hit !== true && !($pro && !$esm) && !$unpublished) {
                $out['missing'][] = $row;
            } else {
                $out['open'][] = $row;
            }
        }
        if ($judged === 0) {
            $out['state'] = self::BINVER;
            return $out;
        }
        $sort = static fn (array $a, array $b): int => [(int) $b['kev'], Cvss::rank($b['severity']), $b['score'] ?? -1, $b['cve']]
            <=> [(int) $a['kev'], Cvss::rank($a['severity']), $a['score'] ?? -1, $a['cve']];
        usort($out['missing'], $sort);
        usort($out['open'], $sort);

        foreach ($out['missing'] as $m) {
            if (Cvss::rank($m['severity']) > Cvss::rank($out['severity'])) {
                $out['severity'] = $m['severity'];
            }
            if ($m['score'] !== null && ($out['max'] === null || $m['score'] > $out['max'])) {
                $out['max'] = $m['score'];
            }
            if ($out['update_to'] === null || (DpkgVersion::compare((string) $m['fixed'], $out['update_to']) ?? 0) > 0) {
                $out['update_to'] = (string) $m['fixed'];
            }
        }
        $out['kev']   = count(array_filter([...$out['missing'], ...$out['open']], static fn (array $r): bool => $r['kev']));
        $out['state'] = $out['missing'] !== [] ? self::MISSING : self::OK;
        return $out;
    }

    /**
     * Is the installed package a package of THIS release?
     *
     * The fix versions of a release only describe the versions that release
     * ships. Other scanners show what goes wrong otherwise (vuls issue #1727:
     * libssl1.1 left over on Debian 12 got CVEs of OpenSSL 3). Evidence, the
     * first that applies decides:
     *  1. the version names a release ("+deb11u5", "~18.04.23") - like
     *     debsecan, which trusts the official version numbers: another
     *     release => foreign, this release => it belongs here
     *  2. Ubuntu: the binary packages this source builds in this release are
     *     known from Ubuntu's own fix lists - the package is not one of them
     *  3. the upstream version line (first number) is OLDER than the line of
     *     the newest fix of this release (1.1.1n vs 3.0.x). Lines that are
     *     dates (20240910) are not compared.
     *
     * @param array<string, list<mixed>> $entries
     * @return array{from:?string, older:bool, why:string}|null null = belongs here, or cannot tell
     */
    private function foreign(string $binary, string $version, string $eco, string $src, array $entries, bool $ownVersion, bool $inRepo = false, string $how = ''): ?array
    {
        $own    = self::ecoRelease($eco);
        $marker = DistroCatalog::releaseMarker($version);
        if ($own !== null && $marker !== null && $marker['family'] === $own['family']) {
            if ($marker['num'] === $own['num']) {
                return null;
            }
            return ['from' => $marker['label'], 'older' => version_compare($marker['num'], $own['num'], '<'), 'why' => 'marker'];
        }
        if ($inRepo) {
            return null; // the package list of this release has the package - no guessing
        }
        $newest = null;
        foreach ($entries as $e) {
            foreach ((array) $e[0] as $r) {
                $fix = $r[1] ?? ($r[2] ?? null); // binaries with an own version (bv) never reach the line check
                if ($fix !== null && DpkgVersion::isValid((string) $fix)
                    && ($newest === null || (DpkgVersion::compare((string) $fix, $newest) ?? 0) > 0)) {
                    $newest = (string) $fix;
                }
            }
        }
        $older = $newest !== null && (DpkgVersion::compare($version, $newest) ?? 0) < 0;
        if (str_starts_with($eco, 'Ubuntu:') && $how !== 'other') {
            $built = [];
            foreach ((array) ($this->data['bins'][$eco] ?? []) as $b => $s) {
                if ((string) $s === $src) {
                    $built[(string) $b] = true;
                }
            }
            foreach ($entries as $e) {
                foreach (array_keys((array) ($e[4] ?? [])) as $b) {
                    $built[(string) $b] = true;
                }
            }
            if (count($built) >= 2 && !isset($built[$binary])) {
                return ['from' => null, 'older' => $older || $newest === null, 'why' => 'binary'];
            }
        }
        if ($newest !== null && !$ownVersion && self::versionedName($binary)) {
            $mi = self::line($version);
            $mf = self::line($newest);
            // only an OLDER line: a release may ship a newer line than its oldest records
            // (Debian 13 ships OpenSSH 10, its newest fix may still be a 9.x fix from before the release)
            if ($mi !== null && $mf !== null && $mi < $mf) {
                return ['from' => null, 'older' => true, 'why' => 'line'];
            }
        }
        return null;
    }

    /**
     * Does the installed version belong to the version line of the newest fix
     * of these records? (for sources learned from another release)
     *
     * @param array<string, list<mixed>> $entries
     */
    private function lineFits(string $version, array $entries): bool
    {
        $newest = null;
        foreach ($entries as $e) {
            foreach ((array) $e[0] as $r) {
                $fix = $r[1] ?? ($r[2] ?? null);
                if ($fix !== null && DpkgVersion::isValid((string) $fix)
                    && ($newest === null || (DpkgVersion::compare((string) $fix, $newest) ?? 0) > 0)) {
                    $newest = (string) $fix;
                }
            }
        }
        $a = self::upstreamLine($version);
        $b = $newest !== null ? self::upstreamLine($newest) : null;
        return $a !== null && $a === $b;
    }

    /** "1.72.0-1" => "1.72", "2.80.0-6ubuntu3" => "2.80"; null if unreadable. */
    private static function upstreamLine(string $version): ?string
    {
        $p = DpkgVersion::parse($version);
        if ($p === null || preg_match('/^(\d{1,4})(?:\.(\d{1,4}))?/', (string) $p[1], $m) !== 1) {
            return null;
        }
        return $m[1] . '.' . ($m[2] ?? '');
    }

    /**
     * Does the package name carry a version ("libssl1.1", "libprocps8",
     * "libldap-2.4-2", "libssl3t64")? Only such packages change their name
     * with a new major version and can stay behind after an upgrade. A plain
     * name (docker.io, openssh-client) is upgraded in place; a distribution
     * may even ship a new major in a stable release (Ubuntu docker.io 20.10
     * -> 27.x), so an old line there means "not updated", not "foreign".
     */
    private static function versionedName(string $binary): bool
    {
        return preg_match('/\d(?:t64)?$/', $binary) === 1;
    }

    /** First number of the upstream version ("1:8.9p1" => 8); null for dates and unreadable versions. */
    private static function line(string $version): ?int
    {
        $p = DpkgVersion::parse($version);
        if ($p === null || preg_match('/^(\d{1,3})(?!\d)/', (string) $p[1], $m) !== 1) {
            return null;
        }
        return (int) $m[1];
    }

    /** "Debian:12" => debian/12, "Ubuntu:22.04:LTS" => ubuntu/22.04 */
    private static function ecoRelease(string $eco): ?array
    {
        if (preg_match('/^Debian:(\d{1,2})$/', $eco, $m) === 1) {
            return ['family' => 'debian', 'num' => (string) (int) $m[1]];
        }
        if (preg_match('/^Ubuntu:(\d{2}\.\d{2})(?::|$)/', $eco, $m) === 1) {
            return ['family' => 'ubuntu', 'num' => $m[1]];
        }
        return null;
    }

    /**
     * Is $version affected? false = no, true = yes and no fix in this
     * release, string = yes, fixed in this version, null = cannot be judged.
     *
     * @param list<array{0:string, 1:?string, 2:?string}> $ranges
     * @param array<string, string>                        $bv binary fix versions (Ubuntu)
     */
    private function affected(string $binary, string $version, array $ranges, array $bv, bool $ownVersion): bool|string|null
    {
        $result = false;
        foreach ($ranges as [$intro, $fixed, $last]) {
            if ($fixed !== null) {
                if (isset($bv[$binary])) {
                    $fixed = $bv[$binary];      // Ubuntu: exact version of THIS binary package
                } elseif ($ownVersion) {
                    return null;                // own binary version, but no binary fix version listed
                }
                $ce = DpkgVersion::compare($version, $fixed);
                if ($ce === null || self::epoch($version) !== self::epoch($fixed)) {
                    return null;                // e.g. "1:2.39" (bsdutils) vs "2.39" (util-linux)
                }
                if ($ce >= 0) {
                    continue;                   // installed version contains the fix
                }
            } elseif ($last !== null) {
                $cl = DpkgVersion::compare($version, $last);
                if ($cl === null) {
                    return null;
                }
                if ($cl > 0) {
                    continue;
                }
            }
            if ($intro !== '0') {
                $ci = DpkgVersion::compare($version, $intro);
                if ($ci === null) {
                    return null;
                }
                if ($ci < 0) {
                    continue;
                }
            }
            if ($fixed !== null) {
                return $fixed;
            }
            $result = true;
        }
        return $result;
    }

    private static function epoch(string $version): int
    {
        return DpkgVersion::parse($version)[0] ?? -1;
    }

    /** Worse of the distribution's word and the CVSS band. */
    public static function band(?string $word, ?float $score): string
    {
        $w = $word !== null ? (self::WORD_BAND[$word] ?? Cvss::NONE) : Cvss::NONE;
        $s = Cvss::severity($score);
        return Cvss::rank($w) >= Cvss::rank($s) ? $w : $s;
    }

    private function today(): string
    {
        return gmdate('Y-m-d', $this->now);
    }
}
