<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Rates one installed version.
 *
 *  green  "current"   newest known version (or newer), shown as "Up to date"
 *  yellow "outdated"  newer version exists, but the release line is still supported
 *  red    "eol"       release line is end-of-life, or older than every known line
 *  red    "below_min" older than the minimum version chosen by the user
 *  red    "security"  newer version exists and the product is security relevant
 *                     (every update of it ships security fixes, e.g. Java, browsers);
 *                     set by ReportBuilder, see Settings 'security_patterns'
 *  orange "current_vuln" newest known version, but a serious known vulnerability
 *                     (CVSS >= 7.0 or actively exploited) is still open and no
 *                     fix is known; set by ReportBuilder from the CVE scan
 *  grey   "unknown"   version cannot be read
 *
 * Without endoflife.date data the newest version found in GLPI is used as the
 * reference (source "inventory"), so the report still works for every product.
 *
 * "no verdict without evidence":
 *  - a release line that endoflife.date knows WITHOUT an exact newest version
 *    (e.g. Chrome: only "158", "157") is never "outdated" by itself: the newest
 *    version of that line found in GLPI is the reference, marked "weak"
 *  - every result tells whether its reference is weak (inventory) and the date
 *    of the reference release (ref_date), so ReportBuilder can apply the grace
 *    period; a weak reference never leads to a red status
 */
final class VersionEvaluator
{
    public const CURRENT   = 'current';
    public const OUTDATED  = 'outdated';
    public const EOL       = 'eol';
    public const BELOW_MIN = 'below_min';
    public const SECURITY  = 'security';
    public const UNKNOWN   = 'unknown';
    public const CURRENT_VULN = 'current_vuln';
    /** an administrator accepted the risk until a date (see Exceptions); set by ReportBuilder */
    public const ACCEPTED  = 'accepted';

    /** Statuses shown in red. */
    public const RED = [self::EOL, self::BELOW_MIN, self::SECURITY];

    /** Traffic light colour per status (Tabler colour names). */
    public const COLORS = [
        self::CURRENT   => 'success',
        self::CURRENT_VULN => 'orange',
        self::OUTDATED  => 'warning',
        self::EOL       => 'danger',
        self::BELOW_MIN => 'danger',
        self::SECURITY  => 'danger',
        self::ACCEPTED  => 'info',
        self::UNKNOWN   => 'secondary',
    ];

    private ?string $latestOverall = null;
    private ?string $latestOverallDate = null;

    /** @var list<string> normalized versions installed in GLPI (same family) */
    private array $seen = [];

    /** @var list<string>|null versions of the same product line as the version being rated */
    private ?array $peers = null;

    /** @var list<array<string, mixed>> releases sorted by length of name desc */
    private array $releases = [];

    /**
     * @param array<string, mixed>|null $product    endoflife.date product (see EolClient)
     * @param string|null               $newestSeen highest version installed in GLPI
     * @param string|null               $minVersion user supplied minimum version (null = auto)
     * @param list<string>              $seen       all versions installed in GLPI (for lines without exact data)
     */
    public function __construct(
        private ?array $product,
        private ?string $newestSeen = null,
        private ?string $minVersion = null,
        array $seen = [],
    ) {
        foreach ($seen as $s) {
            $n = self::normalize((string) $s);
            if ($n !== null) {
                $this->seen[] = $n;
            }
        }
        if ($product !== null) {
            foreach ((array) ($product['releases'] ?? []) as $release) {
                $this->releases[] = $release;
                $latest = self::normalize((string) ($release['latest'] ?? ''));
                if ($latest !== null && ($this->latestOverall === null || version_compare($latest, $this->latestOverall, '>'))) {
                    $this->latestOverall     = $latest;
                    $this->latestOverallDate = self::cleanDate($release['latestDate'] ?? null);
                }
            }
            // Longest cycle name first so "8.6" wins over "8" for version "8.6.9".
            usort($this->releases, static fn ($a, $b) => strlen((string) $b['name']) <=> strlen((string) $a['name']));
        }
        $this->newestSeen = $newestSeen !== null ? self::normalize($newestSeen) : null;
        $this->minVersion = $minVersion !== null ? self::normalize($minVersion) : null;
    }

    public function hasEolData(): bool
    {
        return $this->releases !== [];
    }

    /** Reference version shown as "latest". */
    public function getLatest(): ?string
    {
        return $this->latestOverall ?? $this->newestSeen;
    }

    /** Release date (Y-m-d) of the overall newest version, if the source has it. */
    public function getLatestDate(): ?string
    {
        return $this->latestOverallDate;
    }

    public function getSource(): string
    {
        return $this->latestOverall !== null ? 'endoflife' : 'inventory';
    }

    /**
     * Upgrades "outdated" to "security" for security relevant products.
     */
    public static function applySecurity(array $result): array
    {
        if ($result['status'] === self::OUTDATED) {
            $result['status'] = self::SECURITY;
            $result['color']  = self::COLORS[self::SECURITY];
        }
        return $result;
    }

    /**
     * Marks an up-to-date version whose serious vulnerability is still open
     * ("up to date, but vulnerable"): only "current" is changed, every other
     * status keeps its own (stronger) meaning.
     */
    public static function applyOpenVuln(array $result): array
    {
        if ($result['status'] === self::CURRENT) {
            $result['status'] = self::CURRENT_VULN;
            $result['color']  = self::COLORS[self::CURRENT_VULN];
        }
        return $result;
    }

    /**
     * Distribution package suffix of a version ("11.0.28+6-1~deb11u1" ->
     * "+6-1~deb11u1"), or '' when the version is a plain upstream version.
     */
    public static function suffix(string $version): string
    {
        $upstream = self::normalize($version);
        if ($upstream === null) {
            return '';
        }
        $pos = strpos($version, $upstream);
        return $pos === false ? '' : trim(substr($version, $pos + strlen($upstream)));
    }

    /**
     * True for Linux distribution packages (Debian, Ubuntu, RHEL, Fedora, SUSE...).
     * Their maintainers often back-port security fixes without changing the
     * upstream version number.
     */
    /**
     * version of a Linux package with a revision ("2.3.1-1", "1:2.38.1-5", "2018.04.16-0-1"),
     * not a date ("2024-01-15").
     */
    public static function isPackageVersion(string $version): bool
    {
        $version = trim($version);
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $version) === 1) {
            return false;
        }
        return preg_match('/^(?:\d+:)?\d[0-9A-Za-z.+~-]*-\d[0-9A-Za-z.+~]*$/', $version) === 1;
    }

    public static function isDistroPackage(string $version): bool
    {
        return (bool) preg_match('/(deb\d+u\d+|~bpo|ubuntu|\.el\d|\.fc\d|\+dfsg|\.suse|-\d+\.mga\d|~\d{2}\.\d{2})/i', $version);
    }

    /**
     * Extracts the leading numeric version ("128.5.0esr" -> "128.5.0",
     * "v1.21 (x64)" -> "1.21"). Returns null when there is no number.
     */
    public static function normalize(string $version): ?string
    {
        // Debian / RPM epoch "2:8.2.7-1": the part before the colon is not a version
        $version = (string) preg_replace('/^\d+:(?=\d)/', '', $version);
        // Java "8u511" (endoflife.date, Oracle) is 8.0.511, not 8
        if (preg_match('/^(?:jdk|jre)?[-_ ]?(\d+)u(\d+)\b/i', trim($version), $m) === 1) {
            return $m[1] . '.0.' . $m[2];
        }
        if (preg_match('/\d+(?:\.\d+)*/', $version, $m) !== 1) {
            return null;
        }
        return $m[0];
    }

    /**
     * weak     = the reference is only the newest version found in GLPI (never red)
     * ref_date = release date of the reference version (Y-m-d), null if unknown
     *
     * @return array{status:string, color:string, latest:?string, cycle:?string, cycle_latest:?string, eol_from:?string, source:string, weak:bool, ref_date:?string}
     */
    public function evaluate(string $installed, ?array $peers = null): array
    {
        $v      = self::normalize($installed);
        $this->peers = null;
        if ($peers !== null) {
            $this->peers = [];
            foreach ($peers as $p) {
                $n = self::normalize((string) $p);
                if ($n !== null) {
                    $this->peers[] = $n;
                }
            }
        }
        $result = [
            'status'   => self::UNKNOWN,
            'color'    => self::COLORS[self::UNKNOWN],
            'latest'   => $this->getLatest(),
            'cycle'    => null,
            'cycle_latest' => null,
            'eol_from' => null,
            'source'   => $this->getSource(),
            'weak'     => $this->latestOverall === null,
            'ref_date' => $this->latestOverallDate,
        ];
        if ($v === null) {
            return $result;
        }

        $status = $this->rate($v, $result);
        if (!empty($result['weak']) && in_array($status, [self::CURRENT, self::OUTDATED], true)) {
            // the update target of a weak comparison is the reference of THIS version (same numbering)
            $result['latest'] = $this->weakReference($v) ?? $v;
        }

        if ($this->minVersion !== null && version_compare($v, $this->minVersion, '<')) {
            $status = self::BELOW_MIN;
        }
        $result['status'] = $status;
        $result['color']  = self::COLORS[$status];
        return $result;
    }

    private function rate(string $v, array &$result): string
    {
        if ($this->hasEolData()) {
            $cycle = $this->findCycle($v);
            if ($cycle !== null) {
                $result['cycle']    = (string) $cycle['name'];
                $result['eol_from'] = $cycle['eolFrom'] ?? null;
                $cycleLatest        = self::normalize((string) ($cycle['latest'] ?? ''));
                $result['cycle_latest'] = $cycleLatest;
                if (!empty($cycle['isEol'])) {
                    $result['weak'] = false; // the end of a line is a fact of the source
                    // the newest version of a dead line is no update target ("ansible-core 2.17.14
                    // -> 2.17.14"): show the newest version of the product, marked as a new line
                    $result['line_ended']   = true;
                    $result['line_latest']  = $cycleLatest;
                    $result['cycle_latest'] = null;
                    return self::EOL;
                }
                if ($this->latestOverall !== null && self::compareTrimmed($v, $this->latestOverall) >= 0) {
                    $result['weak'] = false;
                    return self::CURRENT;
                }
                if ($cycleLatest === null) {
                    // The source knows the line but not its newest version (e.g. Chrome
                    // "158"): no evidence for "outdated". Compare with the newest version
                    // of this line found in GLPI instead - a weak reference (never red).
                    $inLine = $this->newestSeenIn($cycle);
                    $result['cycle_latest'] = $inLine;
                    $result['source']       = 'inventory';
                    $result['weak']         = true;
                    $result['ref_date']     = null;
                    return $inLine === null || self::compareTrimmed($v, $inLine) >= 0 ? self::CURRENT : self::OUTDATED;
                }
                $result['weak']     = false;
                $result['ref_date'] = self::cleanDate($cycle['latestDate'] ?? null);
                if (self::compareTrimmed($v, $cycleLatest) >= 0) {
                    // newest patch of a still supported (e.g. LTS/ESR) line
                    return self::CURRENT;
                }
                return self::OUTDATED;
            }
            if ($this->latestOverall !== null && self::compareTrimmed($v, $this->latestOverall) >= 0) {
                return self::CURRENT;
            }
            // Older than the oldest tracked release line: consider it end-of-life.
            $oldest = $this->oldestCycle();
            if ($oldest !== null && version_compare($v, $oldest, '<')) {
                $result['weak'] = false;
                return self::EOL;
            }
            if ($this->latestOverall === null) {
                // lines without exact versions and a version outside of them: weak reference only
                $result['weak']     = true;
                $result['source']   = 'inventory';
                $result['ref_date'] = null;
                $ref = $this->weakReference($v);
                return $ref === null || self::compareTrimmed($v, $ref) >= 0 ? self::CURRENT : self::OUTDATED;
            }
            return self::OUTDATED;
        }

        if ($this->newestSeen !== null) {
            $result['weak']     = true;
            $result['ref_date'] = null;
            $ref = $this->weakReference($v);
            return $ref === null || self::compareTrimmed($v, $ref) >= 0 ? self::CURRENT : self::OUTDATED;
        }
        return self::UNKNOWN;
    }

    /**
     * Newest version found in GLPI that can be compared with $v: of the same product line
     * (peers, see ReportBuilder::nameLine) and of the same numbering. Windows system
     * components (MSIX / AppX) use a second numbering beside the normal one: the copy that
     * comes with Windows counts from the build ("1000.26100.7171.0", "8000.800.1936.100"),
     * the Store copy from its own release ("16.0.20625.20108", "2.8"). Such a version is no
     * update of the other one.
     */
    private function weakReference(string $v): ?string
    {
        $best = null;
        foreach ($this->peers ?? $this->seen as $s) {
            if (self::otherNumbering($v, $s)) {
                continue;
            }
            if ($best === null || self::compareTrimmed($s, $best) > 0) {
                $best = $s;
            }
        }
        return $best;
    }

    /**
     * version_compare without trailing zero parts: the MSI writes "26.06.00.0", the EXE "26.06" -
     * the same release (version_compare alone calls "26.06" older).
     */
    public static function compareTrimmed(string $a, string $b): int
    {
        $trim = static fn (string $x): string => (string) preg_replace('/(?:\.0+)+$/', '', $x);
        return version_compare($trim($a), $trim($b));
    }

    /**
     * True when $other is in another numbering than $v:
     *  - a Windows build numbering (10.0.<build>, or a Windows build as second number:
     *    10.0.26100.8737, 44.19041.1266.0, 1000.26100.7171.0) is comparable only with the same build;
     *  - otherwise its first number is at least 100 and more than ten times the first number
     *    of $v (16 -> 1000, 2 -> 8000; but 9 -> 24 or 26288 -> 26304 stay comparable).
     */
    public static function otherNumbering(string $v, string $other): bool
    {
        $wa = self::windowsBuild($v);
        $wb = self::windowsBuild($other);
        if ($wa !== null || $wb !== null) {
            return $wa !== $wb;
        }
        $a = (int) explode('.', $v, 2)[0];
        $b = (int) explode('.', $other, 2)[0];
        [$lo, $hi] = $a <= $b ? [$a, $b] : [$b, $a];
        return $hi >= 100 && $hi > 10 * max(1, $lo);
    }

    /**
     * Build key when the version counts from a Windows build (Windows 10 / 11 builds
     * 10240 - 29999, at least three numbers): 10.0.26100.8737 -> "10.0.26100",
     * 44.22621.1992.0 -> "44.22621"; null for other versions (Teams 26288.2004 has the build
     * number first, Xaml 2.52012 is no build).
     */
    public static function windowsBuild(string $v): ?string
    {
        $p = explode('.', $v);
        if (count($p) < 3) {
            return null;
        }
        $first = (int) $p[0];
        $isBuild = static fn (int $n): bool => $n >= 10240 && $n <= 29999;
        if ($first === 10 && (int) $p[1] === 0 && $isBuild((int) $p[2])) {
            return '10.0.' . (int) $p[2]; // Windows version itself: 10.0.26100.8737
        }
        return $first <= 1000 && $isBuild((int) $p[1]) ? $first . '.' . (int) $p[1] : null;
    }

    /** Newest installed version that belongs to the given release line. */
    private function newestSeenIn(array $cycle): ?string
    {
        $name = self::normalize((string) ($cycle['name'] ?? ''));
        if ($name === null) {
            return null;
        }
        $best = null;
        foreach ($this->seen as $s) {
            if (($s === $name || str_starts_with($s, $name . '.')) && ($best === null || version_compare($s, $best, '>'))) {
                $best = $s;
            }
        }
        return $best;
    }

    private static function cleanDate(mixed $value): ?string
    {
        return is_string($value) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $value) === 1 ? $value : null;
    }

    private function findCycle(string $v): ?array
    {
        foreach ($this->releases as $release) {
            $name = self::normalize((string) $release['name']);
            if ($name === null) {
                continue;
            }
            if ($v === $name || str_starts_with($v, $name . '.')) {
                return $release;
            }
        }
        return null;
    }

    private function oldestCycle(): ?string
    {
        $oldest = null;
        foreach ($this->releases as $release) {
            $name = self::normalize((string) $release['name']);
            if ($name !== null && ($oldest === null || version_compare($name, $oldest, '<'))) {
                $oldest = $name;
            }
        }
        return $oldest;
    }
}
