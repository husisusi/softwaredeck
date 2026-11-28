<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Rates an installed browser version against the vendor's own version list
 * (VendorFeed). Pure logic, no I/O, so it can be unit tested.
 *
 * Rules (see README "Rating rules"):
 *  - "current"  = no newer version of the same channel exists, except a
 *                 parallel ("twin") build: Chrome ships two builds of one
 *                 release at the same time (158.0.8127.88 and .89); a newer
 *                 build of the same build number, at most TWIN_PATCH_DIFF
 *                 higher in the last number, that started within two days of
 *                 the installed one is the same release. A quick
 *                 security respin (.88 -> .110 the next day) is NOT a twin.
 *  - "outdated" = a newer release exists; "since" is the start of the FIRST
 *                 newer release (Edge: of the newest one, the list has no history),
 *                 so the caller can apply the grace period.
 *  - Platform: Linux packages (google-chrome-stable, microsoft-edge-stable)
 *    are compared with the Linux list, everything else with Windows; a build
 *    that only exists in the Mac list is compared with the Mac list.
 *  - Extended Stable: a version on the major of the extended channel is
 *    compared with that channel. Without extended data an older major is
 *    "outdated" but marked no_red (it could be a correct Extended Stable).
 *  - Chrome rollout: only FULLY rolled out versions (fraction 1, what
 *    the Chrome Enterprise download / MSI has) are the reference and can make
 *    an installation outdated; "since" is the start of the full rollout. A
 *    version that is still rolled out in steps (Early Stable, staged security
 *    update) never makes anything outdated; installed, it is up to date
 *    (reason "early_stable" for a new major, else "staged"). A list without any fully rolled out version gives no
 *    verdict. Edge lists have no rollout data: every entry counts as full.
 *  - Lists whose newest fully rolled out release is older than STALE_DAYS are not used.
 *  - Version numbers with less than four parts are "unknown" (not precise).
 *
 * The cache files are re-validated here: a manipulated file cannot inject
 * anything but version numbers and times.
 */
final class VendorRating
{
    public const STALE_DAYS   = 45;
    public const TWIN_SECONDS = 172800; // 2 days
    /** Twin builds differ only by one or two in the last number (.88/.89, .36/.37); a respin differs by more. */
    public const TWIN_PATCH_DIFF = 2;

    /** Products with a vendor list: key => GLPI name pattern, Linux package pattern, vendor. */
    public const PRODUCTS = [
        'chrome' => [
            'label'  => 'Google Chrome',
            'vendor' => 'Google',
            'match'  => '^(?:google\s+chrome|google-chrome(?:-stable)?)$',
            'linux'  => '^google-chrome',
        ],
        'edge' => [
            'label'  => 'Microsoft Edge',
            'vendor' => 'Microsoft',
            'match'  => '^(?:microsoft[\s-]edge(?:-stable)?(?:\s+\(.*\))?)$',
            'linux'  => '^microsoft-edge',
        ],
    ];

    /**
     * product => "platform/channel" => versions, newest first:
     * [version, first start, full rollout start (0 = still staged), share in per mille]
     *
     * @var array<string, array<string, list<array{0:string,1:int,2:int,3:int}>>>
     */
    private array $lists = [];

    /**
     * @param array<string, array<string, mixed>> $snapshot VendorFeed::snapshot()
     */
    public function __construct(array $snapshot, private int $now)
    {
        foreach (VendorFeed::CHROME_LISTS as [$platform, $channel]) {
            $items = $snapshot['chrome-' . $platform . '-' . $channel] ?? null;
            // cache files of the older format have no rollout data: not used (no verdict) until downloaded again
            $list  = is_array($items) && ($items['format'] ?? null) === VendorFeed::CHROME_FORMAT
                ? self::cleanList($items['versions'] ?? null, true) : [];
            if ($list !== []) {
                $this->lists['chrome'][$platform . '/' . $channel] = $list;
            }
        }
        $edge = $snapshot['edge'] ?? null;
        if (is_array($edge)) {
            foreach (['stable', 'extended'] as $channel) {
                foreach (['win', 'mac', 'linux'] as $platform) {
                    $list = self::cleanList($edge[$channel][$platform] ?? null, false);
                    if ($list !== []) {
                        // Edge "win" is stored under the same key as Chrome's "win64"
                        $this->lists['edge'][($platform === 'win' ? 'win64' : $platform) . '/' . $channel] = $list;
                    }
                }
            }
        }
    }

    /** Product key ("chrome", "edge") for a GLPI software name, or null. */
    public static function productOf(string $name): ?string
    {
        $name = trim($name);
        foreach (self::PRODUCTS as $key => $p) {
            if (preg_match('~' . $p['match'] . '~iu', $name) === 1) {
                return $key;
            }
        }
        return null;
    }

    /** Is there usable (not stale) data for the product? */
    public function has(string $product): bool
    {
        return $this->list($product, 'win64', 'stable') !== null
            || $this->list($product, 'mac', 'stable') !== null
            || $this->list($product, 'linux', 'stable') !== null;
    }

    /**
     * Reference shown for the product (Windows stable, else the first list with data).
     *
     * @return array{version:string, date:string, platform:string, channel:string}|null
     */
    public function reference(string $product, string $family = ''): ?array
    {
        foreach ($this->platformsFor($product, $family) as $platform) {
            $full = self::fullOnly($this->list($product, $platform, 'stable'));
            if ($full !== []) {
                return ['version' => $full[0][0], 'date' => gmdate('Y-m-d', $full[0][1]), 'platform' => $platform, 'channel' => 'stable'];
            }
        }
        return null;
    }

    /**
     * @param string $product key of PRODUCTS
     * @param string $family  GLPI software (family) name, decides Linux vs. Windows
     * @return array{status:string, latest:?string, latest_date:?string, platform:?string, channel:?string,
     *               since:?int, days:?int, since_exact:bool, no_red:bool, reason:string, full_rollout:bool,
     *               staged:?array{version:string, percent:float, early:bool}}|null null = no usable data
     */
    public function rate(string $product, string $family, string $installed): ?array
    {
        if (!isset(self::PRODUCTS[$product]) || !$this->has($product)) {
            return null;
        }
        $base = ['status' => VersionEvaluator::UNKNOWN, 'latest' => null, 'latest_date' => null, 'platform' => null,
                 'channel' => null, 'since' => null, 'days' => null, 'since_exact' => $product === 'chrome',
                 'no_red' => false, 'reason' => '', 'full_rollout' => $product === 'chrome', 'staged' => null];

        $v = self::parts($installed);
        if ($v === null) {
            $base['reason'] = 'unreadable';
            return $base;
        }
        if (count($v) < 4) {
            $base['reason'] = 'not_precise';
            return $base;
        }

        $installed = implode('.', $v); // "158.0.8127.88-1" (Linux package) -> "158.0.8127.88"

        // platform: the list that contains this exact build, else the default order
        $platforms = $this->platformsFor($product, $family);
        $platform  = null;
        foreach ($platforms as $p) {
            if ($this->list($product, $p, 'stable') !== null && $this->contains($product, $p, $installed)) {
                $platform = $p;
                break;
            }
        }
        if ($platform === null) {
            foreach ($platforms as $p) {
                if ($this->list($product, $p, 'stable') !== null) {
                    $platform = $p;
                    break;
                }
            }
        }
        if ($platform === null) {
            return null;
        }
        $stable   = (array) $this->list($product, $platform, 'stable');
        $extended = $this->list($product, $platform, 'extended');
        $stRef    = self::fullOnly($stable)[0];
        $extRef   = self::fullOnly($extended)[0] ?? null;
        $major    = $v[0];
        $stMajor  = (int) explode('.', $stRef[0])[0];

        $channel = 'stable';
        $list    = $stable;
        $ref     = $stRef;
        $noRed   = false;
        if ($major < $stMajor) {
            if ($extRef !== null && (int) explode('.', $extRef[0])[0] === $major) {
                $channel = 'extended';
                $list    = (array) $extended;
                $ref     = $extRef;
            } elseif ($extRef === null && $this->maybeExtendedMajor($product, $platform, $major)) {
                // could be a correct Extended Stable installation, the list cannot tell
                $noRed = true;
            }
        }

        $r      = self::rateOn($list, $installed, $v);
        $staged = self::stagedOf($list, $installed);
        $reason = '';
        if (!$r['current'] && $noRed) {
            $reason = 'extended_unknown';
        } elseif ($r['current'] && $staged['own']) {
            // still rolled out in steps: a new major = Early Stable, else a staged update
            $reason = $major > (int) explode('.', $ref[0])[0] ? 'early_stable' : 'staged';
        } elseif ($major > $stMajor) {
            $reason = 'newer_than_stable';
        }
        $next = null;
        if ($r['current'] && $staged['next'] !== null) {
            $nv   = $staged['next'];
            $next = ['version' => $nv[0], 'percent' => round($nv[3] / 10, 1),
                     'early' => (int) explode('.', $nv[0])[0] > (int) explode('.', $ref[0])[0]];
        }
        return [
            'status'       => $r['current'] ? VersionEvaluator::CURRENT : VersionEvaluator::OUTDATED,
            'latest'       => $ref[0],
            'latest_date'  => gmdate('Y-m-d', $ref[1]),
            'platform'     => $platform,
            'channel'      => $channel,
            'since'        => $r['since'],
            'days'         => $r['since'] !== null ? max(0, intdiv($this->now - $r['since'], 86400)) : null,
            'since_exact'  => $product === 'chrome',
            'no_red'       => !$r['current'] && $noRed,
            'reason'       => $reason,
            'full_rollout' => $product === 'chrome',
            'staged'       => $next,
        ];
    }

    // ------------------------------------------------------------------ internals

    /**
     * Only fully rolled out versions make the installed one outdated; "since"
     * is the start of the first such full rollout. Twin builds are recognised
     * by their FIRST start (both builds of a release start together).
     *
     * @param list<array{0:string,1:int,2:int,3:int}> $list newest first
     * @param list<int>                               $v
     * @return array{current:bool, since:?int}
     */
    private static function rateOn(array $list, string $installed, array $v): array
    {
        $own = null;
        foreach ($list as [$ver, $first]) {
            if ($ver === $installed) {
                $own = $first;
                break;
            }
        }
        $since = null;
        foreach ($list as [$ver, $first, $full]) {
            if ($full <= 0) {
                continue; // still rolled out in steps: not yet the version of everybody
            }
            $w = self::parts($ver);
            if ($w === null || self::cmp($w, $v) <= 0) {
                continue;
            }
            // twin build of the same release (same build number, started together)
            if ($own !== null && self::isTwin($w, $v, $first, $own)) {
                continue;
            }
            $since = $since === null ? $full : min($since, $full);
        }
        return ['current' => $since === null, 'since' => $since];
    }

    /**
     * Rollout information: is the installed version itself still staged, and
     * the newest staged version that is newer than the installed one.
     *
     * @param list<array{0:string,1:int,2:int,3:int}> $list newest first
     * @return array{own:bool, next:?array{0:string,1:int,2:int,3:int}}
     */
    private static function stagedOf(array $list, string $installed): array
    {
        $own      = false;
        $ownFirst = null;
        foreach ($list as $e) {
            if ($e[0] === $installed) {
                $own      = $e[2] <= 0;
                $ownFirst = $e[1];
                break;
            }
        }
        $next = null;
        $v    = self::parts($installed) ?? [];
        foreach ($list as $e) {
            $w = self::parts($e[0]);
            if ($e[2] > 0 || $w === null || self::cmp($w, $v) <= 0) {
                continue;
            }
            if ($ownFirst !== null && self::isTwin($w, $v, $e[1], $ownFirst)) {
                continue; // twin build of the installed release
            }
            $next = $e; // the list is newest first: the first one is the newest
            break;
        }
        return ['own' => $own, 'next' => $next];
    }

    /**
     * $w (newer, started at $start) is a twin build of $v (started at $own):
     * same build number, last number at most TWIN_PATCH_DIFF higher, started
     * within TWIN_SECONDS.
     *
     * @param list<int> $w
     * @param list<int> $v
     */
    private static function isTwin(array $w, array $v, int $start, int $own): bool
    {
        return array_slice($w, 0, 3) === array_slice($v, 0, 3)
            && ($w[3] ?? 0) - ($v[3] ?? 0) <= self::TWIN_PATCH_DIFF
            && $start <= $own + self::TWIN_SECONDS;
    }

    /**
     * Fully rolled out versions only, as [version, full rollout start], newest first.
     *
     * @param list<array{0:string,1:int,2:int,3:int}>|null $list
     * @return list<array{0:string,1:int}>
     */
    private static function fullOnly(?array $list): array
    {
        $out = [];
        foreach ((array) $list as $e) {
            if ($e[2] > 0) {
                $out[] = [$e[0], $e[2]];
            }
        }
        return $out;
    }

    /**
     * Without own extended data: is $major the extended major of Chrome (Edge
     * follows the Chromium extended majors)?
     */
    private function maybeExtendedMajor(string $product, string $platform, int $major): bool
    {
        foreach (['win64', 'mac'] as $p) {
            $ext = self::fullOnly($this->list('chrome', $p, 'extended'));
            if ($ext !== []) {
                return (int) explode('.', $ext[0][0])[0] === $major;
            }
        }
        // no extended information at all: cannot rule it out
        return true;
    }

    /** @return list<string> */
    private function platformsFor(string $product, string $family): array
    {
        $linux = self::PRODUCTS[$product]['linux'] ?? null;
        if ($linux !== null && preg_match('~' . $linux . '~iu', trim($family)) === 1) {
            return ['linux'];
        }
        return ['win64', 'mac'];
    }

    private function contains(string $product, string $platform, string $version): bool
    {
        foreach ((array) $this->list($product, $platform, 'stable') as [$ver]) {
            if ($ver === $version) {
                return true;
            }
        }
        foreach ((array) $this->list($product, $platform, 'extended') as [$ver]) {
            if ($ver === $version) {
                return true;
            }
        }
        return false;
    }

    /**
     * A list is usable when it has a fully rolled out version that is younger
     * than STALE_DAYS (a list with staged versions only gives no verdict).
     *
     * @return list<array{0:string,1:int,2:int,3:int}>|null
     */
    private function list(string $product, string $platform, string $channel): ?array
    {
        $list = $this->lists[$product][$platform . '/' . $channel] ?? null;
        if ($list === null || $list === []) {
            return null;
        }
        $newest = max(array_column($list, 2));
        return $newest <= 0 || $this->now - $newest > self::STALE_DAYS * 86400 ? null : $list;
    }

    /**
     * Re-validates a cached list. Newest version first.
     * Chrome entries: [version, first start, full rollout start or 0, per mille];
     * Edge entries:   [version, time] - no rollout data, every entry counts as full.
     *
     * @return list<array{0:string,1:int,2:int,3:int}>
     */
    private static function cleanList(mixed $list, bool $rollout): array
    {
        if (!is_array($list)) {
            return [];
        }
        $out = [];
        foreach (array_slice($list, 0, VendorFeed::MAX_VERSIONS) as $e) {
            if (!is_array($e) || !is_string($e[0] ?? null) || !is_int($e[1] ?? null)
                || preg_match('/^\d{1,4}(?:\.\d{1,6}){3}$/', $e[0]) !== 1 || $e[1] <= 1199145600) {
                continue;
            }
            if (!$rollout) {
                $out[] = [$e[0], $e[1], $e[1], 1000];
                continue;
            }
            $full  = $e[2] ?? null;
            $share = $e[3] ?? null;
            if (!is_int($full) || !is_int($share) || $share < 0 || $share > 1000
                || ($full !== 0 && $full <= 1199145600)) {
                continue;
            }
            // the full rollout cannot start before the first release
            $out[] = [$e[0], $e[1], $full === 0 ? 0 : max($full, $e[1]), $share];
        }
        usort($out, static fn (array $a, array $b): int => version_compare($b[0], $a[0]));
        return $out;
    }

    /** @return list<int>|null */
    private static function parts(string $version): ?array
    {
        $version = trim($version);
        // Linux packages: "158.0.8127.88-1"
        $version = (string) preg_replace('/-\d+$/', '', $version);
        if (preg_match('/^\d{1,4}(?:\.\d{1,6}){0,3}$/', $version) !== 1) {
            return null;
        }
        return array_map('intval', explode('.', $version));
    }

    /** @param list<int> $a @param list<int> $b */
    private static function cmp(array $a, array $b): int
    {
        $n = max(count($a), count($b));
        for ($i = 0; $i < $n; $i++) {
            $d = ($a[$i] ?? 0) <=> ($b[$i] ?? 0);
            if ($d !== 0) {
                return $d;
            }
        }
        return 0;
    }
}
