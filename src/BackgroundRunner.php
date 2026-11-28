<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * ONE background step of all downloads (shared by the browser step
 * /Feed/Step and the GLPI automatic action). At most one request to one
 * source per call; every source keeps its own lock, pace and retry rules.
 * Order: Debian/Ubuntu data (OSV), package lists (apt), NVD, CVE records
 * (CNA) while the NVD is idle, then one daily file (endoflife.date, KEV, EPSS,
 * vendor lists).
 */
final class BackgroundRunner
{
    /**
     * @return array{did:bool, pending:bool, wait:int, phase:string, done:int, total:int, error:string}
     */
    public static function step(): array
    {
        $online = (bool) Settings::get('online_lookup');
        $nvdOn  = $online && (bool) Settings::get('nvd_check');
        $nvd    = NvdFeed::fromSettings();

        // Debian / Ubuntu data first when it is due: it has its own pace (a few
        // seconds), so NVD and OSV steps alternate while both have work to do.
        $osv    = OsvFeed::fromSettings();
        $osvOn  = $online && (bool) Settings::get('distro_check');
        $osvRep = $osv->step($osvOn);
        if ($osvRep['did'] || $osvRep['busy']) {
            $nvdStatus = $nvd->status($nvdOn);
            $reply = [
                'did'     => $osvRep['did'],
                'busy'    => $osvRep['busy'],
                'pending' => true,
                'wait'    => 1,
                'phase'   => 'distro',
                'done'    => $osvRep['done'],
                'total'   => $osvRep['total'],
                'error'   => $osvRep['error'],
            ];
            $reply['pending'] = $osvRep['pending'] || (bool) $nvdStatus['pending'];
            $reply['wait']    = $reply['pending'] ? 1 : 0;
        } else {
            // Package lists of the distributions: only when the OSV step had nothing to
            // do; one file per step. The names provider only filters what is kept locally.
            $apt    = AptFeed::fromSettings(static fn (): array => (new SoftwareRepository())->allNames(AptFeed::MAX_NAMES));
            $aptOn  = AptFeed::enabled();
            $aptRep = $apt->step($aptOn);
            if ($aptRep['did'] || $aptRep['busy']) {
                $reply = $aptRep;
                $reply['pending'] = true;
                $reply['wait']    = 1;
                $reply['phase']   = 'apt';
            } else {
                $reply = $nvd->step($nvdOn);
                if ($aptRep['pending']) {
                    $reply['pending'] = true;
                    $reply['wait']    = min((int) $reply['wait'] ?: $aptRep['wait'], max(1, (int) $aptRep['wait']));
                }
            }
            if ($osvRep['pending']) {
                $reply['pending'] = true;
                $reply['wait']    = min((int) $reply['wait'] ?: $osvRep['wait'], max(1, (int) $osvRep['wait']));
            }
        }

        // CVE records (CNA / CISA ADP) only while the NVD download itself has nothing
        // to do: the discovery uses the NVD keyword search, so both share the NVD limit.
        $cna        = CnaFeed::fromSettings();
        $cnaOn      = CnaFeed::enabledBySettings();
        $cnaPending = false;
        if ($cnaOn) {
            if (!$reply['did'] && !$reply['busy'] && !$reply['pending']) {
                $cnaRep     = $cna->step(true);
                $cnaPending = $cnaRep['pending'];
                if ($cnaRep['did'] || $cnaRep['busy']) {
                    $reply = ['did' => $cnaRep['did'], 'busy' => $cnaRep['busy'], 'pending' => true,
                              'wait' => max(1, $cnaRep['wait']), 'phase' => 'cna', 'done' => $cnaRep['done'],
                              'total' => $cnaRep['total'], 'error' => $cnaRep['error']];
                } elseif ($cnaPending) {
                    $reply['wait'] = max((int) $reply['wait'], $cnaRep['wait']);
                }
            } else {
                $cnaPending = $cna->isDue(true);
            }
        }

        // One daily download per step, only when the NVD had nothing to do right now:
        // endoflife.date and CISA KEV first (pages no longer download them), then EPSS,
        // then the vendor version lists (Chrome, Edge).
        $eol     = new EolClient();
        $kev     = (bool) Settings::get('cve_check') ? new KevClient() : null;
        $epss    = new EpssClient();
        $dailyRan = false;
        if (!$reply['did'] && !$reply['busy']) {
            $dailyRan = $eol->refreshIfDue()
                || ($kev !== null && $kev->refreshIfDue())
                || $epss->refreshIfDue()
                || VendorFeed::refreshOneIfDue();
        }
        $pending = $reply['pending'] || $cnaPending || $eol->isDue() || ($kev?->isDue() ?? false)
            || ($online && ($epss->isDue() || VendorFeed::anyDue()));

        return [
            'did'     => $reply['did'] || $dailyRan,
            'pending' => $pending,
            'wait'    => max(0, min(3600, $reply['wait'])),
            'phase'   => $reply['phase'],
            'done'    => $reply['done'],
            'total'   => $reply['total'],
            'error'   => (string) $reply['error'],
        ];
    }
}
