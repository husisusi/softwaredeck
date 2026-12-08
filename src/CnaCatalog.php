<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Products whose CVEs often have NO version data in the NVD.
 *
 * Since 2026 the NVD enriches most new CVEs no more (status "Received",
 * "Awaiting Analysis", "Deferred": no CPE configuration). The version data
 * is in the CVE record of the CNA (the organisation that published the CVE,
 * often the vendor itself or GitHub) and of CISA (ADP "Vulnrichment").
 *
 * For every entry:
 *   cpe       NVD catalogue key the ranges are stored under (NvdCatalog)
 *   keyword   fixed word for the NVD keyword search (discovery)
 *   desc      regex the English description must match (case-insensitive)
 *   products  accepted product names in the CVE record, normalised (see norm()); vendor and
 *             product are also tried together ("TeamViewer" + "Full Client" = "teamviewerfullclient"),
 *             because many vendors write only the edition as product name
 *
 * PRIVACY: every request is built from these constants and from CVE ids of
 * the public NVD answer. Nothing from the GLPI inventory is ever sent.
 */
final class CnaCatalog
{
    /** @var array<string, array{cpe:string, keyword:string, exact:bool, desc:string, products:list<string>}> */
    private const PRODUCTS = [
        'notepadpp'  => ['cpe' => 'notepad-plus-plus:notepad++', 'keyword' => 'Notepad', 'exact' => false,
                         'desc' => '\bnotepad\+\+', 'products' => ['notepadplusplus']],
        '7zip'       => ['cpe' => '7-zip:7-zip', 'keyword' => '7-Zip', 'exact' => false,
                         'desc' => '\b7-?zip\b', 'products' => ['7zip']],
        'winrar'     => ['cpe' => 'rarlab:winrar', 'keyword' => 'WinRAR', 'exact' => false,
                         'desc' => '\bwinrar\b', 'products' => ['winrar']],
        'vlc'        => ['cpe' => 'videolan:vlc_media_player', 'keyword' => 'VLC', 'exact' => false,
                         'desc' => '\bvlc\b', 'products' => ['vlc', 'vlcmediaplayer']],
        'obs'        => ['cpe' => 'obsproject:obs_studio', 'keyword' => 'OBS Studio', 'exact' => true,
                         'desc' => '\bobs[\s-]?studio\b', 'products' => ['obsstudio']],
        'putty'      => ['cpe' => 'putty:putty', 'keyword' => 'PuTTY', 'exact' => false,
                         'desc' => '\bputty\b', 'products' => ['putty']],
        'filezilla'  => ['cpe' => 'filezilla-project:filezilla_client', 'keyword' => 'FileZilla', 'exact' => false,
                         'desc' => '\bfilezilla\b', 'products' => ['filezilla', 'filezillaclient']],
        'winscp'     => ['cpe' => 'winscp:winscp', 'keyword' => 'WinSCP', 'exact' => false,
                         'desc' => '\bwinscp\b', 'products' => ['winscp']],
        'wireshark'  => ['cpe' => 'wireshark:wireshark', 'keyword' => 'Wireshark', 'exact' => false,
                         'desc' => '\bwireshark\b', 'products' => ['wireshark']],
        'openvpn'    => ['cpe' => 'openvpn:openvpn', 'keyword' => 'OpenVPN', 'exact' => false,
                         'desc' => '\bopenvpn\b', 'products' => ['openvpn']],
        'teamviewer' => ['cpe' => 'teamviewer:teamviewer', 'keyword' => 'TeamViewer', 'exact' => false,
                         'desc' => '\bteamviewer\b', 'products' => ['teamviewer', 'teamviewerfullclient', 'teamviewerhost',
                                          'teamviewerquicksupport', 'teamviewerportable']],
        'anydesk'    => ['cpe' => 'anydesk:anydesk', 'keyword' => 'AnyDesk', 'exact' => false,
                         'desc' => '\banydesk\b', 'products' => ['anydesk']],
        'curl'       => ['cpe' => 'curl:curl', 'keyword' => 'curl', 'exact' => false,
                         'desc' => '\bcurl\b', 'products' => ['curl']],
    ];

    /** @return array<string, array{cpe:string, keyword:string, exact:bool, desc:string, products:list<string>}> */
    public static function all(): array
    {
        return self::PRODUCTS;
    }

    /** Entry for a NVD catalogue key ("notepad-plus-plus:notepad++"), or null. */
    public static function forCpe(string $cpe): ?array
    {
        foreach (self::PRODUCTS as $id => $p) {
            if ($p['cpe'] === $cpe) {
                return ['id' => $id] + $p;
            }
        }
        return null;
    }

    /**
     * Product names of CVE records are free text ("Notepad++", "notepad-plus-plus"):
     * lower case, "++" becomes "plusplus", everything but letters and digits is removed.
     */
    public static function norm(string $name): string
    {
        $name = strtolower(trim($name));
        $name = str_replace(['++', '-plus-plus', ' plus plus'], 'plusplus', $name);
        return (string) preg_replace('/[^a-z0-9]+/', '', $name);
    }

    public static function matchesProduct(array $entry, string $product, string $vendor = ''): bool
    {
        if (in_array(self::norm($product), $entry['products'], true)) {
            return true;
        }
        // "TeamViewer" + "Full Client": only when the vendor name is not already in the product name
        $v = self::norm($vendor);
        $p = self::norm($product);
        return $v !== '' && $p !== '' && !str_starts_with($p, $v) && in_array($v . $p, $entry['products'], true);
    }

    public static function matchesDescription(array $entry, string $description): bool
    {
        return preg_match('~' . $entry['desc'] . '~iu', $description) === 1;
    }
}
