<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Ansible inventory (INI format) of the computers with open updates,
 * for Ansible, AWX or the Ansible node source of Rundeck.
 *
 * Groups:
 *   sd_kev, sd_critical, sd_red, sd_open, sd_outdated  by priority
 *   sd_sw_<software>                                     per software to update
 *   softwaredeck:children                                all of them
 *
 * SAFETY: an inventory file is read by tools that run commands on the hosts,
 * so only computer names that are valid host names (RFC 1123 labels, at most
 * 253 characters) are written; every other name is skipped and only counted.
 * Group names are built from [a-z0-9_] only. Nothing else from GLPI (users,
 * comments, entities) is written. The file is a download for the logged-in
 * user (Computer: read) - nothing is sent anywhere.
 */
final class AnsibleInventory
{
    private const HOST_RE = '/^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/';

    public static function isHostName(string $name): bool
    {
        return preg_match(self::HOST_RE, $name) === 1;
    }

    /** "Google Chrome" -> "sd_sw_google_chrome" */
    public static function groupName(string $software): string
    {
        $slug = strtolower((string) preg_replace('/[^A-Za-z0-9]+/', '_', $software));
        $slug = substr(trim($slug, '_'), 0, 50);
        return 'sd_sw_' . ($slug !== '' ? $slug : 'software');
    }

    /**
     * @param list<array<string, mixed>> $computers ReportBuilder::buildComputers()['computers']
     * @return array{text:string, hosts:int, skipped:int}
     */
    public static function build(array $computers, string $generatedAt): array
    {
        $prio    = ['sd_kev' => [], 'sd_critical' => [], 'sd_red' => [], 'sd_open' => [], 'sd_outdated' => []];
        $sw      = [];
        $names   = [];
        $hosts   = [];
        $skipped = 0;
        foreach ($computers as $pc) {
            $host = trim((string) ($pc['name'] ?? ''));
            if (!self::isHostName($host)) {
                $skipped++;
                continue;
            }
            $host = strtolower($host);
            $hosts[$host] = true;
            foreach (['kev' => 'sd_kev', 'critical' => 'sd_critical', 'red' => 'sd_red', 'open' => 'sd_open', 'outdated' => 'sd_outdated'] as $k => $g) {
                if ((int) ($pc[$k] ?? 0) > 0) {
                    $prio[$g][$host] = true;
                }
            }
            foreach ((array) ($pc['problems'] ?? []) as $p) {
                $software = (string) ($p['software'] ?? '');
                if ($software === '') {
                    continue;
                }
                if (!isset($names[$software])) {
                    $group = self::groupName($software);
                    $base  = $group;
                    for ($i = 2; in_array($group, $names, true); $i++) {
                        $group = $base . '_' . $i;
                    }
                    $names[$software] = $group;
                }
                $sw[$names[$software]][$host] = true;
            }
        }
        ksort($sw);
        $lines = [
            '# Softwaredeck: computers with open updates (Ansible inventory, INI format)',
            '# Generated ' . preg_replace('/[^0-9: -]/', '', $generatedAt) . ' from the GLPI inventory - check before you run anything.',
            '# Priority groups: sd_kev (actively exploited), sd_critical (CVSS 9.0+), sd_red (action required),',
            '#                  sd_open (vulnerability open), sd_outdated (update available); sd_sw_* per software.',
            '# Host names are the GLPI computer names; names that are not valid host names were left out: ' . $skipped . '.',
            '',
            '[softwaredeck:children]',
        ];
        $groups = array_merge(array_keys(array_filter($prio)), array_keys($sw));
        foreach ($groups as $g) {
            $lines[] = $g;
        }
        foreach ($prio + $sw as $g => $members) {
            if ($members === []) {
                continue;
            }
            $lines[] = '';
            $lines[] = '[' . $g . ']';
            $list = array_keys($members);
            sort($list);
            foreach ($list as $h) {
                $lines[] = $h;
            }
        }
        return ['text' => implode("\n", $lines) . "\n", 'hosts' => count($hosts), 'skipped' => $skipped];
    }
}
