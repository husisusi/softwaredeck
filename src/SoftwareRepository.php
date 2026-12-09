<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use DBmysql;
use DbUtils;
use Glpi\DBAL\QueryExpression;
use Glpi\DBAL\QuerySubQuery;

/**
 * All database access of the plugin lives here.
 *
 * SECURITY: this class only issues SELECT statements through GLPI's query
 * builder ($DB->request()). Values are bound/quoted by GLPI, column and table
 * names are constants. There is no INSERT/UPDATE/DELETE anywhere in the plugin.
 * Every query is restricted to the entities the current user has activated.
 */
final class SoftwareRepository
{
    private DBmysql $db;

    public function __construct(?DBmysql $db = null)
    {
        global $DB;
        $this->db = $db ?? $DB;
    }

    /**
     * Installations aggregated by software name and version.
     *
     * @return list<array{software:string, version:string, computers:int}>
     */
    public function getVersionCounts(ReportFilters $f): array
    {
        $criteria = $this->baseCriteria($f);
        $criteria['SELECT'] = [
            'glpi_softwares.name AS software',
            'glpi_softwareversions.name AS version',
            new QueryExpression(
                'COUNT(DISTINCT ' . $this->db->quoteName('glpi_computers.id') . ') AS ' . $this->db->quoteName('computers')
            ),
        ];
        // grouped by the software RECORD as well: MySQL compares names without case, so "Git"
        // (Windows) and "git" (Debian package) would otherwise fall into one group
        $criteria['GROUPBY'] = ['glpi_softwares.id', 'glpi_softwares.name', 'glpi_softwareversions.name'];
        // words (AND), -word (NOT), "phrase", * wildcard; a CVE number is filtered after the rating
        $terms = $f->searchTerms();
        foreach ($terms->words as $t) {
            $criteria['WHERE'][] = ['glpi_softwares.name' => ['LIKE', SearchTerms::like($t)]];
        }
        foreach ($terms->without as $t) {
            $criteria['WHERE'][] = ['NOT' => ['glpi_softwares.name' => ['LIKE', SearchTerms::like($t)]]];
        }

        $rows = [];
        foreach ($this->db->request($criteria) as $row) {
            $rows[] = [
                'software'  => (string) $row['software'],
                'version'   => (string) $row['version'],
                'computers' => (int) $row['computers'],
            ];
        }
        return $rows;
    }

    /**
     * All visible software names that belong to the family $f->software
     * (see SoftwareFamily), including the exact name itself.
     *
     * @return list<string>
     */
    /**
     * Every software name that is installed somewhere. Only used to
     * filter the package lists of the distributions locally: which lines of
     * the lists are kept on disk. Nothing of it is sent anywhere.
     *
     * @return list<string>
     */
    public function allNames(int $limit = 60000): array
    {
        $names = [];
        $criteria = [
            'SELECT'   => ['glpi_softwares.name'],
            'DISTINCT' => true,
            'FROM'     => 'glpi_softwares',
            'WHERE'    => [
                'glpi_softwares.is_deleted'  => 0,
                'glpi_softwares.is_template' => 0,
            ],
            'LIMIT'    => max(1, $limit),
        ];
        foreach ($this->db->request($criteria) as $row) {
            $names[] = (string) $row['name'];
        }
        return $names;
    }

    public function getFamilyNames(ReportFilters $f): array
    {
        if ($f->software === '') {
            return [];
        }
        $criteria = $this->baseCriteria($f);
        // with the id: DISTINCT on the name alone would return only one of "Git" / "git"
        // (MySQL compares without case) and the other one would be lost
        $criteria['SELECT']   = ['glpi_softwares.id', 'glpi_softwares.name'];
        $criteria['DISTINCT'] = true;
        $criteria['WHERE'][]  = ['OR' => [
            ['glpi_softwares.name' => $f->software],
            ['glpi_softwares.name' => ['LIKE', self::escapeLike(SoftwareFamily::searchPrefix($f->software)) . '%']],
        ]];
        $names = [];
        foreach ($this->db->request($criteria) as $row) {
            $name = (string) $row['name'];
            if ($name === $f->software || SoftwareFamily::of($name) === $f->software) {
                $names[$name] = true;
            }
        }
        return array_map('strval', array_keys($names));
    }

    /**
     * One row per computer and version for a software family.
     *
     * @param list<string> $names      from getFamilyNames()
     * @param int|null     $softwareId only this GLPI software record (tab on the software)
     * @return list<array<string, mixed>>
     */
    public function getInstallations(ReportFilters $f, array $names, ?int $softwareId = null): array
    {
        if ($names === [] || ($softwareId !== null && $softwareId <= 0)) {
            return [];
        }
        $criteria = $this->installationCriteria($f);
        $criteria['WHERE']['glpi_softwares.name'] = $names;
        if ($softwareId !== null) {
            $criteria['WHERE']['glpi_softwares.id'] = $softwareId;
        }
        // MySQL compares names without case: "Git" also finds the Debian package "git" - keep
        // only the names asked for, exactly
        return self::exactNames($this->installationRows($criteria), $names);
    }

    /**
     * "Public contact address" of computers: the address GLPI saw when the GLPI agent of the
     * computer last contacted the server (table glpi_agents, field remote_addr; shown in the
     * computer form under the agent). One address per computer: of several agents the one with
     * the newest contact, of several values in the field the first valid IP address.
     *
     * Read-only. The ids come from getInstallations(), i.e. computers in the user's active
     * entities; callers ask only with the right "Computer: read".
     *
     * @param list<int> $computerIds
     * @return array<int, string> computer id => IP address
     */
    public function getPublicAddresses(array $computerIds): array
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $computerIds), static fn (int $i): bool => $i > 0)));
        $out = [];
        if ($ids === []) {
            return $out;
        }
        try {
            foreach (array_chunk($ids, 500) as $chunk) {
                $it = $this->db->request([
                    'SELECT' => ['items_id', 'remote_addr', 'last_contact'],
                    'FROM'   => 'glpi_agents',
                    'WHERE'  => ['itemtype' => 'Computer', 'items_id' => $chunk],
                    'ORDER'  => ['last_contact DESC', 'id DESC'],
                ]);
                foreach ($it as $row) {
                    $id = (int) $row['items_id'];
                    if (isset($out[$id])) {
                        continue; // an agent with a newer contact already gave the address
                    }
                    $ip = self::firstIp((string) ($row['remote_addr'] ?? ''));
                    if ($ip !== '') {
                        $out[$id] = $ip;
                    }
                }
            }
        } catch (\Throwable $e) {
            // GLPI without the field (very old schema): no addresses, the page still works
            return [];
        }
        return $out;
    }

    /**
     * Architecture of software versions as the inventory reported it (field "arch" of
     * glpi_softwareversions, e.g. "x86_64", "i686", "amd64", "all"). Separate small query on
     * purpose: if a GLPI schema had no such field, only this column stays empty - the report
     * itself never fails because of it.
     *
     * @param list<int> $versionIds
     * @return array<int, string> software version id => architecture
     */
    public function getVersionArchitectures(array $versionIds): array
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $versionIds), static fn (int $i): bool => $i > 0)));
        $out = [];
        if ($ids === []) {
            return $out;
        }
        try {
            foreach (array_chunk($ids, 500) as $chunk) {
                foreach ($this->db->request([
                    'SELECT' => ['id', 'arch'],
                    'FROM'   => 'glpi_softwareversions',
                    'WHERE'  => ['id' => $chunk],
                ]) as $row) {
                    $arch = self::cleanArch((string) ($row['arch'] ?? ''));
                    if ($arch !== '') {
                        $out[(int) $row['id']] = $arch;
                    }
                }
            }
        } catch (\Throwable $e) {
            return [];
        }
        return $out;
    }

    /** Architecture text for display: no control bytes, at most 30 characters. */
    public static function cleanArch(string $value): string
    {
        return mb_substr(trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $value)), 0, 30);
    }

    /** First valid IPv4/IPv6 address of a field such as "203.0.113.7" or "203.0.113.7, 10.0.0.2". */
    public static function firstIp(string $value): string
    {
        foreach (preg_split('/[\s,;]+/', mb_substr($value, 0, 255)) ?: [] as $part) {
            $part = trim($part, " \t[]");
            if ($part !== '' && filter_var($part, FILTER_VALIDATE_IP) !== false) {
                return $part;
            }
        }
        return '';
    }

    /**
     * Every installation of ONE computer (tab on the computer), same
     * columns as getInstallations(). The computer must be visible to the
     * user (active entities); GLPI has checked the READ right on it before.
     *
     * @return list<array<string, mixed>>
     */
    public function getComputerInstallations(int $computerId): array
    {
        if ($computerId <= 0) {
            return [];
        }
        $criteria = $this->installationCriteria(new ReportFilters());
        $criteria['WHERE']['glpi_computers.id'] = $computerId;
        $criteria['ORDER'] = ['glpi_softwares.name ASC', 'glpi_softwareversions.name ASC'];
        return $this->installationRows($criteria);
    }

    /**
     * SELECT and joins of the installation lists.
     */
    private function installationCriteria(ReportFilters $f): array
    {
        $criteria = $this->baseCriteria($f);
        $criteria['SELECT'] = [
            'glpi_computers.id AS computers_id',
            'glpi_computers.name AS computer',
            'glpi_computers.last_inventory_update',
            'glpi_softwareversions.name AS version',
            'glpi_softwareversions.id AS softwareversions_id',
            'glpi_softwares.name AS software',
            'glpi_states.name AS state',
            'glpi_computertypes.name AS type',
            'glpi_entities.completename AS entity',
            'glpi_operatingsystems.name AS os',
            'glpi_operatingsystemversions.name AS osversion',
            // user of the computer (GLPI field "User", else the "Alternate username" from the inventory)
            'glpi_users.name AS user_login',
            'glpi_users.firstname AS user_firstname',
            'glpi_users.realname AS user_realname',
            'glpi_computers.contact AS user_contact',
        ];
        $criteria['LEFT JOIN'] = [
            'glpi_users' => ['ON' => ['glpi_computers' => 'users_id', 'glpi_users' => 'id']],
            'glpi_states' => ['ON' => ['glpi_computers' => 'states_id', 'glpi_states' => 'id']],
            'glpi_computertypes' => ['ON' => ['glpi_computers' => 'computertypes_id', 'glpi_computertypes' => 'id']],
            'glpi_entities' => ['ON' => ['glpi_computers' => 'entities_id', 'glpi_entities' => 'id']],
            'glpi_items_operatingsystems' => [
                'ON' => [
                    'glpi_computers' => 'id',
                    'glpi_items_operatingsystems' => 'items_id',
                    ['AND' => ['glpi_items_operatingsystems.itemtype' => 'Computer']],
                ],
            ],
            'glpi_operatingsystems' => ['ON' => ['glpi_items_operatingsystems' => 'operatingsystems_id', 'glpi_operatingsystems' => 'id']],
            'glpi_operatingsystemversions' => ['ON' => ['glpi_items_operatingsystems' => 'operatingsystemversions_id', 'glpi_operatingsystemversions' => 'id']],
        ];
        $criteria['ORDER'] = ['glpi_computers.name ASC'];
        return $criteria;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function installationRows(array $criteria): array
    {
        $rows = [];
        $seen = [];
        foreach ($this->db->request($criteria) as $row) {
            // computer with several OS rows; the software name is part of the key, so two
            // programs with the same version number on one computer are both kept
            $key = $row['computers_id'] . "\0" . $row['software'] . "\0" . $row['version'];
            if (isset($seen[$key])) {
                continue;
            }
            $seen[$key] = true;
            $rows[]     = $row;
        }
        return $rows;
    }

    /**
     * Installations of Debian / Ubuntu packages aggregated by software, version
     * AND operating system (name + version), the distribution rating
     * needs the release of every computer ("Ubuntu" + "22.04.5 LTS").
     * Read-only, same visibility and filters as getVersionCounts().
     *
     * @param list<string> $names from ReportBuilder::distroNames()
     * @return list<array{software:string, version:string, os:string, osversion:string, computers:int}>
     */
    public function getDistroVersionCounts(ReportFilters $f, array $names): array
    {
        $names = array_values(array_unique(array_filter(array_map('strval', $names), static fn (string $n): bool => $n !== '')));
        if ($names === []) {
            return [];
        }
        $rows = [];
        foreach (array_chunk($names, 1000) as $chunk) {
            $criteria = $this->baseCriteria($f);
            $criteria['SELECT'] = [
                'glpi_softwares.name AS software',
                'glpi_softwareversions.name AS version',
                'glpi_operatingsystems.name AS os',
                'glpi_operatingsystemversions.name AS osversion',
                new QueryExpression(
                    'COUNT(DISTINCT ' . $this->db->quoteName('glpi_computers.id') . ') AS ' . $this->db->quoteName('computers')
                ),
            ];
            $criteria['LEFT JOIN'] = [
                'glpi_items_operatingsystems' => [
                    'ON' => [
                        'glpi_computers' => 'id',
                        'glpi_items_operatingsystems' => 'items_id',
                        ['AND' => ['glpi_items_operatingsystems.itemtype' => 'Computer']],
                    ],
                ],
                'glpi_operatingsystems' => ['ON' => ['glpi_items_operatingsystems' => 'operatingsystems_id', 'glpi_operatingsystems' => 'id']],
                'glpi_operatingsystemversions' => ['ON' => ['glpi_items_operatingsystems' => 'operatingsystemversions_id', 'glpi_operatingsystemversions' => 'id']],
            ];
            $criteria['WHERE']['glpi_softwares.name'] = $chunk;
            $criteria['GROUPBY'] = ['glpi_softwares.id', 'glpi_softwares.name', 'glpi_softwareversions.name', 'glpi_operatingsystems.name', 'glpi_operatingsystemversions.name'];
            $wanted = array_fill_keys($chunk, true);
            foreach ($this->db->request($criteria) as $row) {
                if (!isset($wanted[(string) $row['software']])) {
                    continue; // "Git" (Windows) found by the name "git" (MySQL compares without case)
                }
                $rows[] = [
                    'software'  => (string) $row['software'],
                    'version'   => (string) $row['version'],
                    'os'        => (string) ($row['os'] ?? ''),
                    'osversion' => (string) ($row['osversion'] ?? ''),
                    'computers' => (int) $row['computers'],
                ];
            }
        }
        return $rows;
    }

    /**
     * Number of computers visible with the current computer filters.
     */
    public function countComputers(ReportFilters $f): int
    {
        $criteria = [
            'COUNT' => 'cpt',
            'FROM'  => 'glpi_computers',
            'WHERE' => $this->computerWhere($f),
        ];
        return (int) ($this->db->request($criteria)->current()['cpt'] ?? 0);
    }

    /**
     * Options for the filter drop-downs, limited to what the user can see.
     *
     * @return array{entities:array<int,string>, states:array<int,string>, types:array<int,string>, os:array<int,string>}
     */
    public function getFilterOptions(): array
    {
        $visible = $this->visibleComputersWhere();
        $options = [
            'entities' => [],
            'states'   => $this->distinctLookup('glpi_states', 'states_id', $visible),
            'types'    => $this->distinctLookup('glpi_computertypes', 'computertypes_id', $visible),
            'os'       => [],
        ];

        $active = self::activeEntities();
        if ($active !== []) {
            foreach ($this->db->request([
                'SELECT' => ['id', 'completename'],
                'FROM'   => 'glpi_entities',
                'WHERE'  => ['id' => $active],
                'ORDER'  => ['completename ASC'],
            ]) as $row) {
                $options['entities'][(int) $row['id']] = (string) $row['completename'];
            }
        }

        foreach ($this->db->request([
            'SELECT'     => ['glpi_operatingsystems.id', 'glpi_operatingsystems.name'],
            'DISTINCT'   => true,
            'FROM'       => 'glpi_items_operatingsystems',
            'INNER JOIN' => [
                'glpi_operatingsystems' => ['ON' => ['glpi_items_operatingsystems' => 'operatingsystems_id', 'glpi_operatingsystems' => 'id']],
                'glpi_computers' => [
                    'ON' => [
                        'glpi_items_operatingsystems' => 'items_id',
                        'glpi_computers' => 'id',
                        ['AND' => ['glpi_items_operatingsystems.itemtype' => 'Computer']],
                    ],
                ],
            ],
            'WHERE' => $visible,
            'ORDER' => ['glpi_operatingsystems.name ASC'],
        ]) as $row) {
            $options['os'][(int) $row['id']] = (string) $row['name'];
        }
        return $options;
    }

    /**
     * @return array<int, string>
     */
    private function distinctLookup(string $table, string $fk, array $visible): array
    {
        $out = [];
        foreach ($this->db->request([
            'SELECT'     => ["$table.id", "$table.name"],
            'DISTINCT'   => true,
            'FROM'       => 'glpi_computers',
            'INNER JOIN' => [$table => ['ON' => ['glpi_computers' => $fk, $table => 'id']]],
            'WHERE'      => $visible,
            'ORDER'      => ["$table.name ASC"],
        ]) as $row) {
            $out[(int) $row['id']] = (string) $row['name'];
        }
        return $out;
    }

    /**
     * Joins and conditions shared by the installation queries.
     */
    private function baseCriteria(ReportFilters $f): array
    {
        return [
            'FROM'       => 'glpi_items_softwareversions',
            'INNER JOIN' => [
                'glpi_softwareversions' => ['ON' => ['glpi_items_softwareversions' => 'softwareversions_id', 'glpi_softwareversions' => 'id']],
                'glpi_softwares' => ['ON' => ['glpi_softwareversions' => 'softwares_id', 'glpi_softwares' => 'id']],
                'glpi_computers' => [
                    'ON' => [
                        'glpi_items_softwareversions' => 'items_id',
                        'glpi_computers' => 'id',
                        ['AND' => ['glpi_items_softwareversions.itemtype' => 'Computer']],
                    ],
                ],
            ],
            'WHERE' => [
                'glpi_items_softwareversions.is_deleted' => 0,
                'glpi_softwares.is_deleted'  => 0,
                'glpi_softwares.is_template' => 0,
            ] + $this->computerWhere($f),
        ];
    }

    private function visibleComputersWhere(): array
    {
        return [
            'glpi_computers.is_deleted'  => 0,
            'glpi_computers.is_template' => 0,
        ] + (new DbUtils())->getEntitiesRestrictCriteria('glpi_computers', '', '', false);
    }

    private function computerWhere(ReportFilters $f): array
    {
        $where = $this->visibleComputersWhere();

        if ($f->entityId !== null && in_array($f->entityId, self::activeEntities(), true)) {
            // Default: only this entity. Optional: including its sub-entities.
            $ids = $f->withSubEntities
                ? array_map('intval', (new DbUtils())->getSonsOf('glpi_entities', $f->entityId))
                : [$f->entityId];
            // never widen the user's own visibility
            $where[] = ['glpi_computers.entities_id' => array_values(array_intersect($ids, self::activeEntities()))];
        }
        if ($f->stateId > 0) {
            $where['glpi_computers.states_id'] = $f->stateId;
        }
        if ($f->typeId > 0) {
            $where['glpi_computers.computertypes_id'] = $f->typeId;
        }
        // operating system as search text (name and version of the OS; groups like "linux")
        $os = $f->osTerms();
        if ($os->words !== [] || $os->without !== []) {
            $osWhere = ['glpi_items_operatingsystems.itemtype' => 'Computer'];
            foreach ($os->words as $t) {
                $or = [];
                foreach (SearchTerms::osAlternatives($t) as $alt) {
                    $or[] = ['glpi_operatingsystems.name' => ['LIKE', SearchTerms::like($alt)]];
                    $or[] = ['glpi_operatingsystemversions.name' => ['LIKE', SearchTerms::like($alt)]];
                }
                $osWhere[] = ['OR' => $or];
            }
            foreach ($os->without as $t) {
                $or = [];
                foreach (SearchTerms::osAlternatives($t) as $alt) {
                    $or[] = ['glpi_operatingsystems.name' => ['LIKE', SearchTerms::like($alt)]];
                }
                $osWhere[] = ['NOT' => ['OR' => $or]];
            }
            $where[] = ['glpi_computers.id' => new QuerySubQuery([
                'SELECT'    => 'glpi_items_operatingsystems.items_id',
                'FROM'      => 'glpi_items_operatingsystems',
                'LEFT JOIN' => [
                    'glpi_operatingsystems' => ['ON' => ['glpi_items_operatingsystems' => 'operatingsystems_id', 'glpi_operatingsystems' => 'id']],
                    'glpi_operatingsystemversions' => ['ON' => [
                        'glpi_items_operatingsystems' => 'operatingsystemversions_id', 'glpi_operatingsystemversions' => 'id',
                    ]],
                ],
                'WHERE'     => $osWhere,
            ])];
        }
        if ($f->osId > 0) {
            $where[] = ['glpi_computers.id' => new QuerySubQuery([
                'SELECT' => 'items_id',
                'FROM'   => 'glpi_items_operatingsystems',
                'WHERE'  => [
                    'itemtype'            => 'Computer',
                    'operatingsystems_id' => $f->osId,
                ],
            ])];
        }
        return $where;
    }

    /**
     * @return list<int>
     */
    private static function activeEntities(): array
    {
        return array_values(array_map('intval', (array) ($_SESSION['glpiactiveentities'] ?? [])));
    }

    /**
     * Rows whose software name is exactly one of $names (case and all): MySQL's usual
     * collations compare names without case, PHP and the plugin do not.
     *
     * @param list<array<string, mixed>> $rows
     * @param list<string> $names
     * @return list<array<string, mixed>>
     */
    public static function exactNames(array $rows, array $names): array
    {
        $wanted = array_fill_keys(array_map('strval', $names), true);
        return array_values(array_filter($rows, static fn (array $r): bool => isset($wanted[(string) ($r['software'] ?? '')])));
    }

    private static function escapeLike(string $value): string
    {
        return addcslashes($value, '%_\\');
    }
}
