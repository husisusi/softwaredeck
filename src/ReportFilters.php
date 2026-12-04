<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use Symfony\Component\HttpFoundation\Request;

/**
 * Validated filter values from the query string. Everything that reaches the
 * database is either an integer id or a length-limited string that is passed
 * as a bound value through GLPI's query builder.
 */
final class ReportFilters
{
    public function __construct(
        public readonly string $software = '',
        /** null = all entities the user may see; 0 is a real entity (root) */
        public readonly ?int $entityId = null,
        public readonly int $stateId = 0,
        public readonly int $osId = 0,
        public readonly int $typeId = 0,
        public readonly ?string $minVersion = null,
        public readonly string $search = '',
        public readonly string $show = 'all',
        public readonly bool $withSubEntities = false,
        /** operating system as search text ("linux", "windows 11", "ubuntu 22.04 -mint") */
        public readonly string $os = '',
    ) {
    }

    public static function fromRequest(Request $request): self
    {
        return self::fromArray($request->query->all());
    }

    /**
     * Same validation for URL parameters and for values stored in the session:
     * only strings are read, everything else counts as "not set".
     *
     * @param array<mixed> $q
     */
    public static function fromArray(array $q): self
    {
        $get = static fn (string $k): string => is_string($q[$k] ?? null) ? $q[$k] : '';
        $min = trim($get('min_version'));
        if ($min === '' || strtolower($min) === 'auto' || strlen($min) > 40 || !preg_match('/^\d+(\.\d+){0,5}$/', $min)) {
            $min = null;
        }
        $show = $get('show');
        if (!in_array($show, ['all', 'problems', 'eol', 'unmatched', 'cve', 'critical', 'unchecked'], true)) {
            $show = 'all';
        }
        return new self(
            software: mb_substr(trim($get('software')), 0, 255),
            entityId: self::optionalId($get('entities_id')),
            stateId: self::optionalId($get('states_id')) ?? 0,
            osId: self::optionalId($get('operatingsystems_id')) ?? 0,
            typeId: self::optionalId($get('computertypes_id')) ?? 0,
            minVersion: $min,
            search: mb_substr(trim($get('search')), 0, 100),
            show: $show,
            withSubEntities: $get('sub_entities') === '1',
            os: mb_substr(trim(preg_replace('/[\x00-\x1f\x7f]/u', ' ', $get('os')) ?? ''), 0, 100),
        );
    }

    /**
     * True when any filter (besides the software name) is set.
     */
    /**
     * The same filters without the software search: the inventory totals are read for all
     * software, so that the rating of a family never depends on what was searched (the newest
     * version in GLPI, other installer variants); the search picks the families afterwards.
     */
    public function withoutSearch(): self
    {
        return new self($this->software, $this->entityId, $this->stateId, $this->osId, $this->typeId,
            $this->minVersion, '', $this->show, $this->withSubEntities, $this->os);
    }

    public function isFiltered(): bool
    {
        return array_diff_key($this->toQuery(), ['software' => true]) !== [];
    }

    /** Software search text, parsed. */
    public function searchTerms(): SearchTerms
    {
        return SearchTerms::parse($this->search);
    }

    /** OS search text, parsed. */
    public function osTerms(): SearchTerms
    {
        return SearchTerms::parse($this->os);
    }

    /**
     * "" (or anything that is not a plain number) = no filter. "0" is valid:
     * in GLPI the root entity has the id 0.
     */
    private static function optionalId(string $value): ?int
    {
        $value = trim($value);
        return $value !== '' && strlen($value) <= 10 && ctype_digit($value) ? (int) $value : null;
    }

    /**
     * Query parameters to rebuild links (empty values removed).
     *
     * @return array<string, string|int>
     */
    public function toQuery(array $override = []): array
    {
        $params = array_merge([
            'software'            => $this->software,
            'entities_id'         => $this->entityId === null ? '' : (string) $this->entityId,
            'states_id'           => $this->stateId,
            'operatingsystems_id' => $this->osId,
            'computertypes_id'    => $this->typeId,
            'min_version'         => $this->minVersion ?? '',
            'search'              => $this->search,
            'show'                => $this->show === 'all' ? '' : $this->show,
            'sub_entities'        => $this->withSubEntities ? 1 : 0,
            'os'                  => $this->os,
        ], $override);
        return array_filter($params, static fn ($v) => $v !== '' && $v !== 0 && $v !== null);
    }
}
