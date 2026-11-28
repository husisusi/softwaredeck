<?php
const NOW = 1798761600; // 2027-01-01, fixed so that the 3-year window is predictable
// Test data MODELLED ON the documented NVD API 2.0 schema (field names as in the
// NVD documentation). This is NOT real NVD output: the live NVD could not be reached
// from the build environment. Version ranges below are invented for the tests.

function nvd_match(string $cpeKey, array $range = [], string $version = '*', string $update = '*'): array
{
    [$vendor, $product] = explode(':', $cpeKey, 2);
    // like the real NVD: characters other than letters, digits . - _ are escaped ("notepad\+\+")
    $vendor  = preg_replace('/[^a-z0-9_.\-]/', '\\\\$0', $vendor);
    $product = preg_replace('/[^a-z0-9_.\-]/', '\\\\$0', $product);
    return $range + [
        'vulnerable' => true,
        'criteria'   => "cpe:2.3:a:$vendor:$product:$version:$update:*:*:*:*:*:*",
        'matchCriteriaId' => '00000000-0000-0000-0000-000000000000',
    ];
}

function nvd_cve(string $id, ?float $score, string $published, array $matches, array $o = []): array
{
    $metrics = [];
    if ($score !== null) {
        $name = $o['metric'] ?? 'cvssMetricV31';
        $metrics[$name] = [[
            'source' => 'nvd@nist.gov', 'type' => 'Primary',
            'cvssData' => ['version' => $o['cvss'] ?? '3.1', 'baseScore' => $score],
        ]];
    }
    $cve = [
        'id' => $id, 'vulnStatus' => $o['status'] ?? 'Analyzed', 'published' => $published . 'T10:00:00.000',
        'descriptions' => [['lang' => 'en', 'value' => $o['desc'] ?? "Test vulnerability $id"]],
        'metrics' => $metrics,
        'configurations' => $matches === [] ? [] : [['nodes' => [['operator' => 'OR', 'negate' => false, 'cpeMatch' => $matches]]]],
    ];
    if (!empty($o['kev'])) {
        $cve['cisaExploitAdd'] = '2025-01-01';
    }
    return ['cve' => $cve];
}

function nvd_page(array $items, ?int $total = null, int $start = 0): array
{
    return ['resultsPerPage' => 200, 'startIndex' => $start, 'totalResults' => $total ?? count($items),
            'format' => 'NVD_CVE', 'version' => '2.0', 'vulnerabilities' => $items];
}

/** Snapshot like NvdFeed::snapshot() for matcher / report tests. */
function snapshot_of(array $items, array $loaded, array $wanted, array $skipped = []): array
{
    $page = \GlpiPlugin\Softwaredeck\NvdParser::parsePage(nvd_page($items), 'cpe', array_fill_keys($wanted, true));
    return ['records' => $page['upserts'], 'loaded' => $loaded, 'skipped' => $skipped, 'kev_ok' => true, 'fetched_at' => 1];
}
