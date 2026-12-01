<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Maps a GLPI software name (e.g. "Mozilla Firefox (x64 de)") to an
 * endoflife.date product slug (e.g. "firefox").
 *
 * Order: 1. manual mappings from the settings (first match wins),
 *        2. automatic exact match on the normalised name / label / aliases.
 * The automatic match is deliberately strict (whole name, no substring match)
 * to avoid wrong EOL statements.
 */
final class ProductMatcher
{
    /** Vendor prefixes that are removed before automatic matching. */
    private const VENDORS = [
        'microsoft', 'mozilla', 'google', 'oracle', 'adobe', 'apache', 'the', 'vmware',
        'citrix', 'cisco', 'hp', 'dell', 'lenovo', 'ibm', 'red hat', 'jetbrains', 'igor pavlov',
    ];

    /**
     * Built-in mappings for products whose package names never match
     * automatically (applied after the manual mappings). Java/OpenJDK builds
     * of all vendors use the upstream OpenJDK version numbers, so the
     * Eclipse Temurin lifecycle is a good reference for distro packages like
     * "openjdk-11-jre-headless".
     */
    private const BUILTIN = [
        '^(openjdk|adoptopenjdk|adoptium|eclipse\s+temurin|temurin)\b' => 'eclipse-temurin',
        '^microsoft\s+build\s+of\s+openjdk'                          => 'microsoft-build-of-openjdk',
        '^amazon\s+corretto'                                            => 'amazon-corretto',
        '^(azul\s+)?zulu\b'                                            => 'azul-zulu',
        // Oracle's own Java installers ("Java 8 Update 201", "Java(TM) SE Development Kit 21.0.5")
        '^java(\(tm\))?\s+(\d+\s+update\b|se\s+(runtime\s+environment|development\s+kit)\b)' => 'oracle-jdk',
    ];

    /** @var array<string, true> slugs present in the catalogue */
    private array $known = [];

    /** @var array<string, string> software name => manual|builtin|auto */
    private array $sources = [];

    /** @var array<string, string> normalised name => slug */
    private array $index = [];

    /** @var list<array{regex:string, product:string}> */
    private array $manual = [];

    /** @var array<string, ?string> */
    private array $memo = [];

    /**
     * @param array<string, array<string, mixed>> $products  from EolClient
     * @param list<array{pattern:string, product:string}> $mappings from Settings
     */
    public function __construct(array $products, array $mappings, private bool $autoMatch = true)
    {
        foreach ($mappings as $m) {
            if (Settings::isValidPattern($m['pattern']) && EolClient::isValidSlug($m['product'])) {
                $this->manual[] = ['regex' => Settings::toRegex($m['pattern']), 'product' => $m['product']];
            }
        }
        foreach ($products as $slug => $product) {
            $this->known[(string) $slug] = true;
            $keys = [$slug, str_replace('-', ' ', $slug), (string) ($product['label'] ?? '')];
            foreach ((array) ($product['aliases'] ?? []) as $alias) {
                $keys[] = (string) $alias;
                $keys[] = str_replace('-', ' ', (string) $alias);
            }
            foreach ($keys as $key) {
                $norm = self::normalize($key);
                if ($norm !== '' && !isset($this->index[$norm])) {
                    $this->index[$norm] = (string) $slug;
                }
            }
        }
    }

    public function match(string $softwareName): ?string
    {
        if (array_key_exists($softwareName, $this->memo)) {
            return $this->memo[$softwareName];
        }
        foreach ($this->manual as $m) {
            if (preg_match($m['regex'], $softwareName) === 1) {
                $this->sources[$softwareName] = 'manual';
                return $this->memo[$softwareName] = $m['product'];
            }
        }
        if (!$this->autoMatch) {
            return $this->memo[$softwareName] = null;
        }
        foreach (self::BUILTIN as $regex => $slug) {
            if (isset($this->known[$slug]) && preg_match('~' . $regex . '~iu', $softwareName) === 1) {
                $this->sources[$softwareName] = 'builtin';
                return $this->memo[$softwareName] = $slug;
            }
        }
        $this->sources[$softwareName] = 'auto';
        $norm = self::normalize($softwareName);
        $slug = $this->index[$norm] ?? null;
        if ($slug === null) {
            $stripped = self::stripVendor($norm);
            $slug     = $stripped !== $norm ? ($this->index[$stripped] ?? null) : null;
        }
        return $this->memo[$softwareName] = $slug;
    }

    /**
     * How the last match for this name was found: manual, builtin or auto.
     */
    public function source(string $softwareName): ?string
    {
        return $this->sources[$softwareName] ?? null;
    }

    /**
     * Lower-case, remove parentheses, architecture, language tags, version
     * numbers and trademark signs.
     */
    public static function normalize(string $name): string
    {
        $n = mb_strtolower($name);
        $n = str_replace(['®', '™', '©'], '', $n);
        $n = preg_replace('/\([^)]*\)|\[[^\]]*\]/u', ' ', $n) ?? $n;
        $n = preg_replace('/\b(x64|x86|amd64|arm64|64[- ]?bit|32[- ]?bit|[a-z]{2}-[a-z]{2})\b/u', ' ', $n) ?? $n;
        $n = preg_replace('/\bv?\d+(\.\d+)*[a-z]*\b/u', ' ', $n) ?? $n;
        $n = preg_replace('/[\s_,:;]+/u', ' ', $n) ?? $n;
        return trim($n, " -.");
    }

    public static function stripVendor(string $norm): string
    {
        foreach (self::VENDORS as $vendor) {
            if (str_starts_with($norm, $vendor . ' ')) {
                return trim(substr($norm, strlen($vendor) + 1));
            }
        }
        return $norm;
    }
}
