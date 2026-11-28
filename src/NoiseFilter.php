<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Decides whether a software name is "noise" (KB, Windows update, hotfix...)
 * and must be hidden from the reports.
 */
final class NoiseFilter
{
    /** @var list<string> */
    private array $regexes = [];

    /** @var array<string, bool> */
    private array $memo = [];

    /**
     * @param list<string> $patterns Patterns without delimiters (see Settings).
     */
    public function __construct(array $patterns)
    {
        foreach ($patterns as $pattern) {
            if (Settings::isValidPattern($pattern)) {
                $this->regexes[] = Settings::toRegex($pattern);
            }
        }
    }

    public function isNoise(string $softwareName): bool
    {
        if (isset($this->memo[$softwareName])) {
            return $this->memo[$softwareName];
        }
        $noise = false;
        foreach ($this->regexes as $regex) {
            // preg_match returns false on backtrack limit errors: treat as "no match".
            if (preg_match($regex, $softwareName) === 1) {
                $noise = true;
                break;
            }
        }
        return $this->memo[$softwareName] = $noise;
    }
}
