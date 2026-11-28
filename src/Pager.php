<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Pages and server-side sorting of long lists, like the GLPI lists:
 * 50 rows per page by default, "1 2 3 … 12", choice of 20 / 50 / 100 / 200 / 500.
 * Only whitelisted values are accepted (page number, page size, sort key, direction).
 */
final class Pager
{
    public const SIZES   = [20, 50, 100, 200, 500];
    public const DEFAULT = 50;

    private function __construct(public readonly int $page, public readonly int $per, public readonly int $total, public readonly int $pages)
    {
    }

    public static function make(mixed $page, mixed $per, int $total): self
    {
        $per   = is_scalar($per) && in_array((int) $per, self::SIZES, true) ? (int) $per : self::DEFAULT;
        $pages = max(1, (int) ceil(max(0, $total) / $per));
        $page  = is_scalar($page) && ctype_digit((string) $page) ? (int) $page : 1;
        return new self(max(1, min($pages, $page)), $per, max(0, $total), $pages);
    }

    public function offset(): int
    {
        return ($this->page - 1) * $this->per;
    }

    /**
     * @template T
     * @param list<T> $list
     * @return list<T>
     */
    public function slice(array $list): array
    {
        return array_slice($list, $this->offset(), $this->per);
    }

    public function from(): int
    {
        return $this->total === 0 ? 0 : $this->offset() + 1;
    }

    public function to(): int
    {
        return min($this->total, $this->offset() + $this->per);
    }

    /**
     * Page links: first, last, the current one and two on each side; null = "…".
     *
     * @return list<int|null>
     */
    public function numbers(): array
    {
        $want = [1, $this->pages];
        for ($p = $this->page - 2; $p <= $this->page + 2; $p++) {
            $want[] = $p;
        }
        $want = array_values(array_unique(array_filter($want, fn (int $p): bool => $p >= 1 && $p <= $this->pages)));
        sort($want);
        $out  = [];
        $prev = 0;
        foreach ($want as $p) {
            if ($p - $prev > 1) {
                $out[] = null;
            }
            $out[] = $p;
            $prev  = $p;
        }
        return $out;
    }

    /**
     * Everything the template needs; $url(array $override) builds a link with the other parameters kept.
     *
     * @param callable(array<string, int|string>): string $url
     * @return array<string, mixed>
     */
    public function view(callable $url): array
    {
        $links = [];
        foreach ($this->numbers() as $p) {
            $links[] = $p === null ? ['gap' => true] : ['gap' => false, 'page' => $p, 'url' => $url(['page' => $p]), 'current' => $p === $this->page];
        }
        $sizes = [];
        foreach (self::SIZES as $s) {
            $sizes[] = ['size' => $s, 'url' => $url(['per' => $s, 'page' => 1]), 'current' => $s === $this->per];
        }
        return [
            'page' => $this->page, 'pages' => $this->pages, 'per' => $this->per, 'total' => $this->total,
            'from' => $this->from(), 'to' => $this->to(), 'links' => $links, 'sizes' => $sizes,
            'prev' => $this->page > 1 ? $url(['page' => $this->page - 1]) : null,
            'next' => $this->page < $this->pages ? $url(['page' => $this->page + 1]) : null,
        ];
    }

    /**
     * Sort by a whitelisted key; $keys = key => callable(row): scalar|array.
     *
     * @template T
     * @param list<T>                    $list
     * @param array<string, callable>    $keys
     * @return list<T>
     */
    public static function sort(array $list, string $key, string $dir, array $keys): array
    {
        if (!isset($keys[$key])) {
            return $list;
        }
        $f    = $keys[$key];
        $sign = $dir === 'asc' ? 1 : -1;
        $pos  = array_flip(array_keys($list));
        $vals = [];
        foreach ($list as $k => $row) {
            $vals[$k] = $f($row);
        }
        uksort($list, static function ($a, $b) use ($vals, $sign, $pos): int {
            $va = $vals[$a];
            $vb = $vals[$b];
            // empty values always last
            if ($va === null || $va === '' || $vb === null || $vb === '') {
                $ea = $va === null || $va === '';
                $eb = $vb === null || $vb === '';
                return $ea === $eb ? $pos[$a] <=> $pos[$b] : ($ea ? 1 : -1);
            }
            $c = is_string($va) && is_string($vb) ? strnatcasecmp($va, $vb) : $va <=> $vb;
            return $c !== 0 ? $c * $sign : $pos[$a] <=> $pos[$b];
        });
        return array_values($list);
    }

    /** Whitelisted direction. */
    public static function dir(mixed $dir, string $default = 'desc'): string
    {
        return in_array($dir, ['asc', 'desc'], true) ? (string) $dir : $default;
    }
}
