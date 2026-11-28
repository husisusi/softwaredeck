<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * EPSS (Exploit Prediction Scoring System, FIRST.org): the probability that a
 * CVE is exploited in the next 30 days. The complete public daily file
 * (about 3 MB compressed) is downloaded at most once a day; only CVEs with a
 * probability of at least 1 % are kept (about 10 % of all CVEs).
 *
 * Page views never wait for this download: pages read the cache only
 * (getCachedItems), the background step (Feed/Step) refreshes it.
 */
final class EpssClient extends CachedFeed
{
    public const URL_PRIMARY  = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
    public const URL_FALLBACK = 'https://epss.cyentia.com/epss_scores-current.csv.gz';
    /** File of one day (UTC), as documented by FIRST. */
    public const URL_DATED    = 'https://epss.empiricalsecurity.com/epss_scores-%s.csv.gz';

    /** CVEs below this probability are not stored (shown as "< 1 %"). */
    public const MIN_SCORE = 0.01;

    private const MAX_UNPACKED = 50 * 1024 * 1024;

    /**
     * Both "current" addresses answer with a redirect (HttpFetcher follows it
     * with checks). If that fails, the file of yesterday (UTC) is tried: it is
     * always there, today's file only appears after about 13:30 UTC.
     */
    protected function urls(): array
    {
        return [
            self::URL_PRIMARY,
            sprintf(self::URL_DATED, gmdate('Y-m-d', time() - 86400)),
            self::URL_FALLBACK,
        ];
    }

    protected function cacheFile(): string
    {
        return 'epss-cache.json';
    }

    protected function enabled(): bool
    {
        return (bool) Settings::get('online_lookup') && (bool) Settings::get('epss_check');
    }

    protected function maxBytes(): int
    {
        return 12 * 1024 * 1024;
    }

    protected function timeout(): int
    {
        return 40;
    }

    protected function parse(string $content, string &$error): ?array
    {
        return self::parseCsv($content, $error);
    }

    /**
     * @return array<string, float> CVE id => probability (0-1), only >= MIN_SCORE
     */
    public static function getScores(self $feed): array
    {
        $out = [];
        foreach ($feed->getCachedItems() as $id => $score) {
            if (is_string($id) && is_numeric($score)) {
                $out[$id] = (float) $score;
            }
        }
        return $out;
    }

    /**
     * Accepts the .csv.gz file or plain CSV. Format:
     *   #model_version:...,score_date:...
     *   cve,epss,percentile
     *   CVE-2020-0001,0.00123,0.45678
     *
     * @return array<string, float>|null
     */
    public static function parseCsv(string $content, string &$error = ''): ?array
    {
        if (str_starts_with($content, "\x1f\x8b")) {
            $plain = @gzdecode($content, self::MAX_UNPACKED);
            if ($plain === false) {
                $error = 'Cannot unpack EPSS file';
                return null;
            }
            $content = $plain;
            unset($plain);
        }
        $rows = 0;
        $out  = [];
        // strtok: line by line without building a second copy of the file
        $line = strtok($content, "\r\n");
        while ($line !== false) {
            if (preg_match('/^(CVE-\d{4}-\d{4,7}),(\d(?:\.\d+)?),/', $line, $m) === 1) {
                $rows++;
                $score = (float) $m[2];
                if ($score >= self::MIN_SCORE && $score <= 1.0) {
                    $out[$m[1]] = round($score, 4);
                }
            }
            $line = strtok("\r\n");
        }
        // a real file has more than 200,000 rows
        if ($rows < 1000) {
            $error = 'Unexpected EPSS file';
            return null;
        }
        return $out;
    }
}
