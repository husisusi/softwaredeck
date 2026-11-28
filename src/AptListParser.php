<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Reads a Debian "Packages" list piece by piece (it may arrive in chunks from
 * the gzip stream) and keeps only three fields per package:
 * "package \t version \t source package". Everything else (descriptions,
 * dependencies, maintainers) is dropped. Names and versions that do not look
 * like Debian names/versions are skipped - nothing from the list ends up in
 * HTML or SQL, but the check keeps the files small and clean.
 */
final class AptListParser
{
    public string $out = '';
    public int $count = 0;
    private string $rest = '';
    private string $pkg = '';
    private string $ver = '';
    private string $src = '';

    public function feed(string $chunk): void
    {
        if ($chunk === '') {
            return;
        }
        $data = $this->rest . $chunk;
        $end  = strrpos($data, "\n");
        if ($end === false) {
            $this->rest = $data;
            if (strlen($this->rest) > 1048576) {
                $this->rest = ''; // one line of 1 MB is no package field we need
            }
            return;
        }
        $this->rest = substr($data, $end + 1);
        $start = 0;
        while ($start <= $end) {
            $nl   = strpos($data, "\n", $start);
            $line = substr($data, $start, $nl - $start);
            $start = $nl + 1;
            $this->line(rtrim($line, "\r"));
        }
    }

    public function finish(): void
    {
        if ($this->rest !== '') {
            $this->line(rtrim($this->rest, "\r"));
            $this->rest = '';
        }
        $this->flush();
    }

    private function line(string $line): void
    {
        if ($line === '') {
            $this->flush();
            return;
        }
        $c = $line[0];
        if ($c === ' ' || $c === "\t") {
            return; // continuation of a long field
        }
        if (str_starts_with($line, 'Package:')) {
            $this->pkg = trim(substr($line, 8));
        } elseif (str_starts_with($line, 'Version:')) {
            $this->ver = trim(substr($line, 8));
        } elseif (str_starts_with($line, 'Source:')) {
            // "Source: name" or "Source: name (version)"
            $v = trim(substr($line, 7));
            $sp = strpos($v, ' ');
            $this->src = $sp === false ? $v : substr($v, 0, $sp);
        }
    }

    private function flush(): void
    {
        if ($this->pkg !== '' || $this->ver !== '') {
            $this->count++;
            $pkg = $this->pkg;
            $src = $this->src === '' ? $pkg : $this->src;
            if (preg_match(AptFeed::NAME_RE, $pkg) === 1 && preg_match(AptFeed::VERSION_RE, $this->ver) === 1
                && preg_match(AptFeed::NAME_RE, $src) === 1) {
                $this->out .= $pkg . "\t" . $this->ver . "\t" . $src . "\n";
            }
        }
        $this->pkg = $this->ver = $this->src = '';
    }
}
