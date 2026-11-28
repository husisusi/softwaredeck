<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck\Command;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use GlpiPlugin\Softwaredeck\BackgroundRunner;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * GLPI console command: all downloads without an open page. GLPI 11 only
 * loads plugin commands in the namespace "plugins:<plugin key>".
 *
 *   sudo -u www-data php bin/console plugins:softwaredeck:update
 *
 * For the crontab of the web server user, e.g. every 4 hours:
 *   0 *\/4 * * * php /path/to/glpi/bin/console plugins:softwaredeck:update --quiet
 *
 * It only calls BackgroundRunner::step() in a loop - the same steps, locks,
 * pauses and checks as the browser step. The GLPI database stays read-only:
 * no automatic action, no row in glpi_crontasks, nothing written.
 * Refuses to run as root (files of the data folder would belong to root and
 * the web server could not read them any more).
 */
final class UpdateCommand extends Command
{
    public const NAME       = 'plugins:softwaredeck:update';
    public const MAX_SLEEP  = 30;
    public const DEFAULT_MINUTES = 50;

    protected function configure(): void
    {
        $this->setName(self::NAME);
        $this->setDescription('Softwaredeck: download the public data (NVD, distribution data, package lists, end of life, KEV, EPSS, vendor lists)');
        $this->addOption('max-minutes', null, InputOption::VALUE_REQUIRED, 'Stop after this many minutes (1-120), the rest follows in the next run', (string) self::DEFAULT_MINUTES);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (PHP_SAPI !== 'cli') {
            return 1;
        }
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $output->writeln('<error>Do not run as root: use the web server user, e.g. sudo -u www-data php bin/console plugins:softwaredeck:update</error>');
            return 1;
        }
        $raw = (string) $input->getOption('max-minutes');
        $min = ctype_digit($raw) ? max(1, min(120, (int) $raw)) : self::DEFAULT_MINUTES;
        $r = self::loop($min * 60);
        $output->writeln(sprintf('Softwaredeck: %d download step(s), %s.', $r['did'], $r['pending'] ? 'more to do in the next run' : 'all data up to date'));
        if ($r['error'] !== '') {
            $output->writeln('Last error: ' . mb_substr(preg_replace('/[\x00-\x1f\x7f]/', ' ', $r['error']) ?? '', 0, 300));
        }
        return 0;
    }

    /**
     * Steps until nothing is due any more or the time budget is used up.
     *
     * @param callable|null $step  for the tests (default BackgroundRunner::step)
     * @param callable|null $sleep for the tests (default sleep)
     * @param callable|null $clock for the tests (default time)
     * @return array{did:int, steps:int, pending:bool, error:string}
     */
    public static function loop(int $budget, ?callable $step = null, ?callable $sleep = null, ?callable $clock = null): array
    {
        $step  ??= static fn (): array => BackgroundRunner::step();
        $sleep ??= static function (int $s): void {
            sleep($s);
        };
        $clock ??= static fn (): int => time();
        $end   = $clock() + max(1, $budget);
        $did   = 0;
        $steps = 0;
        $error = '';
        $pending = true;
        $idle  = 0;
        @set_time_limit(max(60, $budget + 120));
        while ($clock() < $end && $steps < 100000) {
            $r = $step();
            $steps++;
            $pending = !empty($r['pending']);
            $error   = (string) ($r['error'] ?? '') !== '' ? (string) $r['error'] : $error;
            if (!empty($r['did'])) {
                $did++;
                $idle = 0;
            } else {
                $idle++;
            }
            if (!$pending) {
                break;
            }
            $wait = max(1, min(self::MAX_SLEEP, (int) ($r['wait'] ?? 1)));
            if ($clock() + $wait >= $end) {
                break;
            }
            // a source that waits long (retry after an error: up to an hour) must not keep the run alive
            if ($idle >= 20) {
                break;
            }
            $sleep($wait);
        }
        return ['did' => $did, 'steps' => $steps, 'pending' => $pending, 'error' => $error];
    }

}
