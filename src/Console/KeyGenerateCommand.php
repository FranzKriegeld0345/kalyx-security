<?php

declare(strict_types=1);

namespace Kalyx\Security\Console;

use Kalyx\Console\Attribute\Command;
use Kalyx\Console\Attribute\Option;
use Kalyx\Console\CommandFailed;
use Kalyx\Console\Output;
use Kalyx\Core\Paths;

#[Command('key:generate', 'Write a new random APP_KEY into .env (never prints it)')]
final readonly class KeyGenerateCommand
{
    public function __construct(private Paths $paths)
    {
    }

    public function __invoke(Output $output, #[Option('Replace an existing key; signed links stop working')] bool $force = false): void
    {
        $file = $this->paths->root('.env');
        $exists = is_file($file);
        $contents = $exists ? (string) file_get_contents($file) : '';
        $line = 'APP_KEY=base64:' . base64_encode(random_bytes(32));

        if (preg_match('/^APP_KEY=[ \t]*\S/m', $contents) === 1 && !$force) {
            throw new CommandFailed('.env already has an APP_KEY. Add --force to replace it.');
        }

        $contents = preg_match('/^APP_KEY=/m', $contents) === 1
            ? (string) preg_replace('/^APP_KEY=[^\r\n]*/m', $line, $contents)
            : ($contents === '' ? '' : rtrim($contents) . "\n\n") . $line . "\n";

        // Written in place, so the file keeps its owner and permissions.
        if (file_put_contents($file, $contents, LOCK_EX) === false) {
            throw new CommandFailed('Cannot write .env.');
        }

        if (!$exists) {
            chmod($file, 0600);
        }

        $output->success('APP_KEY is set in .env.');

        if (is_file($this->paths->cache('config.php'))) {
            $output->warning('The settings are cached: run kalyx config:cache again.');
        }
    }
}
