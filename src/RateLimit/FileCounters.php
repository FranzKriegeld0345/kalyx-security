<?php

declare(strict_types=1);

namespace Kalyx\Security\RateLimit;

/**
 * One small locked file per counter in runtime/limits. File names are hashes of the keys.
 */
final readonly class FileCounters implements Counters
{
    public function __construct(private string $directory)
    {
    }

    public function increment(string $key, int $seconds, int $now): array
    {
        if (!is_dir($this->directory) && !@mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
            throw new \RuntimeException(sprintf('Cannot create the folder %s.', $this->directory));
        }

        if (random_int(1, 200) === 1) {
            $this->collect($now);
        }

        $file = @fopen($this->file($key), 'c+');

        // Fail closed: without a counter there is no limit.
        if ($file === false || !flock($file, LOCK_EX)) {
            throw new \RuntimeException(sprintf('Cannot use the rate limit folder %s.', $this->directory));
        }

        try {
            $parts = explode(' ', (string) stream_get_contents($file), 2);
            $resets = (int) $parts[0];
            $count = (int) ($parts[1] ?? 0);

            if ($resets <= $now) {
                $resets = $now + $seconds;
                $count = 0;
            }

            $count++;
            rewind($file);
            ftruncate($file, 0);
            fwrite($file, $resets . ' ' . $count);
            fflush($file);

            return ['count' => $count, 'resets' => $resets];
        } finally {
            fclose($file);
        }
    }

    public function reset(string $key): void
    {
        $file = $this->file($key);

        if (is_file($file)) {
            @unlink($file);
        }
    }

    private function collect(int $now): void
    {
        foreach (glob($this->directory . '/*') ?: [] as $file) {
            $resets = (int) @file_get_contents($file, length: 20);

            if ($resets > 0 && $resets <= $now) {
                @unlink($file);
            }
        }
    }

    private function file(string $key): string
    {
        return $this->directory . '/' . hash('sha256', $key);
    }
}
