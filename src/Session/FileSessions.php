<?php

declare(strict_types=1);

namespace Kalyx\Security\Session;

/**
 * One file per session in runtime/sessions: the expiry time on the first line, then the payload.
 */
final readonly class FileSessions implements SessionStore
{
    public function __construct(private string $directory)
    {
    }

    public function read(string $key, int $now): ?string
    {
        $contents = @file_get_contents($this->file($key));

        if ($contents === false) {
            return null;
        }

        [$expires, $payload] = explode("\n", $contents, 2) + [1 => ''];

        return (int) $expires > $now ? $payload : null;
    }

    public function write(string $key, string $payload, int $expires, bool $create): bool
    {
        $file = $this->file($key);

        if (!$create && !is_file($file)) {
            return false;
        }

        if (!is_dir($this->directory) && !@mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
            throw new \RuntimeException(sprintf('Cannot create the session folder %s.', $this->directory));
        }

        $temporary = $file . '.' . bin2hex(random_bytes(4)) . '.tmp';

        if (file_put_contents($temporary, $expires . "\n" . $payload) === false) {
            throw new \RuntimeException(sprintf('Cannot write to the session folder %s.', $this->directory));
        }

        chmod($temporary, 0600);

        if (!rename($temporary, $file)) {
            @unlink($temporary);

            throw new \RuntimeException(sprintf('Cannot write to the session folder %s.', $this->directory));
        }

        return true;
    }

    public function delete(string $key): void
    {
        $file = $this->file($key);

        if (is_file($file)) {
            @unlink($file);
        }
    }

    public function collect(int $now): int
    {
        $deleted = 0;

        foreach (glob($this->directory . '/*') ?: [] as $file) {
            $stale = str_ends_with($file, '.tmp')
                ? (int) @filemtime($file) < $now - 3600
                : (int) @file_get_contents($file, length: 20) <= $now;

            if ($stale && @unlink($file)) {
                $deleted++;
            }
        }

        return $deleted;
    }

    private function file(string $key): string
    {
        if (preg_match('/^[0-9a-f]{64}$/D', $key) !== 1) {
            throw new \InvalidArgumentException('A session key is a SHA-256 hash.');
        }

        return $this->directory . '/' . $key;
    }
}
