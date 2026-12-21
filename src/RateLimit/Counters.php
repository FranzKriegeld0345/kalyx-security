<?php

declare(strict_types=1);

namespace Kalyx\Security\RateLimit;

/**
 * Where rate limit counters are kept. increment() must be atomic.
 */
interface Counters
{
    /**
     * Add one, starting again from one when the counter's time is over.
     *
     * @return array{count: int, resets: int} The new count and the Unix time when it starts again.
     */
    public function increment(string $key, int $seconds, int $now): array;

    public function reset(string $key): void;
}
