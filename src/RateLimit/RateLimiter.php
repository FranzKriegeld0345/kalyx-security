<?php

declare(strict_types=1);

namespace Kalyx\Security\RateLimit;

/**
 * "At most $limit times in $seconds", counted per key.
 */
final readonly class RateLimiter
{
    /** @var \Closure(): int */
    private \Closure $clock;

    /** @param (\Closure(): int)|null $clock */
    public function __construct(private Counters $counters, ?\Closure $clock = null)
    {
        $this->clock = $clock ?? time(...);
    }

    /** Count one use and say whether it was still within the limit. */
    public function hit(string $key, int $limit, int $seconds): Limit
    {
        $now = ($this->clock)();
        $state = $this->counters->increment($key, $seconds, $now);

        return new Limit($state['count'] <= $limit, max(0, $limit - $state['count']), max(1, $state['resets'] - $now));
    }

    public function clear(string $key): void
    {
        $this->counters->reset($key);
    }
}
