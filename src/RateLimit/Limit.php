<?php

declare(strict_types=1);

namespace Kalyx\Security\RateLimit;

/**
 * The answer of RateLimiter::hit().
 */
final readonly class Limit
{
    /** @param int $retryAfter Seconds until the counter starts again. */
    public function __construct(
        public bool $allowed,
        public int $remaining,
        public int $retryAfter,
    ) {
    }
}
