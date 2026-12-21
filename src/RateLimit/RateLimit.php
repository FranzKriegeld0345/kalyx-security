<?php

declare(strict_types=1);

namespace Kalyx\Security\RateLimit;

use Kalyx\Core\Http\Routing\Attribute\UsesMiddleware;

/**
 * At most $limit requests in $seconds to this handler method, then 429 with Retry-After.
 * On a class, every method has its own counter.
 *
 *     #[Post('/comments'), RateLimit(3, 600)]
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD | \Attribute::IS_REPEATABLE)]
final readonly class RateLimit implements UsesMiddleware
{
    public function __construct(
        public int $limit,
        public int $seconds,
        public LimitBy $by = LimitBy::Address,
    ) {
        if ($limit < 1 || $seconds < 1) {
            throw new \InvalidArgumentException('A rate limit needs a limit and seconds of at least 1.');
        }
    }

    public static function middleware(): string
    {
        return LimitRequests::class;
    }
}
