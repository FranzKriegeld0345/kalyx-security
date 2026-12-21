<?php

declare(strict_types=1);

namespace Kalyx\Security\Access;

use Kalyx\Core\Http\Routing\Attribute\UsesMiddleware;

/**
 * The route is only for users whose policy allows $action on this kind of thing:
 *
 *     #[SignedIn, Can('moderate', Comment::class)]
 *
 * To decide about one particular record, call Gate::authorize() in the handler.
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD | \Attribute::IS_REPEATABLE)]
final readonly class Can implements UsesMiddleware
{
    /** @param class-string $subject */
    public function __construct(public string $action, public string $subject)
    {
    }

    public static function middleware(): string
    {
        return Authorize::class;
    }
}
