<?php

declare(strict_types=1);

namespace Kalyx\Security\Auth;

use Kalyx\Core\Http\Routing\Attribute\UsesMiddleware;

/**
 * Only for signed-in users; on a handler class or one method. Guests go to the sign-in page
 * (security.sign_in_route) and come back afterwards, or get a 401 when they asked for JSON.
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD)]
final readonly class SignedIn implements UsesMiddleware
{
    public static function middleware(): string
    {
        return RequireSignIn::class;
    }
}
