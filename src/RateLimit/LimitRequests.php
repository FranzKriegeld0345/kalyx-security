<?php

declare(strict_types=1);

namespace Kalyx\Security\RateLimit;

use Kalyx\Core\Container\Container;
use Kalyx\Core\Http\Exception\TooManyRequests;
use Kalyx\Core\Http\Routing\RouteMatch;
use Kalyx\Security\Auth\Auth;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * The middleware of #[RateLimit].
 */
final readonly class LimitRequests implements MiddlewareInterface
{
    /** Auth is built only for limits by user, so an application without users can use the others. */
    public function __construct(
        private RateLimiter $limiter,
        private ClientIp $ip,
        private Container $container,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $match = $request->getAttribute(RouteMatch::class);

        if (!$match instanceof RouteMatch) {
            throw new \LogicException('LimitRequests is a route middleware: use the #[RateLimit] attribute.');
        }

        foreach ($match->attributes(RateLimit::class) as $number => $rule) {
            $key = implode('|', ['route', $match->route->handler, $match->route->action, $number, $this->who($rule->by, $request)]);
            $result = $this->limiter->hit($key, $rule->limit, $rule->seconds);

            if (!$result->allowed) {
                throw new TooManyRequests(headers: ['Retry-After' => (string) $result->retryAfter]);
            }
        }

        return $handler->handle($request);
    }

    private function who(LimitBy $by, ServerRequestInterface $request): string
    {
        $user = $by === LimitBy::User ? $this->container->make(Auth::class)->user() : null;

        return $user !== null ? 'user:' . $user->identityId() : 'address:' . $this->ip->group($request);
    }
}
