<?php

declare(strict_types=1);

namespace Kalyx\Security\Access;

use Kalyx\Core\Http\Routing\RouteMatch;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * The middleware of #[Can].
 */
final readonly class Authorize implements MiddlewareInterface
{
    public function __construct(private Gate $gate)
    {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $match = $request->getAttribute(RouteMatch::class);

        if (!$match instanceof RouteMatch) {
            throw new \LogicException('Authorize is a route middleware: use the #[Can] attribute.');
        }

        foreach ($match->attributes(Can::class) as $rule) {
            $this->gate->authorize($rule->action, $rule->subject);
        }

        return $handler->handle($request);
    }
}
