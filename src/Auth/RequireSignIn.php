<?php

declare(strict_types=1);

namespace Kalyx\Security\Auth;

use Kalyx\Core\Http\Exception\Unauthorized;
use Kalyx\Core\Http\Responses;
use Kalyx\Core\Http\Routing\Urls;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * The middleware of #[SignedIn].
 */
final readonly class RequireSignIn implements MiddlewareInterface
{
    /** @param string|null $route Name of the sign-in page's route; null always answers 401. */
    public function __construct(
        private Auth $auth,
        private Responses $responses,
        private Urls $urls,
        private ?string $route = null,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if ($this->auth->check()) {
            return $handler->handle($request);
        }

        if ($this->route === null || str_contains($request->getHeaderLine('Accept'), 'application/json')) {
            throw new Unauthorized();
        }

        $this->auth->remember($request);

        return $this->responses->redirect($this->urls->route($this->route), 303);
    }
}
