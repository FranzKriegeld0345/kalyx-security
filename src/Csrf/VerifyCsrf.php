<?php

declare(strict_types=1);

namespace Kalyx\Security\Csrf;

use Kalyx\Core\Http\Exception\HttpException;
use Kalyx\Core\Http\Routing\Router;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Every request that can change something needs the session's token, in the _token field or
 * the X-CSRF-Token header. Otherwise the answer is 419. Exceptions are marked on the handler
 * method with #[WithoutCsrf].
 */
final readonly class VerifyCsrf implements MiddlewareInterface
{
    public function __construct(private Csrf $csrf, private Router $router)
    {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if (in_array($request->getMethod(), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true)) {
            return $handler->handle($request);
        }

        // Throws 404 or 405 for a path or method without a route, as it would later.
        $match = $this->router->match($request->getMethod(), $request->getUri()->getPath());

        if ($match->attributes(WithoutCsrf::class) === [] && !$this->isValid($request)) {
            throw new HttpException(419, 'The form has expired. Reload the page and send it again.');
        }

        return $handler->handle($request);
    }

    private function isValid(ServerRequestInterface $request): bool
    {
        // Browsers say it themselves when another site sent the request.
        if ($request->getHeaderLine('Sec-Fetch-Site') === 'cross-site') {
            return false;
        }

        $body = $request->getParsedBody();
        $token = is_array($body) ? $body[Csrf::FIELD] ?? null : null;

        return $this->csrf->check(is_string($token) ? $token : $request->getHeaderLine(Csrf::HEADER));
    }
}
