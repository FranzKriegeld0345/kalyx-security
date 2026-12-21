<?php

declare(strict_types=1);

namespace Kalyx\Security\Session;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Opens the session for the request, saves it, and sends its cookie: HttpOnly, SameSite=Lax,
 * and on https Secure with the __Host- prefix, so no other subdomain can set it.
 */
final readonly class StartSession implements MiddlewareInterface
{
    public string $cookie;

    public function __construct(
        private Session $session,
        private SessionStore $store,
        private bool $secure = true,
    ) {
        $this->cookie = $secure ? '__Host-session' : 'session';
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $id = $request->getCookieParams()[$this->cookie] ?? null;
        $this->session->begin(is_string($id) ? $id : null);

        try {
            $response = $handler->handle($request);
        } catch (\Throwable $error) {
            $this->session->commit(canSetCookie: false);

            throw $error;
        }

        $cookie = $this->session->commit();

        if ($cookie !== null) {
            $response = $response->withAddedHeader('Set-Cookie', sprintf(
                '%s=%s; Path=/; HttpOnly; SameSite=Lax%s%s',
                $this->cookie,
                $cookie,
                $this->secure ? '; Secure' : '',
                $cookie === '' ? '; Max-Age=0' : '',
            ));
        }

        // Personal pages must not end up in a shared cache or in the back button after sign-out.
        if ($this->session->isLoaded() && !$response->hasHeader('Cache-Control')) {
            $response = $response->withHeader('Cache-Control', 'private, no-store');
        }

        if ($cookie !== null && $cookie !== '' && random_int(1, 100) === 1) {
            $this->store->collect(time());
        }

        return $response;
    }
}
