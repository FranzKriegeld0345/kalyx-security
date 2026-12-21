<?php

declare(strict_types=1);

namespace Kalyx\Security\Tests\Fixtures;

use Kalyx\Core\Http\Responses;
use Kalyx\Core\Http\Routing\Attribute\Get;
use Kalyx\Core\Http\Routing\Attribute\Post;
use Kalyx\Security\Auth\Auth;
use Kalyx\Security\Csrf\WithoutCsrf;
use Kalyx\Security\RateLimit\RateLimit;
use Kalyx\Security\Session\Session;
use Kalyx\View\View;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final readonly class SiteHandler
{
    public function __construct(private Responses $responses, private Session $session, private Auth $auth)
    {
    }

    #[Get('/')]
    public function home(): ResponseInterface
    {
        return $this->responses->text('home');
    }

    #[Get('/form', name: 'sign-in')]
    public function form(): View
    {
        return new View('form');
    }

    #[Post('/save')]
    public function save(): ResponseInterface
    {
        $this->session->flash('message', 'saved');

        return $this->responses->redirect('/message', 303);
    }

    #[Get('/message')]
    public function message(): ResponseInterface
    {
        $message = $this->session->flashed('message');

        return $this->responses->text(is_string($message) ? $message : '-');
    }

    #[Post('/hook'), WithoutCsrf(because: 'test')]
    public function hook(): ResponseInterface
    {
        return $this->responses->text('hooked');
    }

    #[Post('/sign-in')]
    public function signIn(ServerRequestInterface $request): ResponseInterface
    {
        $body = (array) $request->getParsedBody();
        $user = $this->auth->attempt(
            $request,
            is_string($body['login'] ?? null) ? $body['login'] : '',
            is_string($body['password'] ?? null) ? $body['password'] : '',
        );

        return $user === null ? $this->responses->text('wrong', 422) : $this->responses->redirect($this->auth->intended('/'), 303);
    }

    #[Post('/sign-out')]
    public function signOut(): ResponseInterface
    {
        $this->auth->signOut();

        return $this->responses->redirect('/', 303);
    }

    #[Get('/limited'), RateLimit(2, 60)]
    public function limited(): ResponseInterface
    {
        return $this->responses->text('ok');
    }

    #[Get('/crash')]
    public function crash(): never
    {
        $this->session->set('half', 'done');

        throw new \RuntimeException('crash');
    }
}
