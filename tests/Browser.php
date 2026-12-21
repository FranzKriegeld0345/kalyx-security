<?php

declare(strict_types=1);

namespace Kalyx\Security\Tests;

use Kalyx\Core\Application;
use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ResponseInterface;

/**
 * A visitor for tests: keeps cookies between requests, sends forms with their token.
 */
final class Browser
{
    /** @var array<string, string> */
    public array $cookies = [];

    public function __construct(private readonly Application $app, public string $address = '203.0.113.5')
    {
    }

    /** @param array<string, string> $headers */
    public function get(string $path, array $headers = []): ResponseInterface
    {
        return $this->send(new ServerRequest('GET', 'https://shop.test' . $path, $headers, serverParams: ['REMOTE_ADDR' => $this->address]));
    }

    /**
     * @param array<string, string> $fields
     * @param array<string, string> $headers
     */
    public function post(string $path, array $fields = [], array $headers = [], bool $withToken = true): ResponseInterface
    {
        if ($withToken) {
            $fields['_token'] = $this->token();
        }

        $request = new ServerRequest('POST', 'https://shop.test' . $path, $headers, serverParams: ['REMOTE_ADDR' => $this->address]);

        return $this->send($request->withParsedBody($fields));
    }

    public function token(): string
    {
        preg_match('/name="_token" value="([0-9a-f]+)"/', (string) $this->get('/form')->getBody(), $match);

        return $match[1] ?? '';
    }

    public function signIn(string $login, string $password): ResponseInterface
    {
        return $this->post('/sign-in', ['login' => $login, 'password' => $password]);
    }

    private function send(\Psr\Http\Message\ServerRequestInterface $request): ResponseInterface
    {
        $response = $this->app->handle($request->withCookieParams($this->cookies));

        foreach ($response->getHeader('Set-Cookie') as $cookie) {
            [$name, $value] = explode('=', explode(';', $cookie)[0], 2);

            if ($value === '') {
                unset($this->cookies[$name]);
            } else {
                $this->cookies[$name] = $value;
            }
        }

        return $response;
    }
}
