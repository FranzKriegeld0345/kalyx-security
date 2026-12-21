<?php

declare(strict_types=1);

namespace Kalyx\Security\Tests\Fixtures;

use Kalyx\Core\Http\Responses;
use Kalyx\Core\Http\Routing\Attribute\Get;
use Kalyx\Security\Access\Can;
use Kalyx\Security\Auth\SignedIn;
use Psr\Http\Message\ResponseInterface;

#[SignedIn]
final readonly class MembersHandler
{
    public function __construct(private Responses $responses)
    {
    }

    #[Get('/members/{path:.*}')]
    public function members(string $path): ResponseInterface
    {
        return $this->responses->text('members ' . $path);
    }

    #[Get('/moderate'), Can('moderate', Note::class)]
    public function moderate(): ResponseInterface
    {
        return $this->responses->text('moderate');
    }

    public function plain(): ResponseInterface
    {
        return $this->responses->text('plain');
    }
}
