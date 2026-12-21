<?php

declare(strict_types=1);

namespace Kalyx\Security\Tests\Fixtures;

final readonly class Note
{
    public function __construct(public int $owner)
    {
    }
}
