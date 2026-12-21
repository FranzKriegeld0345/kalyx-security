<?php

declare(strict_types=1);

namespace Kalyx\Security\Tests\Fixtures;

use Kalyx\Security\Auth\Identity;

final class User implements Identity
{
    public function __construct(public int $id, public string $name, public string $hash, public bool $admin = false)
    {
    }

    public function identityId(): int
    {
        return $this->id;
    }

    public function passwordHash(): string
    {
        return $this->hash;
    }
}
