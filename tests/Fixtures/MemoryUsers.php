<?php

declare(strict_types=1);

namespace Kalyx\Security\Tests\Fixtures;

use Kalyx\Security\Auth\Identity;
use Kalyx\Security\Auth\Users;

final class MemoryUsers implements Users
{
    /** @var array<int, User> */
    public array $users = [];

    public function __construct()
    {
        // The lowest cost, so the tests are fast; it also makes every hash need a rehash.
        $hash = static fn (string $password): string => password_hash($password, PASSWORD_BCRYPT, ['cost' => 4]);
        $this->users = [
            1 => new User(1, 'anna', $hash('correct horse'), admin: true),
            2 => new User(2, 'bela', $hash('battery staple')),
        ];
    }

    public function byId(string $id): ?Identity
    {
        return $this->users[(int) $id] ?? null;
    }

    public function byLogin(string $login): ?Identity
    {
        return array_find($this->users, static fn (User $user): bool => $user->name === $login);
    }

    public function savePasswordHash(Identity $user, string $hash): void
    {
        $this->users[(int) $user->identityId()]->hash = $hash;
    }
}
