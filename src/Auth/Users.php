<?php

declare(strict_types=1);

namespace Kalyx\Security\Auth;

/**
 * How kalyx-security finds the application's users. Usually the user repository:
 *
 *     $container->bind(Users::class, UserRepository::class);
 */
interface Users
{
    public function byId(string $id): ?Identity;

    /** By whatever people type at sign-in: a name or an e-mail address, in lower case. */
    public function byLogin(string $login): ?Identity;

    /** Called at sign-in when the hash was made with older settings. */
    public function savePasswordHash(Identity $user, string $hash): void;
}
