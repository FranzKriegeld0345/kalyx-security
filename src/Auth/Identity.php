<?php

declare(strict_types=1);

namespace Kalyx\Security\Auth;

/**
 * Someone who can sign in. Implemented by the application's own user record.
 */
interface Identity
{
    public function identityId(): int|string;

    /** The stored result of Passwords::hash(). */
    public function passwordHash(): string;
}
