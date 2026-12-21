<?php

declare(strict_types=1);

namespace Kalyx\Security\Auth;

/**
 * PHP's own password functions with the default algorithm (bcrypt today).
 */
final class Passwords
{
    /** bcrypt ignores everything after 72 bytes, so longer passwords are refused, not cut. */
    public const int MAX_BYTES = 72;

    /** A hash with the default cost, of random bytes nobody has. */
    private const string NOBODY = '$2y$12$6ROgjwL149ijbuSFgEwRGO1zUUg6gKgTuKw5jF4ZoXnGyzZOdt2ha';

    public function hash(#[\SensitiveParameter] string $password): string
    {
        if ($password === '' || strlen($password) > self::MAX_BYTES) {
            throw new \InvalidArgumentException(sprintf('A password is 1 to %d bytes long.', self::MAX_BYTES));
        }

        return password_hash($password, PASSWORD_DEFAULT);
    }

    /**
     * With null (no such user) it does the same amount of work and says no, so the time of
     * the answer does not tell whether the user exists.
     */
    public function verify(#[\SensitiveParameter] string $password, ?string $hash): bool
    {
        if (strlen($password) > self::MAX_BYTES) {
            return false;
        }

        return password_verify($password, $hash ?? self::NOBODY) && $hash !== null;
    }

    public function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, PASSWORD_DEFAULT);
    }
}
