<?php

declare(strict_types=1);

namespace Kalyx\Security\Session;

/**
 * Where sessions are kept. A store never sees a session id, only its SHA-256 hash, so a
 * leaked store or backup cannot be used to take over a session.
 */
interface SessionStore
{
    /** The payload, or null when there is none or it has expired. */
    public function read(string $key, int $now): ?string;

    /**
     * @param int $expires Unix time.
     * @param bool $create False: only replace a session that still exists. A request that was
     *                     running during a sign-out must not bring the session back.
     * @return bool Whether it was written.
     */
    public function write(string $key, string $payload, int $expires, bool $create): bool;

    public function delete(string $key): void;

    /** Delete everything that expires at or before $now, and return how many. */
    public function collect(int $now): int;
}
