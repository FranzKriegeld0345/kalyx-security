<?php

declare(strict_types=1);

namespace Kalyx\Security\Auth;

use Kalyx\Core\Http\Exception\TooManyRequests;
use Kalyx\Core\Http\Exception\Unauthorized;
use Kalyx\Security\Csrf\Csrf;
use Kalyx\Security\RateLimit\ClientIp;
use Kalyx\Security\RateLimit\RateLimiter;
use Kalyx\Security\Session\Session;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Who is signed in, and signing in and out.
 *
 * The session holds the user's id and a mark made from the password hash. When the password
 * changes the mark no longer fits, so every other session of that user ends by itself.
 */
final class Auth
{
    private const string KEY = '_auth';
    private const string INTENDED = '_intended';

    /** One address may try this many times more than the limit for one user, over all users. */
    private const int ADDRESS_FACTOR = 4;

    private int $checkedFor = 0;

    private ?Identity $user = null;

    /**
     * @param int $attempts Allowed sign-in attempts for one user from one address …
     * @param int $seconds … in this many seconds.
     */
    public function __construct(
        private readonly Session $session,
        private readonly Users $users,
        private readonly Passwords $passwords,
        private readonly Csrf $csrf,
        private readonly RateLimiter $limiter,
        private readonly ClientIp $ip,
        private readonly int $attempts = 5,
        private readonly int $seconds = 300,
    ) {
    }

    public function user(): ?Identity
    {
        if ($this->checkedFor !== $this->session->requestNumber()) {
            $this->user = $this->find();
            $this->checkedFor = $this->session->requestNumber();
        }

        return $this->user;
    }

    public function check(): bool
    {
        return $this->user() !== null;
    }

    /** The signed-in user, or a 401. */
    public function userOrFail(): Identity
    {
        return $this->user() ?? throw new Unauthorized();
    }

    /**
     * Check a login and password and sign the user in. Null means wrong login or password:
     * tell people exactly that, not which of the two.
     *
     * Attempts are counted before the password is checked, so parallel guesses count too.
     *
     * @throws TooManyRequests after too many attempts
     */
    public function attempt(ServerRequestInterface $request, string $login, #[\SensitiveParameter] string $password): ?Identity
    {
        $login = mb_strtolower(trim($login));
        $address = $this->ip->group($request);
        $perUser = 'sign-in|' . $address . '|' . $login;

        foreach ([[$perUser, $this->attempts], ['sign-in|' . $address, $this->attempts * self::ADDRESS_FACTOR]] as [$key, $limit]) {
            $result = $this->limiter->hit($key, $limit, $this->seconds);

            if (!$result->allowed) {
                throw new TooManyRequests('Too many sign-in attempts. Try again later.', ['Retry-After' => (string) $result->retryAfter]);
            }
        }

        $user = $this->users->byLogin($login);

        if (!$this->passwords->verify($password, $user?->passwordHash()) || $user === null) {
            return null;
        }

        $this->limiter->clear($perUser);

        if ($this->passwords->needsRehash($user->passwordHash())) {
            $this->users->savePasswordHash($user, $this->passwords->hash($password));
            $user = $this->users->byId((string) $user->identityId()) ?? $user;
        }

        $this->signIn($user);

        return $user;
    }

    /** Sign a user in without a password, for example right after registration. */
    public function signIn(Identity $user): void
    {
        $this->session->regenerate();
        $this->csrf->reset();
        $this->session->set(self::KEY, ['id' => (string) $user->identityId(), 'mark' => self::mark($user)]);
        $this->user = $user;
        $this->checkedFor = $this->session->requestNumber();
    }

    public function signOut(): void
    {
        $this->session->destroy();
        $this->user = null;
        $this->checkedFor = $this->session->requestNumber();
    }

    /** Remember where a guest was going. Only a path on this site is kept. */
    public function remember(ServerRequestInterface $request): void
    {
        if ($request->getMethod() !== 'GET') {
            return;
        }

        $query = $request->getUri()->getQuery();
        // One leading slash: "//elsewhere.example" would be another site.
        $path = '/' . ltrim($request->getUri()->getPath(), '/\\');
        $this->session->set(self::INTENDED, $path . ($query === '' ? '' : '?' . $query));
    }

    /** Where to go after sign-in: the page the guest wanted, or $default. */
    public function intended(string $default): string
    {
        $path = $this->session->pull(self::INTENDED);

        return is_string($path) ? $path : $default;
    }

    private function find(): ?Identity
    {
        $state = $this->session->get(self::KEY);

        if (!is_array($state) || !is_string($state['id'] ?? null) || !is_string($state['mark'] ?? null)) {
            return null;
        }

        $user = $this->users->byId($state['id']);

        return $user !== null && hash_equals(self::mark($user), $state['mark']) ? $user : null;
    }

    private static function mark(Identity $user): string
    {
        return hash('sha256', 'kalyx-session|' . $user->passwordHash());
    }
}
