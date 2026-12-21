# kalyx-security

Security for [Kalyx](https://github.com/FranzKriegeld0345/kalyx): sessions, CSRF protection,
password sign-in, policies, rate limits and signed tokens. On by default; what you switch off
is visible in your code. All cryptography is PHP's own (`password_hash`, `random_bytes`,
`hash_equals`, `hash_hmac`).

> This is a read-only mirror. Issues and pull requests go to the main repository.

```bash
composer require bencebakos/kalyx-security
```

Requires PHP 8.4 or newer and `bencebakos/kalyx-core`. Not included yet: two-factor sign-in,
OAuth, "remember me" and API tokens.

## Setup

```php
Application::create(dirname(__DIR__), [ViewProvider::class, SecurityProvider::class, AppProvider::class])->run();
```

That is enough for sessions and the CSRF check. For signing in, tell it where your users are:

```php
// AppProvider
$container->bind(Users::class, UserRepository::class);   // implements Kalyx\Security\Auth\Users
```

Everything in `settings/security.php` is optional:

```php
return static fn (Env $env): array => [
    'key' => $env->get('APP_KEY', ''),          // for Signer; `kalyx key:generate` writes it to .env
    'session' => [
        'store' => 'file',                      // or 'database' (needs kalyx-db)
        'idle' => 7200,                         // seconds without activity
        'lifetime' => 1209600,                  // seconds at most
    ],
    'sign_in_route' => 'sign-in',               // where #[SignedIn] sends guests
    'sign_in' => ['attempts' => 5, 'seconds' => 300],
    'policies' => [Comment::class => CommentPolicy::class],
    'trusted_proxies' => [],                    // whose X-Forwarded-For is believed
];
```

## Sessions

Ask for `Session` in a constructor.

```php
$session->set('cart', [5, 8]);
$session->get('cart', []);
$session->flash('message', 'Saved');     // until flashed('message') reads it, on the next page
```

- No cookie until something is stored, and a page that does not use the session does not read it.
- The cookie is `HttpOnly`, `SameSite=Lax`, and on https `Secure` with the `__Host-` prefix.
- The store only sees the SHA-256 of the id. Values are JSON: strings, numbers, booleans, arrays.
- An unknown id is never adopted, and the id changes at sign-in.
- Pages that use the session get `Cache-Control: private, no-store`.
- Parallel requests do not lock each other; the last one to finish wins.

For the database, create the table in a migration:

```php
$schema->create('sessions', DatabaseSessions::table(...));
```

## CSRF

Every POST, PUT, PATCH and DELETE needs the token, or the answer is 419. In a template:

```php
<form method="post"><?= $raw($csrf->field()) ?> … </form>
```

JavaScript sends `$csrf->token()` in the `X-CSRF-Token` header. Do not put a form inside
`$this->cached()`: its token belongs to one visitor. Exceptions are marked where they are:

```php
#[Post('/webhooks/bunny'), WithoutCsrf(because: 'signed by Bunny')]
```

## Signing in

```php
$user = $this->auth->attempt($request, $login, $password);   // null: wrong login or password

return $user === null
    ? new View('sign-in', ['error' => 'Wrong name or password.'], 422)
    : $this->responses->redirect($this->auth->intended('/'), 303);
```

`Auth` also has `user()`, `check()`, `signIn($user)` and `signOut()`; templates get it as `$auth`.

- After 5 attempts in 5 minutes for one user from one address the answer is 429. One address
  may try 20 times over all users.
- An unknown user takes as long as a wrong password.
- Older hashes are renewed at sign-in. When a password changes, the user's other sessions end.

## Who may do what

```php
#[SignedIn]                                      // class or method; guests go to the sign-in page
final readonly class CommentAdminHandler
{
    #[Get('/admin/comments'), Can('moderate', Comment::class)]
    public function index(): View { … }

    #[Post('/comments/{id:\d+}/delete')]
    public function delete(int $id): ResponseInterface
    {
        $comment = $this->comments->find($id) ?? throw new NotFound();
        $this->gate->authorize('delete', $comment);        // 403 when the policy says no
        …
    }
}

final class CommentPolicy
{
    public function moderate(User $user): bool { return $user->admin; }
    public function delete(User $user, Comment $comment): bool { return $user->id === $comment->author; }
    public function read(?User $user, Comment $comment): bool { … }   // ?User: guests are asked about too
}
```

A missing policy or method is an error, never a silent yes or no.

## Rate limits

```php
#[Post('/comments'), RateLimit(3, 600)]                       // 3 in 10 minutes per address
#[Post('/upload'), RateLimit(20, 3600, by: LimitBy::User)]
```

Then 429 with `Retry-After`. IPv6 addresses count per /64. For anything else use
`RateLimiter::hit($key, $limit, $seconds)`. Counters are files in `runtime/limits`; bind
`Counters` to your own class to share them between servers.

`#[SignedIn]`, `#[Can]` and `#[RateLimit]` become middleware of the route, so `kalyx routes`
shows them, also for routes registered by hand.

## Signed tokens

```php
$token = $signer->sign('confirm-email', ['user' => $user->id], seconds: 86400);
$data = $signer->open('confirm-email', $token);     // null: changed, expired, or for another purpose
```

The contents are readable, not secret. A token works until it expires; to make it work once,
put something in it that the use changes, such as a hash of the current password hash.

## Commands

With kalyx-console: `kalyx key:generate` and `kalyx session:clear` (`--all` signs everyone out).

## License

MIT
