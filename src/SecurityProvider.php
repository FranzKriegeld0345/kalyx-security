<?php

declare(strict_types=1);

namespace Kalyx\Security;

use Kalyx\Console\Commands;
use Kalyx\Core\Config\Config;
use Kalyx\Core\Container\Container;
use Kalyx\Core\Container\ServiceProvider;
use Kalyx\Core\Http\HttpKernel;
use Kalyx\Core\Http\Responses;
use Kalyx\Core\Http\Routing\Urls;
use Kalyx\Core\Paths;
use Kalyx\Db\Connection;
use Kalyx\Security\Access\Gate;
use Kalyx\Security\Auth\Auth;
use Kalyx\Security\Auth\Passwords;
use Kalyx\Security\Auth\RequireSignIn;
use Kalyx\Security\Auth\Users;
use Kalyx\Security\Console\KeyGenerateCommand;
use Kalyx\Security\Console\SessionClearCommand;
use Kalyx\Security\Csrf\Csrf;
use Kalyx\Security\Csrf\VerifyCsrf;
use Kalyx\Security\RateLimit\ClientIp;
use Kalyx\Security\RateLimit\Counters;
use Kalyx\Security\RateLimit\FileCounters;
use Kalyx\Security\RateLimit\RateLimiter;
use Kalyx\Security\Session\DatabaseSessions;
use Kalyx\Security\Session\FileSessions;
use Kalyx\Security\Session\Session;
use Kalyx\Security\Session\SessionStore;
use Kalyx\Security\Session\StartSession;
use Kalyx\View\ViewRenderer;

/**
 * Sessions and the CSRF check for every request, and the services behind #[SignedIn],
 * #[Can] and #[RateLimit]. Templates get $csrf, and $auth when the application binds Users.
 *
 * Settings (settings/security.php, all optional):
 *  - key                 APP_KEY, for Signer
 *  - session.store       "file" (default) or "database"
 *  - session.table       table name for "database" (sessions)
 *  - session.idle        seconds without activity (7200)
 *  - session.lifetime    seconds at most (1209600, two weeks)
 *  - session.secure      Secure cookie; by default when app.url starts with https://
 *  - sign_in_route       route name of the sign-in page
 *  - sign_in.attempts    allowed attempts per user and address (5) …
 *  - sign_in.seconds     … in this many seconds (300)
 *  - policies            [Record::class => Policy::class]
 *  - trusted_proxies     proxy addresses or ranges whose X-Forwarded-For is believed
 */
final class SecurityProvider implements ServiceProvider
{
    /** @var list<class-string> */
    public const array COMMANDS = [KeyGenerateCommand::class, SessionClearCommand::class];

    public function register(Container $container): void
    {
        $container->bind(SessionStore::class, static function (Container $c): SessionStore {
            $config = $c->make(Config::class);

            return match ($store = $config->string('security.session.store', 'file')) {
                'file' => new FileSessions($c->make(Paths::class)->runtime('sessions')),
                'database' => new DatabaseSessions($c->make(Connection::class), $config->string('security.session.table', 'sessions')),
                default => throw new \UnexpectedValueException(sprintf('security.session.store is "file" or "database", not "%s".', $store)),
            };
        });
        $container->bind(Session::class, static fn (Container $c): Session => new Session(
            $c->make(SessionStore::class),
            $c->make(Config::class)->int('security.session.idle', 7200),
            $c->make(Config::class)->int('security.session.lifetime', 1209600),
        ));
        $container->bind(StartSession::class, static fn (Container $c): StartSession => new StartSession(
            $c->make(Session::class),
            $c->make(SessionStore::class),
            $c->make(Config::class)->bool('security.session.secure', str_starts_with($c->make(Config::class)->string('app.url', ''), 'https://')),
        ));

        $container->bind(Counters::class, static fn (Container $c): Counters => new FileCounters($c->make(Paths::class)->runtime('limits')));
        $container->bind(RateLimiter::class, static fn (Container $c): RateLimiter => new RateLimiter($c->make(Counters::class)));
        $container->bind(ClientIp::class, static fn (Container $c): ClientIp => new ClientIp(
            array_values(self::strings($c, 'trusted_proxies')),
        ));

        $container->bind(Auth::class, static fn (Container $c): Auth => new Auth(
            $c->make(Session::class),
            $c->make(Users::class),
            $c->make(Passwords::class),
            $c->make(Csrf::class),
            $c->make(RateLimiter::class),
            $c->make(ClientIp::class),
            $c->make(Config::class)->int('security.sign_in.attempts', 5),
            $c->make(Config::class)->int('security.sign_in.seconds', 300),
        ));
        $container->bind(RequireSignIn::class, static fn (Container $c): RequireSignIn => new RequireSignIn(
            $c->make(Auth::class),
            $c->make(Responses::class),
            $c->make(Urls::class),
            $c->make(Config::class)->has('security.sign_in_route') ? $c->make(Config::class)->string('security.sign_in_route') : null,
        ));
        $container->bind(Gate::class, static fn (Container $c): Gate => new Gate($c, $c->make(Auth::class), self::strings($c, 'policies')));
        $container->bind(Signer::class, static function (Container $c): Signer {
            $key = $c->make(Config::class)->get('security.key');

            return new Signer(is_string($key) ? $key : '');
        });

        $container->extend(HttpKernel::class, static fn (mixed $kernel): mixed => $kernel instanceof HttpKernel
            ? $kernel->withMiddleware(StartSession::class, VerifyCsrf::class)
            : $kernel);

        if (class_exists(ViewRenderer::class)) {
            $container->extend(ViewRenderer::class, static function (mixed $views, Container $c): mixed {
                if ($views instanceof ViewRenderer) {
                    $views->share('csrf', $c->make(Csrf::class));

                    if ($c->has(Users::class)) {
                        $views->share('auth', $c->make(Auth::class));
                    }
                }

                return $views;
            });
        }

        if (class_exists(Commands::class)) {
            $container->extend(Commands::class, static function (mixed $commands): mixed {
                if ($commands instanceof Commands) {
                    $commands->add(...self::COMMANDS);
                }

                return $commands;
            });
        }
    }

    /**
     * @return array<array-key, string>
     */
    private static function strings(Container $container, string $key): array
    {
        $strings = [];

        foreach ($container->make(Config::class)->array('security.' . $key, []) as $name => $value) {
            $strings[$name] = is_string($value) ? $value : throw new \UnexpectedValueException(sprintf('security.%s holds strings only.', $key));
        }

        return $strings;
    }
}
