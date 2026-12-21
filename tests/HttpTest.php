<?php

declare(strict_types=1);

namespace Kalyx\Security\Tests;

use Kalyx\Core\Application;
use Kalyx\Core\Http\Routing\Router;
use Kalyx\Security\Access\Authorize;
use Kalyx\Security\Access\Gate;
use Kalyx\Security\Auth\Auth;
use Kalyx\Security\Auth\RequireSignIn;
use Kalyx\Security\Auth\Users;
use Kalyx\Security\SecurityProvider;
use Kalyx\Security\Session\Session;
use Kalyx\Security\Tests\Fixtures\MemoryUsers;
use Kalyx\Security\Tests\Fixtures\Note;
use Kalyx\View\ViewProvider;
use Nyholm\Psr7\ServerRequest;
use Nyholm\Psr7\Uri;
use PHPUnit\Framework\TestCase;

final class HttpTest extends TestCase
{
    use TemporaryFolder;

    private Application $app;

    private Browser $browser;

    private MemoryUsers $users;

    protected function setUp(): void
    {
        $this->makeFolder(__DIR__ . '/Fixtures/app');
        $this->app = Application::create($this->folder, [ViewProvider::class, SecurityProvider::class], []);
        $this->users = new MemoryUsers();
        $this->app->container->instance(Users::class, $this->users);
        $this->browser = new Browser($this->app);
    }

    protected function tearDown(): void
    {
        $this->removeFolder();
    }

    public function testPagesThatDoNotUseTheSessionSetNoCookie(): void
    {
        $response = $this->browser->get('/');

        self::assertFalse($response->hasHeader('Set-Cookie'));
        self::assertFalse($response->hasHeader('Cache-Control'));
    }

    public function testTheCookieIsLockedDown(): void
    {
        $response = $this->browser->get('/form');

        self::assertMatchesRegularExpression(
            '/^__Host-session=[0-9a-f]{64}; Path=\/; HttpOnly; SameSite=Lax; Secure$/',
            $response->getHeaderLine('Set-Cookie'),
        );
        self::assertSame('private, no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testFormsNeedTheToken(): void
    {
        self::assertSame(419, $this->browser->post('/save', withToken: false)->getStatusCode());
        self::assertSame(419, $this->browser->post('/save', ['_token' => str_repeat('0', 128)], withToken: false)->getStatusCode());
        self::assertSame(303, $this->browser->post('/save')->getStatusCode());
        self::assertSame('saved', (string) $this->browser->get('/message')->getBody());
        self::assertSame('-', (string) $this->browser->get('/message')->getBody());
    }

    public function testTheTokenOfAnotherVisitorDoesNotWork(): void
    {
        $token = new Browser($this->app)->token();
        $this->browser->token();

        self::assertSame(419, $this->browser->post('/save', ['_token' => $token], withToken: false)->getStatusCode());
    }

    public function testTheTokenAlsoWorksAsAHeaderAndLooksDifferentEveryTime(): void
    {
        $first = $this->browser->token();
        $second = $this->browser->token();

        self::assertNotSame($first, $second);
        self::assertSame(303, $this->browser->post('/save', headers: ['X-CSRF-Token' => $first], withToken: false)->getStatusCode());
        self::assertSame(303, $this->browser->post('/save', headers: ['X-CSRF-Token' => $second], withToken: false)->getStatusCode());
    }

    public function testRequestsFromOtherSitesAreRefusedEvenWithAToken(): void
    {
        self::assertSame(419, $this->browser->post('/save', headers: ['Sec-Fetch-Site' => 'cross-site'])->getStatusCode());
    }

    public function testAHandlerCanOptOut(): void
    {
        self::assertSame('hooked', (string) $this->browser->post('/hook', withToken: false)->getBody());
    }

    public function testUnknownPathsAreStill404And405(): void
    {
        self::assertSame(404, $this->browser->post('/nowhere', withToken: false)->getStatusCode());
        self::assertSame(405, $this->browser->post('/form', withToken: false)->getStatusCode());
    }

    public function testSignInAndOut(): void
    {
        $this->browser->token();
        $before = $this->browser->cookies;

        self::assertSame(422, $this->browser->signIn('anna', 'wrong')->getStatusCode());
        self::assertSame(422, $this->browser->signIn('nobody', 'wrong')->getStatusCode());
        self::assertSame(303, $this->browser->signIn(' Anna ', 'correct horse')->getStatusCode());
        self::assertNotSame($before, $this->browser->cookies, 'a new session id at sign-in');
        self::assertStringContainsString('member', (string) $this->browser->get('/form')->getBody());

        $stolen = $this->browser->cookies;
        self::assertSame(303, $this->browser->post('/sign-out')->getStatusCode());
        self::assertSame([], $this->browser->cookies);

        $this->browser->cookies = $stolen;
        self::assertStringContainsString('guest', (string) $this->browser->get('/form')->getBody());
    }

    public function testOldHashesAreRenewedAtSignIn(): void
    {
        $old = $this->users->users[1]->hash;
        $this->browser->signIn('anna', 'correct horse');

        self::assertNotSame($old, $this->users->users[1]->hash);
        self::assertStringContainsString('member', (string) $this->browser->get('/form')->getBody());
    }

    public function testChangingThePasswordEndsTheSessions(): void
    {
        $this->browser->signIn('anna', 'correct horse');
        $this->users->users[1]->hash = password_hash('new', PASSWORD_BCRYPT, ['cost' => 4]);

        self::assertStringContainsString('guest', (string) $this->browser->get('/form')->getBody());
    }

    public function testSignInAttemptsAreLimited(): void
    {
        foreach (range(1, 3) as $ignored) {
            self::assertSame(422, $this->browser->signIn('anna', 'wrong')->getStatusCode());
        }

        $response = $this->browser->signIn('anna', 'correct horse');
        self::assertSame(429, $response->getStatusCode());
        self::assertGreaterThan(0, (int) $response->getHeaderLine('Retry-After'));
        self::assertSame(422, $this->browser->signIn('bela', 'wrong')->getStatusCode(), 'another user');

        $elsewhere = new Browser($this->app, '203.0.113.6');
        self::assertSame(303, $elsewhere->signIn('anna', 'correct horse')->getStatusCode(), 'another address');
    }

    public function testGuestsAreSentToSignInAndBack(): void
    {
        $response = $this->browser->get('/members/list?page=2');
        self::assertSame(303, $response->getStatusCode());
        self::assertSame('https://shop.test/form', $response->getHeaderLine('Location'));
        self::assertSame('/members/list?page=2', $this->browser->signIn('anna', 'correct horse')->getHeaderLine('Location'));
        self::assertSame('members list', (string) $this->browser->get('/members/list')->getBody());
    }

    public function testTheWayBackNeverLeavesTheSite(): void
    {
        $request = new ServerRequest('GET', new Uri('https://shop.test')->withPath('//evil.example/x'));
        $session = $this->app->container->make(Session::class);
        $session->begin(null);
        $auth = $this->app->container->make(Auth::class);
        $auth->remember($request);

        self::assertSame('/evil.example/x', $auth->intended('/'));
    }

    public function testJsonClientsGetA401(): void
    {
        self::assertSame(401, $this->browser->get('/members/x', ['Accept' => 'application/json'])->getStatusCode());
    }

    public function testAttributesCountForRoutesRegisteredByHand(): void
    {
        self::assertSame(303, $this->browser->get('/by-hand')->getStatusCode());
    }

    public function testAttributesBecomeMiddlewareOfTheRoute(): void
    {
        $match = $this->app->container->make(Router::class)->match('GET', '/moderate');

        self::assertSame([RequireSignIn::class, Authorize::class], $match->route->middleware);
    }

    public function testPolicies(): void
    {
        $gate = $this->app->container->make(Gate::class);

        $this->browser->get('/form');
        self::assertTrue($gate->allows('read', new Note(owner: 0)));
        self::assertFalse($gate->allows('read', new Note(owner: 2)));
        self::assertFalse($gate->allows('moderate', Note::class), 'guests are refused when the policy needs a user');

        $this->browser->signIn('bela', 'battery staple');
        self::assertSame(403, $this->browser->get('/moderate')->getStatusCode());
        self::assertTrue($gate->allows('edit', new Note(owner: 2)));
        self::assertFalse($gate->allows('edit', new Note(owner: 1)));

        $this->browser->post('/sign-out');
        $this->browser->signIn('anna', 'correct horse');
        self::assertSame('moderate', (string) $this->browser->get('/moderate')->getBody());
    }

    public function testAMissingPolicyIsAnErrorNotAnAnswer(): void
    {
        $this->expectException(\LogicException::class);
        $this->app->container->make(Gate::class)->allows('read', new \stdClass());
    }

    public function testRateLimitedRoutes(): void
    {
        $statuses = array_map(fn (): int => $this->browser->get('/limited')->getStatusCode(), [1, 2]);
        self::assertSame([200, 200], $statuses);

        $response = $this->browser->get('/limited');
        self::assertSame(429, $response->getStatusCode());
        self::assertTrue($response->hasHeader('Retry-After'));
        self::assertSame(200, new Browser($this->app, '203.0.113.6')->get('/limited')->getStatusCode());
    }

    public function testErrorPagesKnowTheUser(): void
    {
        self::assertStringContainsString('guest', (string) $this->browser->get('/crash')->getBody());
        self::assertSame([], $this->browser->cookies);

        $this->browser->signIn('anna', 'correct horse');
        $response = $this->browser->get('/crash');
        self::assertSame(500, $response->getStatusCode());
        self::assertStringContainsString('member', (string) $response->getBody());
        self::assertTrue($response->hasHeader('Content-Security-Policy'));
    }
}
