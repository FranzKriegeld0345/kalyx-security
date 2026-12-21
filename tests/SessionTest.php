<?php

declare(strict_types=1);

namespace Kalyx\Security\Tests;

use Kalyx\Db\Database;
use Kalyx\Security\Session\DatabaseSessions;
use Kalyx\Security\Session\FileSessions;
use Kalyx\Security\Session\Session;
use Kalyx\Security\Session\SessionStore;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SessionTest extends TestCase
{
    use TemporaryFolder;

    private int $now = 1_000_000;

    protected function setUp(): void
    {
        $this->makeFolder();
    }

    protected function tearDown(): void
    {
        $this->removeFolder();
    }

    /** @return array<string, array{string}> */
    public static function stores(): array
    {
        return ['file' => ['file'], 'database' => ['database']];
    }

    private function store(string $kind): SessionStore
    {
        if ($kind === 'file') {
            return new FileSessions($this->folder . '/sessions');
        }

        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is not loaded.');
        }

        $db = new Database(['default' => 'test', 'connections' => ['test' => ['driver' => 'sqlite', 'database' => ':memory:']]], $this->folder)->connection();
        $db->schema()->create('sessions', DatabaseSessions::table(...));

        return new DatabaseSessions($db);
    }

    private function session(SessionStore $store, ?string $id = null): Session
    {
        $session = new Session($store, idle: 100, lifetime: 1000, clock: fn (): int => $this->now);
        $session->begin($id);

        return $session;
    }

    #[DataProvider('stores')]
    public function testKeepsValuesBetweenRequests(string $kind): void
    {
        $store = $this->store($kind);
        $first = $this->session($store);
        $first->set('cart', ['id' => 5, 'price' => 1.0, 'név' => 'ő']);
        $id = $first->commit();

        self::assertIsString($id);
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $id);

        $second = $this->session($store, $id);
        self::assertSame(['id' => 5, 'price' => 1.0, 'név' => 'ő'], $second->get('cart'));
        self::assertNull($second->commit(), 'the cookie is not sent again');
    }

    public function testNothingIsStoredUntilSomethingIsSet(): void
    {
        $store = $this->store('file');
        $session = $this->session($store);

        self::assertNull($session->get('x'));
        self::assertNull($session->commit());
        self::assertDirectoryDoesNotExist($this->folder . '/sessions');
    }

    #[DataProvider('stores')]
    public function testTheStoreNeverHoldsTheId(string $kind): void
    {
        $store = $this->store($kind);
        $session = $this->session($store);
        $session->set('a', 1);
        $id = (string) $session->commit();

        self::assertNull($store->read($id, $this->now));
        self::assertNotNull($store->read(hash('sha256', $id), $this->now));
    }

    #[DataProvider('stores')]
    public function testEndsWhenIdleAndAfterItsLifetime(string $kind): void
    {
        $store = $this->store($kind);
        $session = $this->session($store);
        $session->set('a', 1);
        $id = (string) $session->commit();

        for ($i = 0; $i < 9; $i++) {
            $this->now += 99;
            $session = $this->session($store, $id);
            self::assertSame(1, $session->get('a'), 'activity keeps it alive');
            $session->commit();
        }

        $idle = $this->now;
        $this->now += 100;
        self::assertNull($this->session($store, $id)->get('a'), 'idle for too long');

        $this->now = $idle + 99;
        self::assertSame(1, $this->session($store, $id)->get('a'));
        $this->now = 1_001_000;
        self::assertNull($this->session($store, $id)->get('a'), 'older than its lifetime');
        self::assertSame(1, $store->collect($this->now));
    }

    #[DataProvider('stores')]
    public function testAnUnknownIdIsNeverAdopted(string $kind): void
    {
        $planted = str_repeat('a', 64);
        $session = $this->session($this->store($kind), $planted);
        $session->set('a', 1);
        $id = $session->commit();

        self::assertNotNull($id);
        self::assertNotSame($planted, $id);
    }

    #[DataProvider('stores')]
    public function testRegenerateMovesTheDataAndEndsTheOldId(string $kind): void
    {
        $store = $this->store($kind);
        $session = $this->session($store);
        $session->set('a', 1);
        $old = (string) $session->commit();

        $session = $this->session($store, $old);
        $session->regenerate();
        $new = (string) $session->commit();

        self::assertNotSame($old, $new);
        self::assertNull($this->session($store, $old)->get('a'));
        self::assertSame(1, $this->session($store, $new)->get('a'));
    }

    #[DataProvider('stores')]
    public function testARequestThatWasRunningDuringSignOutDoesNotBringTheSessionBack(string $kind): void
    {
        $store = $this->store($kind);
        $session = $this->session($store);
        $session->set('user', 1);
        $id = (string) $session->commit();

        $slow = $this->session($store, $id);
        self::assertSame(1, $slow->get('user'));

        $signOut = $this->session($store, $id);
        $signOut->destroy();
        self::assertSame('', $signOut->commit(), 'the cookie is deleted');

        $slow->set('other', 2);
        $slow->commit();

        self::assertNull($this->session($store, $id)->get('user'));
    }

    public function testFlashIsReadOnce(): void
    {
        $store = $this->store('file');
        $session = $this->session($store);
        $session->flash('message', 'saved');
        $id = (string) $session->commit();

        $next = $this->session($store, $id);
        self::assertSame('saved', $next->flashed('message'));
        $next->commit();

        self::assertNull($this->session($store, $id)->flashed('message'));
    }

    public function testRefusesObjects(): void
    {
        $session = $this->session($this->store('file'));

        $this->expectException(\InvalidArgumentException::class);
        $session->set('user', ['nested' => new \stdClass()]);
    }

    public function testRefusesChangesAfterTheResponse(): void
    {
        $session = $this->session($this->store('file'));
        $session->commit();

        self::assertNull($session->get('a'));
        $this->expectException(\LogicException::class);
        $session->set('a', 1);
    }

    public function testNeedsARequest(): void
    {
        $this->expectException(\LogicException::class);
        new Session($this->store('file'))->get('a');
    }
}
