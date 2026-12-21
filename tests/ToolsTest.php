<?php

declare(strict_types=1);

namespace Kalyx\Security\Tests;

use Kalyx\Console\Console;
use Kalyx\Console\ConsoleProvider;
use Kalyx\Core\Application;
use Kalyx\Security\Auth\Passwords;
use Kalyx\Security\RateLimit\ClientIp;
use Kalyx\Security\RateLimit\FileCounters;
use Kalyx\Security\RateLimit\RateLimiter;
use Kalyx\Security\SecurityProvider;
use Kalyx\Security\Signer;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Output\BufferedOutput;

final class ToolsTest extends TestCase
{
    use TemporaryFolder;

    protected function setUp(): void
    {
        $this->makeFolder(__DIR__ . '/Fixtures/app');
    }

    protected function tearDown(): void
    {
        $this->removeFolder();
    }

    public function testSignedTokens(): void
    {
        $now = 1000;
        $clock = static function () use (&$now): int {
            return $now;
        };
        $signer = new Signer('base64:' . base64_encode(str_repeat('a', 32)), $clock);
        $token = $signer->sign('confirm', ['user' => 5], 60);

        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/', $token);
        self::assertSame(['user' => 5], $signer->open('confirm', $token));
        self::assertNull($signer->open('reset', $token), 'another purpose');
        self::assertNull($signer->open('confirm', 'x' . $token));
        self::assertNull($signer->open('confirm', 'nonsense'));
        self::assertNull(new Signer('base64:' . base64_encode(str_repeat('b', 32)), $clock)->open('confirm', $token), 'another key');

        $now = 1060;
        self::assertNull($signer->open('confirm', $token), 'expired');
    }

    public function testTheSignerNeedsAKey(): void
    {
        $this->expectExceptionMessage('key:generate');
        new Signer('')->sign('x', [], 1);
    }

    public function testCountersStartAgainWhenTheirTimeIsOver(): void
    {
        $now = 1000;
        $limiter = new RateLimiter(new FileCounters($this->folder . '/limits'), static function () use (&$now): int {
            return $now;
        });

        self::assertTrue($limiter->hit('a', 2, 10)->allowed);
        self::assertSame(0, $limiter->hit('a', 2, 10)->remaining);
        $now = 1004;
        $limit = $limiter->hit('a', 2, 10);
        self::assertFalse($limit->allowed);
        self::assertSame(6, $limit->retryAfter);
        self::assertTrue($limiter->hit('b', 2, 10)->allowed);

        $now = 1010;
        self::assertTrue($limiter->hit('a', 2, 10)->allowed);
        $limiter->clear('a');
        self::assertSame(1, $limiter->hit('a', 2, 10)->remaining);
    }

    /** @return iterable<string, array{string, string, list<string>, string, string}> */
    public static function addresses(): iterable
    {
        yield 'direct' => ['203.0.113.5', '', [], '203.0.113.5', '203.0.113.5'];
        yield 'a forged header is ignored' => ['203.0.113.5', '1.1.1.1', [], '203.0.113.5', '203.0.113.5'];
        yield 'behind a proxy' => ['10.0.0.1', '198.51.100.7', ['10.0.0.0/8'], '198.51.100.7', '198.51.100.7'];
        yield 'forged behind a proxy' => ['10.0.0.1', '1.1.1.1, 198.51.100.7', ['10.0.0.0/8'], '198.51.100.7', '198.51.100.7'];
        yield 'two proxies' => ['10.0.0.1', '198.51.100.7, 10.9.9.9', ['10.0.0.0/8'], '198.51.100.7', '198.51.100.7'];
        yield 'outside an odd range' => ['10.0.0.5', '1.1.1.1', ['10.0.0.0/30'], '10.0.0.5', '10.0.0.5'];
        yield 'IPv6 counts per /64' => ['2001:db8:1:2:3:4:5:6', '', [], '2001:db8:1:2:3:4:5:6', '2001:db8:1:2::/64'];
        yield 'IPv4 in IPv6' => ['::ffff:203.0.113.5', '', [], '::ffff:203.0.113.5', '203.0.113.5'];
    }

    /** @param list<string> $trusted */
    #[DataProvider('addresses')]
    public function testClientAddresses(string $remote, string $forwarded, array $trusted, string $address, string $group): void
    {
        $request = new ServerRequest('GET', '/', $forwarded === '' ? [] : ['X-Forwarded-For' => $forwarded], serverParams: ['REMOTE_ADDR' => $remote]);
        $ip = new ClientIp($trusted);

        self::assertSame($address, $ip->of($request));
        self::assertSame($group, $ip->group($request));
    }

    public function testLongPasswordsAreRefusedNotCut(): void
    {
        $passwords = new Passwords();
        $hash = $passwords->hash(str_repeat('x', 72));

        self::assertTrue($passwords->verify(str_repeat('x', 72), $hash));
        self::assertFalse($passwords->verify(str_repeat('x', 73), $hash));
        self::assertFalse($passwords->verify('x', null));

        $this->expectException(\InvalidArgumentException::class);
        $passwords->hash(str_repeat('x', 73));
    }

    public function testKeyGenerateWritesTheKeyOnceAndKeepsTheRest(): void
    {
        file_put_contents($this->folder . '/.env', "APP_URL=https://shop.test\n");

        [$code, $output] = $this->kalyx('key:generate');
        $env = (string) file_get_contents($this->folder . '/.env');
        self::assertSame(0, $code, $output);
        self::assertMatchesRegularExpression('~^APP_URL=https://shop\.test\n\nAPP_KEY=base64:([A-Za-z0-9+/]{43}=)\n$~', $env);
        self::assertStringNotContainsString(trim(explode('APP_KEY=', $env)[1]), $output, 'the key is not printed');

        self::assertSame(1, $this->kalyx('key:generate')[0]);
        self::assertSame($env, file_get_contents($this->folder . '/.env'));

        self::assertSame(0, $this->kalyx('key:generate', '--force')[0]);
        self::assertNotSame($env, file_get_contents($this->folder . '/.env'));
        self::assertSame(1, substr_count((string) file_get_contents($this->folder . '/.env'), 'APP_KEY='));
    }

    public function testSessionClear(): void
    {
        mkdir($this->folder . '/runtime/sessions', recursive: true);
        file_put_contents($this->folder . '/runtime/sessions/' . str_repeat('a', 64), "1\n{}");
        file_put_contents($this->folder . '/runtime/sessions/' . str_repeat('b', 64), "99999999999\n{}");

        self::assertStringContainsString('1 session(s)', $this->kalyx('session:clear')[1]);
        self::assertStringContainsString('1 session(s)', $this->kalyx('session:clear', '--all')[1]);
    }

    /** @return array{int, string} */
    private function kalyx(string ...$arguments): array
    {
        $app = Application::create($this->folder, [SecurityProvider::class, ConsoleProvider::class], []);
        $output = new BufferedOutput();

        return [Console::for($app)->run(['kalyx', ...array_values($arguments)], $output), $output->fetch()];
    }
}
