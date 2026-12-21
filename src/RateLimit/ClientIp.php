<?php

declare(strict_types=1);

namespace Kalyx\Security\RateLimit;

use Psr\Http\Message\ServerRequestInterface;

/**
 * The address a request came from. X-Forwarded-For is believed only when the connection
 * comes from a proxy listed in security.trusted_proxies, because anyone can send that header.
 */
final readonly class ClientIp
{
    /** @param list<string> $trusted Proxy addresses or CIDR ranges. */
    public function __construct(private array $trusted = [])
    {
    }

    public function of(ServerRequestInterface $request): string
    {
        $address = $request->getServerParams()['REMOTE_ADDR'] ?? null;
        $address = is_string($address) && filter_var($address, FILTER_VALIDATE_IP) !== false ? $address : '0.0.0.0';

        // From the nearest hop outwards: the first one that is not our proxy is the client.
        foreach (array_reverse(explode(',', $request->getHeaderLine('X-Forwarded-For'))) as $hop) {
            $hop = trim($hop);

            if (!$this->isTrusted($address) || filter_var($hop, FILTER_VALIDATE_IP) === false) {
                break;
            }

            $address = $hop;
        }

        return $address;
    }

    /** For counting: an IPv6 customer has a whole /64, so those addresses count as one. */
    public function group(ServerRequestInterface $request): string
    {
        $address = $this->of($request);
        $bytes = (string) inet_pton($address);

        if (strlen($bytes) === 4) {
            return $address;
        }

        // An IPv4 address written as IPv6 (::ffff:1.2.3.4).
        if (str_starts_with($bytes, str_repeat("\0", 10) . "\xff\xff")) {
            return (string) inet_ntop(substr($bytes, 12));
        }

        return inet_ntop(substr($bytes, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    private function isTrusted(string $address): bool
    {
        foreach ($this->trusted as $range) {
            if (self::inRange($address, $range)) {
                return true;
            }
        }

        return false;
    }

    private static function inRange(string $address, string $range): bool
    {
        $parts = explode('/', $range, 2);
        $network = @inet_pton($parts[0]);
        $size = strlen((string) $network) * 8;
        $bits = filter_var($parts[1] ?? $size, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => $size]]);

        if ($network === false || $bits === false) {
            throw new \InvalidArgumentException(sprintf('"%s" in security.trusted_proxies is not an address or range.', $range));
        }

        $bytes = (string) @inet_pton($address);

        if (strlen($bytes) !== strlen($network)) {
            return false;
        }

        $whole = intdiv($bits, 8);
        $rest = $bits % 8;

        if (substr($bytes, 0, $whole) !== substr($network, 0, $whole)) {
            return false;
        }

        $mask = (0xFF << (8 - $rest)) & 0xFF;

        return $rest === 0 || (ord($bytes[$whole]) & $mask) === (ord($network[$whole]) & $mask);
    }
}
