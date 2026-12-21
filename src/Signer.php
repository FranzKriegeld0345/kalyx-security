<?php

declare(strict_types=1);

namespace Kalyx\Security;

/**
 * Small signed, expiring tokens for links and form fields: e-mail confirmation, password
 * reset, "unsubscribe". The contents can be read by anyone but not changed.
 *
 *     $token = $signer->sign('confirm-email', ['user' => 5], seconds: 86400);
 *     $data = $signer->open('confirm-email', $token);   // null: changed, expired, or another purpose
 *
 * A token can be used until it expires. To make it work once, put something in it that the
 * use changes: for a password reset, a hash of the current password hash.
 */
final readonly class Signer
{
    /** @var \Closure(): int */
    private \Closure $clock;

    /**
     * @param string $key APP_KEY, made by `kalyx key:generate`: "base64:" and 32 random bytes.
     * @param (\Closure(): int)|null $clock
     */
    public function __construct(#[\SensitiveParameter] private string $key, ?\Closure $clock = null)
    {
        $this->clock = $clock ?? time(...);
    }

    /** @param array<string, mixed> $data Anything that survives JSON. */
    public function sign(string $purpose, array $data, int $seconds): string
    {
        $body = self::encode(json_encode([($this->clock)() + $seconds, $data], JSON_THROW_ON_ERROR));

        return $body . '.' . self::encode($this->mac($purpose, $body));
    }

    /** @return array<string, mixed>|null */
    public function open(string $purpose, string $token): ?array
    {
        $parts = explode('.', $token, 2);

        if (!hash_equals(self::encode($this->mac($purpose, $parts[0])), $parts[1] ?? '')) {
            return null;
        }

        $content = json_decode(base64_decode(strtr($parts[0], '-_', '+/')), true);

        if (!is_array($content) || !is_int($content[0] ?? null) || !is_array($content[1] ?? null) || $content[0] <= ($this->clock)()) {
            return null;
        }

        /** @var array<string, mixed> $data */
        $data = $content[1];

        return $data;
    }

    private function mac(string $purpose, string $body): string
    {
        $key = str_starts_with($this->key, 'base64:') ? base64_decode(substr($this->key, 7), true) : false;

        if ($key === false || strlen($key) < 32) {
            throw new \LogicException('APP_KEY is missing or not valid. Run kalyx key:generate.');
        }

        // Every purpose has its own key, so a token never works for something else.
        return hash_hmac('sha256', $body, hash_hkdf('sha256', $key, 32, 'kalyx-signer|' . $purpose), true);
    }

    private static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
