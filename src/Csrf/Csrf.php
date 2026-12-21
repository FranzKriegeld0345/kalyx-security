<?php

declare(strict_types=1);

namespace Kalyx\Security\Csrf;

use Kalyx\Security\Session\Session;

/**
 * The CSRF token of the session. In a template: <?= $raw($csrf->field()) ?>
 *
 * The printed token is different every time (the real one XOR a random mask), so its value
 * cannot be guessed from the size of compressed responses (BREACH).
 */
final readonly class Csrf
{
    public const string FIELD = '_token';
    public const string HEADER = 'X-CSRF-Token';

    private const string KEY = '_csrf';
    private const int LENGTH = 32;

    public function __construct(private Session $session)
    {
    }

    public function token(): string
    {
        $secret = $this->secret();

        if ($secret === null) {
            // An error page for a visitor without a session: its forms can only fail anyway.
            if (!$this->session->isWritable()) {
                return '';
            }

            $secret = random_bytes(self::LENGTH);
            $this->session->set(self::KEY, bin2hex($secret));
        }

        $mask = random_bytes(self::LENGTH);

        return bin2hex($mask . ($mask ^ $secret));
    }

    /** The hidden form field, as HTML. */
    public function field(): string
    {
        return sprintf('<input type="hidden" name="%s" value="%s">', self::FIELD, $this->token());
    }

    public function check(string $token): bool
    {
        $secret = $this->secret();

        if ($secret === null || preg_match('/^[0-9a-f]{' . self::LENGTH * 4 . '}$/D', $token) !== 1) {
            return false;
        }

        $bytes = (string) hex2bin($token);

        return hash_equals($secret, substr($bytes, 0, self::LENGTH) ^ substr($bytes, self::LENGTH));
    }

    /** Forget the token; the next form gets a new one. Done at sign-in. */
    public function reset(): void
    {
        $this->session->remove(self::KEY);
    }

    private function secret(): ?string
    {
        $hex = $this->session->get(self::KEY);

        return is_string($hex) && strlen($hex) === self::LENGTH * 2 && ctype_xdigit($hex) ? (string) hex2bin($hex) : null;
    }
}
