<?php

declare(strict_types=1);

namespace Kalyx\Security\Session;

/**
 * The visitor's session. Ask for it in a constructor; the StartSession middleware opens it
 * for each request and saves it afterwards.
 *
 * - Lazy: a page that does not use the session does not read it, and a visitor gets no
 *   cookie until something is stored.
 * - Holds only strings, numbers, booleans, null and arrays of these. It is stored as JSON,
 *   never with serialize().
 * - Two requests at the same time do not wait for each other; the last one to finish wins.
 */
final class Session
{
    /** Seconds between two writes that only move the idle limit. */
    private const int TOUCH = 60;

    private bool $begun = false;

    private bool $writable = false;

    private bool $loaded = false;

    private bool $dirty = false;

    private bool $stored = false;

    /** The id the browser sent. */
    private ?string $sent = null;

    private ?string $id = null;

    /** Hash of a stored session that this request replaces or ends. */
    private ?string $obsolete = null;

    /** @var array<string, mixed> */
    private array $data = [];

    private int $created = 0;

    private int $active = 0;

    private int $requests = 0;

    /** @var \Closure(): int */
    private readonly \Closure $clock;

    /**
     * @param int $idle Seconds without activity after which the session ends.
     * @param int $lifetime Seconds after which it ends in any case.
     * @param (\Closure(): int)|null $clock
     */
    public function __construct(
        private readonly SessionStore $store,
        private readonly int $idle = 7200,
        private readonly int $lifetime = 1209600,
        ?\Closure $clock = null,
    ) {
        $this->clock = $clock ?? time(...);
    }

    public function get(string $key, mixed $default = null): mixed
    {
        $this->load();

        return $this->data[$key] ?? $default;
    }

    public function has(string $key): bool
    {
        $this->load();

        return isset($this->data[$key]);
    }

    public function set(string $key, mixed $value): void
    {
        self::assertStorable($key, $value);
        $this->change();
        $this->data[$key] = $value;
    }

    public function remove(string $key): void
    {
        if ($this->has($key)) {
            $this->change();
            unset($this->data[$key]);
        }
    }

    /** Read a value and remove it. */
    public function pull(string $key, mixed $default = null): mixed
    {
        $value = $this->get($key, $default);
        $this->remove($key);

        return $value;
    }

    /** Keep a message until flashed() reads it, usually on the page after a redirect. */
    public function flash(string $key, mixed $value): void
    {
        $this->set('_flash.' . $key, $value);
    }

    public function flashed(string $key): mixed
    {
        return $this->pull('_flash.' . $key);
    }

    /**
     * Continue under a new id; the old one stops working. Done at sign-in, so an id that
     * was planted in the browser earlier is worth nothing.
     */
    public function regenerate(): void
    {
        $this->change();
        $this->retire();
        $this->id = self::newId();
        $this->created = ($this->clock)();
    }

    /** End the session: its data and its id. */
    public function destroy(): void
    {
        $this->change();
        $this->retire();
        $this->data = [];
        $this->id = null;
        $this->dirty = false;
    }

    /** False after the response is ready (while an error page renders, for example). */
    public function isWritable(): bool
    {
        return $this->writable;
    }

    /** Whether this request used the session. */
    public function isLoaded(): bool
    {
        return $this->loaded;
    }

    /**
     * A number that is different for every request, so other services know when to forget
     * what they remembered.
     *
     * @internal
     */
    public function requestNumber(): int
    {
        return $this->requests;
    }

    /**
     * @internal Called by StartSession.
     */
    public function begin(?string $id): void
    {
        $this->begun = $this->writable = true;
        $this->loaded = $this->dirty = $this->stored = false;
        $this->sent = $id;
        $this->id = $id !== null && preg_match('/^[0-9a-f]{64}$/D', $id) === 1 ? $id : null;
        $this->obsolete = null;
        $this->data = [];
        $this->created = $this->active = 0;
        $this->requests++;
    }

    /**
     * Save, and say what to do with the cookie: an id to set, '' to delete it, null for nothing.
     *
     * @internal Called by StartSession.
     * @param bool $canSetCookie False when the request failed and there is no response to put a
     *                           cookie on. Then only what the browser already has is saved.
     */
    public function commit(bool $canSetCookie = true): ?string
    {
        $this->writable = false;

        if (!$this->loaded) {
            return null;
        }

        $replaced = $this->id !== null && $this->id !== $this->sent;

        if ($replaced && !$canSetCookie) {
            return null;
        }

        if ($this->obsolete !== null) {
            $this->store->delete($this->obsolete);
        }

        $now = ($this->clock)();

        if ($this->id === null && $this->dirty && $this->data !== [] && $canSetCookie) {
            $this->id = self::newId();
            $this->created = $now;
        }

        if ($this->id !== null && ($this->dirty || $now - $this->active >= self::TOUCH)) {
            $this->store->write(
                self::key($this->id),
                json_encode(['created' => $this->created, 'active' => $now, 'data' => $this->data], JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION),
                min($now + $this->idle, $this->created + $this->lifetime),
                create: !$this->stored,
            );
        }

        return match (true) {
            $this->id !== null => $this->id === $this->sent ? null : $this->id,
            $this->sent !== null && $canSetCookie => '',
            default => null,
        };
    }

    private function change(): void
    {
        if ($this->begun && !$this->writable) {
            throw new \LogicException('The session is already saved: change it before the response is returned.');
        }

        $this->load();
        $this->dirty = true;
    }

    private function load(): void
    {
        if (!$this->begun) {
            throw new \LogicException('There is no session here. Is SecurityProvider registered, and is this a web request?');
        }

        if ($this->loaded) {
            return;
        }

        $this->loaded = true;

        $id = $this->id;

        if ($id === null) {
            return;
        }

        $now = ($this->clock)();
        $payload = $this->store->read(self::key($id), $now);
        $state = $payload === null ? null : json_decode($payload, true);

        // An unknown id is dropped, never adopted: otherwise anyone could choose a visitor's id.
        if (!is_array($state) || !is_int($state['created'] ?? null) || !is_int($state['active'] ?? null) || !is_array($state['data'] ?? null)
            || $state['created'] + $this->lifetime <= $now || $state['active'] + $this->idle <= $now) {
            $this->id = null;

            return;
        }

        /** @var array<string, mixed> $data */
        $data = $state['data'];
        $this->data = $data;
        $this->created = $state['created'];
        $this->active = $state['active'];
        $this->stored = true;
    }

    private function retire(): void
    {
        if ($this->stored && $this->id !== null) {
            $this->obsolete = self::key($this->id);
        }

        $this->stored = false;
    }

    private static function newId(): string
    {
        return bin2hex(random_bytes(32));
    }

    private static function key(string $id): string
    {
        return hash('sha256', $id);
    }

    private static function assertStorable(string $key, mixed $value): void
    {
        if (is_array($value)) {
            foreach ($value as $item) {
                self::assertStorable($key, $item);
            }

            return;
        }

        if ($value !== null && !is_scalar($value)) {
            throw new \InvalidArgumentException(sprintf('Session value "%s" contains %s; store an id or an array instead.', $key, get_debug_type($value)));
        }

        if (is_string($value) && preg_match('//u', $value) !== 1) {
            throw new \InvalidArgumentException(sprintf('Session value "%s" is not valid UTF-8.', $key));
        }
    }
}
