<?php

declare(strict_types=1);

namespace Kalyx\Security\Session;

use Kalyx\Db\Connection;
use Kalyx\Db\Schema\Blueprint;

/**
 * Sessions in a table, for more than one web server or to see who is signed in.
 * Create the table in a migration:
 *
 *     $schema->create('sessions', DatabaseSessions::table(...));
 */
final readonly class DatabaseSessions implements SessionStore
{
    public function __construct(private Connection $db, private string $table = 'sessions')
    {
    }

    public static function table(Blueprint $table): void
    {
        $table->char('id', 64);
        $table->mediumText('payload');
        $table->bigInteger('expires_at')->index();
        $table->primary(['id']);
    }

    public function read(string $key, int $now): ?string
    {
        $payload = $this->db->table($this->table)->where('id', $key)->where('expires_at', '>', $now)->value('payload');

        return is_string($payload) ? $payload : null;
    }

    public function write(string $key, string $payload, int $expires, bool $create): bool
    {
        if ($create) {
            $this->db->table($this->table)->insert(['id' => $key, 'payload' => $payload, 'expires_at' => $expires]);

            return true;
        }

        $row = $this->db->table($this->table)->where('id', $key);

        // MySQL reports 0 changed rows when the values were the same, so ask when in doubt.
        return $row->update(['payload' => $payload, 'expires_at' => $expires]) > 0 || $row->exists();
    }

    public function delete(string $key): void
    {
        $this->db->table($this->table)->where('id', $key)->delete();
    }

    public function collect(int $now): int
    {
        return $this->db->table($this->table)->where('expires_at', '<=', $now)->delete();
    }
}
