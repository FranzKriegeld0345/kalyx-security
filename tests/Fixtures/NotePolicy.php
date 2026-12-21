<?php

declare(strict_types=1);

namespace Kalyx\Security\Tests\Fixtures;

final class NotePolicy
{
    public function read(?User $user, Note $note): bool
    {
        return $user !== null || $note->owner === 0;
    }

    public function edit(User $user, Note $note): bool
    {
        return $user->id === $note->owner;
    }

    public function moderate(User $user): bool
    {
        return $user->admin;
    }
}
