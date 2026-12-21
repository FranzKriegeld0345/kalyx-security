<?php

declare(strict_types=1);

use Kalyx\Security\Tests\Fixtures\Note;
use Kalyx\Security\Tests\Fixtures\NotePolicy;

return [
    'key' => 'base64:' . base64_encode(str_repeat('k', 32)),
    'sign_in_route' => 'sign-in',
    'sign_in' => ['attempts' => 3, 'seconds' => 60],
    'policies' => [Note::class => NotePolicy::class],
];
