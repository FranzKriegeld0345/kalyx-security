<?php

declare(strict_types=1);

namespace Kalyx\Security\Console;

use Kalyx\Console\Attribute\Command;
use Kalyx\Console\Attribute\Option;
use Kalyx\Console\Output;
use Kalyx\Security\Session\SessionStore;

#[Command('session:clear', 'Delete expired sessions')]
final readonly class SessionClearCommand
{
    public function __construct(private SessionStore $store)
    {
    }

    public function __invoke(Output $output, #[Option('Delete every session: signs everyone out')] bool $all = false): void
    {
        $output->success(sprintf('%d session(s) deleted.', $this->store->collect($all ? PHP_INT_MAX : time())));
    }
}
