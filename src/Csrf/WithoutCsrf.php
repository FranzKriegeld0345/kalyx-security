<?php

declare(strict_types=1);

namespace Kalyx\Security\Csrf;

/**
 * Switches the CSRF check off for one handler method. Only for requests that prove who sent
 * them in another way, like a webhook with a signature.
 */
#[\Attribute(\Attribute::TARGET_METHOD)]
final readonly class WithoutCsrf
{
    /** @param string $because Why it is safe here; for whoever reads the code later. */
    public function __construct(public string $because)
    {
    }
}
