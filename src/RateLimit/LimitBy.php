<?php

declare(strict_types=1);

namespace Kalyx\Security\RateLimit;

enum LimitBy
{
    case Address;

    /** The signed-in user; guests are counted by address. */
    case User;
}
