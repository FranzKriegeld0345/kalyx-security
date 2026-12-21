<?php

declare(strict_types=1);

use Kalyx\Core\Http\Routing\Router;
use Kalyx\Security\Tests\Fixtures\MembersHandler;
use Kalyx\Security\Tests\Fixtures\SiteHandler;

return static function (Router $routes): void {
    $routes->handlers(SiteHandler::class, MembersHandler::class);
    // Attributes also count for routes that are registered by hand.
    $routes->get('/by-hand', [MembersHandler::class, 'plain']);
};
