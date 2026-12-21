<?php

declare(strict_types=1);

namespace Kalyx\Security\Access;

use Kalyx\Core\Container\Container;
use Kalyx\Core\Http\Exception\Forbidden;
use Kalyx\Security\Auth\Auth;

/**
 * Asks the policy classes. A policy has one method per action:
 *
 *     final class CommentPolicy
 *     {
 *         public function delete(User $user, Comment $comment): bool { … }
 *         public function create(?User $user): bool { … }     // ?User: guests are asked about too
 *     }
 *
 * and is listed in settings/security.php: 'policies' => [Comment::class => CommentPolicy::class].
 * A missing policy or method is an error, never a silent yes or no.
 */
final readonly class Gate
{
    /** @param array<array-key, string> $policies Record class => policy class. */
    public function __construct(
        private Container $container,
        private Auth $auth,
        private array $policies = [],
    ) {
    }

    /**
     * @param object|class-string $subject A record, or its class when the action is not about one record.
     */
    public function allows(string $action, object|string $subject): bool
    {
        $class = is_object($subject) ? $subject::class : $subject;
        $policy = $this->policies[$class] ?? null;

        if ($policy === null || !class_exists($policy)) {
            throw new \LogicException(sprintf('There is no policy for %s. Add it to "policies" in settings/security.php.', $class));
        }

        $object = $this->container->make($policy);

        if (!is_callable([$object, $action])) {
            throw new \LogicException(sprintf('%s has no public %s() method.', $policy, $action));
        }

        $method = new \ReflectionMethod($object, $action);
        $user = $this->auth->user();
        $first = $method->getParameters()[0] ?? null;

        if ($user === null && $first?->getType()?->allowsNull() !== true) {
            return false;
        }

        return $method->invoke($object, ...(is_object($subject) ? [$user, $subject] : [$user])) === true;
    }

    /**
     * @param object|class-string $subject
     * @throws Forbidden when the policy says no
     */
    public function authorize(string $action, object|string $subject): void
    {
        if (!$this->allows($action, $subject)) {
            throw new Forbidden();
        }
    }
}
