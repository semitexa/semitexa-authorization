<?php

declare(strict_types=1);

namespace Semitexa\Authorization\Application\Service;

use Semitexa\Core\Attribute\AbstractPayloadRoute;
use Semitexa\Core\Auth\PayloadAccessType;
use Semitexa\Core\Auth\PrivateSoundingPath;

/**
 * Applies {@see PayloadAccessPolicyResolver::assertValidMetadata()} to every
 * route payload at once.
 *
 * At runtime the same rules run on a route's first request (the gate and the
 * listener both call them), which is the only moment a never-requested route
 * gets checked. This audit is that check for the whole route table, with no
 * request: lint:access runs it, and so does ai:verify.
 *
 * The payload is built without its constructor — the resolver reads class
 * attributes only, and a payload's constructor may want request state.
 *
 * It asks one thing the runtime does not: why a page on a path that sounds
 * private ({@see PrivateSoundingPath}) is public, when its route does not say.
 */
final class PayloadAccessAudit
{
    /**
     * @param iterable<array<string, mixed>> $routes route rows as the discovery returns them
     * @return array{checked: int, violations: list<array{path: string, class: string, reason: string}>, unexplained: list<array{path: string, class: string, file: string, question: string}>}
     */
    public function audit(iterable $routes): array
    {
        $paths = [];
        $methods = [];
        foreach ($routes as $route) {
            $class = (string) ($route['class'] ?? '');
            if ($class === '') {
                continue;
            }
            $paths[$class] ??= (string) ($route['path'] ?? '');
            // Without a method a route answers GET, as the router takes it.
            $methods[$class] ??= array_filter((array) ($route['methods'] ?? []), is_string(...)) ?: ['GET'];
        }
        ksort($paths);

        $resolver = new PayloadAccessPolicyResolver();
        $violations = [];
        $unexplained = [];
        foreach ($paths as $class => $path) {
            if (!class_exists($class)) {
                $violations[] = ['path' => $path, 'class' => $class, 'reason' => "payload class {$class} does not exist"];
                continue;
            }
            $payload = new \ReflectionClass($class);
            $reason = $this->refusal($resolver, $payload);
            if ($reason !== null) {
                $violations[] = ['path' => $path, 'class' => $class, 'reason' => $reason];
                continue;
            }
            $route = $this->routeOf($payload);
            $question = $route?->getAccessType() === PayloadAccessType::Public ? PrivateSoundingPath::questionTo($path, $methods[$class], $route->reason) : null;
            if ($question !== null) {
                $unexplained[] = ['path' => $path, 'class' => $class, 'file' => (string) $payload->getFileName(), 'question' => $question];
            }
        }

        return ['checked' => count($paths), 'violations' => $violations, 'unexplained' => $unexplained];
    }

    /**
     * The nearest class decides, as for the access type ({@see PayloadAccessPolicyResolver}).
     *
     * @param \ReflectionClass<object> $payload
     */
    private function routeOf(\ReflectionClass $payload): ?AbstractPayloadRoute
    {
        for ($at = $payload; $at !== false; $at = $at->getParentClass()) {
            $declared = $at->getAttributes(AbstractPayloadRoute::class, \ReflectionAttribute::IS_INSTANCEOF)[0] ?? null;
            if ($declared !== null) {
                return $declared->newInstance();
            }
        }

        return null;
    }

    /** @param \ReflectionClass<object> $payload */
    private function refusal(PayloadAccessPolicyResolver $resolver, \ReflectionClass $payload): ?string
    {
        try {
            $resolver->assertValidMetadata($payload->newInstanceWithoutConstructor());
        } catch (\Throwable $e) {
            return $e->getMessage();
        }

        return null;
    }
}
