<?php

declare(strict_types=1);

namespace Semitexa\Authorization\Tests\Unit\Service;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Semitexa\Authorization\Application\Service\PayloadAccessAudit;
use Semitexa\Authorization\Application\Service\PayloadAccessPolicyResolver;
use Semitexa\Authorization\Attribute\AsProtectedPayload;
use Semitexa\Authorization\Attribute\AsServicePayload;
use Semitexa\Authorization\Attribute\RequiresCapability;
use Semitexa\Authorization\Attribute\RequiresPermission;
use Semitexa\Authorization\Tests\Unit\Pipeline\FixtureCapability;
use Semitexa\Core\Attribute\AsPublicPayload;
use Semitexa\Core\Auth\PrivateSoundingPath;

/**
 * lint:access refuses, for the whole route table and without a request, the
 * payloads the runtime would refuse on their first request.
 */
final class PayloadAccessAuditTest extends TestCase
{
    protected function tearDown(): void
    {
        PayloadAccessPolicyResolver::clearCache();
    }

    #[Test]
    public function valid_payloads_pass_and_each_class_is_checked_once(): void
    {
        $report = (new PayloadAccessAudit())->audit([
            ['path' => '/audit/public', 'class' => AuditPublicFixture::class],
            ['path' => '/audit/public', 'class' => AuditPublicFixture::class],
            ['path' => '/audit/protected', 'class' => AuditProtectedWithGrantsFixture::class],
            ['path' => '/audit/service', 'class' => AuditServiceWithCapabilityFixture::class],
        ]);

        self::assertSame(3, $report['checked']);
        self::assertSame([], $report['violations']);
    }

    #[Test]
    public function each_invalid_combination_is_reported_with_its_route(): void
    {
        $report = (new PayloadAccessAudit())->audit([
            ['path' => '/audit/public-capability', 'class' => AuditPublicWithCapabilityFixture::class],
            ['path' => '/audit/service-permission', 'class' => AuditServiceWithPermissionFixture::class],
            ['path' => '/audit/two-access', 'class' => AuditTwoAccessAttributesFixture::class],
            ['path' => '/audit/gone', 'class' => 'Semitexa\\Authorization\\Tests\\Unit\\Service\\NoSuchAuditPayload'],
        ]);

        self::assertSame(4, $report['checked']);
        $byPath = array_column($report['violations'], 'reason', 'path');
        self::assertCount(4, $byPath);
        self::assertStringContainsString('#[AsPublicPayload] together with #[RequiresCapability]', $byPath['/audit/public-capability']);
        self::assertStringContainsString('#[AsServicePayload] together with #[RequiresPermission]', $byPath['/audit/service-permission']);
        self::assertStringContainsString('multiple payload-access attributes', $byPath['/audit/two-access']);
        self::assertStringContainsString('does not exist', $byPath['/audit/gone']);
    }

    /** tk-guard-sensitive-path-public: a profile page was made public by hand, and nothing objected. */
    #[Test]
    public function a_public_page_on_a_path_that_sounds_private_is_asked_why(): void
    {
        $asked = static fn (string $class, string $path, array $methods = ['GET']): array => (new PayloadAccessAudit())->audit([['path' => $path, 'class' => $class, 'methods' => $methods]])['unexplained'];

        self::assertSame(
            [['path' => '/guard/profile', 'class' => AuditPublicFixture::class, 'file' => __FILE__, 'question' => PrivateSoundingPath::questionTo('/guard/profile', ['GET'], null)]],
            $asked(AuditPublicFixture::class, '/guard/profile'),
        );
        self::assertCount(1, $asked(AuditInheritsPublicFixture::class, '/guard/profile'), 'its parent says it is public');
        self::assertSame([], $asked(AuditPublicFixture::class, '/pricing'));
        self::assertCount(1, $asked(AuditPublicFixture::class, '/guard/profile', []), 'a route that names no method answers GET');
        self::assertSame([], $asked(AuditPublicFixture::class, '/guard/profile', ['POST']), 'nothing is read there');
        self::assertSame([], $asked(AuditPublicWithReasonFixture::class, '/guard/profile'));
        self::assertSame([], $asked(AuditProtectedWithGrantsFixture::class, '/guard/profile'));
        self::assertSame([], $asked(AuditProtectedChildFixture::class, '/guard/profile'), 'the nearest class decides');
        self::assertSame([], $asked(AuditPublicWithCapabilityFixture::class, '/guard/profile'), 'it is refused already');
    }

    #[Test]
    public function a_payload_is_checked_without_running_its_constructor(): void
    {
        $report = (new PayloadAccessAudit())->audit([
            ['path' => '/audit/ctor', 'class' => AuditConstructorNeedsRequestFixture::class],
        ]);

        self::assertSame(1, $report['checked']);
        self::assertCount(1, $report['violations']);
        self::assertStringContainsString('#[RequiresPermission]', $report['violations'][0]['reason']);
    }
}

#[AsPublicPayload(path: '/audit/public')]
class AuditPublicFixture
{
}

final class AuditInheritsPublicFixture extends AuditPublicFixture
{
}

#[AsProtectedPayload(path: '/audit/child')]
final class AuditProtectedChildFixture extends AuditPublicFixture
{
}

#[AsPublicPayload(path: '/audit/reason', reason: 'Who is signed in sees a greeting here, and everybody the way in.')]
final class AuditPublicWithReasonFixture
{
}

#[AsProtectedPayload(path: '/audit/protected')]
#[RequiresCapability(FixtureCapability::Dangerous)]
#[RequiresPermission('audit.view')]
final class AuditProtectedWithGrantsFixture
{
}

#[AsServicePayload(path: '/audit/service')]
#[RequiresCapability(FixtureCapability::Dangerous)]
final class AuditServiceWithCapabilityFixture
{
}

#[AsPublicPayload(path: '/audit/public-capability')]
#[RequiresCapability(FixtureCapability::Dangerous)]
final class AuditPublicWithCapabilityFixture
{
}

#[AsServicePayload(path: '/audit/service-permission')]
#[RequiresPermission('audit.view')]
final class AuditServiceWithPermissionFixture
{
}

#[AsPublicPayload(path: '/audit/two-access')]
#[AsProtectedPayload(path: '/audit/two-access')]
final class AuditTwoAccessAttributesFixture
{
}

#[AsPublicPayload(path: '/audit/ctor')]
#[RequiresPermission('audit.view')]
final class AuditConstructorNeedsRequestFixture
{
    public function __construct()
    {
        throw new \LogicException('built from a request only');
    }
}
