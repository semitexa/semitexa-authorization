<?php

declare(strict_types=1);

namespace Semitexa\Authorization\Tests\Unit\Console;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Semitexa\Authorization\Application\Console\Command\LintAccessCommand;
use Semitexa\Authorization\Application\Service\PayloadAccessPolicyResolver;
use Semitexa\Core\Attribute\AsPublicPayload;
use Semitexa\Core\Discovery\AttributeDiscovery;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

#[AsPublicPayload(path: '/guard/profile')]
final class LintedProfileFixture
{
}

#[AsPublicPayload(path: '/pricing')]
final class LintedPricingFixture
{
}

/**
 * A public page on a path that sounds private is listed. Whoever changes its file (ai:verify passes those with --path)
 * is the one to say why it is public: for them the check fails. An application that has one goes on being checked.
 */
final class LintAccessCommandTest extends TestCase
{
    private const array PROFILE = ['path' => '/guard/profile', 'class' => LintedProfileFixture::class, 'methods' => ['GET']];
    private const array PRICING = ['path' => '/pricing', 'class' => LintedPricingFixture::class, 'methods' => ['GET']];

    /** @var array<class-string, mixed> The resolver's process-wide cache as the test found it. */
    private array $cache = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->cache = (new \ReflectionProperty(PayloadAccessPolicyResolver::class, 'cache'))->getValue();
    }

    protected function tearDown(): void
    {
        (new \ReflectionProperty(PayloadAccessPolicyResolver::class, 'cache'))->setValue(null, $this->cache);
        parent::tearDown();
    }

    #[Test]
    public function such_a_page_is_listed_and_the_check_passes(): void
    {
        $run = $this->run_([self::PROFILE, self::PRICING]);

        self::assertSame(Command::SUCCESS, $run->getStatusCode());
        self::assertStringContainsString('/guard/profile is public, and "profile" sounds like something for signed-in visitors.', $run->getDisplay());
        self::assertStringContainsString("#[AsPublicPayload(…, reason: '…')]", $run->getDisplay());
        self::assertStringEndsWith("lint:access → 2 route payload(s), every one declares valid access metadata; 1 public on a path that sounds private, without a reason.\n", $run->getDisplay());
    }

    #[Test]
    public function the_one_in_a_file_under_change_fails_it(): void
    {
        $run = $this->run_([self::PROFILE, self::PRICING], ['--path' => ['src/modules/Shop/src/Gone.php', __FILE__]]);

        self::assertSame(Command::FAILURE, $run->getStatusCode());
        // ai:verify shows the last line.
        self::assertMatchesRegularExpression('~\nlint:access → /guard/profile is public, .+\n$~u', $run->getDisplay());
        self::assertStringNotContainsString('valid access metadata', $run->getDisplay());

        self::assertSame(Command::SUCCESS, $this->run_([self::PROFILE], ['--path' => ['composer.json', '']])->getStatusCode());
        self::assertSame(Command::SUCCESS, $this->run_([self::PRICING], ['--path' => [__FILE__]])->getStatusCode());
    }

    #[Test]
    public function the_envelope_says_which_is_which(): void
    {
        $listed = json_decode($this->run_([self::PROFILE], ['--json' => true])->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
        $failed = json_decode($this->run_([self::PROFILE], ['--json' => true, '--path' => [__FILE__]])->getDisplay(), true, 512, JSON_THROW_ON_ERROR);

        self::assertIsArray($listed);
        self::assertIsArray($failed);
        self::assertSame([true, [], 1], [$listed['ok'], $listed['violations'], count($listed['warnings'])]);
        self::assertSame([false, 1, []], [$failed['ok'], count($failed['violations']), $failed['warnings']]);
        self::assertSame($listed['warnings'], $failed['violations']);
        self::assertSame(['path', 'class', 'reason'], array_keys($listed['warnings'][0]));
    }

    /**
     * @param list<array<string, mixed>> $routes
     * @param array<string, mixed> $input
     */
    private function run_(array $routes, array $input = []): CommandTester
    {
        $discovery = $this->createStub(AttributeDiscovery::class);
        $discovery->method('getRoutes')->willReturn($routes);
        $command = new LintAccessCommand();
        (new \ReflectionProperty($command, 'attributeDiscovery'))->setValue($command, $discovery);
        $run = new CommandTester($command);
        $run->execute($input);

        return $run;
    }
}
