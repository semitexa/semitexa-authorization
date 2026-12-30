<?php

declare(strict_types=1);

namespace Semitexa\Authorization\Application\Console\Command;

use Semitexa\Authorization\Application\Service\PayloadAccessAudit;
use Semitexa\Core\Attribute\AsCommand;
use Semitexa\Core\Attribute\InjectAsReadonly;
use Semitexa\Core\Console\BaseCommand;
use Semitexa\Core\Discovery\AttributeDiscovery;
use Semitexa\Core\Support\ProjectRoot;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Runs the access-metadata rules over the payload of every discovered route,
 * so an invalid combination is found before anyone requests the route. And it
 * asks why a page on a path that sounds private is public.
 * See {@see PayloadAccessAudit}.
 */
#[AsCommand(
    name: 'lint:access',
    description: 'Check the access attributes of every route payload before the route is first requested.',
)]
final class LintAccessCommand extends BaseCommand
{
    /** Why this check exists, and what taught us; ai:verify prints it when the lint fails. */
    public const RATIONALE = 'Why: the access rules (exactly one of #[AsPublicPayload]/#[AsProtectedPayload]/#[AsServicePayload]; no grant on a public payload; no permission on a service payload) run on a route\'s FIRST REQUEST, so a broken route ships green and answers 500 to its first caller in production. Learned 2026-10-16 in the authorization#28 review: the docs said "at boot", the code said "per request".';

    #[InjectAsReadonly]
    protected AttributeDiscovery $attributeDiscovery;

    public function __construct()
    {
        parent::__construct('lint:access');
    }

    protected function configure(): void
    {
        $this
            ->addOption('path', null, InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'A file under change: a page declared in it that is public on a path that sounds private, and does not say why, fails the check instead of being listed (repeatable)')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Emit JSON envelope');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $report = (new PayloadAccessAudit())->audit($this->attributeDiscovery->getRoutes());
        $violations = $report['violations'];
        [$asked, $listed] = $this->askedNow($report['unexplained'], (array) $input->getOption('path'));
        // No route to check means discovery failed, not that every route is fine.
        $ok = $violations === [] && $asked === [] && $report['checked'] > 0;

        if ((bool) $input->getOption('json')) {
            $output->writeln(json_encode([
                'artifact' => 'semitexa-authorization.lint-access/v1',
                'ok' => $ok,
                'checked' => $report['checked'],
                'violations' => [...$violations, ...array_map(static fn (array $one): array => ['path' => $one['path'], 'class' => $one['class'], 'reason' => $one['question']], $asked)],
                'warnings' => array_map(static fn (array $one): array => ['path' => $one['path'], 'class' => $one['class'], 'reason' => $one['question']], $listed),
            ], JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), OutputInterface::OUTPUT_RAW);
            return $ok ? Command::SUCCESS : Command::FAILURE;
        }

        foreach ($violations as $v) {
            $output->writeln(sprintf('<error>%s</error> %s', $v['path'], $v['class']));
            $output->writeln('  ' . $v['reason']);
        }
        foreach ([...$asked, ...$listed] as $i => $one) {
            $output->writeln(sprintf($i < count($asked) ? '<error>%s</error> %s' : '<comment>%s</comment> %s', $one['path'], $one['class']));
            $output->writeln('  ' . OutputFormatter::escape($one['question']));
        }
        if ($report['checked'] === 0) {
            $output->writeln('lint:access → no route was discovered, so nothing was checked.');
            return Command::FAILURE;
        }
        if ($violations !== []) {
            $output->writeln(sprintf('lint:access → %d of %d route payload(s) would be refused on their first request.', count($violations), $report['checked']));
            return Command::FAILURE;
        }
        if ($asked !== []) {
            $output->writeln('lint:access → ' . OutputFormatter::escape($asked[0]['question']) . (count($asked) > 1 ? sprintf(' (and %d more)', count($asked) - 1) : ''));
            return Command::FAILURE;
        }
        $output->writeln(sprintf('lint:access → %d route payload(s), every one declares valid access metadata%s.', $report['checked'], $listed === [] ? '' : sprintf('; %d public on a path that sounds private, without a reason', count($listed))));
        return Command::SUCCESS;
    }

    /**
     * Those in the files under change apart from the rest: whoever changes such a page is the one to say why it is
     * public, and an application that has had one for a year does not stop at it.
     *
     * @param list<array{path: string, class: string, file: string, question: string}> $unexplained
     * @param array<mixed> $files
     * @return array{list<array{path: string, class: string, file: string, question: string}>, list<array{path: string, class: string, file: string, question: string}>}
     */
    private function askedNow(array $unexplained, array $files): array
    {
        $changed = [];
        foreach ($files as $file) {
            if (is_string($file) && $file !== '') {
                $changed[] = realpath(str_starts_with($file, '/') ? $file : ProjectRoot::get() . '/' . $file);
            }
        }
        $asked = [];
        $listed = [];
        foreach ($unexplained as $one) {
            if (in_array(realpath($one['file']), $changed, true)) {
                $asked[] = $one;
            } else {
                $listed[] = $one;
            }
        }

        return [$asked, $listed];
    }
}
