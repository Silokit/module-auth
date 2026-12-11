<?php

declare(strict_types=1);

namespace SiloKit\Auth\Tests\Conformance;

use Opis\JsonSchema\Validator;

final class ManifestConformanceTest extends ContractsTestCase
{
    public function testTheModuleManifestIsValidAndLeastPrivilege(): void
    {
        $manifest = json_decode((string) file_get_contents(\dirname(__DIR__, 2) . '/silokit-module.json'));
        $v = new Validator();
        $v->resolver()->registerPrefix('https://silokit.local/contracts/', self::dir() . '/');
        self::assertTrue($v->validate($manifest, 'https://silokit.local/contracts/schemas/module/manifest.schema.json')->isValid());
        self::assertSame('optional', $manifest->class);
        self::assertSame('via_core_repositories', $manifest->permissions->database, 'only through Core units of work');
        self::assertSame([], $manifest->permissions->network_hosts, 'codes leave through module-communications, never directly');
        self::assertSame(['vault://auth'], $manifest->permissions->secrets);
        $actions = $manifest->permissions->actions;
        $sorted = $actions;
        sort($sorted);
        self::assertSame($sorted, $actions);
        self::assertContains('ISSUE_CHALLENGE', $actions);
    }

    public function testEveryPublishedEventIsInTheCatalogue(): void
    {
        $manifest = json_decode((string) file_get_contents(\dirname(__DIR__, 2) . '/silokit-module.json'), true);
        foreach ($manifest['events']['publishes'] as $type) {
            self::assertFileExists(self::dir() . "/events/{$type}.v1.schema.json");
        }
        $catalogue = \Symfony\Component\Yaml\Yaml::parseFile(self::dir() . '/events/catalog.yaml')['events'];
        $ours = array_column(array_filter($catalogue, static fn (array $e): bool => $e['domain'] === 'authentication'), 'type');
        self::assertEqualsCanonicalizing($ours, $manifest['events']['publishes'], 'module-auth publishes every authentication event');
    }
}
