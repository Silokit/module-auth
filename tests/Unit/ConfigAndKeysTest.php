<?php

declare(strict_types=1);

namespace SiloKit\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Auth\AuthConfig;
use SiloKit\Auth\Keys;
use SiloKit\Contracts\Error\ContractViolation;

/** Boot refuses what the contract's bounds refuse (rule authentication.challenge-limits); sealed values stay with their record. */
final class ConfigAndKeysTest extends TestCase
{
    private const SESSIONS = ['sessions' => [['audience' => 'client', 'channel' => 'web', 'seconds' => 604800]]];

    public function testDefaultsAreWithinTheContract(): void
    {
        $c = AuthConfig::from(self::SESSIONS);
        self::assertSame(6, $c->policy['code_length']);
        self::assertSame(604800, $c->sessionSeconds('client', 'web'));
        self::assertNull($c->sessionSeconds('admin', 'web'), 'an audience not configured on a channel cannot sign in there');
    }

    public function testAssertionPrincipalsAreOneOrOnePerSilo(): void
    {
        $one = AuthConfig::from(['assertion_principals' => ['whatsapp' => 'spn_01M9HS5S7159NQBJE2K08S42YR']] + self::SESSIONS);
        self::assertSame(['whatsapp' => ['spn_01M9HS5S7159NQBJE2K08S42YR']], $one->assertionPrincipals);
        $two = AuthConfig::from(['assertion_principals' => ['whatsapp' => ['spn_01M9HS5S7159NQBJE2K08S42YR', 'spn_01M9HS5S71XWX9SFAHTXS85ETS']]] + self::SESSIONS);
        self::assertSame(['spn_01M9HS5S7159NQBJE2K08S42YR', 'spn_01M9HS5S71XWX9SFAHTXS85ETS'], $two->assertionPrincipals['whatsapp']);
    }

    public function testOutOfBoundsConfigurationIsRefused(): void
    {
        foreach ([
            ['policy' => ['code_length' => 3]],
            ['policy' => ['access_ttl_seconds' => 3600]],
            ['policy' => ['new_device_mode' => 'ask']],
            ['limits' => ['per_target_hour' => 0]],
            ['limits' => ['per_planet' => 1]],
            ['sessions' => []],
            ['sessions' => [['audience' => 'client', 'channel' => 'web', 'seconds' => 60]]],
            ['assertion_principals' => ['whatsapp' => 'not-a-principal']],
            ['assertion_principals' => ['whatsapp' => []]],
            ['assertion_principals' => ['whatsapp' => ['spn_01M9HS5S7159NQBJE2K08S42YR', 'not-a-principal']]],
            ['texts' => ['code' => 'No placeholder.']],
        ] as $bad) {
            try {
                AuthConfig::from($bad + self::SESSIONS);
                self::fail('accepted ' . json_encode($bad));
            } catch (ContractViolation) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testSealedValuesOpenOnlyWhereTheyWereSealed(): void
    {
        $keys = new Keys(str_repeat('m', 32));
        $sealed = $keys->seal('+27821234567', 'aus_X:fp');
        self::assertStringNotContainsString('27821234567', $sealed);
        self::assertSame('+27821234567', $keys->open($sealed, 'aus_X:fp'));
        $this->expectException(\RuntimeException::class);
        $keys->open($sealed, 'aus_Y:fp');
    }

    public function testShortMasterSecretsAreRefusedAndKeysAreNeverDumped(): void
    {
        self::assertSame([], (new Keys(str_repeat('m', 32)))->__debugInfo());
        $this->expectException(\InvalidArgumentException::class);
        new Keys('short');
    }

    public function testTokensAreOpaqueAndWellFormed(): void
    {
        self::assertMatchesRegularExpression('/^grt_[A-Za-z0-9_-]{43}$/D', Keys::token('grt_'));
        self::assertNotSame(Keys::token('rft_'), Keys::token('rft_'));
    }
}
