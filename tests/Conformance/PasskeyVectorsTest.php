<?php

declare(strict_types=1);

namespace SiloKit\Auth\Tests\Conformance;

use SiloKit\Auth\Passkey\Cbor;
use SiloKit\Auth\Passkey\Ceremony;
use SiloKit\Contracts\Error\SiloKitException;

/**
 * module-auth's WebAuthn checks against the contracts' passkey vectors (rules authentication.passkey-registration and
 * authentication.passkey-assertion, D65): the same outcome, and the same stored fields, as the reference.
 */
final class PasskeyVectorsTest extends ContractsTestCase
{
    /** @return array<string, mixed> */
    private static function vectors(): array
    {
        return self::json('conformance/vectors/authentication.json')['passkeys'];
    }

    private static function outcome(callable $run): array
    {
        try {
            return ['result' => $run()];
        } catch (SiloKitException $e) {
            return ['error' => $e->errorCode->value];
        }
    }

    public function testRegistrations(): void
    {
        foreach (self::vectors()['registrations'] as $c) {
            $out = self::outcome(fn () => Ceremony::registration($c['response'], $c['expected']));
            self::assertSame(isset($c['error']) ? ['error' => $c['error']] : ['result' => $c['result']], $out, $c['name']);
        }
    }

    public function testAssertions(): void
    {
        foreach (self::vectors()['assertions'] as $c) {
            $out = self::outcome(fn () => Ceremony::assertion($c['response'], $c['expected']));
            self::assertSame(isset($c['error']) ? ['error' => $c['error']] : ['result' => $c['result']], $out, $c['name']);
        }
    }

    /** The reference's CBOR subset: no tags, floats, indefinite lengths, repeated keys or trailing bytes. */
    public function testCborOutsideTheSubsetIsRefused(): void
    {
        self::assertSame([1 => 2, 'a' => false], Cbor::decode(hex2bin('a201026161f4')));
        foreach (['tag' => 'c11a514b67b0', 'float' => 'f93c00', 'indefinite list' => '9f01ff', 'repeated key' => 'a201020103',
            'trailing byte' => '0100', 'undefined' => 'f7', 'truncated' => '5820aa'] as $name => $hex) {
            self::assertSame(['error' => 'UNAUTHENTICATED'], self::outcome(fn () => Cbor::decode(hex2bin($hex))), $name);
        }
    }
}
