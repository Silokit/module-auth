<?php

declare(strict_types=1);

namespace SiloKit\Auth\Tests\Doubles;

use SiloKit\Contracts\Communications\Messages;
use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Context\SiloResolver;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\IdempotencyKey;
use SiloKit\Contracts\Money\Money;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Contracts\Policy\PolicyDecision;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Security\SignalDecision;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;
final class Contexts
{
    public static function service(Id $id, string $silo = 'SILO-RANKINI-ZA', ?string $ip = '192.0.2.10'): SiloContext
    {
        return self::make(Principal::service($id), [], $silo, $ip);
    }

    /** @param list<string> $roles */
    public static function persona(array $roles, ?Id $person = null, string $silo = 'SILO-RANKINI-ZA'): SiloContext
    {
        return self::make(Principal::persona($person ?? Id::generate(IdType::Person), Id::generate(IdType::Persona)), $roles, $silo, '192.0.2.20');
    }

    /** @param list<string> $roles */
    private static function make(Principal $principal, array $roles, string $silo, ?string $ip): SiloContext
    {
        return new SiloContext(SiloId::of($silo), $principal, Id::generate(IdType::Request), Id::generate(IdType::Correlation),
            new SecurityContext($ip, null, AuthenticationAssurance::SingleFactor, RiskLevel::Low), $roles,
            'silo_' . strtolower(str_replace('-', '_', $silo)), new \DateTimeImmutable());
    }
}
