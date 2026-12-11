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

final class TestClock implements Clock
{
    public function __construct(public \DateTimeImmutable $at = new \DateTimeImmutable('2026-12-11T10:00:00Z'))
    {
    }

    public function now(): Timestamp
    {
        return Timestamp::fromDateTime($this->at);
    }

    public function advance(int $seconds): void
    {
        $this->at = $this->at->modify("+{$seconds} seconds");
    }
}
