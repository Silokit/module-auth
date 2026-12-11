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
/** Captures what would be sent; tests read codes from it, as the person would from their phone. */
final class CapturedMessages implements Messages
{
    /** @var list<array<string, mixed>> */
    public array $sent = [];

    public function send(SiloContext $context, #[\SensitiveParameter] array $request, IdempotencyKey $key): array
    {
        $this->sent[] = $request;

        return ['message_id' => (string) Id::generate(IdType::Message), 'status' => 'queued'];
    }

    public function message(SiloContext $context, Id $messageId): array
    {
        return [];
    }

    public function setSettings(SiloContext $context, array $settings, IdempotencyKey $key): array
    {
        return $settings;
    }

    public function deliverDue(SiloContext $context, int $limit = 50): int
    {
        return 0;
    }

    public function purgeClosed(SiloContext $context, int $limit = 500): int
    {
        return 0;
    }

    /** The code in the last message to $to. */
    public function codeFor(string $to): string
    {
        foreach (array_reverse($this->sent) as $m) {
            if ($m['recipient'] === $to && $m['purpose'] === 'verification_code' && preg_match('/\b(\d{4,10})\b/', $m['content']['text'], $hit) === 1) {
                return $hit[1];
            }
        }
        throw new \LogicException("No code was sent to {$to}.");
    }

    /** @return list<array<string, mixed>> */
    public function notices(string $to): array
    {
        return array_values(array_filter($this->sent, static fn (array $m): bool => $m['recipient'] === $to && $m['purpose'] === 'security_notice'));
    }
}
