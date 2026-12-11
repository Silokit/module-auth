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
/** Policy as a table: service principals may do anything; a PERSONA's roles map to actions. */
final class RolePolicy implements Authorization
{
    /** @var list<PolicyRequest> */
    public array $asked = [];

    /** @param array<string, list<string>> $actionsByRole */
    public function __construct(public array $actionsByRole = [])
    {
    }

    public function authorize(PolicyRequest $request, bool $sensitive = false): PolicyDecision
    {
        $this->asked[] = $request;
        $c = $request->context;
        $allowed = $c->principal->isService();
        foreach ($c->roles as $role) {
            $allowed = $allowed || \in_array($request->action, $this->actionsByRole[$role] ?? [], true);
        }
        if (!$allowed) {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'Denied by Policy.');
        }

        return new PolicyDecision(Id::generate(IdType::Decision), Effect::Allow, ['test'], 'allowed');
    }
}
