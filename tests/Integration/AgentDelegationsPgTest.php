<?php

declare(strict_types=1);

namespace SiloKit\Auth\Tests\Integration;

use Opis\JsonSchema\Validator;
use SiloKit\Auth\Tests\Doubles\Contexts;
use SiloKit\Contracts\Authentication\AgentClientStatus;
use SiloKit\Contracts\Authentication\DelegationRevokeReason;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;

/** D73 AG1–AG8 on PostgreSQL: registration, consent, code + PKCE, refresh rotation, the live check, revoking, blocking, erasure. */
final class AgentDelegationsPgTest extends PgTestCase
{
    private const REDIRECT = 'https://agent.example/callback';

    private SiloContext $app;

    protected function setUp(): void
    {
        $this->policy = new \SiloKit\Auth\Tests\Doubles\RolePolicy(['client' => ['DELEGATE', 'REVOKE_OWN']]);
        $this->boot();
        $this->app = Contexts::service(Id::generate(IdType::ServicePrincipal), 'SILO-RANKINI-ZA', '10.7.' . random_int(0, 255) . '.' . random_int(1, 254));
    }

    private static function assertContract(mixed $doc, string $schema): void
    {
        $v = new Validator();
        $v->resolver()->registerPrefix('https://silokit.local/contracts/', (getenv('SILOKIT_CONTRACTS_DIR') ?: \dirname(__DIR__, 2) . '/.contracts') . '/');
        $result = $v->validate(json_decode(json_encode($doc, JSON_THROW_ON_ERROR)), "https://silokit.local/contracts/schemas/{$schema}.schema.json");
        self::assertTrue($result->isValid(), $schema . ': ' . json_encode($result->error()?->message()));
    }

    private static function refused(ErrorCode $code, callable $f, string $why): void
    {
        try {
            $f();
            self::fail($why);
        } catch (SiloKitException $e) {
            self::assertSame($code, $e->errorCode, $why . ": " . $e->getMessage());
        }
    }

    /** @return array<string, mixed> */
    private function client(): array
    {
        return $this->agents->registerClient($this->app, ['client_name' => 'Helper Agent', 'redirect_uris' => [self::REDIRECT]]);
    }

    private static function pkce(): array
    {
        $verifier = rtrim(strtr(base64_encode(random_bytes(48)), '+/', '-_'), '=');

        return [$verifier, rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=')];
    }

    /** @param list<string> $scopes @return array{0: array<string, mixed>, 1: string, 2: string, 3: SiloContext} code+delegation, verifier, client id, person */
    private function consent(?string $clientId = null, array $scopes = ['shop:orders.read'], int $days = 30): array
    {
        $clientId ??= $this->client()['agent_client_id'];
        [$verifier, $challenge] = self::pkce();
        $person = Contexts::persona(['client']);
        $out = $this->agents->authorize($person, ['response_type' => 'code', 'client_id' => $clientId, 'redirect_uri' => self::REDIRECT,
            'scope' => $scopes, 'state' => bin2hex(random_bytes(12)), 'code_challenge' => $challenge, 'code_challenge_method' => 'S256'],
            $this->clock->now()->value->modify("+{$days} days"));

        return [$out, $verifier, $clientId, $person];
    }

    /** @return array{0: array<string, mixed>, 1: array<string, mixed>, 2: string, 3: SiloContext} tokens, delegation, client id, person */
    private function delegated(array $scopes = ['shop:orders.read']): array
    {
        [$out, $verifier, $clientId, $person] = $this->consent(scopes: $scopes);
        $tokens = $this->agents->exchange($this->app, $out['code'], $verifier, Id::of(IdType::AgentClient, $clientId), self::REDIRECT);

        return [$tokens, $out['delegation'], $clientId, $person];
    }

    public function testAnAgentRegistersItselfUnverifiedWithHttpsRedirectsOnly(): void
    {
        $c = $this->client();
        self::assertContract($c, 'authentication/agent-client');
        self::assertSame('unverified', $c['status']);
        self::assertSame($c, $this->agents->client($this->app, Id::of(IdType::AgentClient, $c['agent_client_id'])));
        foreach ([['redirect_uris' => ['http://agent.example/cb']], ['redirect_uris' => []], ['token_endpoint_auth_method' => 'client_secret_basic'],
            ['client_name' => '']] as $bad) {
            try {
                $this->agents->registerClient($this->app, $bad + ['client_name' => 'X', 'redirect_uris' => [self::REDIRECT]]);
                self::fail('refused: ' . json_encode($bad));
            } catch (ContractViolation) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testConsentCodeAndPkceGiveAnAgentTokenThatResolvesLive(): void
    {
        [$out, $verifier, $clientId] = $this->consent(scopes: ['shop:orders.read', 'shop:orders.write']);
        self::assertContract($out['delegation'], 'authentication/delegation');
        self::assertMatchesRegularExpression('/^acd_[A-Za-z0-9_-]{43}$/', $out['code']);
        $tokens = $this->agents->exchange($this->app, $out['code'], $verifier, Id::of(IdType::AgentClient, $clientId), self::REDIRECT);
        self::assertContract($tokens, 'authentication/token-pair');

        $seen = $this->agents->verifyAgentAccess($this->app, $tokens['access']['token']);
        self::assertContract($seen['claims'], 'authentication/access-claims');
        self::assertSame(['agent', 'agent', 'delegated'], [$seen['claims']['aud'], $seen['claims']['chn'], $seen['claims']['amr']]);
        self::assertSame(['client' => $clientId, 'dlg' => $out['delegation']['delegation_id']], $seen['claims']['act']);
        self::assertSame(['shop:orders.read', 'shop:orders.write'], $seen['claims']['scp']);
        $d = $seen['delegation'];
        self::assertSame(AgentClientStatus::Unverified, $d->clientStatus);
        self::assertSame($out['delegation']['delegation_id'], $d->delegationId->value);
        self::assertEqualsCanonicalizing([['action' => 'READ', 'resource_type' => 'order'], ['action' => 'CREATE', 'resource_type' => 'order'],
            ['action' => 'CANCEL', 'resource_type' => 'order']], $d->covers);
        $listed = $this->agents->delegations($this->app, Id::of(IdType::Person, $out['delegation']['person_id']));
        self::assertNotNull($listed[0]['last_used_at'], 'the live check records its use');

        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->verifyAgentAccess($this->app, $tokens['access']['token'] . 'x'), 'a forged token');
    }

    public function testEveryWrongCodeVerifierOrRedirectIsTheSameRefusalAndACodeWorksOnce(): void
    {
        [$out, $verifier, $clientId] = $this->consent();
        $client = Id::of(IdType::AgentClient, $clientId);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->exchange($this->app, $out['code'], self::pkce()[0], $client, self::REDIRECT), 'wrong verifier');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->exchange($this->app, $out['code'], $verifier, $client, self::REDIRECT), 'the code was spent by the wrong try');

        [$out, $verifier, $clientId] = $this->consent();
        $client = Id::of(IdType::AgentClient, $clientId);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->exchange($this->app, $out['code'], $verifier, $client, 'https://evil.example/cb'), 'wrong redirect');
        [$out, $verifier] = $this->consent($clientId);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->exchange($this->app, $out['code'], $verifier,
            Id::of(IdType::AgentClient, $this->client()['agent_client_id']), self::REDIRECT), 'another client');

        [$out, $verifier] = $this->consent($clientId);
        $tokens = $this->agents->exchange($this->app, $out['code'], $verifier, $client, self::REDIRECT);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->exchange($this->app, $out['code'], $verifier, $client, self::REDIRECT), 'a code used twice');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->refresh($this->app, $tokens['refresh']['token']), 'what the reused code issued no longer refreshes');

        [$out, $verifier] = $this->consent($clientId);
        $this->clock->advance(61);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->exchange($this->app, $out['code'], $verifier, $client, self::REDIRECT), 'a code a minute old');
    }

    public function testConsentNamesDeclaredScopesAtMostThirtyDaysAndOnlyThePersonGivesIt(): void
    {
        self::assertSame(['shop:orders.read', 'shop:orders.write'], array_map(static fn ($s): string => $s->scope, $this->agents->scopes()), 'for the consent page');
        self::assertSame(30, $this->agents->maxDays());
        $clientId = $this->client()['agent_client_id'];
        foreach ([[['shop:payouts.write'], 30], [['shop:orders.read'], 31]] as [$scopes, $days]) {
            try {
                $this->consent($clientId, $scopes, $days);
                self::fail('refused: ' . json_encode([$scopes, $days]));
            } catch (ContractViolation) {
                self::addToAssertionCount(1);
            }
        }
        [$verifier, $challenge] = self::pkce();
        self::refused(ErrorCode::PolicyDenied, fn () => $this->agents->authorize($this->app, ['response_type' => 'code', 'client_id' => $clientId,
            'redirect_uri' => self::REDIRECT, 'scope' => ['shop:orders.read'], 'state' => str_repeat('s', 16), 'code_challenge' => $challenge,
            'code_challenge_method' => 'S256'], $this->clock->now()->value->modify('+1 day')), 'a service does not delegate for anyone');
    }

    public function testAnExpiryWithMicrosecondsExactlyThirtyDaysAheadIsKeptInWholeSeconds(): void
    {
        $clientId = $this->client()['agent_client_id'];
        [, $challenge] = self::pkce();
        $out = $this->agents->authorize(Contexts::persona(['client']), ['response_type' => 'code', 'client_id' => $clientId, 'redirect_uri' => self::REDIRECT,
            'scope' => ['shop:orders.read'], 'state' => bin2hex(random_bytes(12)), 'code_challenge' => $challenge, 'code_challenge_method' => 'S256'],
            \DateTimeImmutable::createFromFormat('U.u', $this->clock->now()->value->getTimestamp() + 30 * 86400 . '.654321'));
        self::assertSame(30 * 86400, strtotime($out['delegation']['expires_at']) - strtotime($out['delegation']['created_at']));
        self::assertStringNotContainsString('.654321', $out['delegation']['expires_at']);
    }

    public function testRefreshRotatesAndAnOldRefreshTokenEndsTheChain(): void
    {
        [$tokens] = $this->delegated();
        $next = $this->agents->refresh($this->app, $tokens['refresh']['token']);
        self::assertContract($next, 'authentication/token-pair');
        self::assertNotSame($tokens['refresh']['token'], $next['refresh']['token']);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->refresh($this->app, $tokens['refresh']['token']), 'the old one again');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->refresh($this->app, $next['refresh']['token']), 'so the new one ends too');
        self::assertContains('auth.agent_refresh_reuse', $this->signals->types);
        self::assertIsArray($this->agents->verifyAgentAccess($this->app, $next['access']['token']), 'the delegation itself stands');
    }

    public function testRevokingBlockingAndExpiryFailTheNextRequestNotTheNextToken(): void
    {
        [$tokens, $delegation, , $person] = $this->delegated();
        $id = Id::of(IdType::Delegation, $delegation['delegation_id']);
        $revoked = $this->agents->revoke($person, $id, DelegationRevokeReason::PersonRevoked);
        self::assertContract($revoked, 'authentication/delegation');
        self::assertSame('person_revoked', $revoked['revoked_reason']);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->verifyAgentAccess($this->app, $tokens['access']['token']), 'revoked: refused now');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->refresh($this->app, $tokens['refresh']['token']), 'and no refresh');
        self::refused(ErrorCode::PolicyDenied, fn () => $this->agents->revoke(Contexts::persona(['client']), $id, DelegationRevokeReason::PersonRevoked),
            'someone else may not');

        [$tokens, $delegation, $clientId] = $this->delegated();
        [$other] = $this->delegated();
        $blocked = $this->agents->setClientStatus($this->app, Id::of(IdType::AgentClient, $clientId), AgentClientStatus::Blocked, 'Placed orders nobody asked for');
        self::assertContract($blocked, 'authentication/agent-client');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->verifyAgentAccess($this->app, $tokens['access']['token']), 'blocked: refused now');
        self::assertSame('client_blocked', $this->agents->delegations($this->app, Id::of(IdType::Person, $delegation['person_id']))[0]['revoked_reason']);
        self::assertIsArray($this->agents->verifyAgentAccess($this->app, $other['access']['token']), 'another agent is not touched');
        self::refused(ErrorCode::PolicyDenied, fn () => $this->consent($clientId), 'a blocked agent gets no new consent');
        try {
            $this->agents->setClientStatus($this->app, Id::of(IdType::AgentClient, $clientId), AgentClientStatus::Blocked, null);
            self::fail('blocking says why');
        } catch (ContractViolation) {
            self::addToAssertionCount(1);
        }

        [$out, $verifier, $clientId] = $this->consent(days: 1);
        $tokens = $this->agents->exchange($this->app, $out['code'], $verifier, Id::of(IdType::AgentClient, $clientId), self::REDIRECT);
        self::assertLessThanOrEqual(strtotime($out['delegation']['expires_at']), strtotime($tokens['access']['expires_at']));
        $this->clock->advance(86400);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->refresh($this->app, $tokens['refresh']['token']), 'expired');
    }

    public function testTheAdminListsAgentsWithTheirPeopleAndLastUse(): void
    {
        [$tokens, , $used] = $this->delegated();
        $this->consent($used); // a second person allows the same agent
        $this->agents->verifyAgentAccess($this->app, $tokens['access']['token']);
        $quiet = $this->client()['agent_client_id'];
        $mine = static function (array $list) use ($used, $quiet): array {
            $out = [];
            foreach ($list as $e) {
                self::assertContract($e['client'], 'authentication/agent-client');
                if (\in_array($e['client']['agent_client_id'], [$used, $quiet], true)) {
                    $out[$e['client']['agent_client_id']] = [$e['people'], $e['last_used_at'] !== null];
                }
            }

            return $out;
        };

        self::assertSame([$quiet => [0, false], $used => [2, true]], $mine($this->agents->clients($this->app, null, 500)), 'newest first');
        self::assertSame([$used => [2, true]], array_intersect_key($mine($this->agents->clients($this->app, AgentClientStatus::Unverified, 500)), [$used => 1]));

        $this->agents->setClientStatus($this->app, Id::of(IdType::AgentClient, $used), AgentClientStatus::Blocked, 'Spam');
        self::assertSame([$used => [0, true]], $mine($this->agents->clients($this->app, AgentClientStatus::Blocked, 500)),
            'only blocked ones; blocking ended its delegations');
        self::refused(ErrorCode::PolicyDenied, fn () => $this->agents->clients(Contexts::persona(['client'])), 'a person may not list agents');
        $this->expectException(ContractViolation::class);
        $this->agents->clients($this->app, null, 501);
    }

    public function testRequestsAreCountedPerDelegation(): void
    {
        [$tokens] = $this->delegated();
        for ($i = 0; $i < 5; ++$i) {
            $this->agents->verifyAgentAccess($this->app, $tokens['access']['token']);
        }
        self::refused(ErrorCode::RateLimited, fn () => $this->agents->verifyAgentAccess($this->app, $tokens['access']['token']), 'the sixth in a minute');
        $this->clock->advance(60);
        self::assertIsArray($this->agents->verifyAgentAccess($this->app, $tokens['access']['token']), 'the next minute');
    }

    public function testErasingAPersonDeletesTheirDelegations(): void
    {
        [$tokens, $delegation] = $this->delegated();
        [, $kept] = $this->delegated();
        $module = (new \ReflectionClass(\SiloKit\Auth\AuthModule::class))->newInstanceWithoutConstructor();
        $subject = new \SiloKit\Contracts\Identity\ErasureSubject(Id::of(IdType::Person, $delegation['person_id']), Id::generate(IdType::Tombstone), 'hub', null, [], 'za-popia-2026');
        $work = new \SiloKit\Core\Postgres\PgHubWork(static fn (): \PDO => self::$hub, $this->clock);
        $report = $work->run($this->app, static fn ($tx) => $module->personErasers()[0]->erase($tx, $subject))->toContract($subject);
        self::assertContract($report, 'identity/erasure-report');
        $erased = array_column($report['records'], 'erased', 'kind');
        self::assertSame([1, 1, 1], [$erased['delegation'], $erased['agent_code'], $erased['agent_refresh_token']]);
        self::assertSame([], $this->agents->delegations($this->app, Id::of(IdType::Person, $delegation['person_id'])));
        self::refused(ErrorCode::Unauthenticated, fn () => $this->agents->verifyAgentAccess($this->app, $tokens['access']['token']), 'gone');
        self::assertCount(1, $this->agents->delegations($this->app, Id::of(IdType::Person, $kept['person_id'])), 'someone else keeps theirs');
    }
}
