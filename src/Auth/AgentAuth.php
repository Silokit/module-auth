<?php

declare(strict_types=1);

namespace SiloKit\Auth;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Authentication\AgentDelegations;
use SiloKit\Contracts\Authentication\AgentClientStatus;
use SiloKit\Contracts\Authentication\AuthenticationRules as Rules;
use SiloKit\Contracts\Authentication\DelegationRevokeReason;
use SiloKit\Contracts\Authentication\DelegationRules;
use SiloKit\Contracts\Authentication\DelegationScope;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\HubWork;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\PolicyDelegation;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;

/**
 * Agents acting for a person (contracts AgentDelegations; D73 AG1–AG8; rule authentication.delegation). Kept in the
 * Hub beside sessions (v12.1.38 §7), with PhoneAuth's keys, so an agent's access token is signed like a session's.
 *
 * Policy actions: on `auth_agent_client` REGISTER, READ and SET_STATUS (sensitive: the installation's Admin); on
 * `auth_delegation` DELEGATE (the signed-in person, for themselves only), EXCHANGE, REFRESH and VERIFY (the
 * application's integration), READ, REVOKE_OWN (the holder) and REVOKE (operators). Every refused code, verifier or
 * token is the same UNAUTHENTICATED; none is ever logged, audited or thrown.
 */
final class AgentAuth implements AgentDelegations
{
    private const AGENT_CODE = '/^acd_[A-Za-z0-9_-]{43}$/D';
    private const AGENT_REFRESH = '/^rft_[A-Za-z0-9_-]{43}$/D';
    private const VERIFIER = '/^[A-Za-z0-9._~-]{43,128}$/D';
    private const HTTPS = '/^https:\/\/[^\s#]+$/D';

    public function __construct(
        private readonly HubWork $hub,
        private readonly Authorization $authorization,
        private readonly SecuritySignals $signals,
        private readonly Clock $clock,
        private readonly Keys $keys,
        private readonly AuthConfig $config,
    ) {
    }

    public function scopes(): array
    {
        return $this->config->agents['scopes'] ?? [];
    }

    public function maxDays(): int
    {
        return $this->config->agents['max_days'] ?? 30;
    }

    public function registerClient(SiloContext $caller, array $request): array
    {
        self::only($request, ['client_name', 'client_uri', 'redirect_uris', 'grant_types', 'token_endpoint_auth_method'], ['client_name', 'redirect_uris']);
        $name = trim(self::str($request['client_name']));
        $uri = isset($request['client_uri']) ? self::str($request['client_uri']) : null;
        $redirects = $request['redirect_uris'];
        $grants = $request['grant_types'] ?? ['authorization_code'];
        if ($name === '' || mb_strlen($name) > 80 || ($uri !== null && (preg_match(self::HTTPS, $uri) !== 1 || \strlen($uri) > 2048))
            || !\is_array($redirects) || !array_is_list($redirects) || $redirects === [] || \count($redirects) > 10 || \count(array_unique($redirects)) !== \count($redirects)
            || array_filter($redirects, static fn (mixed $r): bool => !\is_string($r) || preg_match(self::HTTPS, $r) !== 1 || \strlen($r) > 2048) !== []
            || !\is_array($grants) || array_diff($grants, ['authorization_code', 'refresh_token']) !== []
            || ($request['token_endpoint_auth_method'] ?? 'none') !== 'none') {
            throw ContractViolation::validation('An agent registers a name of 1–80 characters, https redirect URIs (1–10), and is a public client (D73 AG1).');
        }
        $this->agentsConfig();
        $this->check($caller, 'REGISTER', 'auth_agent_client', null);
        $id = Id::generate(IdType::AgentClient)->value;

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $id, $name, $uri, $redirects): array {
            $now = $this->now()->toString();
            $tx->connection()->prepare("INSERT INTO auth_agent_clients (agent_client_id, client_name, client_uri, redirect_uris, status, blocked_reason,
                registered_at, status_changed_at) VALUES (:id, :n, :u, :r, 'unverified', NULL, :t, :t)")
                ->execute(['id' => $id, 'n' => $name, 'u' => $uri, 'r' => json_encode($redirects, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), 't' => $now]);
            $tx->audit()->record($caller, 'REGISTER', 'auth_agent_client', $id, AuditResult::Success);

            return $this->clientDoc($this->agentClientRow($tx->connection(), $id));
        });
    }

    public function client(SiloContext $caller, Id $agentClientId): array
    {
        $this->check($caller, 'READ', 'auth_agent_client', $agentClientId->value);

        return $this->run($caller, fn (WorkTransaction $tx): array => $this->clientDoc($this->agentClientRow($tx->connection(), $agentClientId->value)
            ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such agent.')));
    }

    public function setClientStatus(SiloContext $admin, Id $agentClientId, AgentClientStatus $status, ?string $reason): array
    {
        $reason = $reason === null ? null : trim($reason);
        if (($status === AgentClientStatus::Blocked) !== ($reason !== null && $reason !== '') || ($reason !== null && mb_strlen($reason) > 500)) {
            throw ContractViolation::validation('Blocking an agent says why (1–500 characters); nothing else does (D73 AG1).');
        }
        $this->check($admin, 'SET_STATUS', 'auth_agent_client', $agentClientId->value, ['status' => $status->value], sensitive: true);

        return $this->run($admin, function (WorkTransaction $tx) use ($admin, $agentClientId, $status, $reason): array {
            $pdo = $tx->connection();
            $id = $agentClientId->value;
            if ($this->row($pdo, 'SELECT 1 FROM auth_agent_clients WHERE agent_client_id = :id FOR UPDATE', ['id' => $id]) === null) {
                throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such agent.');
            }
            $now = $this->now()->toString();
            $pdo->prepare('UPDATE auth_agent_clients SET status = :s, blocked_reason = :r, status_changed_at = :t WHERE agent_client_id = :id')
                ->execute(['s' => $status->value, 'r' => $status === AgentClientStatus::Blocked ? $reason : null, 't' => $now, 'id' => $id]);
            if ($status === AgentClientStatus::Blocked) { // AG7: every delegation it holds ends at once
                $pdo->prepare("UPDATE auth_delegations SET revoked_at = :t, revoked_reason = 'client_blocked' WHERE agent_client_id = :id AND revoked_at IS NULL")
                    ->execute(['t' => $now, 'id' => $id]);
            }
            $tx->audit()->record($admin, 'SET_STATUS', 'auth_agent_client', $id, AuditResult::Success);

            return $this->clientDoc($this->agentClientRow($pdo, $id));
        });
    }

    /** AG1, AG7: the agent clients for the Admin, newest first, each with its people and when it was last used. */
    public function clients(SiloContext $admin, ?AgentClientStatus $status = null, int $limit = 100): array
    {
        if ($limit < 1 || $limit > 500) {
            throw ContractViolation::validation('An agent list is 1 to 500 clients long.');
        }
        $this->check($admin, 'READ', 'auth_agent_client', null);

        return $this->run($admin, function (WorkTransaction $tx) use ($status, $limit): array {
            $rows = $this->rows($tx->connection(), 'SELECT c.*,
                    (SELECT count(DISTINCT d.person_id) FROM auth_delegations d WHERE d.agent_client_id = c.agent_client_id
                        AND d.revoked_at IS NULL AND d.expires_at > :now) AS people,
                    (SELECT max(d.last_used_at) FROM auth_delegations d WHERE d.agent_client_id = c.agent_client_id) AS last_used
                FROM auth_agent_clients c WHERE (CAST(:any AS text) IS NULL OR c.status = :status)
                ORDER BY c.registered_at DESC, c.agent_client_id DESC LIMIT ' . $limit,
                ['now' => $this->now()->toString(), 'any' => $status?->value, 'status' => $status?->value]);

            return array_map(fn (array $r): array => ['client' => $this->clientDoc($r), 'people' => (int) $r['people'],
                'last_used_at' => $r['last_used'] === null ? null : self::ts($r['last_used'])], $rows);
        });
    }

    /** AG2: the person, signed in on the application's own page, says yes. */
    public function authorize(SiloContext $person, array $request, \DateTimeImmutable $expiresAt): array
    {
        self::only($request, ['response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'code_challenge', 'code_challenge_method', 'resource'],
            ['response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'code_challenge', 'code_challenge_method']);
        $config = $this->agentsConfig();
        if ($person->principal->isService() || $person->principal->personId === null) {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'Only the person themselves delegates to an agent (D73 AG2).');
        }
        $scopes = $request['scope'];
        $declared = array_map(static fn (DelegationScope $s): string => $s->scope, $config['scopes']);
        $state = self::str($request['state']);
        if ($request['response_type'] !== 'code' || $request['code_challenge_method'] !== 'S256' || preg_match('/^[A-Za-z0-9_-]{43}$/D', self::str($request['code_challenge'])) !== 1
            || \strlen($state) < 16 || \strlen($state) > 512 || !\is_array($scopes) || !array_is_list($scopes) || $scopes === []
            || \count(array_unique($scopes)) !== \count($scopes) || array_diff($scopes, $declared) !== []) {
            throw ContractViolation::validation('An authorization request is a code request with PKCE S256, a state and scopes the application declares (D73 AG2, AG4).');
        }
        $now = $this->now();
        // Whole seconds, as created_at is: an expiry with microseconds, exactly max_days ahead, would otherwise break the
        // table's 30-day check by a fraction of a second.
        $expiresAt = new \DateTimeImmutable('@' . $expiresAt->getTimestamp());
        $max = $now->value->getTimestamp() + $config['max_days'] * 86400;
        if (!DelegationRules::windowValid($now->value, $expiresAt) || $expiresAt->getTimestamp() > $max) {
            throw ContractViolation::validation("A delegation lasts at most {$config['max_days']} days (D73 AG3).");
        }
        $clientId = Id::of(IdType::AgentClient, self::str($request['client_id']));
        $redirect = self::str($request['redirect_uri']);
        $personId = $person->principal->personId->value;
        $this->check($person, 'DELEGATE', 'auth_delegation', null, ['agent_client_id' => $clientId->value]);
        $code = Keys::token('acd_');

        return $this->run($person, function (WorkTransaction $tx) use ($person, $clientId, $redirect, $scopes, $request, $personId, $now, $expiresAt, $code, $config): array {
            $pdo = $tx->connection();
            $client = $this->agentClientRow($pdo, $clientId->value);
            if ($client === null || !\in_array($redirect, json_decode($client['redirect_uris'], true, 4, JSON_THROW_ON_ERROR), true)) {
                throw ContractViolation::validation('Unknown agent, or a redirect URI it did not register (D73 AG1).');
            }
            if ($client['status'] === AgentClientStatus::Blocked->value) {
                throw new SiloKitException(ErrorCode::PolicyDenied, 'This agent is blocked.');
            }
            $id = Id::generate(IdType::Delegation)->value;
            $pdo->prepare('INSERT INTO auth_delegations (delegation_id, person_id, agent_client_id, scopes, session_id, created_at, expires_at)
                VALUES (:id, :p, :c, :s, :sid, :t, :e)')->execute(['id' => $id, 'p' => $personId, 'c' => $clientId->value,
                'sid' => self::newId('ses_'), 's' => json_encode(array_values($scopes), JSON_THROW_ON_ERROR), 't' => $now->toString(),
                'e' => Timestamp::fromDateTime($expiresAt)->toString()]);
            $pdo->prepare('INSERT INTO auth_agent_codes (code_hash, delegation_id, code_challenge, redirect_uri, expires_at) VALUES (:h, :d, :c, :r, :e)')
                ->execute(['h' => Rules::tokenHash($this->keys->token, $code), 'd' => $id, 'c' => $request['code_challenge'], 'r' => $redirect,
                    'e' => $this->after($now, $config['code_seconds'])]);
            $tx->audit()->record($person, 'DELEGATE', 'auth_delegation', $id, AuditResult::Success);

            return ['code' => $code, 'delegation' => $this->delegationDoc($this->delegationRow($pdo, $id))];
        });
    }

    public function exchange(SiloContext $integration, #[\SensitiveParameter] string $code, #[\SensitiveParameter] string $verifier, Id $agentClientId, string $redirectUri): array
    {
        $this->check($integration, 'EXCHANGE', 'auth_delegation', null);

        return $this->run($integration, function (WorkTransaction $tx) use ($integration, $code, $verifier, $agentClientId, $redirectUri): array|Refusal {
            $pdo = $tx->connection();
            $refused = new Refusal(new SiloKitException(ErrorCode::Unauthenticated, 'This authorization code is not valid.'));
            if (preg_match(self::AGENT_CODE, $code) !== 1 || preg_match(self::VERIFIER, $verifier) !== 1) {
                return $refused;
            }
            $c = $this->row($pdo, 'SELECT * FROM auth_agent_codes WHERE code_hash = :h FOR UPDATE', ['h' => Rules::tokenHash($this->keys->token, $code)]);
            if ($c === null) {
                return $refused;
            }
            $now = $this->now();
            $d = $this->delegationRow($pdo, $c['delegation_id'], true);
            $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
            if ($c['used_at'] !== null) { // a code used twice: what it issued can't be trusted (RFC 6749 §4.1.2), so no refresh works again
                $pdo->prepare('DELETE FROM auth_agent_refresh_tokens WHERE delegation_id = :d')->execute(['d' => $d['delegation_id']]);
                $pdo->prepare('UPDATE auth_delegations SET refresh_generation = refresh_generation + 1 WHERE delegation_id = :d')->execute(['d' => $d['delegation_id']]);
                $tx->audit()->record($integration, 'EXCHANGE', 'auth_delegation', $d['delegation_id'], AuditResult::Denied);

                return $refused;
            }
            $pdo->prepare('UPDATE auth_agent_codes SET used_at = :t WHERE code_hash = :h')->execute(['t' => $now->toString(), 'h' => $c['code_hash']]);
            if ($now->value >= Timestamp::parse(self::ts($c['expires_at']))->value || !hash_equals($c['code_challenge'], $challenge)
                || $d['agent_client_id'] !== $agentClientId->value || $c['redirect_uri'] !== $redirectUri || !$this->delegationLive($pdo, $d, $now)) {
                $tx->audit()->record($integration, 'EXCHANGE', 'auth_delegation', $d['delegation_id'], AuditResult::Denied);

                return $refused;
            }
            $tx->audit()->record($integration, 'EXCHANGE', 'auth_delegation', $d['delegation_id'], AuditResult::Success);

            return $this->agentTokens($pdo, $d, 1, $now);
        });
    }

    public function refresh(SiloContext $integration, #[\SensitiveParameter] string $refreshToken): array
    {
        $this->check($integration, 'REFRESH', 'auth_delegation', null);

        return $this->run($integration, function (WorkTransaction $tx) use ($integration, $refreshToken): array|Refusal {
            $pdo = $tx->connection();
            $refused = new Refusal(new SiloKitException(ErrorCode::Unauthenticated, 'This refresh token is not valid.'));
            if (preg_match(self::AGENT_REFRESH, $refreshToken) !== 1) {
                return $refused;
            }
            $t = $this->row($pdo, 'SELECT delegation_id, generation FROM auth_agent_refresh_tokens WHERE token_hash = :h',
                ['h' => Rules::tokenHash($this->keys->token, $refreshToken)]);
            $d = $t === null ? null : $this->delegationRow($pdo, $t['delegation_id'], true);
            $now = $this->now();
            if ($d === null || !$this->delegationLive($pdo, $d, $now)) {
                return $refused;
            }
            if ((int) $t['generation'] !== (int) $d['refresh_generation']) { // an old refresh token again: someone has a copy
                $pdo->prepare('DELETE FROM auth_agent_refresh_tokens WHERE delegation_id = :d')->execute(['d' => $d['delegation_id']]);
                $pdo->prepare('UPDATE auth_delegations SET refresh_generation = refresh_generation + 1 WHERE delegation_id = :d')->execute(['d' => $d['delegation_id']]);
                $tx->audit()->record($integration, 'REFRESH', 'auth_delegation', $d['delegation_id'], AuditResult::Denied);
                $this->signal($integration, 'auth.agent_refresh_reuse', ['agent_client_id' => $d['agent_client_id']]);

                return $refused;
            }
            $tx->audit()->record($integration, 'REFRESH', 'auth_delegation', $d['delegation_id'], AuditResult::Success);

            return $this->agentTokens($pdo, $d, (int) $d['refresh_generation'] + 1, $now);
        });
    }

    public function verifyAgentAccess(SiloContext $integration, #[\SensitiveParameter] string $accessToken): array
    {
        $config = $this->agentsConfig();
        $now = $this->now();
        $claims = Rules::verifyAccess($this->keys->access, $accessToken, 'agent', $now->value->getTimestamp());
        $refuse = static fn (): SiloKitException => new SiloKitException(ErrorCode::Unauthenticated, 'The access token is not valid here.');
        if (($claims['chn'] ?? null) !== 'agent' || ($claims['amr'] ?? null) !== 'delegated' || !\is_array($claims['act'] ?? null) || !\is_array($claims['scp'] ?? null)) {
            throw $refuse();
        }
        $this->check($integration, 'VERIFY', 'auth_delegation', null);

        return $this->run($integration, function (WorkTransaction $tx) use ($claims, $now, $config, $refuse): array {
            $pdo = $tx->connection();
            $d = $this->delegationRow($pdo, (string) ($claims['act']['dlg'] ?? ''), true);
            if ($d === null || $d['agent_client_id'] !== ($claims['act']['client'] ?? null) || $d['person_id'] !== $claims['sub']
                || $d['session_id'] !== $claims['sid'] || !$this->delegationLive($pdo, $d, $now)) {
                throw $refuse(); // AG3: a revoked, expired or blocked delegation fails now, not when the token runs out
            }
            $this->countAgentRequest($pdo, $d['delegation_id'], $config['per_delegation_minute'], $now);
            $this->countAgentRequest($pdo, $d['agent_client_id'], $config['per_client_minute'], $now);
            $pdo->prepare('UPDATE auth_delegations SET last_used_at = :t WHERE delegation_id = :d AND (last_used_at IS NULL OR last_used_at < :t)')
                ->execute(['t' => $now->toString(), 'd' => $d['delegation_id']]);
            $client = $this->agentClientRow($pdo, $d['agent_client_id']);
            $scopes = json_decode($d['scopes'], true, 4, JSON_THROW_ON_ERROR);
            $covers = [];
            foreach ($config['scopes'] as $s) {
                if (\in_array($s->scope, $scopes, true)) {
                    foreach ($s->covers as $c) {
                        $covers[] = $c;
                    }
                }
            }

            return ['claims' => $claims, 'delegation' => new PolicyDelegation(Id::of(IdType::AgentClient, $d['agent_client_id']),
                Id::of(IdType::Delegation, $d['delegation_id']), AgentClientStatus::from($client['status']), $scopes, array_values(array_unique($covers, SORT_REGULAR)))];
        });
    }

    public function delegations(SiloContext $caller, Id $personId): array
    {
        $own = !$caller->principal->isService() && $caller->principal->personId?->equals($personId) === true;
        if (!$own) {
            $this->check($caller, 'READ', 'auth_delegation', null, ['person_id' => $personId->value]);
        }

        return $this->run($caller, fn (WorkTransaction $tx): array => array_map(fn (array $r): array => $this->delegationDoc($r),
            $this->rows($tx->connection(), 'SELECT * FROM auth_delegations WHERE person_id = :p ORDER BY created_at DESC, delegation_id DESC', ['p' => $personId->value])));
    }

    public function revoke(SiloContext $caller, Id $delegationId, DelegationRevokeReason $reason): array
    {
        if ($reason === DelegationRevokeReason::ClientBlocked) {
            throw ContractViolation::validation('A client is blocked with setClientStatus(), which ends its delegations.');
        }

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $delegationId, $reason): array {
            $pdo = $tx->connection();
            $d = $this->delegationRow($pdo, $delegationId->value, true) ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such delegation.');
            $own = !$caller->principal->isService() && $caller->principal->personId?->value === $d['person_id'];
            $this->check($caller, $own ? 'REVOKE_OWN' : 'REVOKE', 'auth_delegation', $d['delegation_id'], [], sensitive: !$own);
            if ($d['revoked_at'] === null) {
                $this->endDelegation($pdo, $d['delegation_id'], $reason, $this->now());
            }
            $tx->audit()->record($caller, $own ? 'REVOKE_OWN' : 'REVOKE', 'auth_delegation', $d['delegation_id'], AuditResult::Success);

            return $this->delegationDoc($this->delegationRow($pdo, $d['delegation_id']));
        });
    }

    // ---- helpers ----

    /** @return array{scopes: list<DelegationScope>, max_days: int, code_seconds: int, per_delegation_minute: int, per_client_minute: int} */
    private function agentsConfig(): array
    {
        return $this->config->agents ?? throw ContractViolation::validation('auth.agents is not configured: this application does not let agents act for people.');
    }

    /** @param array<string, mixed> $d */
    private function delegationLive(\PDO $pdo, array $d, Timestamp $now): bool
    {
        $client = $this->agentClientRow($pdo, $d['agent_client_id']);

        return $client !== null && DelegationRules::active($d['revoked_at'] === null ? null : new \DateTimeImmutable($d['revoked_at']),
            new \DateTimeImmutable($d['expires_at']), AgentClientStatus::from($client['status']), $now->value);
    }

    private function endDelegation(\PDO $pdo, string $delegationId, DelegationRevokeReason $reason, Timestamp $now): void
    {
        $pdo->prepare('UPDATE auth_delegations SET revoked_at = :t, revoked_reason = :r WHERE delegation_id = :d AND revoked_at IS NULL')
            ->execute(['t' => $now->toString(), 'r' => $reason->value, 'd' => $delegationId]);
        $pdo->prepare('DELETE FROM auth_agent_refresh_tokens WHERE delegation_id = :d')->execute(['d' => $delegationId]);
    }

    /** AG8: refused with RATE_LIMITED over the minute's limit; the hour-old counts go. */
    private function countAgentRequest(\PDO $pdo, string $key, int $limit, Timestamp $now): void
    {
        $minute = self::unix(intdiv($now->value->getTimestamp(), 60) * 60);
        $q = $pdo->prepare('INSERT INTO auth_agent_usage (usage_key, minute, requests) VALUES (:k, :m, 1)
            ON CONFLICT (usage_key, minute) DO UPDATE SET requests = auth_agent_usage.requests + 1 RETURNING requests');
        $q->execute(['k' => $key, 'm' => $minute]);
        if ((int) $q->fetchColumn() > $limit) {
            throw new SiloKitException(ErrorCode::RateLimited, 'Too many requests from this agent. Try again in a minute.');
        }
        if (random_int(1, 100) === 1) {
            $pdo->prepare('DELETE FROM auth_agent_usage WHERE minute < :m')->execute(['m' => self::unix($now->value->getTimestamp() - 3600)]);
        }
    }

    /**
     * An agent's tokens: audience and channel `agent`, `amr` `delegated`, `act` and `scp` (D73 AG3).
     *
     * @param array<string, mixed> $d
     * @return array<string, mixed> contracts authentication/token-pair
     */
    private function agentTokens(\PDO $pdo, array $d, int $generation, Timestamp $now): array
    {
        $refresh = Keys::token('rft_'); // the contracts' refresh-token form; agents' are kept apart in auth_agent_refresh_tokens
        $pdo->prepare('UPDATE auth_delegations SET refresh_generation = :g WHERE delegation_id = :d')->execute(['g' => $generation, 'd' => $d['delegation_id']]);
        $pdo->prepare('INSERT INTO auth_agent_refresh_tokens (token_hash, delegation_id, generation) VALUES (:h, :d, :g)')
            ->execute(['h' => Rules::tokenHash($this->keys->token, $refresh), 'd' => $d['delegation_id'], 'g' => $generation]);
        $iat = $now->value->getTimestamp();
        $expires = Timestamp::parse(self::ts($d['expires_at']))->value->getTimestamp();
        $exp = min($iat + $this->config->policy['access_ttl_seconds'], $expires);
        $claims = ['iss' => 'silokit', 'sub' => $d['person_id'], 'sid' => $d['session_id'], 'aud' => 'agent', 'chn' => 'agent',
            'dev' => Rules::fingerprint($this->keys->fingerprint, 'device', $d['agent_client_id']), 'sst' => 'active', 'amr' => 'delegated',
            'auth_time' => Timestamp::parse(self::ts($d['created_at']))->value->getTimestamp(), 'iat' => $iat, 'exp' => $exp,
            'act' => ['client' => $d['agent_client_id'], 'dlg' => $d['delegation_id']], 'scp' => json_decode($d['scopes'], true, 4, JSON_THROW_ON_ERROR)];

        return ['session_id' => $d['session_id'], 'session_status' => 'active',
            'access' => ['token' => Rules::accessToken($this->keys->access, $this->config->accessKid, $claims), 'expires_at' => self::unix($exp)],
            'refresh' => ['token' => $refresh, 'expires_at' => self::ts($d['expires_at'])]];
    }

    /** @return array<string, mixed>|null */
    private function agentClientRow(\PDO $pdo, string $id): ?array
    {
        return $this->row($pdo, 'SELECT * FROM auth_agent_clients WHERE agent_client_id = :id', ['id' => $id]);
    }

    /** @return array<string, mixed>|null */
    private function delegationRow(\PDO $pdo, string $id, bool $lock = false): ?array
    {
        return preg_match('/^dlg_[0-9A-HJKMNP-TV-Z]{26}$/D', $id) !== 1 ? null
            : $this->row($pdo, 'SELECT * FROM auth_delegations WHERE delegation_id = :id' . ($lock ? ' FOR UPDATE' : ''), ['id' => $id]);
    }

    /** @param array<string, mixed> $r @return array<string, mixed> contracts authentication/agent-client */
    private function clientDoc(array $r): array
    {
        return ['agent_client_id' => $r['agent_client_id'], 'client_name' => $r['client_name'], 'client_uri' => $r['client_uri'],
            'redirect_uris' => json_decode($r['redirect_uris'], true, 4, JSON_THROW_ON_ERROR), 'status' => $r['status'],
            'registered_at' => self::ts($r['registered_at']), 'status_changed_at' => self::ts($r['status_changed_at']), 'blocked_reason' => $r['blocked_reason']];
    }

    /** @param array<string, mixed> $r @return array<string, mixed> contracts authentication/delegation */
    private function delegationDoc(array $r): array
    {
        return ['delegation_id' => $r['delegation_id'], 'person_id' => $r['person_id'], 'agent_client_id' => $r['agent_client_id'],
            'scopes' => json_decode($r['scopes'], true, 4, JSON_THROW_ON_ERROR), 'created_at' => self::ts($r['created_at']), 'expires_at' => self::ts($r['expires_at']),
            'last_used_at' => $r['last_used_at'] === null ? null : self::ts($r['last_used_at']),
            'revoked_at' => $r['revoked_at'] === null ? null : self::ts($r['revoked_at']), 'revoked_reason' => $r['revoked_reason']];
    }

    /** @param array<string, mixed> $attributes */
    private function check(SiloContext $caller, string $action, string $resource, ?string $id, array $attributes = [], bool $sensitive = false): void
    {
        $this->authorization->authorize(new PolicyRequest($caller, $action, $resource, $id, $attributes), $sensitive);
    }

    private function run(SiloContext $caller, callable $work): mixed
    {
        $result = $this->hub->run($caller, $work);
        if ($result instanceof Refusal) {
            throw $result->error; // the refusal's audit row is committed first
        }

        return $result;
    }

    /** @param array<string, mixed> $attributes */
    private function signal(SiloContext $caller, string $type, array $attributes): void
    {
        try {
            $this->signals->observe($type, $caller->siloId, $attributes + ['principal' => $caller->principal->id()->value]);
        } catch (\Throwable) {
            // Sniffer Dog unavailable: the refusal stands regardless
        }
    }

    /** @param array<string, mixed> $params @return array<string, mixed>|null */
    private function row(\PDO $pdo, string $sql, array $params): ?array
    {
        $q = $pdo->prepare($sql);
        $q->execute($params);
        $r = $q->fetch(\PDO::FETCH_ASSOC);

        return $r === false ? null : $r;
    }

    /** @param array<string, mixed> $params @return list<array<string, mixed>> */
    private function rows(\PDO $pdo, string $sql, array $params): array
    {
        $q = $pdo->prepare($sql);
        $q->execute($params);

        return $q->fetchAll(\PDO::FETCH_ASSOC);
    }

    private function now(): Timestamp
    {
        $now = $this->clock->now()->value;

        return Timestamp::fromDateTime($now->setTimestamp($now->getTimestamp())); // whole seconds, as PhoneAuth
    }

    private function after(Timestamp $t, int $seconds): string
    {
        return self::unix($t->value->getTimestamp() + $seconds);
    }

    private static function unix(int $seconds): string
    {
        return Timestamp::fromDateTime(new \DateTimeImmutable("@{$seconds}"))->toString();
    }

    private static function ts(string $value): string
    {
        return Timestamp::fromDateTime(new \DateTimeImmutable($value))->toString();
    }

    /** @param array<string, mixed> $request @param list<string> $allowed @param list<string> $required */
    private static function only(array $request, array $allowed, array $required): void
    {
        if (array_diff(array_keys($request), $allowed) !== [] || array_diff($required, array_keys($request)) !== []) {
            throw ContractViolation::validation('The request has fields it may not, or lacks one it needs.');
        }
    }

    /** A ses_ id, as PhoneAuth makes them: a ULID under the prefix. */
    private static function newId(string $prefix): string
    {
        return $prefix . substr(Id::generate(IdType::Event)->value, \strlen(IdType::Event->prefix()));
    }

    private static function str(mixed $v): string
    {
        return \is_string($v) ? $v : throw ContractViolation::validation('Expected a string.');
    }
}
