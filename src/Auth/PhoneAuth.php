<?php

declare(strict_types=1);

namespace SiloKit\Auth;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Authentication\AuthenticationRules as Rules;
use SiloKit\Contracts\Authentication\Passkeys;
use SiloKit\Contracts\Authentication\PersonPhones;
use SiloKit\Contracts\Authentication\PhoneAuthentication;
use SiloKit\Contracts\Communications\Messages;
use SiloKit\Contracts\Communications\Recipient;
use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\HubWork;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\IdempotencyKey;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identity\PersonDirectory;
use SiloKit\Contracts\Json\CanonicalJson;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Security\SignalDecision;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;

/**
 * Phone sign-in, purpose-bound codes, sessions, devices and recovery in the Hub (contracts
 * PhoneAuthentication; D52; rules authentication.*).
 *
 * Every write is one Hub unit of work with its Hub audit record and Hub events. A refusal that must leave
 * a trace (a wrong code, a reused refresh token, a suspicious sign-in) commits that trace first and is
 * thrown after. Messages (codes, "was it you?", recovery notices) go through module-communications in
 * the caller's Silo; a code is sent inside the unit of work that creates its challenge, so a challenge
 * whose code could not be queued does not exist. Nothing here logs, audits, publishes or throws a code,
 * grant, token, phone or email.
 */
final class PhoneAuth implements PhoneAuthentication, PersonPhones, Passkeys
{
    use PasskeyCeremonies;

    private const PRODUCER = 'module-auth';
    private const TARGETS = ['phone', 'email', 'session_id', 'person_id', 'recovery_id'];
    private const ASSERTION_MAX_AGE = 300;
    private const RECENT_COUNTRIES_DAYS = 90;

    public function __construct(
        private readonly HubWork $hub,
        private readonly Authorization $authorization,
        private readonly Messages $messages,
        private readonly PersonDirectory $persons,
        private readonly SecuritySignals $signals,
        private readonly Clock $clock,
        private readonly Keys $keys,
        private readonly AuthConfig $config,
    ) {
    }

    // ---- challenges and grants ----

    public function issueChallenge(SiloContext $caller, #[\SensitiveParameter] array $request, IdempotencyKey $key): array
    {
        self::only($request, ['purpose', 'binding', 'target', 'delivery', 'locale'], ['purpose', 'binding', 'target', 'delivery']);
        [$purpose, $binding, $delivery] = [self::str($request['purpose']), self::map($request['binding']), self::str($request['delivery'])];
        $digest = Rules::bindingDigest($purpose, $binding);
        $target = self::map($request['target']);
        if (\count($target) !== 1 || !\in_array($kind = (string) array_key_first($target), self::TARGETS, true) || !\is_string($target[$kind])) {
            throw ContractViolation::validation('A challenge target is one of phone, email, session_id, person_id, recovery_id.');
        }
        $locale = isset($request['locale']) ? self::str($request['locale']) : null;
        $this->authorize($caller, 'ISSUE_CHALLENGE', 'auth_challenge', null, ['purpose' => $purpose, 'delivery' => $delivery]);
        $requestHash = 'sha256:' . hash_hmac('sha256', CanonicalJson::encode($request), $this->keys->token);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $key, $requestHash, $purpose, $binding, $digest, $kind, $target, $delivery, $locale): array|Refusal {
            $pdo = $tx->connection();
            if (($replay = $this->replay($pdo, $caller, 'issueChallenge', $key, $requestHash)) !== null) {
                return $replay;
            }
            [$recipient, $fingerprint, $sealed, $ref] = $this->resolveTarget($pdo, $purpose, $kind, $target[$kind], $delivery);
            $now = $this->now();
            if (($refusal = $this->admission($pdo, $caller, $fingerprint, $binding['scope'] ?? null, $now)) !== null) {
                return new Refusal($refusal);
            }
            $id = self::newId('chl_');
            $code = null;
            while ($code === null) {
                $code = Rules::codeFromBytes(random_bytes(16), $this->config->policy['code_length']);
            }
            $expires = $this->after($now, $this->config->policy['code_ttl_seconds']);
            $masked = Recipient::of($delivery, $recipient)->masked();
            $pdo->prepare('INSERT INTO auth_challenges (challenge_id, purpose, binding_digest, target_kind, target_ref, target_fingerprint, target_sealed,
                    delivery, masked_recipient, code_hash, status, attempts_left, silo_id, ip_fingerprint, scope, expires_at, created_at)
                VALUES (:id, :purpose, :digest, :kind, :ref, :fp, :sealed, :delivery, :masked, :hash, \'issued\', :attempts, :silo, :ip, :scope, :expires, :now)')
                ->execute(['id' => $id, 'purpose' => $purpose, 'digest' => $digest, 'kind' => $kind, 'ref' => $ref, 'fp' => $fingerprint,
                    'sealed' => $sealed === null ? null : self::bytea($this->keys->seal($sealed, $id)), 'delivery' => $delivery, 'masked' => $masked,
                    'hash' => Rules::codeHash($this->keys->code, $id, $code), 'attempts' => $this->config->policy['max_attempts'],
                    'silo' => $caller->siloId->value, 'ip' => $this->ipFingerprint($caller), 'scope' => $binding['scope'] ?? null,
                    'expires' => $expires, 'now' => $now->toString()]);
            $minutes = (string) intdiv($this->config->policy['code_ttl_seconds'] + 59, 60);
            $text = strtr($this->config->texts['code'], ['{code}' => $code, '{minutes}' => $minutes]);
            $this->send($caller, $delivery, $recipient, $text, "auth-code-{$id}", $expires, $locale);
            $tx->audit()->record($caller, 'ISSUE_CHALLENGE', 'auth_challenge', $id, AuditResult::Success, null, null,
                ['purpose' => $purpose, 'delivery' => $delivery]);
            $this->publish($tx, $caller, 'ChallengeIssued', 'challenge', $id, ['challenge_id' => $id, 'purpose' => $purpose,
                'binding_digest' => $digest, 'delivery' => $delivery, 'target_fingerprint' => $fingerprint]);
            $doc = $this->challengeDoc($this->row($pdo, 'SELECT * FROM auth_challenges WHERE challenge_id = :id', ['id' => $id]));
            $this->remember($pdo, $caller, 'issueChallenge', $key, $requestHash, $doc);

            return $doc;
        });
    }

    public function challenge(SiloContext $caller, string $challengeId): array
    {
        $this->authorize($caller, 'READ', 'auth_challenge', $challengeId);

        return $this->run($caller, fn (WorkTransaction $tx): array => $this->challengeDoc(
            $this->row($tx->connection(), 'SELECT * FROM auth_challenges WHERE challenge_id = :id', ['id' => $challengeId])
            ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such challenge.')));
    }

    public function verify(SiloContext $caller, string $challengeId, #[\SensitiveParameter] string $code): array
    {
        $this->authorize($caller, 'VERIFY_CHALLENGE', 'auth_challenge', $challengeId);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $challengeId, $code): array|Refusal {
            $pdo = $tx->connection();
            $refused = new Refusal(new SiloKitException(ErrorCode::Unauthenticated, 'The code is not valid.'));
            $c = $this->row($pdo, 'SELECT * FROM auth_challenges WHERE challenge_id = :id FOR UPDATE', ['id' => $challengeId]);
            if ($c === null || $c['status'] !== 'issued') {
                return $refused;
            }
            $now = $this->now();
            $correct = preg_match('/^[0-9]{4,10}$/D', $code) === 1 && hash_equals($c['code_hash'], Rules::codeHash($this->keys->code, $challengeId, $code));
            $after = Rules::afterAttempt(['status' => 'issued', 'attempts_left' => (int) $c['attempts_left'], 'expires_at' => self::ts($c['expires_at'])], $correct, $now);
            $ended = $after['status'] === 'issued' ? null : $now->toString();
            $pdo->prepare('UPDATE auth_challenges SET status = :s, attempts_left = :a, ended_at = :e, target_sealed = CASE WHEN :s2 IN (\'failed\', \'expired\') THEN NULL ELSE target_sealed END WHERE challenge_id = :id')
                ->execute(['s' => $after['status'], 's2' => $after['status'], 'a' => $after['attempts_left'], 'e' => $ended, 'id' => $challengeId]);
            if ($after['status'] !== 'verified') {
                $tx->audit()->record($caller, 'VERIFY_CHALLENGE', 'auth_challenge', $challengeId, AuditResult::Failed, $after['status'], null,
                    ['attempts_left' => $after['attempts_left']]);
                if ($after['status'] === 'issued') {
                    return $refused;
                }
                $this->publish($tx, $caller, 'ChallengeFailed', 'challenge', $challengeId, ['challenge_id' => $challengeId, 'purpose' => $c['purpose'],
                    'target_fingerprint' => $c['target_fingerprint'], 'reason' => $after['status'] === 'failed' ? 'attempts_exhausted' : 'expired']);
                if ($after['status'] === 'failed') {
                    $this->signal($caller, 'auth.challenge_failed', ['purpose' => $c['purpose']]);
                    $state = Rules::targetState($this->failures($pdo, $c['target_fingerprint'], $now), $now, $this->config->policy);
                    if ($state['state'] === 'locked') {
                        $this->publish($tx, $caller, 'ChallengeLocked', 'challenge', $challengeId, ['target_fingerprint' => $c['target_fingerprint'],
                            'failed_challenges' => \count($this->failures($pdo, $c['target_fingerprint'], $now)), 'locked_until' => $state['until']]);
                    }
                }

                return $refused;
            }
            $grant = Keys::token('grt_');
            $expires = $this->after($now, $this->config->policy['grant_ttl_seconds']);
            $pdo->prepare('INSERT INTO auth_grants (token_hash, challenge_id, purpose, binding_digest, expires_at) VALUES (:h, :c, :p, :d, :e)')
                ->execute(['h' => Rules::tokenHash($this->keys->token, $grant), 'c' => $challengeId, 'p' => $c['purpose'], 'd' => $c['binding_digest'], 'e' => $expires]);
            $tx->audit()->record($caller, 'VERIFY_CHALLENGE', 'auth_challenge', $challengeId, AuditResult::Success);

            return ['grant' => $grant, 'purpose' => $c['purpose'], 'binding_digest' => $c['binding_digest'], 'expires_at' => $expires];
        });
    }

    public function consume(SiloContext $caller, #[\SensitiveParameter] string $grant, string $purpose, array $binding): array
    {
        $this->authorize($caller, 'CONSUME_GRANT', 'auth_grant', null, ['purpose' => $purpose]);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $grant, $purpose, $binding): array {
            $this->consumeIn($tx->connection(), $grant, $purpose, $binding);
            $tx->audit()->record($caller, 'CONSUME_GRANT', 'auth_grant', null, AuditResult::Success, null, null, ['purpose' => $purpose]);

            return ['purpose' => $purpose, 'binding_digest' => Rules::bindingDigest($purpose, $binding), 'consumed_at' => $this->now()->toString()];
        });
    }

    // ---- sessions ----

    public function startSession(SiloContext $caller, #[\SensitiveParameter] array $request): array
    {
        self::only($request, ['grant', 'audience', 'channel', 'device_id', 'ip_country', 'passkey_grant'], ['grant', 'audience', 'channel', 'device_id']);
        [$grant, $audience, $channel, $device] = [self::str($request['grant']), self::str($request['audience']), self::str($request['channel']), self::str($request['device_id'])];
        $passkeyGrant = isset($request['passkey_grant']) ? self::str($request['passkey_grant']) : null;
        $method = $passkeyGrant === null ? 'code' : 'code_and_passkey';
        $country = self::country($request['ip_country'] ?? null);
        $seconds = $this->lifetime($audience, $channel);
        // D65: refused before any grant is consumed, so the person can still add the factor and sign in.
        Rules::assuranceAdmits($this->config->sessionAssurance($audience, $channel), Rules::sessionAssurance($method));
        $this->authorize($caller, 'START_SESSION', 'auth_session', null, ['audience' => $audience, 'channel' => $channel, 'method' => $method]);
        $binding = ['action' => 'auth.sign_in', 'channel' => $channel, 'audience' => $audience];

        // The phone behind the grant, without consuming it yet: a PERSON may have to be created first, in Core's own transaction.
        [$phone, $fingerprint] = $this->run($caller, function (WorkTransaction $tx) use ($grant, $binding): array {
            $c = $this->grantChallenge($tx->connection(), $grant, 'sign_in', $binding, false);

            return [$this->keys->open($c['target_sealed'], $c['challenge_id']), $c['target_fingerprint']];
        });
        [$subject, $first] = $this->bindingFor($caller, $phone, $fingerprint);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $grant, $passkeyGrant, $binding, $subject, $device, $country, $audience, $channel, $seconds, $first, $phone): array|Refusal {
            $pdo = $tx->connection();
            $this->consumeIn($pdo, $grant, 'sign_in', $binding);
            $passkeyId = null;
            if ($passkeyGrant !== null) {
                // The passkey must be the phone's PERSON's, asserted for this very sign-in (rule authentication.session-assurance).
                $person = $this->row($pdo, "SELECT person_id FROM auth_phone_bindings WHERE subject = :s AND status = 'active'", ['s' => $subject])['person_id'] ?? null;
                $g = $this->consumePasskeyGrant($pdo, $passkeyGrant, 'sign_in', $binding);
                if ($g === null || $person === null || $g['person_id'] !== $person) {
                    throw new SiloKitException(ErrorCode::Unauthenticated, 'The passkey does not prove this sign-in.');
                }
                $passkeyId = $g['passkey_id'];
            }

            return $this->signIn($tx, $caller, $subject, $first, $phone, $audience, $channel, $device, $country, $seconds, 'code', $passkeyId);
        });
    }

    public function startSessionByAssertion(SiloContext $caller, #[\SensitiveParameter] array $request): array
    {
        self::only($request, ['assertion', 'audience', 'device_id'], ['assertion', 'audience', 'device_id']);
        $assertion = self::map($request['assertion']);
        self::only($assertion, ['channel', 'phone', 'asserted_at', 'provider_message_ref'], ['channel', 'phone', 'asserted_at', 'provider_message_ref']);
        [$channel, $audience, $device] = [self::str($assertion['channel']), self::str($request['audience']), self::str($request['device_id'])];
        $principals = $this->config->assertionPrincipals[$channel] ?? [];
        if (!$caller->principal->isService() || !\in_array($caller->principal->servicePrincipalId->value, $principals, true)) {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'Only the principal configured for this channel may assert a phone on it.');
        }
        $age = $this->now()->value->getTimestamp() - Timestamp::parse(self::str($assertion['asserted_at']))->value->getTimestamp();
        if ($age < -60 || $age > self::ASSERTION_MAX_AGE) {
            throw new SiloKitException(ErrorCode::Unauthenticated, 'The assertion is not fresh.');
        }
        $seconds = $this->lifetime($audience, $channel);
        Rules::assuranceAdmits($this->config->sessionAssurance($audience, $channel), Rules::sessionAssurance('channel_assertion'));
        $this->authorize($caller, 'START_SESSION', 'auth_session', null, ['audience' => $audience, 'channel' => $channel, 'method' => 'channel_assertion']);
        $phone = Recipient::of('sms', self::str($assertion['phone']))->value();
        [$subject, $first] = $this->bindingFor($caller, $phone, Rules::fingerprint($this->keys->fingerprint, 'phone', $phone));

        return $this->run($caller, fn (WorkTransaction $tx): array|Refusal
            => $this->signIn($tx, $caller, $subject, $first, $phone, $audience, $channel, $device, null, $seconds, 'channel_assertion'));
    }

    public function refresh(SiloContext $caller, #[\SensitiveParameter] string $refreshToken): array
    {
        $this->authorize($caller, 'REFRESH_SESSION', 'auth_session', null);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $refreshToken): array|Refusal {
            $pdo = $tx->connection();
            $refused = new Refusal(new SiloKitException(ErrorCode::Unauthenticated, 'This refresh token is not valid.'));
            if (preg_match(Rules::REFRESH, $refreshToken) !== 1) {
                return $refused;
            }
            $t = $this->row($pdo, 'SELECT session_id, generation FROM auth_refresh_tokens WHERE token_hash = :h', ['h' => Rules::tokenHash($this->keys->token, $refreshToken)]);
            $s = $t === null ? null : $this->row($pdo, 'SELECT * FROM auth_sessions WHERE session_id = :id FOR UPDATE', ['id' => $t['session_id']]);
            if ($s === null) {
                return $refused;
            }
            $now = $this->now();
            try {
                $outcome = Rules::refreshOutcome($s['status'], (int) $s['refresh_generation'], (int) $t['generation'], $now, Timestamp::parse(self::ts($s['expires_at'])));
            } catch (SiloKitException) {
                if (\in_array($s['status'], ['active', 'pending_confirmation'], true)) {
                    $pdo->prepare("UPDATE auth_sessions SET status = 'expired' WHERE session_id = :id")->execute(['id' => $s['session_id']]);
                }

                return $refused;
            }
            if ($outcome === 'reuse') {
                $this->endSessions($tx, $caller, 'session_id = :v', $s['session_id'], 'refresh_reuse');
                $this->publish($tx, $caller, 'RefreshReuseDetected', 'session', $s['session_id'], ['session_id' => $s['session_id'],
                    'person_id' => $s['person_id'], 'device_ref' => $s['device_ref']]);
                $this->signal($caller, 'auth.refresh_reuse', ['audience' => $s['audience'], 'channel' => $s['channel']]);

                return $refused;
            }
            $generation = (int) $s['refresh_generation'] + 1;
            $pdo->prepare('UPDATE auth_sessions SET refresh_generation = :g WHERE session_id = :id')->execute(['g' => $generation, 'id' => $s['session_id']]);
            $tx->audit()->record($caller, 'REFRESH_SESSION', 'auth_session', $s['session_id'], AuditResult::Success);

            return $this->tokens($pdo, $s, $generation, $now);
        });
    }

    public function revoke(SiloContext $caller, string $sessionId, string $reason): array
    {
        if (!\in_array($reason, ['logout', 'administrative'], true)) {
            throw ContractViolation::validation('A session ends by logout or administratively.');
        }
        $this->authorize($caller, 'REVOKE_SESSION', 'auth_session', $sessionId, ['reason' => $reason]);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $sessionId, $reason): array {
            $this->session($tx->connection(), $sessionId, true);
            $this->endSessions($tx, $caller, 'session_id = :v', $sessionId, $reason);

            return $this->sessionDoc($this->session($tx->connection(), $sessionId));
        });
    }

    public function answer(SiloContext $caller, string $sessionId, bool $wasMe, string $answeredFromSessionId): array
    {
        $this->authorize($caller, 'ANSWER_NEW_DEVICE', 'auth_session', $sessionId, ['was_me' => $wasMe]);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $sessionId, $wasMe, $answeredFromSessionId): array {
            $pdo = $tx->connection();
            $target = $this->session($pdo, $sessionId, true);
            $answering = $this->session($pdo, $answeredFromSessionId);
            $status = fn (array $s): string => (string) ($this->row($pdo, 'SELECT status FROM auth_devices WHERE person_id = :p AND device_ref = :d',
                ['p' => $s['person_id'], 'd' => $s['device_ref']])['status'] ?? 'pending');
            Rules::checkAnswer(
                ['session_id' => $answering['session_id'], 'person_id' => $answering['person_id'], 'status' => $answering['status'], 'device_status' => $status($answering)],
                ['session_id' => $target['session_id'], 'person_id' => $target['person_id'], 'status' => $target['status'], 'device_status' => $status($target)]);
            $now = $this->now();
            if ($wasMe) {
                $pdo->prepare("UPDATE auth_devices SET status = 'trusted' WHERE person_id = :p AND device_ref = :d")->execute(['p' => $target['person_id'], 'd' => $target['device_ref']]);
                $pdo->prepare("UPDATE auth_sessions SET status = 'active' WHERE session_id = :id AND status = 'pending_confirmation'")->execute(['id' => $sessionId]);
                $tx->audit()->record($caller, 'ANSWER_NEW_DEVICE', 'auth_session', $sessionId, AuditResult::Success, 'was_me');
            } else {
                $pdo->prepare("UPDATE auth_devices SET status = 'disowned' WHERE person_id = :p AND device_ref = :d")->execute(['p' => $target['person_id'], 'd' => $target['device_ref']]);
                $revoked = $this->endSessions($tx, $caller, 'person_id = :v AND device_ref = :d', $target['person_id'], 'device_disowned', ['d' => $target['device_ref']]);
                $phone = $this->activeBinding($pdo, $target['person_id']);
                $until = $this->after($now, $this->config->policy['suspicious_lock_seconds']);
                if ($phone !== null) {
                    $this->lock($pdo, $phone['phone_fingerprint'], $until, 'device_disowned');
                }
                $tx->audit()->record($caller, 'ANSWER_NEW_DEVICE', 'auth_session', $sessionId, AuditResult::Success, 'not_me', null, ['sessions_revoked' => $revoked]);
                $this->publish($tx, $caller, 'DeviceDisowned', 'person', $target['person_id'], ['person_id' => $target['person_id'],
                    'device_ref' => $target['device_ref'], 'sessions_revoked' => $revoked, 'locked_until' => $until]);
                $this->signal($caller, 'auth.device_disowned', ['channel' => $target['channel']]);
            }

            return $this->sessionDoc($this->session($pdo, $sessionId));
        });
    }

    public function sessions(SiloContext $caller, Id $personId): array
    {
        $this->authorize($caller, 'READ', 'auth_session', null, ['person_id' => $personId->value]);

        return $this->run($caller, fn (WorkTransaction $tx): array => array_map($this->sessionDoc(...),
            $this->rows($tx->connection(), 'SELECT s.*, p.passkey_id FROM auth_sessions s LEFT JOIN auth_passkey_sessions p USING (session_id)
                WHERE s.person_id = :p ORDER BY s.created_at DESC, s.session_id', ['p' => $personId->value])));
    }

    public function devices(SiloContext $caller, Id $personId): array
    {
        $this->authorize($caller, 'READ', 'auth_session', null, ['person_id' => $personId->value]);

        return $this->run($caller, fn (WorkTransaction $tx): array => array_map(static fn (array $d): array => [
            'device_ref' => $d['device_ref'], 'status' => $d['status'], 'channel' => $d['channel'],
            'first_seen_at' => self::ts($d['first_seen_at']), 'last_seen_at' => self::ts($d['last_seen_at']),
        ], $this->rows($tx->connection(), 'SELECT * FROM auth_devices WHERE person_id = :p ORDER BY first_seen_at, device_ref', ['p' => $personId->value])));
    }

    public function matchPhone(SiloContext $caller, #[\SensitiveParameter] array $request): array
    {
        $r = Rules::checkPhoneMatch($request);
        $this->authorize($caller, 'MATCH_PHONE', 'auth_phone', null, ['purpose' => $r['purpose'], 'candidate_count' => \count($r['candidates'])]);
        $fingerprint = Rules::fingerprint($this->keys->fingerprint, 'phone', $r['phone']);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $r, $fingerprint): array|Refusal {
            $pdo = $tx->connection();
            $now = $this->now();
            $silo = $caller->siloId->value;
            $pdo->prepare('DELETE FROM auth_phone_matches WHERE created_at < :old')->execute(['old' => $this->after($now, -Rules::PHONE_MATCH_RETENTION_SECONDS)]);
            $from = $this->after($now, -3600);
            $count = function (string $where, array $params) use ($pdo, $from, $now): int {
                $q = $pdo->prepare("SELECT count(*) FROM auth_phone_matches WHERE {$where} AND created_at > :from AND created_at <= :now");
                $q->execute($params + ['from' => $from, 'now' => $now->toString()]);

                return (int) $q->fetchColumn();
            };
            $counts = ['asker' => $r['asker_person_id'] === null ? 0 : $count('asker_person_id = :a', ['a' => $r['asker_person_id']]),
                'phone' => $count('silo_id = :s AND phone_fingerprint = :f', ['s' => $silo, 'f' => $fingerprint]),
                'silo' => $count('silo_id = :s', ['s' => $silo])];
            $limit = Rules::phoneMatchLimit($counts, $this->config->limits, $r['asker_person_id'] !== null);
            $trace = ['phone_fingerprint' => $fingerprint, 'purpose' => $r['purpose'], 'candidate_count' => \count($r['candidates'])]
                + ($r['asker_person_id'] === null ? [] : ['asker_person_id' => $r['asker_person_id']]);
            if ($limit !== null) {
                $tx->audit()->record($caller, 'MATCH_PHONE', 'auth_phone', null, AuditResult::Failed, $limit, null, $trace);
                if ($limit === 'phone_match_per_silo_hour') {
                    $this->signal($caller, Rules::PHONE_MATCH_SIGNAL, ['purpose' => $r['purpose']]);
                }

                return new Refusal(new SiloKitException(ErrorCode::RateLimited, 'Too many phone checks. Try again later.'));
            }
            $pdo->prepare('INSERT INTO auth_phone_matches (silo_id, phone_fingerprint, asker_person_id, purpose, created_at) VALUES (:s, :f, :a, :p, :now)')
                ->execute(['s' => $silo, 'f' => $fingerprint, 'a' => $r['asker_person_id'], 'p' => $r['purpose'], 'now' => $now->toString()]);
            // By the fingerprint, never by opening sealed phones: the same work whoever holds the phone.
            $q = $pdo->prepare("SELECT person_id FROM auth_phone_bindings WHERE phone_fingerprint = :f AND status = 'active'
                AND person_id = ANY(CAST(:c AS text[]))");
            $q->execute(['f' => $fingerprint, 'c' => '{' . implode(',', $r['candidates']) . '}']);
            $bound = $q->fetchColumn();
            $matched = \is_string($bound) && $this->holdsPersona($caller, Id::of(IdType::Person, $bound)) ? $bound : null;
            $tx->audit()->record($caller, 'MATCH_PHONE', 'auth_phone', null, AuditResult::Success, $matched === null ? 'none' : 'matched', null,
                $trace + ['matched_person_id' => $matched]);

            return ['matched_person_id' => $matched];
        });
    }

    public function verifyAccess(#[\SensitiveParameter] string $accessToken, string $audience): array
    {
        return Rules::verifyAccess($this->keys->access, $accessToken, $audience, $this->now()->value->getTimestamp());
    }

    // ---- recovery ----

    public function setRecoveryEmail(SiloContext $caller, #[\SensitiveParameter] string $grant, string $sessionId,
        #[\SensitiveParameter] ?string $stepUpGrant = null): array
    {
        $this->authorize($caller, 'SET_RECOVERY_EMAIL', 'auth_recovery_email', null);
        $binding = ['action' => 'auth.recovery_email.set', 'session_id' => $sessionId];

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $grant, $sessionId, $stepUpGrant, $binding): array {
            $pdo = $tx->connection();
            $c = $this->consumeIn($pdo, $grant, 'recovery', $binding);
            $session = $this->session($pdo, $sessionId);
            if ($c['target_kind'] !== 'email' || $session['status'] !== 'active') {
                throw new SiloKitException(ErrorCode::Unauthenticated, 'This grant does not set a recovery email for this session.');
            }
            $personId = $session['person_id'];
            $old = $this->row($pdo, 'SELECT email_fingerprint, email_sealed FROM auth_recovery_emails WHERE person_id = :p FOR UPDATE', ['p' => $personId]);
            // D54: replacing an email also takes a code to the phone (rule authentication.recovery-email-change).
            $change = Rules::recoveryEmailChange('set', $old !== null, $old === null ? null : $this->stepUp($pdo, $stepUpGrant, $binding));
            $email = $this->keys->open($c['target_sealed'], $c['challenge_id']);
            $holder = $this->row($pdo, 'SELECT person_id FROM auth_recovery_emails WHERE email_fingerprint = :f', ['f' => $c['target_fingerprint']]);
            if ($holder !== null && $holder['person_id'] !== $personId) {
                throw ContractViolation::validation('This email is another person\'s recovery email.');
            }
            $now = $this->now()->toString();
            $masked = Recipient::of('email', $email)->masked();
            $pdo->prepare('INSERT INTO auth_recovery_emails (person_id, email_fingerprint, email_sealed, masked_email, verified_at) VALUES (:p, :f, :s, :m, :v)
                ON CONFLICT (person_id) DO UPDATE SET email_fingerprint = EXCLUDED.email_fingerprint, email_sealed = EXCLUDED.email_sealed,
                    masked_email = EXCLUDED.masked_email, verified_at = EXCLUDED.verified_at')
                ->execute(['p' => $personId, 'f' => $c['target_fingerprint'], 's' => self::bytea($this->keys->seal($email, 'email:' . $personId)),
                    'm' => $masked, 'v' => $now]);
            $tx->audit()->record($caller, 'SET_RECOVERY_EMAIL', 'auth_recovery_email', $personId, AuditResult::Success, $old === null ? null : 'replaced');
            $out = ['masked_email' => $masked, 'email_fingerprint' => $c['target_fingerprint'], 'verified_at' => $now];
            if ($change['notice_to_old']) {
                $this->publish($tx, $caller, 'RecoveryEmailChanged', 'person', $personId,
                    ['person_id' => $personId, 'old_email_fingerprint' => $old['email_fingerprint'], 'email_fingerprint' => $c['target_fingerprint']]);
                $out['__notices'] = [['email', $this->keys->open($old['email_sealed'], 'email:' . $personId),
                    strtr($this->config->texts['email_changed'], ['{email}' => $masked])]];
            }

            return $out;
        });
    }

    public function recoveryEmail(SiloContext $caller, Id $personId): array
    {
        $this->authorize($caller, 'READ', 'auth_recovery_email', null, ['person_id' => $personId->value]);

        return $this->run($caller, function (WorkTransaction $tx) use ($personId): array {
            $r = $this->row($tx->connection(), 'SELECT email_fingerprint, masked_email, verified_at FROM auth_recovery_emails WHERE person_id = :p',
                ['p' => $personId->value]) ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'No recovery email is set.');

            return ['masked_email' => $r['masked_email'], 'email_fingerprint' => $r['email_fingerprint'], 'verified_at' => self::ts($r['verified_at'])];
        });
    }

    public function removeRecoveryEmail(SiloContext $caller, #[\SensitiveParameter] string $grant, string $sessionId): array
    {
        $this->authorize($caller, 'REMOVE_RECOVERY_EMAIL', 'auth_recovery_email', null);
        $binding = ['action' => 'auth.recovery_email.remove', 'session_id' => $sessionId];

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $grant, $sessionId, $binding): array {
            $pdo = $tx->connection();
            $stepUp = $this->stepUp($pdo, $grant, $binding); // judged first: no grant, no answer about the email
            $session = $this->session($pdo, $sessionId);
            if ($session['status'] !== 'active') {
                throw new SiloKitException(ErrorCode::Unauthenticated, 'This session cannot change the recovery email.');
            }
            $personId = $session['person_id'];
            $old = $this->row($pdo, 'SELECT email_fingerprint, email_sealed FROM auth_recovery_emails WHERE person_id = :p FOR UPDATE', ['p' => $personId]);
            Rules::recoveryEmailChange('remove', $old !== null, $stepUp);
            $pdo->prepare('DELETE FROM auth_recovery_emails WHERE person_id = :p')->execute(['p' => $personId]);
            $tx->audit()->record($caller, 'REMOVE_RECOVERY_EMAIL', 'auth_recovery_email', $personId, AuditResult::Success);
            $this->publish($tx, $caller, 'RecoveryEmailRemoved', 'person', $personId, ['person_id' => $personId, 'email_fingerprint' => $old['email_fingerprint']]);

            return ['removed_at' => $this->now()->toString(),
                '__notices' => [['email', $this->keys->open($old['email_sealed'], 'email:' . $personId), $this->config->texts['email_removed']]]];
        });
    }

    /**
     * Whether a `step_up` grant (a code to the session's phone) is valid for this binding, consuming it; null
     * when none came. Rules::recoveryEmailChange() decides what follows.
     *
     * @param array<string, string> $binding
     */
    private function stepUp(\PDO $pdo, #[\SensitiveParameter] ?string $grant, array $binding): ?bool
    {
        if ($grant === null) {
            return null;
        }
        try {
            return $this->consumeIn($pdo, $grant, 'step_up', $binding)['target_kind'] === 'session_id';
        } catch (SiloKitException $e) {
            if ($e->errorCode !== ErrorCode::Unauthenticated) {
                throw $e;
            }

            return false;
        }
    }

    public function startRecovery(SiloContext $caller, #[\SensitiveParameter] array $request, IdempotencyKey $key): array
    {
        $path = self::str($request['path'] ?? null);
        if ($path === 'self_service') {
            self::only($request, ['path', 'recovery_email', 'new_phone'], ['path', 'recovery_email', 'new_phone']);
        } elseif ($path === 'attested') {
            self::only($request, ['path', 'person_id', 'new_phone', 'evidence', 'note'], ['path', 'person_id', 'new_phone', 'evidence']);
            $evidence = self::map($request['evidence']);
            if ($evidence === [] || \count($evidence) > 10 || !array_is_list($evidence) || \count(array_unique($evidence)) !== \count($evidence)) {
                throw ContractViolation::validation('Attested recovery names 1–10 distinct evidence objects.');
            }
            foreach ($evidence as $e) {
                Id::of(IdType::StorageObject, self::str($e));
            }
        } else {
            throw ContractViolation::validation('A recovery path is self_service or attested.');
        }
        $newPhone = Recipient::of('sms', self::str($request['new_phone']))->value();
        $this->authorize($caller, 'START_RECOVERY', 'auth_recovery', null, ['path' => $path], sensitive: true);
        $requestHash = 'sha256:' . hash_hmac('sha256', CanonicalJson::encode($request), $this->keys->token);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $key, $requestHash, $request, $path, $newPhone): array {
            $pdo = $tx->connection();
            if (($replay = $this->replay($pdo, $caller, 'startRecovery', $key, $requestHash)) !== null) {
                return $replay;
            }
            if ($path === 'self_service') {
                $fp = Rules::fingerprint($this->keys->fingerprint, 'email', self::str($request['recovery_email']));
                $personId = $this->row($pdo, 'SELECT person_id FROM auth_recovery_emails WHERE email_fingerprint = :f', ['f' => $fp])['person_id']
                    ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'No account has this recovery email.');
            } else {
                $personId = Id::of(IdType::Person, self::str($request['person_id']))->value;
            }
            if ($this->activeBinding($pdo, $personId) === null) {
                throw new SiloKitException(ErrorCode::ResourceNotFound, 'This person has no phone to recover.');
            }
            $newFp = Rules::fingerprint($this->keys->fingerprint, 'phone', $newPhone);
            $live = $this->row($pdo, "SELECT person_id FROM auth_phone_bindings WHERE phone_fingerprint = :f AND status IN ('pending', 'active')", ['f' => $newFp]);
            if ($live !== null) {
                throw ContractViolation::validation('The new phone already belongs to an account.');
            }
            $id = self::newId('arc_');
            $now = $this->now();
            $pdo->prepare('INSERT INTO auth_recoveries (recovery_id, person_id, path, status, new_phone_fingerprint, new_phone_sealed, masked_new_phone,
                    evidence, requested_by, deadline, created_at)
                VALUES (:id, :p, :path, :status, :fp, :sealed, :masked, :evidence::jsonb, :by, :deadline, :now)')
                ->execute(['id' => $id, 'p' => $personId, 'path' => $path, 'status' => $path === 'self_service' ? 'awaiting_email' : 'awaiting_approval',
                    'fp' => $newFp, 'sealed' => self::bytea($this->keys->seal($newPhone, $id)), 'masked' => Recipient::of('sms', $newPhone)->masked(),
                    'evidence' => json_encode($request['evidence'] ?? [], JSON_THROW_ON_ERROR), 'by' => self::actor($caller),
                    'deadline' => $this->after($now, $this->config->policy['recovery_deadline_seconds']), 'now' => $now->toString()]);
            $tx->audit()->record($caller, 'START_RECOVERY', 'auth_recovery', $id, AuditResult::Success, null, null, ['path' => $path, 'person_id' => $personId]);
            $this->publish($tx, $caller, 'RecoveryRequested', 'recovery', $id, ['recovery_id' => $id, 'person_id' => $personId, 'path' => $path]);
            $doc = $this->recoveryDoc($this->recoveryRow($pdo, $id));
            $this->remember($pdo, $caller, 'startRecovery', $key, $requestHash, $doc);

            return $doc;
        });
    }

    public function recovery(SiloContext $caller, string $recoveryId): array
    {
        $this->authorize($caller, 'READ', 'auth_recovery', $recoveryId);

        return $this->run($caller, fn (WorkTransaction $tx): array => $this->recoveryDoc($this->recoveryRow($tx->connection(), $recoveryId)));
    }

    public function proveRecoveryEmail(SiloContext $caller, string $recoveryId, #[\SensitiveParameter] string $grant): array
    {
        $this->authorize($caller, 'PROVE_RECOVERY_EMAIL', 'auth_recovery', $recoveryId);

        return $this->recoveryStep($caller, $recoveryId, 'awaiting_email', function (WorkTransaction $tx, array $r) use ($grant): string {
            $this->consumeIn($tx->connection(), $grant, 'recovery', ['action' => 'auth.recovery.email', 'resource_ref' => $r['recovery_id']]);

            return 'awaiting_proof';
        });
    }

    public function recordRecoveryProof(SiloContext $caller, string $recoveryId, bool $accepted, string $proofKind): array
    {
        if (preg_match(Rules::NAME, $proofKind) !== 1) {
            throw ContractViolation::validation('A proof kind is a lowercase name.');
        }
        $this->authorize($caller, 'RECORD_RECOVERY_PROOF', 'auth_recovery', $recoveryId, ['proof_kind' => $proofKind], sensitive: true);

        return $this->recoveryStep($caller, $recoveryId, 'awaiting_proof', function (WorkTransaction $tx, array $r) use ($caller, $accepted): string {
            $this->publish($tx, $caller, $accepted ? 'RecoveryApproved' : 'RecoveryRejected', 'recovery', $r['recovery_id'],
                ['recovery_id' => $r['recovery_id'], 'person_id' => $r['person_id']] + ($accepted ? [] : ['stage' => 'proof']));

            return $accepted ? 'ready' : 'rejected';
        });
    }

    public function decideRecovery(SiloContext $caller, string $recoveryId, string $decision, string $reason): array
    {
        if (!\in_array($decision, ['approve', 'reject'], true) || $reason === '' || mb_strlen($reason) > 500) {
            throw ContractViolation::validation('A decision is approve or reject, with a reason of 1–500 characters.');
        }
        $this->authorize($caller, 'APPROVE', 'auth_recovery', $recoveryId, ['decision' => $decision], sensitive: true);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $recoveryId, $decision, $reason): array {
            $pdo = $tx->connection();
            $r = $this->recoveryRow($pdo, $recoveryId, true);
            Rules::checkDecision(['status' => $r['status'], 'requested_by' => $r['requested_by'], 'deadline' => self::ts($r['deadline'])], self::actor($caller), $this->now());
            $to = $decision === 'approve' ? 'ready' : 'rejected';
            $pdo->prepare('UPDATE auth_recoveries SET status = :s, decided_by = :by WHERE recovery_id = :id')->execute(['s' => $to, 'by' => self::actor($caller), 'id' => $recoveryId]);
            $tx->audit()->record($caller, 'APPROVE', 'auth_recovery', $recoveryId, AuditResult::Success, $reason, ['status' => $r['status']], ['status' => $to]);
            $this->publish($tx, $caller, $decision === 'approve' ? 'RecoveryApproved' : 'RecoveryRejected', 'recovery', $recoveryId,
                ['recovery_id' => $recoveryId, 'person_id' => $r['person_id']] + ($decision === 'approve' ? [] : ['stage' => 'approval']));

            return $this->recoveryDoc($this->recoveryRow($pdo, $recoveryId));
        });
    }

    public function completeRecovery(SiloContext $caller, string $recoveryId, #[\SensitiveParameter] string $grant): array
    {
        $this->authorize($caller, 'COMPLETE_RECOVERY', 'auth_recovery', $recoveryId, [], sensitive: true);
        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $recoveryId, $grant): array|Refusal {
            $pdo = $tx->connection();
            $r = $this->recoveryRow($pdo, $recoveryId, true);
            if (($expired = $this->expireRecovery($pdo, $r)) !== null) {
                return $expired;
            }
            if ($r['status'] !== 'ready') {
                throw new SiloKitException(ErrorCode::InvalidTransition, "A {$r['status']} recovery cannot complete.");
            }
            $c = $this->consumeIn($pdo, $grant, 'recovery', ['action' => 'auth.recovery.complete', 'resource_ref' => $recoveryId]);
            if ($c['target_kind'] !== 'recovery_id' || $c['target_ref'] !== $recoveryId || $c['delivery'] !== 'sms') {
                throw new SiloKitException(ErrorCode::Unauthenticated, 'This grant does not prove the new phone.');
            }
            $live = $this->row($pdo, "SELECT 1 FROM auth_phone_bindings WHERE phone_fingerprint = :f AND status IN ('pending', 'active')", ['f' => $r['new_phone_fingerprint']]);
            if ($live !== null) {
                throw ContractViolation::validation('The new phone already belongs to an account.');
            }
            $old = $this->activeBinding($pdo, $r['person_id'], true) ?? throw new SiloKitException(ErrorCode::InvalidTransition, 'The person has no phone to move.');
            $now = $this->now();
            $oldPhone = $this->keys->open($old['phone_sealed'], $old['subject'] . ':' . $old['phone_fingerprint']);
            $newPhone = $this->keys->open($r['new_phone_sealed'], $recoveryId);
            $pdo->prepare("UPDATE auth_phone_bindings SET status = 'retired', retired_at = :now, blocked_until = :until WHERE binding_id = :id")
                ->execute(['now' => $now->toString(), 'until' => $this->after($now, $this->config->policy['retired_phone_block_seconds']), 'id' => $old['binding_id']]);
            $this->insertBinding($pdo, $old['subject'], $newPhone, $r['new_phone_fingerprint'], 'active', $r['person_id'], $now->toString());
            $revoked = $this->endSessions($tx, $caller, 'person_id = :v', $r['person_id'], 'recovery');
            $pdo->prepare("UPDATE auth_devices SET status = 'disowned' WHERE person_id = :p")->execute(['p' => $r['person_id']]);
            $pdo->prepare("UPDATE auth_recoveries SET status = 'completed', completed_at = :now WHERE recovery_id = :id")->execute(['now' => $now->toString(), 'id' => $recoveryId]);
            $tx->audit()->record($caller, 'COMPLETE_RECOVERY', 'auth_recovery', $recoveryId, AuditResult::Success, null, null, ['sessions_revoked' => $revoked]);
            $this->publish($tx, $caller, 'PhoneBindingMoved', 'person', $r['person_id'], ['person_id' => $r['person_id'], 'subject' => $old['subject'],
                'from_fingerprint' => $old['phone_fingerprint'], 'to_fingerprint' => $r['new_phone_fingerprint'], 'recovery_id' => $recoveryId]);
            $this->publish($tx, $caller, 'RecoveryCompleted', 'recovery', $recoveryId, ['recovery_id' => $recoveryId, 'person_id' => $r['person_id'], 'sessions_revoked' => $revoked]);
            $notices = [['sms', $oldPhone, $this->config->texts['recovered']]];
            $email = $this->row($pdo, 'SELECT email_sealed FROM auth_recovery_emails WHERE person_id = :p', ['p' => $r['person_id']]);
            if ($email !== null) {
                $notices[] = ['email', $this->keys->open($email['email_sealed'], 'email:' . $r['person_id']), $this->config->texts['recovered']];
            }

            return $this->recoveryDoc($this->recoveryRow($pdo, $recoveryId)) + ['__notices' => $notices];
        });
    }

    // ---- a PERSON's phone, for module-communications (D62) ----

    /**
     * Rule communications.person: the active binding's phone, opened only to hand to module-communications, which
     * authorized SEND first. Never audited, published or returned to an application.
     */
    public function phoneOf(SiloContext $context, Id $personId, string $channel): ?Recipient
    {
        if ($personId->type !== IdType::Person || ($channel !== 'sms' && $channel !== 'whatsapp')) {
            throw ContractViolation::validation('A PERSON id, and channel sms or whatsapp.');
        }

        return $this->hub->run($context, function (WorkTransaction $tx) use ($personId, $channel): ?Recipient {
            $b = $this->activeBinding($tx->connection(), $personId->value);

            return $b === null ? null : Recipient::of($channel, $this->keys->open($b['phone_sealed'], $b['subject'] . ':' . $b['phone_fingerprint']));
        });
    }

    /**
     * D68, phones erased last (ErasureAddresses): every phone the PERSON bound, active or retired, as sms and
     * whatsapp, and their recovery email, for Core to give the Silo erasers. Empty after AuthFinalEraser.
     *
     * @return list<Recipient>
     */
    public function erasureAddresses(SiloContext $operator, Id $personId): array
    {
        if ($personId->type !== IdType::Person) {
            throw ContractViolation::validation('A PERSON id is required.');
        }

        return $this->hub->run($operator, function (WorkTransaction $tx) use ($personId): array {
            $pdo = $tx->connection();
            $phones = $pdo->prepare('SELECT subject, phone_fingerprint, phone_sealed FROM auth_phone_bindings WHERE person_id = :p ORDER BY binding_id');
            $phones->execute(['p' => $personId->value]);
            $out = [];
            $seen = [];
            foreach ($phones->fetchAll(\PDO::FETCH_ASSOC) as $b) {
                $phone = $this->keys->open(\is_resource($b['phone_sealed']) ? stream_get_contents($b['phone_sealed']) : $b['phone_sealed'],
                    $b['subject'] . ':' . $b['phone_fingerprint']);
                if (!isset($seen[$phone])) {
                    $seen[$phone] = true;
                    $out[] = Recipient::of('sms', $phone);
                    $out[] = Recipient::of('whatsapp', $phone);
                }
            }
            $email = $this->row($pdo, 'SELECT email_sealed FROM auth_recovery_emails WHERE person_id = :p', ['p' => $personId->value]);
            if ($email !== null) {
                $out[] = Recipient::of('email', $this->keys->open($email['email_sealed'], 'email:' . $personId->value));
            }

            return $out;
        });
    }

    /** Asked through Core's PERSON directory as the context's principal: a Policy that may not read PERSONAs here answers false. */
    public function holdsPersona(SiloContext $context, Id $personId): bool
    {
        if ($personId->type !== IdType::Person) {
            throw ContractViolation::validation('A PERSON id is required.');
        }
        try {
            $personas = $this->persons->personas(new AuthenticatedRequest($context->principal, $context->requestId, $context->correlationId,
                $context->security, $context->siloId->value), $personId);
        } catch (SiloKitException $e) {
            if ($e->errorCode === ErrorCode::PolicyDenied) {
                return false;
            }
            throw $e;
        }
        foreach ($personas as $p) {
            if (($p['status'] ?? null) !== 'erased' && ($p['silo_id'] ?? null) === $context->siloId->value) {
                return true;
            }
        }

        return false;
    }

    // ---- internals ----

    /**
     * @template T
     * @param callable(WorkTransaction): (T|Refusal) $work
     * @return T
     */
    private function run(SiloContext $caller, callable $work): mixed
    {
        $result = $this->hub->run($caller, $work);
        if ($result instanceof Refusal) {
            foreach ($result->notices as [$channel, $to, $text]) {
                $this->notify($caller, $channel, $to, $text);
            }
            throw $result->error;
        }
        if (\is_array($result) && isset($result['__notices'])) {
            foreach ($result['__notices'] as [$channel, $to, $text]) {
                $this->notify($caller, $channel, $to, $text);
            }
            unset($result['__notices']);
        }

        return $result;
    }

    /** @param array<string, mixed> $attributes */
    private function authorize(SiloContext $caller, string $action, string $resource, ?string $id, array $attributes = [], bool $sensitive = false): void
    {
        $this->authorization->authorize(new PolicyRequest($caller, $action, $resource, $id, $attributes), $sensitive);
    }

    /**
     * Who the target is, what to seal, and its fingerprint (rule authentication.challenge-targets).
     *
     * @return array{string, string, ?string, ?string} recipient, fingerprint, plaintext to seal with the challenge, target reference
     */
    private function resolveTarget(\PDO $pdo, string $purpose, string $kind, string $value, string $delivery): array
    {
        $phoneOf = fn (string $personId): array => $this->activeBinding($pdo, $personId)
            ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'This person has no phone.');
        switch ($kind) {
            case 'phone':
                Rules::checkTarget($purpose, $kind, $delivery);
                $phone = Recipient::of('sms', $value)->value();

                return [$phone, Rules::fingerprint($this->keys->fingerprint, 'phone', $phone), $phone, null];
            case 'email':
                Rules::checkTarget($purpose, $kind, $delivery);
                $email = Recipient::of('email', $value)->value();

                return [$email, Rules::fingerprint($this->keys->fingerprint, 'email', $email), $email, null];
            case 'session_id':
            case 'person_id':
                Rules::checkTarget($purpose, $kind, $delivery);
                $personId = $kind === 'person_id' ? Id::of(IdType::Person, $value)->value : $this->session($pdo, $value)['person_id'];
                if ($kind === 'session_id' && !\in_array($this->session($pdo, $value)['status'], ['active', 'pending_confirmation'], true)) {
                    throw new SiloKitException(ErrorCode::Unauthenticated, 'This session has ended.');
                }
                $b = $phoneOf($personId);

                return [$this->keys->open($b['phone_sealed'], $b['subject'] . ':' . $b['phone_fingerprint']), $b['phone_fingerprint'], null, $value];
            default: // recovery_id
                $r = $this->recoveryRow($pdo, $value);
                Rules::checkTarget($purpose, $kind, $delivery, $r['status']);
                if ($r['status'] === 'awaiting_email') {
                    $e = $this->row($pdo, 'SELECT email_fingerprint, email_sealed FROM auth_recovery_emails WHERE person_id = :p', ['p' => $r['person_id']])
                        ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'This person has no recovery email.');

                    return [$this->keys->open($e['email_sealed'], 'email:' . $r['person_id']), $e['email_fingerprint'], null, $value];
                }

                return [$this->keys->open($r['new_phone_sealed'], $value), $r['new_phone_fingerprint'], null, $value];
        }
    }

    /** A refusal when the target is blocked or locked, or a limit or Sniffer Dog says no. */
    private function admission(\PDO $pdo, SiloContext $caller, string $fingerprint, ?string $scope, Timestamp $now): ?SiloKitException
    {
        $limited = new SiloKitException(ErrorCode::RateLimited, 'Too many codes. Try again later.');
        $lock = $this->row($pdo, 'SELECT locked_until FROM auth_locks WHERE target_fingerprint = :f AND locked_until > :now', ['f' => $fingerprint, 'now' => $now->toString()]);
        if ($lock !== null || Rules::targetState($this->failures($pdo, $fingerprint, $now), $now, $this->config->policy)['state'] !== 'open') {
            return $limited;
        }
        $limits = $this->config->limits;
        $windows = [['per_target_hour', 'target_fingerprint = :v', $fingerprint], ['per_target_day', 'target_fingerprint = :v', $fingerprint],
            ['global_minute', 'TRUE', null]];
        if (($ip = $this->ipFingerprint($caller)) !== null) {
            $windows[] = ['per_ip_minute', 'ip_fingerprint = :v', $ip];
        }
        if ($scope !== null) {
            $windows[] = ['per_scope_minute', 'scope = :v', $scope];
        }
        foreach ($windows as [$name, $where, $value]) {
            $from = $this->after($now, -Rules::LIMIT_WINDOWS[$name]);
            $q = $pdo->prepare("SELECT count(*) FROM auth_challenges WHERE {$where} AND created_at > :from AND created_at <= :now");
            $q->execute(($value === null ? [] : ['v' => $value]) + ['from' => $from, 'now' => $now->toString()]);
            if ((int) $q->fetchColumn() >= $limits[$name]) {
                return $limited;
            }
        }
        if ($this->signal($caller, 'auth.challenge_issue', []) === SignalDecision::Block) {
            return $limited;
        }

        return null;
    }

    /** @return list<string> when each failed challenge for the target ended, within the longest window that matters */
    private function failures(\PDO $pdo, string $fingerprint, Timestamp $now): array
    {
        $p = $this->config->policy;
        $from = $this->after($now, -max($p['lock_window_seconds'], $p['failed_block_seconds'], $p['lock_seconds']) * 2);

        return array_map(static fn (array $r): string => self::ts($r['ended_at']),
            $this->rows($pdo, "SELECT ended_at FROM auth_challenges WHERE target_fingerprint = :f AND status = 'failed' AND ended_at > :from ORDER BY ended_at",
                ['f' => $fingerprint, 'from' => $from]));
    }

    /**
     * The verified challenge behind a grant, checked against purpose and binding; consumed when $consume.
     *
     * @param array<string, mixed> $binding
     * @return array<string, mixed> the challenge row
     */
    private function grantChallenge(\PDO $pdo, #[\SensitiveParameter] string $grant, string $purpose, array $binding, bool $consume): array
    {
        $refuse = new SiloKitException(ErrorCode::Unauthenticated, 'This grant does not authorise this action.');
        if (preg_match(Rules::GRANT, $grant) !== 1) {
            throw $refuse;
        }
        $hash = Rules::tokenHash($this->keys->token, $grant);
        $g = $this->row($pdo, 'SELECT * FROM auth_grants WHERE token_hash = :h' . ($consume ? ' FOR UPDATE' : ''), ['h' => $hash]) ?? throw $refuse;
        Rules::checkGrant(['purpose' => $g['purpose'], 'binding_digest' => $g['binding_digest'], 'expires_at' => self::ts($g['expires_at']),
            'consumed' => $g['consumed_at'] !== null], $purpose, $binding, $this->now());
        $challenge = $this->row($pdo, 'SELECT * FROM auth_challenges WHERE challenge_id = :id', ['id' => $g['challenge_id']]) ?? throw $refuse;
        if ($consume) {
            $pdo->prepare('UPDATE auth_grants SET consumed_at = :now WHERE token_hash = :h')->execute(['now' => $this->now()->toString(), 'h' => $hash]);
            // The sealed target served its purpose: nothing personal stays on a used challenge.
            $pdo->prepare('UPDATE auth_challenges SET target_sealed = NULL WHERE challenge_id = :id')->execute(['id' => $g['challenge_id']]);
        }

        return $challenge;
    }

    /** @param array<string, mixed> $binding @return array<string, mixed> */
    private function consumeIn(\PDO $pdo, #[\SensitiveParameter] string $grant, string $purpose, array $binding): array
    {
        return $this->grantChallenge($pdo, $grant, $purpose, $binding, true);
    }

    /**
     * The phone's subject, creating the PERSON and a pending binding on its first sign-in. A concurrent first
     * sign-in with the same phone finds the same pending binding, and Core's idempotency (keyed by the subject)
     * gives both the same PERSON.
     *
     * @return array{string, bool} subject, first binding
     */
    private function bindingFor(SiloContext $caller, string $phone, string $fingerprint): array
    {
        [$subject, $status, $personId] = $this->run($caller, function (WorkTransaction $tx) use ($phone, $fingerprint): array {
            $pdo = $tx->connection();
            $now = $this->now()->toString();
            $retired = $this->row($pdo, "SELECT 1 FROM auth_phone_bindings WHERE phone_fingerprint = :f AND status = 'retired' AND blocked_until > :now",
                ['f' => $fingerprint, 'now' => $now]);
            $live = $this->row($pdo, "SELECT subject, status, person_id FROM auth_phone_bindings WHERE phone_fingerprint = :f AND status IN ('pending', 'active')", ['f' => $fingerprint]);
            if ($live === null && $retired !== null) {
                throw new SiloKitException(ErrorCode::Unauthenticated, 'This phone cannot sign in.');
            }
            if ($live === null) {
                $subject = self::newId('aus_');
                $this->insertBinding($pdo, $subject, $phone, $fingerprint, 'pending', null, null);
                $live = ['subject' => $subject, 'status' => 'pending', 'person_id' => null];
            }

            return [$live['subject'], $live['status'], $live['person_id']];
        });
        if ($status === 'active') {
            return [$subject, false];
        }
        $request = new AuthenticatedRequest($caller->principal, $caller->requestId, $caller->correlationId, $caller->security, $caller->siloId->value);
        $ref = Rules::phoneAuthRef($subject);
        try {
            $this->persons->create($request, Recipient::of('sms', $phone)->masked(), $ref, IdempotencyKey::of('auth-person-' . substr($subject, 4)));
        } catch (SiloKitException $e) {
            if ($e->errorCode !== ErrorCode::ValidationFailed) {
                throw $e;
            }
            $this->persons->findByAuthRef($request, $ref); // created by a concurrent first sign-in
        }

        return [$subject, true];
    }

    /**
     * Activates a first binding and starts the session (rules authentication.new-device, authentication.session-rotation).
     *
     * @return array<string, mixed>|Refusal contracts authentication/sign-in
     */
    private function signIn(WorkTransaction $tx, SiloContext $caller, string $subject, bool $first, string $phone, string $audience, string $channel,
        #[\SensitiveParameter] string $device, ?string $country, int $seconds, string $method, ?string $passkeyId = null): array|Refusal
    {
        $pdo = $tx->connection();
        $now = $this->now();
        $b = $this->row($pdo, "SELECT * FROM auth_phone_bindings WHERE subject = :s AND status IN ('pending', 'active') FOR UPDATE", ['s' => $subject])
            ?? throw new SiloKitException(ErrorCode::Unauthenticated, 'This phone cannot sign in.');
        if ($b['status'] === 'pending') {
            $person = $this->persons->findByAuthRef(new AuthenticatedRequest($caller->principal, $caller->requestId, $caller->correlationId, $caller->security,
                $caller->siloId->value), Rules::phoneAuthRef($subject));
            $pdo->prepare("UPDATE auth_phone_bindings SET status = 'active', person_id = :p, verified_at = :now WHERE binding_id = :id")
                ->execute(['p' => $person['person_id'], 'now' => $now->toString(), 'id' => $b['binding_id']]);
            $this->publish($tx, $caller, 'PhoneVerified', 'person', $person['person_id'], ['person_id' => $person['person_id'], 'subject' => $subject,
                'phone_fingerprint' => $b['phone_fingerprint'], 'first_binding' => true]);
            $b['person_id'] = $person['person_id'];
        }
        $personId = (string) $b['person_id'];
        $lock = $this->row($pdo, 'SELECT 1 FROM auth_locks WHERE target_fingerprint = :f AND locked_until > :now', ['f' => $b['phone_fingerprint'], 'now' => $now->toString()]);
        if ($lock !== null) {
            return new Refusal(new SiloKitException(ErrorCode::RateLimited, 'Sign-in is locked for now.'));
        }
        $ref = Rules::fingerprint($this->keys->fingerprint, 'device', $device);
        $others = $this->row($pdo, "SELECT count(DISTINCT person_id) AS n FROM auth_devices WHERE device_ref = :d AND person_id <> :p AND status <> 'disowned'",
            ['d' => $ref, 'p' => $personId]);
        $known = $this->row($pdo, 'SELECT status FROM auth_devices WHERE person_id = :p AND device_ref = :d FOR UPDATE', ['p' => $personId, 'd' => $ref]);
        if ($known === null && (int) $others['n'] >= $this->config->limits['persons_per_device']) {
            return new Refusal(new SiloKitException(ErrorCode::RateLimited, 'Too many accounts on this device.'));
        }
        $hasTrusted = $this->row($pdo, "SELECT 1 FROM auth_devices WHERE person_id = :p AND device_ref <> :d AND status = 'trusted' LIMIT 1", ['p' => $personId, 'd' => $ref]) !== null;
        $recent = array_column($this->rows($pdo, 'SELECT DISTINCT ip_country FROM auth_sessions WHERE person_id = :p AND ip_country IS NOT NULL AND created_at > :from',
            ['p' => $personId, 'from' => $this->after($now, -86400 * self::RECENT_COUNTRIES_DAYS)]), 'ip_country');
        $suspicious = Rules::suspicious($known['status'] ?? null, $country, $recent);
        $start = Rules::sessionStart($this->config->policy['new_device_mode'], $known['status'] ?? null, $hasTrusted, $suspicious);
        if ($start['outcome'] === 'blocked') {
            if ($suspicious) {
                $this->lock($pdo, $b['phone_fingerprint'], $this->after($now, $this->config->policy['suspicious_lock_seconds']), 'suspicious');
                $tx->audit()->record($caller, 'START_SESSION', 'auth_session', null, AuditResult::Failed, 'suspicious');
                $this->signal($caller, 'auth.suspicious_sign_in', ['channel' => $channel]);
            }

            return new Refusal(new SiloKitException(ErrorCode::Unauthenticated, 'This sign-in is blocked.'));
        }
        if ($known === null) {
            $pdo->prepare('INSERT INTO auth_devices (person_id, device_ref, status, channel, first_seen_at, last_seen_at) VALUES (:p, :d, :s, :c, :now, :now)')
                ->execute(['p' => $personId, 'd' => $ref, 's' => $start['device_status'], 'c' => $channel, 'now' => $now->toString()]);
        } else {
            $pdo->prepare('UPDATE auth_devices SET last_seen_at = :now WHERE person_id = :p AND device_ref = :d')->execute(['now' => $now->toString(), 'p' => $personId, 'd' => $ref]);
        }
        $id = self::newId('ses_');
        $pdo->prepare('INSERT INTO auth_sessions (session_id, person_id, audience, channel, device_ref, method, status, ip_country, authenticated_at, expires_at, created_at)
            VALUES (:id, :p, :a, :c, :d, :m, :s, :country, :now, :expires, :now)')->execute(['id' => $id, 'p' => $personId, 'a' => $audience, 'c' => $channel,
                'd' => $ref, 'm' => $method, 's' => $start['status'], 'country' => $country, 'now' => $now->toString(), 'expires' => $this->after($now, $seconds)]);
        if ($passkeyId !== null) {
            $pdo->prepare('INSERT INTO auth_passkey_sessions (session_id, passkey_id) VALUES (:s, :k)')->execute(['s' => $id, 'k' => $passkeyId]);
            $method = 'code_and_passkey';
        }
        $session = $this->session($pdo, $id);
        $tx->audit()->record($caller, 'START_SESSION', 'auth_session', $id, AuditResult::Success, null, null,
            ['person_id' => $personId, 'audience' => $audience, 'channel' => $channel, 'method' => $method, 'status' => $start['status']]);
        $this->publish($tx, $caller, 'SessionStarted', 'session', $id, ['session_id' => $id, 'person_id' => $personId, 'audience' => $audience,
            'channel' => $channel, 'device_ref' => $ref, 'method' => $method, 'status' => $start['status'], 'new_device' => $start['alert']]);
        $out = ['session' => $this->sessionDoc($session), 'tokens' => $this->tokens($pdo, $session, 1, $now), 'first_sign_in' => $first];
        if ($start['alert']) {
            $this->publish($tx, $caller, 'NewDeviceSignIn', 'session', $id, ['session_id' => $id, 'person_id' => $personId, 'device_ref' => $ref,
                'channel' => $channel, 'mode' => $this->config->policy['new_device_mode']]);
            $out['__notices'] = [['sms', $phone, strtr($this->config->texts['new_device'], ['{channel}' => $channel])]];
        }

        return $out;
    }

    /** @param array<string, mixed> $session @return array<string, mixed> contracts authentication/token-pair */
    private function tokens(\PDO $pdo, array $session, int $generation, Timestamp $now): array
    {
        $refresh = Keys::token('rft_');
        $pdo->prepare('INSERT INTO auth_refresh_tokens (token_hash, session_id, generation) VALUES (:h, :s, :g)')
            ->execute(['h' => Rules::tokenHash($this->keys->token, $refresh), 's' => $session['session_id'], 'g' => $generation]);
        $iat = $now->value->getTimestamp();
        $exp = min($iat + $this->config->policy['access_ttl_seconds'], Timestamp::parse(self::ts($session['expires_at']))->value->getTimestamp());
        $claims = ['iss' => 'silokit', 'sub' => $session['person_id'], 'sid' => $session['session_id'], 'aud' => $session['audience'],
            'chn' => $session['channel'], 'dev' => $session['device_ref'], 'sst' => $session['status'] === 'active' ? 'active' : 'pending',
            'amr' => Rules::sessionAssurance($this->methodOf($pdo, $session)), 'auth_time' => Timestamp::parse(self::ts($session['authenticated_at']))->value->getTimestamp(), 'iat' => $iat, 'exp' => $exp];

        return ['session_id' => $session['session_id'], 'session_status' => $session['status'],
            'access' => ['token' => Rules::accessToken($this->keys->access, $this->config->accessKid, $claims), 'expires_at' => self::unix($exp)],
            'refresh' => ['token' => $refresh, 'expires_at' => self::ts($session['expires_at'])]];
    }

    /** Ends the matching live sessions; returns how many. @param array<string, string> $more */
    private function endSessions(WorkTransaction $tx, SiloContext $caller, string $where, string $value, string $reason, array $more = []): int
    {
        $q = $tx->connection()->prepare("UPDATE auth_sessions SET status = 'revoked', revoked_reason = :r
            WHERE {$where} AND status IN ('active', 'pending_confirmation') RETURNING session_id, person_id");
        $q->execute(['r' => $reason, 'v' => $value] + $more);
        $ended = $q->fetchAll(\PDO::FETCH_ASSOC);
        foreach ($ended as $s) {
            $tx->audit()->record($caller, 'REVOKE_SESSION', 'auth_session', $s['session_id'], AuditResult::Success, $reason);
            $this->publish($tx, $caller, 'SessionRevoked', 'session', $s['session_id'], ['session_id' => $s['session_id'], 'person_id' => $s['person_id'], 'reason' => $reason]);
        }

        return \count($ended);
    }

    private function recoveryStep(SiloContext $caller, string $recoveryId, string $from, callable $step): array
    {
        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $recoveryId, $from, $step): array|Refusal {
            $pdo = $tx->connection();
            $r = $this->recoveryRow($pdo, $recoveryId, true);
            if (($expired = $this->expireRecovery($pdo, $r)) !== null) {
                return $expired;
            }
            if ($r['status'] !== $from) {
                throw new SiloKitException(ErrorCode::InvalidTransition, "A {$r['status']} recovery cannot take this step.");
            }
            $to = $step($tx, $r);
            $pdo->prepare('UPDATE auth_recoveries SET status = :s WHERE recovery_id = :id')->execute(['s' => $to, 'id' => $recoveryId]);
            $tx->audit()->record($caller, 'UPDATE', 'auth_recovery', $recoveryId, AuditResult::Success, null, ['status' => $from], ['status' => $to]);

            return $this->recoveryDoc($this->recoveryRow($pdo, $recoveryId));
        });
    }

    /** @param array<string, mixed> $r */
    private function expireRecovery(\PDO $pdo, array $r): ?Refusal
    {
        $open = \in_array($r['status'], ['awaiting_email', 'awaiting_proof', 'awaiting_approval', 'ready'], true);
        if (!$open || $this->now()->value < Timestamp::parse(self::ts($r['deadline']))->value) {
            return null;
        }
        $pdo->prepare("UPDATE auth_recoveries SET status = 'expired' WHERE recovery_id = :id")->execute(['id' => $r['recovery_id']]);

        return new Refusal(new SiloKitException(ErrorCode::InvalidTransition, 'The recovery passed its deadline.'));
    }

    private function insertBinding(\PDO $pdo, string $subject, #[\SensitiveParameter] string $phone, string $fingerprint, string $status, ?string $personId, ?string $verifiedAt): void
    {
        $pdo->prepare('INSERT INTO auth_phone_bindings (subject, phone_fingerprint, phone_sealed, masked_phone, person_id, status, verified_at, created_at)
            VALUES (:s, :f, :sealed, :m, :p, :status, :v, :now)')->execute(['s' => $subject, 'f' => $fingerprint,
                'sealed' => self::bytea($this->keys->seal($phone, "{$subject}:{$fingerprint}")), 'm' => Recipient::of('sms', $phone)->masked(),
                'p' => $personId, 'status' => $status, 'v' => $verifiedAt, 'now' => $this->now()->toString()]);
    }

    /** @return array<string, mixed>|null */
    private function activeBinding(\PDO $pdo, string $personId, bool $forUpdate = false): ?array
    {
        return $this->row($pdo, "SELECT * FROM auth_phone_bindings WHERE person_id = :p AND status = 'active'" . ($forUpdate ? ' FOR UPDATE' : ''), ['p' => $personId]);
    }

    private function lock(\PDO $pdo, string $fingerprint, string $until, string $reason): void
    {
        $pdo->prepare('INSERT INTO auth_locks (target_fingerprint, locked_until, reason) VALUES (:f, :u, :r)
            ON CONFLICT (target_fingerprint) DO UPDATE SET locked_until = GREATEST(auth_locks.locked_until, EXCLUDED.locked_until), reason = EXCLUDED.reason')
            ->execute(['f' => $fingerprint, 'u' => $until, 'r' => $reason]);
    }

    /** @return array<string, mixed> */
    private function session(\PDO $pdo, string $sessionId, bool $forUpdate = false): array
    {
        return $this->row($pdo, 'SELECT s.*, p.passkey_id FROM auth_sessions s LEFT JOIN auth_passkey_sessions p USING (session_id) WHERE s.session_id = :id'
            . ($forUpdate ? ' FOR UPDATE OF s' : ''), ['id' => $sessionId]) ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such session.');
    }

    /** @return array<string, mixed> */
    private function recoveryRow(\PDO $pdo, string $recoveryId, bool $forUpdate = false): array
    {
        return $this->row($pdo, 'SELECT * FROM auth_recoveries WHERE recovery_id = :id' . ($forUpdate ? ' FOR UPDATE' : ''), ['id' => $recoveryId])
            ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such recovery.');
    }

    private function send(SiloContext $caller, string $channel, #[\SensitiveParameter] string $to, #[\SensitiveParameter] string $text, string $key, ?string $expires = null, ?string $locale = null): void
    {
        $content = $channel === 'email' ? ['subject' => 'Your security code', 'text' => $text, 'html' => null] : ['text' => $text];
        $request = ['channel' => $channel, 'category' => 'transactional', 'purpose' => 'verification_code', 'recipient' => $to, 'content' => $content, 'expires_at' => $expires];
        if ($locale !== null) {
            $request['locale'] = $locale;
        }
        $this->messages->send($caller, $request, IdempotencyKey::of(substr(strtr($key, '_', '-'), 0, 128)));
    }

    /** Security notices never stop the operation that caused them. */
    private function notify(SiloContext $caller, string $channel, #[\SensitiveParameter] string $to, string $text): void
    {
        try {
            $content = $channel === 'email' ? ['subject' => 'Security notice', 'text' => $text, 'html' => null] : ['text' => $text];
            $this->messages->send($caller, ['channel' => $channel, 'category' => 'transactional', 'purpose' => 'security_notice', 'recipient' => $to,
                'content' => $content], IdempotencyKey::of('auth-notice-' . bin2hex(random_bytes(12))));
        } catch (\Throwable) {
        }
    }

    /** @param array<string, mixed> $attributes */
    private function signal(SiloContext $caller, string $type, array $attributes): SignalDecision
    {
        try {
            return $this->signals->observe($type, $caller->siloId, $attributes + ['principal' => $caller->principal->id()->value]);
        } catch (\Throwable) {
            return SignalDecision::Allow; // Sniffer Dog unavailable: module-auth's own limits still hold
        }
    }

    /** @param array<string, mixed> $data */
    private function publish(WorkTransaction $tx, SiloContext $caller, string $type, string $aggregate, string $aggregateId, array $data): void
    {
        $tx->outbox()->add(new EventEnvelope(Id::generate(IdType::Event), $type, 1, Scope::hub(), $aggregate, $aggregateId, 1, $this->now(),
            self::PRODUCER, $caller->correlationId, null, $caller->requestId, $data));
    }

    /** @return array<string, mixed>|null */
    private function replay(\PDO $pdo, SiloContext $caller, string $operation, IdempotencyKey $key, string $requestHash): ?array
    {
        $pdo->prepare("SELECT pg_advisory_xact_lock(hashtextextended('auth:' || :k, 0))")->execute(['k' => $caller->principal->id()->value . $operation . $key->hash()]);
        $r = $this->row($pdo, 'SELECT request_hash, result FROM auth_idempotency WHERE principal_id = :p AND operation = :o AND key_hash = :k',
            ['p' => $caller->principal->id()->value, 'o' => $operation, 'k' => $key->hash()]);
        if ($r === null) {
            return null;
        }
        if (!hash_equals($r['request_hash'], $requestHash)) {
            throw new SiloKitException(ErrorCode::IdempotencyConflict, 'This Idempotency-Key was used for a different request.');
        }

        return json_decode($r['result'], true, flags: JSON_THROW_ON_ERROR);
    }

    /** @param array<string, mixed> $result */
    private function remember(\PDO $pdo, SiloContext $caller, string $operation, IdempotencyKey $key, string $requestHash, array $result): void
    {
        $pdo->prepare('INSERT INTO auth_idempotency (principal_id, operation, key_hash, request_hash, result) VALUES (:p, :o, :k, :h, :r)')
            ->execute(['p' => $caller->principal->id()->value, 'o' => $operation, 'k' => $key->hash(), 'h' => $requestHash,
                'r' => json_encode($result, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)]);
    }

    private function ipFingerprint(SiloContext $caller): ?string
    {
        $ip = $caller->security->ip;

        return $ip === null || $ip === '' ? null : 'hmac-sha256:' . hash_hmac('sha256', "ip:{$ip}", $this->keys->fingerprint);
    }

    private function lifetime(string $audience, string $channel): int
    {
        return $this->config->sessionSeconds($audience, $channel)
            ?? throw ContractViolation::validation("No session is configured for audience {$audience} on channel {$channel}.");
    }

    /** @param array<string, mixed> $c @return array<string, mixed> */
    private function challengeDoc(array $c): array
    {
        return ['challenge_id' => $c['challenge_id'], 'purpose' => $c['purpose'], 'binding_digest' => $c['binding_digest'], 'delivery' => $c['delivery'],
            'masked_recipient' => $c['masked_recipient'], 'status' => $c['status'], 'attempts_left' => (int) $c['attempts_left'],
            'expires_at' => self::ts($c['expires_at']), 'created_at' => self::ts($c['created_at'])];
    }

    /** @param array<string, mixed> $s @return array<string, mixed> */
    private function sessionDoc(array $s): array
    {
        return ['session_id' => $s['session_id'], 'person_id' => $s['person_id'], 'audience' => $s['audience'], 'channel' => $s['channel'],
            'device_ref' => $s['device_ref'], 'method' => self::method($s), 'status' => $s['status'], 'authentication_assurance' => Rules::sessionAssurance(self::method($s)),
            'passkey_id' => $s['passkey_id'] ?? null,
            'authenticated_at' => self::ts($s['authenticated_at']), 'expires_at' => self::ts($s['expires_at']), 'created_at' => self::ts($s['created_at']),
            'revoked_reason' => $s['revoked_reason']];
    }

    /** A session row's method, with `code_and_passkey` from auth_passkey_sessions (its own CHECK keeps `code`). @param array<string, mixed> $s */
    private static function method(array $s): string
    {
        return ($s['passkey_id'] ?? null) !== null ? 'code_and_passkey' : (string) $s['method'];
    }

    /** @param array<string, mixed> $s */
    private function methodOf(\PDO $pdo, array $s): string
    {
        if (!\array_key_exists('passkey_id', $s)) {
            $s['passkey_id'] = $this->row($pdo, 'SELECT passkey_id FROM auth_passkey_sessions WHERE session_id = :id', ['id' => $s['session_id']])['passkey_id'] ?? null;
        }

        return self::method($s);
    }

    /** @param array<string, mixed> $r @return array<string, mixed> */
    private function recoveryDoc(array $r): array
    {
        return ['recovery_id' => $r['recovery_id'], 'person_id' => $r['person_id'], 'path' => $r['path'], 'status' => $r['status'],
            'masked_new_phone' => $r['masked_new_phone'], 'evidence' => json_decode((string) $r['evidence'], true, flags: JSON_THROW_ON_ERROR),
            'requested_by' => $r['requested_by'], 'decided_by' => $r['decided_by'], 'deadline' => self::ts($r['deadline']),
            'created_at' => self::ts($r['created_at']), 'completed_at' => $r['completed_at'] === null ? null : self::ts($r['completed_at'])];
    }

    /** @param array<string, mixed> $params @return array<string, mixed>|null */
    private function row(\PDO $pdo, string $sql, array $params): ?array
    {
        $q = $pdo->prepare($sql);
        $q->execute($params);
        $r = $q->fetch(\PDO::FETCH_ASSOC);
        if ($r === false) {
            return null;
        }
        foreach ($r as $k => $v) {
            if (\is_resource($v)) {
                $r[$k] = stream_get_contents($v);
            }
        }

        return $r;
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

        return Timestamp::fromDateTime($now->setTimestamp($now->getTimestamp())); // whole seconds: tokens and windows count seconds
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

    /** bytea in its hex text form, so a binary value never passes as text. */
    private static function bytea(string $binary): string
    {
        return '\\x' . bin2hex($binary);
    }

    private static function actor(SiloContext $caller): string
    {
        return $caller->principal->personId?->value ?? $caller->principal->id()->value;
    }

    private static function newId(string $prefix): string
    {
        return $prefix . substr(Id::generate(IdType::Event)->value, \strlen(IdType::Event->prefix()));
    }

    private static function country(mixed $v): ?string
    {
        if ($v === null) {
            return null;
        }
        if (!\is_string($v) || preg_match('/^[A-Z]{2}$/D', $v) !== 1) {
            throw ContractViolation::validation('ip_country is an ISO 3166-1 alpha-2 code.');
        }

        return $v;
    }

    /** @param array<string, mixed> $request @param list<string> $allowed @param list<string> $required */
    private static function only(array $request, array $allowed, array $required): void
    {
        if (array_diff(array_keys($request), $allowed) !== [] || array_diff($required, array_keys($request)) !== []) {
            throw ContractViolation::validation('The request has fields it may not, or lacks one it needs.');
        }
    }

    private static function str(mixed $v): string
    {
        return \is_string($v) ? $v : throw ContractViolation::validation('Expected a string.');
    }

    /** @return array<mixed> */
    private static function map(mixed $v): array
    {
        return \is_array($v) ? $v : throw ContractViolation::validation('Expected an object.');
    }
}
