<?php

declare(strict_types=1);

namespace SiloKit\Auth;

use SiloKit\Auth\Passkey\Ceremony;
use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Authentication\AuthenticationRules as Rules;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;

/**
 * A PERSON's passkeys (contracts Passkeys; D65; rules authentication.passkey-*), in PhoneAuth so they share its Hub
 * units of work, grants, sessions and notices.
 *
 * A ceremony's challenge is used once: a refused finish keeps it spent (the trace commits, then the refusal is
 * thrown). Every refused ceremony is the same UNAUTHENTICATED. Policy actions on `auth_passkey`: ENROLL and REVOKE
 * (operators, sensitive), REGISTER, ASSERT and REVOKE_OWN (the application's integration, for the holder), READ.
 */
trait PasskeyCeremonies
{
    public function issueEnrollment(SiloContext $caller, Id $personId, string $reason): array
    {
        $reason = trim($reason);
        if ($personId->type !== IdType::Person || $reason === '' || mb_strlen($reason) > 500) {
            throw ContractViolation::validation('An enrollment names a PERSON and a reason of 1–500 characters.');
        }
        $ttl = $this->passkeyConfig()['enrollment_ttl'];
        $this->authorize($caller, 'ENROLL', 'auth_passkey', null, ['person_id' => $personId->value], sensitive: true);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $personId, $reason, $ttl): array {
            $pdo = $tx->connection();
            if ($this->activeBinding($pdo, $personId->value) === null) {
                throw new SiloKitException(ErrorCode::ResourceNotFound, 'This person has no phone to sign in with.');
            }
            $now = $this->now();
            $pdo->prepare('UPDATE auth_passkey_enrollments SET voided_at = :now WHERE person_id = :p AND used_at IS NULL AND voided_at IS NULL')
                ->execute(['now' => $now->toString(), 'p' => $personId->value]);
            $token = Keys::token('pke_');
            $expires = $this->after($now, $ttl);
            $pdo->prepare('INSERT INTO auth_passkey_enrollments (token_hash, person_id, issued_by, reason, expires_at, created_at)
                VALUES (:h, :p, :by, :r, :e, :now)')->execute(['h' => Rules::tokenHash($this->keys->token, $token), 'p' => $personId->value,
                    'by' => self::actor($caller), 'r' => $reason, 'e' => $expires, 'now' => $now->toString()]);
            $tx->audit()->record($caller, 'ENROLL', 'auth_passkey', null, AuditResult::Success, $reason, null, ['person_id' => $personId->value]);

            return ['enrollment' => $token, 'person_id' => $personId->value, 'expires_at' => $expires];
        });
    }

    public function beginRegistration(SiloContext $caller, string $sessionId): array
    {
        $config = $this->passkeyConfig();
        $this->authorize($caller, 'REGISTER', 'auth_passkey', null, ['session_id' => $sessionId]);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $sessionId, $config): array {
            $pdo = $tx->connection();
            $session = $this->liveSession($pdo, $sessionId);
            $handle = $this->userHandle($pdo, $session['person_id']);
            $phone = $this->activeBinding($pdo, $session['person_id']) ?? throw new SiloKitException(ErrorCode::Unauthenticated, 'This person has no phone.');
            $exclude = array_map(fn (array $k): array => ['type' => 'public-key', 'id' => Ceremony::b64($k['credential_id'])]
                + ($k['transports'] === [] ? [] : ['transports' => $k['transports']]), $this->liveCredentials($pdo, $session['person_id'], $config['rp_id']));
            [$id, $challenge, $expires] = $this->newCeremony($pdo, 'register', $session['person_id'], $sessionId, null, null);
            $tx->audit()->record($caller, 'REGISTER', 'auth_passkey', $id, AuditResult::Success, 'begun', null, ['person_id' => $session['person_id']]);

            return ['challenge_id' => $id, 'expires_at' => $expires, 'public_key' => [
                'challenge' => Ceremony::b64($challenge),
                'rp' => ['id' => $config['rp_id'], 'name' => $config['rp_name']],
                'user' => ['id' => Ceremony::b64($handle), 'name' => $phone['masked_phone'], 'displayName' => $phone['masked_phone']],
                'pubKeyCredParams' => array_map(static fn (int $alg): array => ['type' => 'public-key', 'alg' => $alg], Rules::PASSKEY_ALGORITHMS),
                'excludeCredentials' => $exclude,
                'authenticatorSelection' => ['residentKey' => 'preferred', 'userVerification' => 'required'],
                'attestation' => 'none',
                'timeout' => Rules::PASSKEY_TIMEOUT_SECONDS * 1000,
            ]];
        });
    }

    public function finishRegistration(SiloContext $caller, #[\SensitiveParameter] array $request): array
    {
        self::only($request, ['challenge_id', 'session_id', 'name', 'credential', 'enrollment', 'passkey_grant'], ['challenge_id', 'session_id', 'name', 'credential']);
        $name = trim(self::str($request['name']));
        if ($name === '' || mb_strlen($name) > 64) {
            throw ContractViolation::validation('A passkey name is 1–64 characters.');
        }
        $config = $this->passkeyConfig();
        $sessionId = self::str($request['session_id']);
        $this->authorize($caller, 'REGISTER', 'auth_passkey', null, ['session_id' => $sessionId]);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $request, $name, $config, $sessionId): array|Refusal {
            $pdo = $tx->connection();
            $refused = new Refusal(Ceremony::refused());
            $c = $this->spendCeremony($pdo, self::str($request['challenge_id']), 'register');
            if ($c === null || $c['session_id'] !== $sessionId) {
                return $refused;
            }
            $session = $this->row($pdo, 'SELECT * FROM auth_sessions WHERE session_id = :id', ['id' => $sessionId]);
            if ($session === null || $session['status'] !== 'active' || $session['person_id'] !== $c['person_id']) {
                return $refused;
            }
            $personId = $c['person_id'];
            $now = $this->now();
            // Rule authentication.passkey-enrollment: a phone code alone never adds a passkey.
            $active = (int) $this->row($pdo, "SELECT count(*) AS n FROM auth_passkeys WHERE person_id = :p AND rp_id = :rp AND status = 'active'",
                ['p' => $personId, 'rp' => $config['rp_id']])['n'];
            $enrollment = null;
            $enrollmentHash = null;
            if (isset($request['enrollment'])) {
                $token = self::str($request['enrollment']);
                $enrollmentHash = Rules::tokenHash($this->keys->token, $token);
                $e = preg_match(Rules::PASSKEY_ENROLLMENT, $token) === 1
                    ? $this->row($pdo, 'SELECT * FROM auth_passkey_enrollments WHERE token_hash = :h FOR UPDATE', ['h' => $enrollmentHash]) : null;
                $enrollment = $e !== null && $e['person_id'] === $personId && $e['used_at'] === null && $e['voided_at'] === null
                    && $now->value < new \DateTimeImmutable($e['expires_at']) ? 'valid' : 'invalid';
            }
            $grant = null;
            if (isset($request['passkey_grant'])) {
                $g = $this->consumePasskeyGrant($pdo, self::str($request['passkey_grant']), 'step_up', ['action' => 'auth.passkey.register', 'session_id' => $sessionId]);
                $grant = $g !== null && $g['person_id'] === $personId ? 'valid' : 'invalid';
            }
            $signedIn = $now->value->getTimestamp() - (new \DateTimeImmutable($session['authenticated_at']))->getTimestamp();
            try {
                $by = Rules::passkeyAddition($active, $enrollment, $signedIn, $grant);
                $credential = self::map($request['credential']);
                $challenge = $this->provenChallenge($c, $credential);
                $kept = Ceremony::registration($credential, ['challenge' => $challenge, 'rp_id' => $config['rp_id'], 'origins' => $config['origins'], 'known_credential_ids' => []]);
            } catch (SiloKitException) {
                $tx->audit()->record($caller, 'REGISTER', 'auth_passkey', $c['challenge_id'], AuditResult::Failed, 'refused', null, ['person_id' => $personId]);

                return $refused;
            }
            $raw = Ceremony::fromB64($kept['credential_id']);
            if ($this->row($pdo, 'SELECT 1 FROM auth_passkeys WHERE rp_id = :rp AND credential_id = :c', ['rp' => $config['rp_id'], 'c' => self::bytea($raw)]) !== null) {
                return $refused; // a credential this relying party already holds
            }
            $id = self::newId('pky_');
            $pdo->prepare('INSERT INTO auth_passkeys (passkey_id, person_id, rp_id, credential_id, public_key, algorithm, sign_count, name, backup_eligible,
                    backed_up, transports, status, created_at)
                VALUES (:id, :p, :rp, :cred, :key, :alg, :count, :name, :be, :bs, :tr::jsonb, \'active\', :now)')
                ->execute(['id' => $id, 'p' => $personId, 'rp' => $config['rp_id'], 'cred' => self::bytea($raw), 'key' => self::bytea(Ceremony::fromB64($kept['public_key'])),
                    'alg' => $kept['algorithm'], 'count' => $kept['sign_count'], 'name' => $name, 'be' => $kept['backup_eligible'] ? 't' : 'f',
                    'bs' => $kept['backed_up'] ? 't' : 'f', 'tr' => json_encode($kept['transports'], JSON_THROW_ON_ERROR), 'now' => $now->toString()]);
            if ($by === 'enrollment') {
                $pdo->prepare('UPDATE auth_passkey_enrollments SET used_at = :now WHERE token_hash = :h')->execute(['now' => $now->toString(), 'h' => $enrollmentHash]);
            }
            $tx->audit()->record($caller, 'REGISTER', 'auth_passkey', $id, AuditResult::Success, $by, null, ['person_id' => $personId]);
            $this->publish($tx, $caller, 'PasskeyRegistered', 'person', $personId, ['person_id' => $personId, 'passkey_id' => $id, 'rp_id' => $config['rp_id'], 'by' => $by]);

            return $this->passkeyDoc($this->passkeyRow($pdo, $id)) + ['__notices' => $this->passkeyNotice($pdo, $personId, 'passkey_added', $name)];
        });
    }

    public function beginAssertion(SiloContext $caller, #[\SensitiveParameter] array $request): array
    {
        self::only($request, ['purpose', 'binding', 'grant', 'session_id'], ['purpose', 'binding']);
        if (isset($request['grant']) === isset($request['session_id'])) {
            throw ContractViolation::validation('An assertion begins from a sign-in code grant or from a session, not both.');
        }
        [$purpose, $binding] = [self::str($request['purpose']), self::map($request['binding'])];
        if (!\in_array($purpose, ['sign_in', 'step_up'], true)) {
            throw ContractViolation::validation('A passkey assertion is for sign_in or step_up.');
        }
        $digest = Rules::bindingDigest($purpose, $binding);
        if ($purpose === 'sign_in' && !isset($request['grant'])) {
            throw ContractViolation::validation('A sign-in assertion begins from the sign-in code grant.');
        }
        if ($purpose === 'step_up' && (!isset($request['session_id']) || ($binding['session_id'] ?? null) !== $request['session_id']
            || !str_starts_with((string) $binding['action'], 'auth.passkey.'))) {
            throw ContractViolation::validation('A step-up assertion names its session in the binding of a passkey change.');
        }
        $config = $this->passkeyConfig();
        $this->authorize($caller, 'ASSERT', 'auth_passkey', null, ['purpose' => $purpose]);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $request, $purpose, $binding, $digest, $config): array {
            $pdo = $tx->connection();
            if ($purpose === 'sign_in') {
                $c = $this->grantChallenge($pdo, self::str($request['grant']), 'sign_in', $binding, false); // not consumed: startSession does
                $personId = $this->row($pdo, "SELECT person_id FROM auth_phone_bindings WHERE phone_fingerprint = :f AND status = 'active'",
                    ['f' => $c['target_fingerprint']])['person_id'] ?? null;
            } else {
                $personId = $this->liveSession($pdo, self::str($request['session_id']))['person_id'];
            }
            $keys = $personId === null ? [] : array_values(array_filter($this->liveCredentials($pdo, $personId, $config['rp_id']), static fn (array $k): bool => $k['status'] === 'active'));
            if ($keys === []) {
                throw new SiloKitException(ErrorCode::ResourceNotFound, 'This person has no passkey.');
            }
            [$id, $challenge, $expires] = $this->newCeremony($pdo, 'assert', $personId, null, $purpose, $digest);
            $tx->audit()->record($caller, 'ASSERT', 'auth_passkey', $id, AuditResult::Success, 'begun', null, ['person_id' => $personId, 'purpose' => $purpose]);

            return ['challenge_id' => $id, 'expires_at' => $expires, 'public_key' => [
                'challenge' => Ceremony::b64($challenge), 'rpId' => $config['rp_id'],
                'allowCredentials' => array_map(static fn (array $k): array => ['type' => 'public-key', 'id' => Ceremony::b64($k['credential_id'])]
                    + ($k['transports'] === [] ? [] : ['transports' => $k['transports']]), $keys),
                'userVerification' => 'required', 'timeout' => Rules::PASSKEY_TIMEOUT_SECONDS * 1000,
            ]];
        });
    }

    public function finishAssertion(SiloContext $caller, #[\SensitiveParameter] array $request): array
    {
        self::only($request, ['challenge_id', 'credential'], ['challenge_id', 'credential']);
        $config = $this->passkeyConfig();
        $this->authorize($caller, 'ASSERT', 'auth_passkey', null);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $request, $config): array|Refusal {
            $pdo = $tx->connection();
            $refused = new Refusal(Ceremony::refused());
            $c = $this->spendCeremony($pdo, self::str($request['challenge_id']), 'assert');
            $credential = self::map($request['credential']);
            if ($c === null || !\is_string($credential['id'] ?? null)) {
                return $refused;
            }
            try {
                $raw = Ceremony::fromB64($credential['id']);
            } catch (SiloKitException) {
                return $refused;
            }
            $k = $this->row($pdo, 'SELECT * FROM auth_passkeys WHERE rp_id = :rp AND credential_id = :c FOR UPDATE', ['rp' => $config['rp_id'], 'c' => self::bytea($raw)]);
            if ($k === null || $k['person_id'] !== $c['person_id'] || $k['status'] !== 'active') {
                $tx->audit()->record($caller, 'ASSERT', 'auth_passkey', $c['challenge_id'], AuditResult::Failed, 'unknown_passkey', null, ['person_id' => $c['person_id']]);

                return $refused;
            }
            $handle = $this->row($pdo, 'SELECT user_handle FROM auth_passkey_handles WHERE person_id = :p', ['p' => $c['person_id']])['user_handle'];
            try {
                $checked = Ceremony::assertion($credential, ['challenge' => $this->provenChallenge($c, $credential), 'rp_id' => $config['rp_id'],
                    'origins' => $config['origins'], 'user_handle' => Ceremony::b64($handle), 'credential' => ['credential_id' => Ceremony::b64($k['credential_id']),
                        'public_key' => Ceremony::b64($k['public_key']), 'algorithm' => (int) $k['algorithm'], 'sign_count' => (int) $k['sign_count']]]);
            } catch (SiloKitException) {
                $tx->audit()->record($caller, 'ASSERT', 'auth_passkey', $k['passkey_id'], AuditResult::Failed, 'refused', null, ['person_id' => $k['person_id']]);

                return $refused;
            }
            $now = $this->now();
            if ($checked['counter'] === 'clone_suspected') {
                $pdo->prepare("UPDATE auth_passkeys SET status = 'suspended', status_reason = 'clone_suspected' WHERE passkey_id = :id")->execute(['id' => $k['passkey_id']]);
                $this->endPasskeySessions($tx, $caller, $k['passkey_id']);
                $tx->audit()->record($caller, 'ASSERT', 'auth_passkey', $k['passkey_id'], AuditResult::Failed, 'clone_suspected', null, ['person_id' => $k['person_id']]);
                $this->publish($tx, $caller, 'PasskeySuspended', 'person', $k['person_id'], ['person_id' => $k['person_id'], 'passkey_id' => $k['passkey_id'], 'reason' => 'clone_suspected']);
                $this->signal($caller, 'auth.passkey_clone_suspected', []);

                return new Refusal(Ceremony::refused(), $this->passkeyNotice($pdo, $k['person_id'], 'passkey_suspended', $k['name']));
            }
            $pdo->prepare('UPDATE auth_passkeys SET sign_count = :n, backed_up = :bs, last_used_at = :now WHERE passkey_id = :id')
                ->execute(['n' => $checked['sign_count'], 'bs' => $checked['backed_up'] ? 't' : 'f', 'now' => $now->toString(), 'id' => $k['passkey_id']]);
            $grant = Keys::token('pkg_');
            $expires = $this->after($now, Rules::PASSKEY_GRANT_SECONDS);
            $pdo->prepare('INSERT INTO auth_passkey_grants (token_hash, passkey_id, person_id, purpose, binding_digest, expires_at) VALUES (:h, :k, :p, :pu, :d, :e)')
                ->execute(['h' => Rules::tokenHash($this->keys->token, $grant), 'k' => $k['passkey_id'], 'p' => $k['person_id'], 'pu' => $c['purpose'],
                    'd' => $c['binding_digest'], 'e' => $expires]);
            $tx->audit()->record($caller, 'ASSERT', 'auth_passkey', $k['passkey_id'], AuditResult::Success, $c['purpose'], null, ['person_id' => $k['person_id']]);

            return ['grant' => $grant, 'passkey_id' => $k['passkey_id'], 'purpose' => $c['purpose'], 'binding_digest' => $c['binding_digest'], 'expires_at' => $expires];
        });
    }

    public function passkeys(SiloContext $caller, Id $personId): array
    {
        $this->authorize($caller, 'READ', 'auth_passkey', null, ['person_id' => $personId->value]);

        return $this->run($caller, fn (WorkTransaction $tx): array => array_map($this->passkeyDoc(...),
            $this->rows($tx->connection(), 'SELECT * FROM auth_passkeys WHERE person_id = :p ORDER BY created_at DESC, passkey_id DESC', ['p' => $personId->value])));
    }

    public function revokeOwn(SiloContext $caller, string $sessionId, string $passkeyId, #[\SensitiveParameter] string $passkeyGrant): array
    {
        $this->authorize($caller, 'REVOKE_OWN', 'auth_passkey', $passkeyId, ['session_id' => $sessionId]);

        return $this->run($caller, function (WorkTransaction $tx) use ($caller, $sessionId, $passkeyId, $passkeyGrant): array {
            $pdo = $tx->connection();
            $session = $this->liveSession($pdo, $sessionId);
            $g = $this->consumePasskeyGrant($pdo, $passkeyGrant, 'step_up', ['action' => 'auth.passkey.revoke', 'session_id' => $sessionId, 'resource_ref' => $passkeyId]);
            if ($g === null || $g['person_id'] !== $session['person_id']) {
                throw new SiloKitException(ErrorCode::Unauthenticated, 'Revoking a passkey needs one of your passkeys, just now.');
            }

            return $this->revokeIn($tx, $caller, $passkeyId, $session['person_id'], 'revoked_by_holder', null);
        });
    }

    public function revokePasskey(SiloContext $caller, string $passkeyId, string $reason): array
    {
        $reason = trim($reason);
        if ($reason === '' || mb_strlen($reason) > 500) {
            throw ContractViolation::validation('Revoking a passkey needs a reason of 1–500 characters.');
        }
        $this->authorize($caller, 'REVOKE', 'auth_passkey', $passkeyId, [], sensitive: true);

        return $this->run($caller, fn (WorkTransaction $tx): array => $this->revokeIn($tx, $caller, $passkeyId, null, 'revoked_by_operator', $reason));
    }

    // ---- internals ----

    /** @return array{rp_id: string, rp_name: string, origins: list<string>, enrollment_ttl: int} */
    private function passkeyConfig(): array
    {
        return $this->config->passkeys ?? throw ContractViolation::validation('Passkeys are not configured (auth.passkeys).');
    }

    /** @return array<string, mixed> */
    private function revokeIn(WorkTransaction $tx, SiloContext $caller, string $passkeyId, ?string $holder, string $why, ?string $reason): array
    {
        $pdo = $tx->connection();
        $k = $this->row($pdo, 'SELECT * FROM auth_passkeys WHERE passkey_id = :id FOR UPDATE', ['id' => $passkeyId]);
        if ($k === null || ($holder !== null && $k['person_id'] !== $holder)) {
            throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such passkey.');
        }
        if ($k['status'] === 'revoked') {
            throw new SiloKitException(ErrorCode::InvalidTransition, 'This passkey is already revoked.');
        }
        $now = $this->now()->toString();
        $pdo->prepare("UPDATE auth_passkeys SET status = 'revoked', status_reason = :r, ended_at = :now WHERE passkey_id = :id")
            ->execute(['r' => $why, 'now' => $now, 'id' => $passkeyId]);
        $revoked = $this->endPasskeySessions($tx, $caller, $passkeyId);
        $tx->audit()->record($caller, $holder === null ? 'REVOKE' : 'REVOKE_OWN', 'auth_passkey', $passkeyId, AuditResult::Success, $reason ?? $why,
            ['status' => $k['status']], ['status' => 'revoked', 'sessions_revoked' => $revoked]);
        $this->publish($tx, $caller, 'PasskeyRevoked', 'person', $k['person_id'], ['person_id' => $k['person_id'], 'passkey_id' => $passkeyId,
            'reason' => $why, 'sessions_revoked' => $revoked]);

        return $this->passkeyDoc($this->passkeyRow($pdo, $passkeyId)) + ['__notices' => $this->passkeyNotice($pdo, $k['person_id'], 'passkey_revoked', $k['name'])];
    }

    /** Ends the live sessions a passkey started (their reason: administrative); returns how many. */
    private function endPasskeySessions(WorkTransaction $tx, SiloContext $caller, string $passkeyId): int
    {
        return $this->endSessions($tx, $caller, 'session_id IN (SELECT session_id FROM auth_passkey_sessions WHERE passkey_id = :v)', $passkeyId, 'administrative');
    }

    /**
     * Consumes a passkey grant for exactly this purpose and binding, from a passkey still active; null when it is not one.
     *
     * @param array<string, mixed> $binding
     * @return array<string, mixed>|null the grant row
     */
    private function consumePasskeyGrant(\PDO $pdo, #[\SensitiveParameter] string $grant, string $purpose, array $binding): ?array
    {
        if (preg_match(Rules::PASSKEY_GRANT, $grant) !== 1) {
            return null;
        }
        $hash = Rules::tokenHash($this->keys->token, $grant);
        $g = $this->row($pdo, 'SELECT g.*, k.status AS passkey_status FROM auth_passkey_grants g JOIN auth_passkeys k USING (passkey_id) WHERE g.token_hash = :h FOR UPDATE OF g', ['h' => $hash]);
        if ($g === null || $g['passkey_status'] !== 'active') {
            return null;
        }
        try {
            Rules::checkGrant(['purpose' => $g['purpose'], 'binding_digest' => $g['binding_digest'], 'expires_at' => self::ts($g['expires_at']),
                'consumed' => $g['consumed_at'] !== null], $purpose, $binding, $this->now());
        } catch (SiloKitException $e) {
            if ($e->errorCode !== ErrorCode::Unauthenticated) {
                throw $e;
            }

            return null;
        }
        $pdo->prepare('UPDATE auth_passkey_grants SET consumed_at = :now WHERE token_hash = :h')->execute(['now' => $this->now()->toString(), 'h' => $hash]);

        return $g;
    }

    /** @return array{string, string, string} id, the 32-byte challenge, when it expires */
    private function newCeremony(\PDO $pdo, string $ceremony, string $personId, ?string $sessionId, ?string $purpose, ?string $digest): array
    {
        $id = self::newId('pkc_');
        $challenge = random_bytes(32);
        $now = $this->now();
        $expires = $this->after($now, Rules::PASSKEY_TIMEOUT_SECONDS);
        $pdo->prepare('INSERT INTO auth_passkey_challenges (challenge_id, ceremony, person_id, session_id, purpose, binding_digest, challenge_hash, expires_at, created_at)
            VALUES (:id, :c, :p, :s, :pu, :d, :h, :e, :now)')->execute(['id' => $id, 'c' => $ceremony, 'p' => $personId, 's' => $sessionId, 'pu' => $purpose,
                'd' => $digest, 'h' => Rules::tokenHash($this->keys->token, Ceremony::b64($challenge)), 'e' => $expires, 'now' => $now->toString()]);

        return [$id, $challenge, $expires];
    }

    /** Marks a ceremony used, whatever follows; null when it is unknown, of the other kind, used or expired. @return array<string, mixed>|null */
    private function spendCeremony(\PDO $pdo, string $challengeId, string $ceremony): ?array
    {
        if (preg_match(Rules::PASSKEY_CHALLENGE_ID, $challengeId) !== 1) {
            return null;
        }
        $c = $this->row($pdo, 'SELECT * FROM auth_passkey_challenges WHERE challenge_id = :id FOR UPDATE', ['id' => $challengeId]);
        if ($c === null || $c['ceremony'] !== $ceremony || $c['used_at'] !== null) {
            return null;
        }
        $now = $this->now();
        $pdo->prepare('UPDATE auth_passkey_challenges SET used_at = :now WHERE challenge_id = :id')->execute(['now' => $now->toString(), 'id' => $challengeId]);

        return $now->value < new \DateTimeImmutable($c['expires_at']) ? $c : null;
    }

    /**
     * The challenge is kept only as a keyed hash: the one the browser signed is accepted when its hash is the stored
     * one (compared in constant time), and then handed to the ceremony as the expected challenge.
     *
     * @param array<string, mixed> $c
     * @param array<string, mixed> $credential
     */
    private function provenChallenge(array $c, array $credential): string
    {
        $json = $credential['response']['clientDataJSON'] ?? null;
        $client = \is_string($json) ? json_decode(Ceremony::fromB64($json), true) : null;
        $challenge = \is_array($client) && \is_string($client['challenge'] ?? null) ? $client['challenge'] : '';
        if (!hash_equals($c['challenge_hash'], Rules::tokenHash($this->keys->token, $challenge))) {
            throw Ceremony::refused();
        }

        return $challenge;
    }

    /** @return array<string, mixed> an active session */
    private function liveSession(\PDO $pdo, string $sessionId): array
    {
        $s = $this->row($pdo, 'SELECT * FROM auth_sessions WHERE session_id = :id', ['id' => $sessionId]);
        if ($s === null || $s['status'] !== 'active') {
            throw new SiloKitException(ErrorCode::Unauthenticated, 'This session cannot do this.');
        }

        return $s;
    }

    private function userHandle(\PDO $pdo, string $personId): string
    {
        $pdo->prepare('INSERT INTO auth_passkey_handles (person_id, user_handle, created_at) VALUES (:p, :h, :now) ON CONFLICT (person_id) DO NOTHING')
            ->execute(['p' => $personId, 'h' => self::bytea(random_bytes(32)), 'now' => $this->now()->toString()]);

        return $this->row($pdo, 'SELECT user_handle FROM auth_passkey_handles WHERE person_id = :p', ['p' => $personId])['user_handle'];
    }

    /** @return list<array{credential_id: string, transports: list<string>, status: string}> the PERSON's passkeys not revoked */
    private function liveCredentials(\PDO $pdo, string $personId, string $rpId): array
    {
        $out = [];
        foreach ($this->rows($pdo, "SELECT credential_id, transports, status FROM auth_passkeys WHERE person_id = :p AND rp_id = :rp AND status <> 'revoked' ORDER BY created_at",
            ['p' => $personId, 'rp' => $rpId]) as $r) {
            $out[] = ['credential_id' => \is_resource($r['credential_id']) ? stream_get_contents($r['credential_id']) : $r['credential_id'],
                'transports' => json_decode((string) $r['transports'], true, flags: JSON_THROW_ON_ERROR), 'status' => $r['status']];
        }

        return $out;
    }

    /** @return list<array{string, string, string}> a security notice to the PERSON's phone, when there is one */
    private function passkeyNotice(\PDO $pdo, string $personId, string $text, string $name): array
    {
        $b = $this->activeBinding($pdo, $personId);

        return $b === null ? [] : [['sms', $this->keys->open($b['phone_sealed'], $b['subject'] . ':' . $b['phone_fingerprint']),
            strtr($this->config->texts[$text], ['{name}' => $name])]];
    }

    /** @return array<string, mixed> */
    private function passkeyRow(\PDO $pdo, string $passkeyId): array
    {
        return $this->row($pdo, 'SELECT * FROM auth_passkeys WHERE passkey_id = :id', ['id' => $passkeyId])
            ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such passkey.');
    }

    /** @param array<string, mixed> $k @return array<string, mixed> contracts authentication/passkey: no key material */
    private function passkeyDoc(array $k): array
    {
        return ['passkey_id' => $k['passkey_id'], 'person_id' => $k['person_id'], 'rp_id' => $k['rp_id'], 'name' => $k['name'],
            'algorithm' => (int) $k['algorithm'], 'backup_eligible' => \in_array($k['backup_eligible'], [true, 't', 1, '1'], true),
            'backed_up' => \in_array($k['backed_up'], [true, 't', 1, '1'], true), 'transports' => json_decode((string) $k['transports'], true, flags: JSON_THROW_ON_ERROR),
            'status' => $k['status'], 'status_reason' => $k['status_reason'], 'created_at' => self::ts($k['created_at']),
            'last_used_at' => $k['last_used_at'] === null ? null : self::ts($k['last_used_at'])];
    }
}
