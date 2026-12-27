<?php

declare(strict_types=1);

namespace SiloKit\Auth\Tests\Integration;

use Opis\JsonSchema\Validator;
use SiloKit\Auth\Tests\Doubles\Contexts;
use SiloKit\Auth\Tests\Doubles\SoftAuthenticator;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\IdempotencyKey;

/**
 * Passkeys end to end on PostgreSQL with a software authenticator (D65; rules authentication.passkey-*,
 * authentication.session-assurance): enrollment, registration, sign-in with both factors, refusals, counters,
 * revocation. Admin on web needs phishing_resistant here, as in Rankini.
 */
final class PasskeyPgTest extends PgTestCase
{
    private const ORIGIN = 'https://admin.rankini.example';
    private const ADMIN = ['action' => 'auth.sign_in', 'channel' => 'web', 'audience' => 'admin'];

    private SiloContext $app;

    protected function setUp(): void
    {
        $this->boot([
            'sessions' => [['audience' => 'client', 'channel' => 'web', 'seconds' => 604800],
                ['audience' => 'admin', 'channel' => 'web', 'seconds' => 28800, 'assurance' => 'phishing_resistant']],
            'passkeys' => ['rp_id' => 'rankini.example', 'rp_name' => 'Rankini', 'origins' => [self::ORIGIN]],
        ]);
        $this->app = Contexts::service(Id::generate(IdType::ServicePrincipal), 'SILO-RANKINI-ZA', '10.9.' . random_int(0, 255) . '.' . random_int(1, 254));
        $this->resolver->contexts[$this->app->principal->id()->value] = $this->app;
    }

    private static function phone(): string
    {
        return '+2783' . random_int(1000000, 9999999);
    }

    /** @param array<string, mixed> $binding @return array<string, mixed> the verified grant */
    private function codeGrant(string $phone, array $binding): array
    {
        $c = $this->auth->issueChallenge($this->app, ['purpose' => 'sign_in', 'binding' => $binding, 'target' => ['phone' => $phone], 'delivery' => 'sms'],
            IdempotencyKey::of('k-' . bin2hex(random_bytes(10))));

        return $this->auth->verify($this->app, $c['challenge_id'], $this->messages->codeFor($phone));
    }

    /** A client web session from the phone alone. @return array<string, mixed> */
    private function clientSession(string $phone, string $device): array
    {
        $g = $this->codeGrant($phone, ['action' => 'auth.sign_in', 'channel' => 'web', 'audience' => 'client']);

        return $this->auth->startSession($this->app, ['grant' => $g['grant'], 'audience' => 'client', 'channel' => 'web', 'device_id' => $device])['session'];
    }

    /** @param array<string, mixed> $extra @return array<string, mixed> the passkey */
    private function register(SoftAuthenticator $key, string $sessionId, array $extra, string $name = 'Phone'): array
    {
        $options = $this->auth->beginRegistration($this->app, $sessionId);

        return $this->auth->finishRegistration($this->app, ['challenge_id' => $options['challenge_id'], 'session_id' => $sessionId, 'name' => $name,
            'credential' => $key->create($options['public_key'])] + $extra);
    }

    /** @param array<string, mixed> $request @return array<string, mixed> the passkey grant */
    private function assert(SoftAuthenticator $key, array $request): array
    {
        $options = $this->auth->beginAssertion($this->app, $request);

        return $this->auth->finishAssertion($this->app, ['challenge_id' => $options['challenge_id'], 'credential' => $key->get($options['public_key'])]);
    }

    /** An admin web sign-in with the phone and the passkey. @return array<string, mixed> */
    private function adminSignIn(string $phone, SoftAuthenticator $key, string $device): array
    {
        $g = $this->codeGrant($phone, self::ADMIN);
        $p = $this->assert($key, ['purpose' => 'sign_in', 'binding' => self::ADMIN, 'grant' => $g['grant']]);

        return $this->auth->startSession($this->app, ['grant' => $g['grant'], 'passkey_grant' => $p['grant'], 'audience' => 'admin', 'channel' => 'web', 'device_id' => $device]);
    }

    /** A person with a phone session and one passkey. @return array{string, string, string, SoftAuthenticator, array<string, mixed>} */
    private function enrolled(): array
    {
        $phone = self::phone();
        $device = 'device-' . bin2hex(random_bytes(6));
        $session = $this->clientSession($phone, $device);
        $enrollment = $this->auth->issueEnrollment($this->app, Id::of(IdType::Person, $session['person_id']), 'new Admin');
        $key = new SoftAuthenticator(self::ORIGIN);
        $passkey = $this->register($key, $session['session_id'], ['enrollment' => $enrollment['enrollment']]);

        return [$phone, $device, $session['session_id'], $key, $passkey];
    }

    /** @return array<string, mixed> a session doc, read as module-auth gives them */
    private function sessionNamed(string $sessionId): array
    {
        $person = self::$hub->query('SELECT person_id FROM auth_sessions WHERE session_id = ' . self::$hub->quote($sessionId))->fetchColumn();
        foreach ($this->auth->sessions($this->app, Id::of(IdType::Person, $person)) as $s) {
            if ($s['session_id'] === $sessionId) {
                return $s;
            }
        }
        self::fail("No session {$sessionId}.");
    }

    private static function refused(ErrorCode $code, callable $run): void
    {
        try {
            $run();
            self::fail("Expected {$code->value}.");
        } catch (SiloKitException $e) {
            self::assertSame($code, $e->errorCode, $e->getMessage());
        }
    }

    private static function assertContract(array $doc, string $schema): void
    {
        $v = new Validator();
        $v->resolver()->registerPrefix('https://silokit.local/contracts/', (getenv('SILOKIT_CONTRACTS_DIR') ?: \dirname(__DIR__, 2) . '/.contracts') . '/');
        $result = $v->validate(json_decode(json_encode($doc, JSON_THROW_ON_ERROR)), "https://silokit.local/contracts/schemas/{$schema}.schema.json");
        self::assertTrue($result->isValid(), $schema . ': ' . json_encode($result->error()?->message()));
    }

    public function testAnAdminNeedsThePhoneAndAPasskeyAndAnEnrollmentAddsTheFirst(): void
    {
        $phone = self::phone();
        $device = 'device-' . bin2hex(random_bytes(6));
        $session = $this->clientSession($phone, $device);
        $g = $this->codeGrant($phone, self::ADMIN);
        self::refused(ErrorCode::AssuranceRequired, fn () => $this->auth->startSession($this->app, ['grant' => $g['grant'], 'audience' => 'admin',
            'channel' => 'web', 'device_id' => $device]));

        $enrollment = $this->auth->issueEnrollment($this->app, Id::of(IdType::Person, $session['person_id']), 'new Admin');
        self::assertMatchesRegularExpression('/^pke_[A-Za-z0-9_-]{43}$/', $enrollment['enrollment']);
        $key = new SoftAuthenticator(self::ORIGIN);
        $passkey = $this->register($key, $session['session_id'], ['enrollment' => $enrollment['enrollment']], 'Work laptop');
        self::assertContract($passkey, 'authentication/passkey');
        self::assertSame(['Work laptop', 'active', -7], [$passkey['name'], $passkey['status'], $passkey['algorithm']]);
        self::assertCount(1, $this->messages->notices($phone), 'the phone hears a passkey was added');
        self::assertSame('PasskeyRegistered', self::$hub->query("SELECT event->>'event_type' FROM silokit_hub_outbox WHERE event->>'event_type' LIKE 'Passkey%'")->fetchColumn());

        // The code grant refused for assurance was never consumed: the same grant now signs in with the passkey too.
        $p = $this->assert($key, ['purpose' => 'sign_in', 'binding' => self::ADMIN, 'grant' => $g['grant']]);
        self::assertMatchesRegularExpression('/^pkg_[A-Za-z0-9_-]{43}$/', $p['grant']);
        $admin = $this->auth->startSession($this->app, ['grant' => $g['grant'], 'passkey_grant' => $p['grant'], 'audience' => 'admin', 'channel' => 'web', 'device_id' => $device]);
        self::assertContract($admin, 'authentication/sign-in');
        self::assertSame(['code_and_passkey', 'phishing_resistant', $passkey['passkey_id']],
            [$admin['session']['method'], $admin['session']['authentication_assurance'], $admin['session']['passkey_id']]);
        self::assertSame($session['person_id'], $admin['session']['person_id']);
        self::assertSame('code_and_passkey', $this->sessionNamed($admin['session']['session_id'])['method']);
        self::assertSame([$passkey['passkey_id']], array_column($this->auth->passkeys($this->app, Id::of(IdType::Person, $session['person_id'])), 'passkey_id'));
        $stored = self::$hub->query('SELECT sign_count, last_used_at FROM auth_passkeys')->fetchAll();
        self::assertNotEmpty(array_filter($stored, static fn (array $r): bool => (int) $r['sign_count'] === 1 && $r['last_used_at'] !== null));
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->startSession($this->app, ['grant' => $g['grant'], 'passkey_grant' => $p['grant'],
            'audience' => 'admin', 'channel' => 'web', 'device_id' => $device]));
    }

    /** D68, rule authentication.erasure: everything module-auth keeps about a PERSON goes; others are untouched. */
    public function testErasingAPersonDeletesTheirPhonesSessionsDevicesAndPasskeys(): void
    {
        $phone = self::phone();
        $device = 'device-' . bin2hex(random_bytes(6));
        $session = $this->clientSession($phone, $device);
        $person = $session['person_id'];
        $key = new SoftAuthenticator(self::ORIGIN);
        $enrollment = $this->auth->issueEnrollment($this->app, Id::of(IdType::Person, $person), 'new Admin');
        $this->register($key, $session['session_id'], ['enrollment' => $enrollment['enrollment']]);
        $g = $this->codeGrant($phone, self::ADMIN);
        $p = $this->assert($key, ['purpose' => 'sign_in', 'binding' => self::ADMIN, 'grant' => $g['grant']]);
        $this->auth->startSession($this->app, ['grant' => $g['grant'], 'passkey_grant' => $p['grant'], 'audience' => 'admin', 'channel' => 'web', 'device_id' => $device]);
        $this->auth->issueEnrollment($this->app, Id::of(IdType::Person, $person), 'a spare');
        $other = $this->clientSession(self::phone(), 'device-' . bin2hex(random_bytes(6)))['person_id'];
        $rows = static function (string $who): array {
            $out = [];
            foreach (['auth_phone_bindings', 'auth_sessions', 'auth_devices', 'auth_passkeys', 'auth_passkey_handles', 'auth_passkey_grants',
                'auth_passkey_challenges', 'auth_passkey_enrollments'] as $t) {
                $out[$t] = (int) self::$hub->query("SELECT count(*) FROM {$t} WHERE person_id = '{$who}'")->fetchColumn();
            }

            return $out;
        };
        self::assertSame([], array_keys(array_filter($rows($person), static fn (int $n): bool => $n === 0)), 'every kind is there to erase');

        $module = (new \ReflectionClass(\SiloKit\Auth\AuthModule::class))->newInstanceWithoutConstructor();
        $eraser = $module->personErasers()[0];
        $subject = new \SiloKit\Contracts\Identity\ErasureSubject(Id::of(IdType::Person, $person), Id::generate(IdType::Tombstone), 'hub', null, [], 'za-popia-2026');
        $work = new \SiloKit\Core\Postgres\PgHubWork(static fn (): \PDO => self::$hub, $this->clock);
        $report = $work->run($this->app, static fn ($tx) => $eraser->erase($tx, $subject))->toContract($subject);
        self::assertContract($report, 'identity/erasure-report');
        $erased = array_column($report['records'], 'erased', 'kind');
        self::assertSame([2, 1, 1, 1], [$erased['session'], $erased['passkey'], $erased['passkey_handle'], $erased['device']]);
        self::assertSame(1, array_column($report['records'], 'retained', 'kind')['phone_binding'], 'phones erased last');
        self::assertSame(['auth_phone_bindings' => 1], array_filter($rows($person)), 'only the phone binding is left, retired');
        self::assertSame('retired', self::$hub->query("SELECT status FROM auth_phone_bindings WHERE person_id = '{$person}'")->fetchColumn());
        self::assertNull($this->auth->phoneOf($this->app, Id::of(IdType::Person, $person), 'sms'), 'it is no longer sent to');
        $this->clientSession($phone, 'device-' . bin2hex(random_bytes(6)));
        self::assertNotSame($person, self::$hub->query("SELECT person_id FROM auth_phone_bindings WHERE status = 'active' AND masked_phone = (SELECT masked_phone FROM auth_phone_bindings WHERE person_id = '{$person}')")->fetchColumn() ?: null,
            'the phone signs in as someone new');
        self::assertSame(["sms:{$phone}", "whatsapp:{$phone}"],
            array_map(static fn ($r): string => $r->channel . ':' . $r->value(), $this->auth->erasureAddresses($this->app, Id::of(IdType::Person, $person))));

        $final = $module->personErasers()[1];
        self::assertSame('hub_final', $final->scope());
        $last = $work->run($this->app, static fn ($tx) => $final->erase($tx, $subject))->toContract($subject);
        self::assertSame(1, array_column($last['records'], 'erased', 'kind')['phone_binding']);
        self::assertSame(0, array_sum($rows($person)), 'nothing of theirs is left');
        self::assertSame([], $this->auth->erasureAddresses($this->app, Id::of(IdType::Person, $person)));
        self::assertSame(0, (int) self::$hub->query("SELECT count(*) FROM auth_passkey_sessions s LEFT JOIN auth_sessions x ON x.session_id = s.session_id WHERE x.session_id IS NULL")->fetchColumn());
        self::assertNotSame(0, array_sum($rows($other)), 'someone else keeps theirs');

        $again = $work->run($this->app, static fn ($tx) => $eraser->erase($tx, $subject))->toContract($subject);
        self::assertSame(0, array_sum(array_column($again['records'], 'erased')), 'safe to run again');
    }

    public function testTheFirstPasskeyNeedsAnEnrollmentAndLaterOnesNeedAPasskey(): void
    {
        $phone = self::phone();
        $session = $this->clientSession($phone, 'device-a');
        $key = new SoftAuthenticator(self::ORIGIN);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->register($key, $session['session_id'], []));
        $other = $this->clientSession(self::phone(), 'device-b');
        $theirs = $this->auth->issueEnrollment($this->app, Id::of(IdType::Person, $other['person_id']), 'someone else');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->register($key, $session['session_id'], ['enrollment' => $theirs['enrollment']]));
        $first = $this->auth->issueEnrollment($this->app, Id::of(IdType::Person, $session['person_id']), 'first');
        $second = $this->auth->issueEnrollment($this->app, Id::of(IdType::Person, $session['person_id']), 'again');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->register($key, $session['session_id'], ['enrollment' => $first['enrollment']]), 'a newer one voids it');
        $this->register($key, $session['session_id'], ['enrollment' => $second['enrollment']]);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->register($key, $session['session_id'], ['enrollment' => $second['enrollment']]), 'used once');

        $spare = new SoftAuthenticator(self::ORIGIN);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->register($spare, $session['session_id'], []), 'a phone code alone never adds one');
        $binding = ['action' => 'auth.passkey.register', 'session_id' => $session['session_id']];
        $p = $this->assert($key, ['purpose' => 'step_up', 'binding' => $binding, 'session_id' => $session['session_id']]);
        $added = $this->register($spare, $session['session_id'], ['passkey_grant' => $p['grant']], 'Spare key');
        self::assertCount(2, $this->auth->passkeys($this->app, Id::of(IdType::Person, $session['person_id'])));
        self::assertSame('active', $added['status']);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->register(new SoftAuthenticator(self::ORIGIN), $session['session_id'], ['passkey_grant' => $p['grant']]), 'grant used');
    }

    public function testCeremoniesRefuseReplaysOtherOriginsAndNoUserVerification(): void
    {
        [$phone, , , $key] = $this->enrolled();
        $g = $this->codeGrant($phone, self::ADMIN);
        $options = $this->auth->beginAssertion($this->app, ['purpose' => 'sign_in', 'binding' => self::ADMIN, 'grant' => $g['grant']]);
        $answer = $key->get($options['public_key']);
        $this->auth->finishAssertion($this->app, ['challenge_id' => $options['challenge_id'], 'credential' => $answer]);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->finishAssertion($this->app, ['challenge_id' => $options['challenge_id'], 'credential' => $answer]));

        $key->origin = 'https://admin.rankini.example.evil.test';
        self::refused(ErrorCode::Unauthenticated, fn () => $this->assert($key, ['purpose' => 'sign_in', 'binding' => self::ADMIN, 'grant' => $g['grant']]));
        $key->origin = self::ORIGIN;
        $key->userVerified = false;
        self::refused(ErrorCode::Unauthenticated, fn () => $this->assert($key, ['purpose' => 'sign_in', 'binding' => self::ADMIN, 'grant' => $g['grant']]));
        $key->userVerified = true;
        $this->assert($key, ['purpose' => 'sign_in', 'binding' => self::ADMIN, 'grant' => $g['grant']]);

        $stranger = new SoftAuthenticator(self::ORIGIN);
        $stranger->credentialId = $key->credentialId; // same id, another key: the signature fails
        self::refused(ErrorCode::Unauthenticated, fn () => $this->assert($stranger, ['purpose' => 'sign_in', 'binding' => self::ADMIN, 'grant' => $g['grant']]));
        self::assertSame(0, (int) self::$hub->query("SELECT count(*) FROM auth_passkeys WHERE status <> 'active'")->fetchColumn(), 'refusals suspend nothing');
    }

    public function testACounterGoingBackSuspendsThePasskeyAndEndsItsSessions(): void
    {
        [$phone, $device, , $key, $passkey] = $this->enrolled();
        $admin = $this->adminSignIn($phone, $key, $device);
        $key->counter = 0; // a clone replays from an older counter
        $g = $this->codeGrant($phone, self::ADMIN);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->assert($key, ['purpose' => 'sign_in', 'binding' => self::ADMIN, 'grant' => $g['grant']]));
        $doc = $this->auth->passkeys($this->app, Id::of(IdType::Person, $admin['session']['person_id']))[0];
        self::assertSame(['suspended', 'clone_suspected'], [$doc['status'], $doc['status_reason']]);
        self::assertSame('revoked', $this->sessionNamed($admin['session']['session_id'])['status']);
        self::assertContains('auth.passkey_clone_suspected', $this->signals->types);
        self::assertCount(2, $this->messages->notices($phone), 'added, then suspended');
        self::refused(ErrorCode::ResourceNotFound, fn () => $this->assert($key, ['purpose' => 'sign_in', 'binding' => self::ADMIN, 'grant' => $g['grant']]));
        self::assertSame($passkey['passkey_id'], $doc['passkey_id']);
    }

    public function testRevokingAPasskeyEndsTheSessionsItStarted(): void
    {
        [$phone, $device, $sid, $key, $passkey] = $this->enrolled();
        $admin = $this->adminSignIn($phone, $key, $device);
        $binding = ['action' => 'auth.passkey.revoke', 'session_id' => $sid, 'resource_ref' => $passkey['passkey_id']];
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->revokeOwn($this->app, $sid, $passkey['passkey_id'], 'pkg_' . str_repeat('A', 43)));
        $p = $this->assert($key, ['purpose' => 'step_up', 'binding' => $binding, 'session_id' => $sid]);
        $revoked = $this->auth->revokeOwn($this->app, $sid, $passkey['passkey_id'], $p['grant']);
        self::assertSame(['revoked', 'revoked_by_holder'], [$revoked['status'], $revoked['status_reason']]);
        self::assertSame('revoked', $this->sessionNamed($admin['session']['session_id'])['status']);
        self::assertSame('active', $this->sessionNamed($sid)['status'], 'the phone session did not use the passkey');
        self::refused(ErrorCode::InvalidTransition, fn () => $this->auth->revokePasskey($this->app, $passkey['passkey_id'], 'lost'));

        [, , , , $other] = $this->enrolled();
        $byOperator = $this->auth->revokePasskey($this->app, $other['passkey_id'], 'reported lost');
        self::assertSame('revoked_by_operator', $byOperator['status_reason']);
        $phones = self::$hub->query("SELECT count(*) FROM silokit_hub_outbox WHERE event->>'event_type' = 'PasskeyRevoked'")->fetchColumn();
        self::assertSame(2, (int) $phones);
    }

    public function testPasskeysNeedTheirConfigurationAndAPersonsPhone(): void
    {
        $this->boot(['sessions' => [['audience' => 'client', 'channel' => 'web', 'seconds' => 604800]]]); // no auth.passkeys
        self::refused(ErrorCode::ValidationFailed, fn () => $this->auth->beginRegistration($this->app, 'ses_x'));
        $this->setUp();
        self::refused(ErrorCode::ResourceNotFound, fn () => $this->auth->issueEnrollment($this->app, Id::generate(IdType::Person), 'nobody'));
    }
}
