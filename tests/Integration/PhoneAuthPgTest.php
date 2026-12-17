<?php

declare(strict_types=1);

namespace SiloKit\Auth\Tests\Integration;

use Opis\JsonSchema\Validator;
use SiloKit\Auth\Tests\Doubles\Contexts;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\IdempotencyKey;
use SiloKit\Contracts\Security\SignalDecision;

/**
 * module-auth end to end on PostgreSQL (D52; rules authentication.*): sign-in and the PERSON it creates,
 * purpose-bound grants, attempts and locks, refresh rotation, new devices, recovery, limits, assertions.
 */
final class PhoneAuthPgTest extends PgTestCase
{
    private const PHONE = '+27821230001';

    private SiloContext $app;

    protected function setUp(): void
    {
        parent::setUp();
        $this->app = $this->integration();
    }

    private function integration(?string $ip = null): SiloContext
    {
        $c = Contexts::service(Id::generate(IdType::ServicePrincipal), 'SILO-RANKINI-ZA', $ip ?? '10.' . random_int(0, 255) . '.' . random_int(0, 255) . '.' . random_int(1, 254));
        $this->resolver->contexts[$c->principal->id()->value] = $c;

        return $c;
    }

    private static function key(): IdempotencyKey
    {
        return IdempotencyKey::of('k-' . bin2hex(random_bytes(10)));
    }

    private static function phone(): string
    {
        return '+2782' . random_int(1000000, 9999999);
    }

    /** @param array<string, mixed> $binding @param array<string, string> $target */
    private function grant(string $purpose, array $binding, array $target, string $to, string $delivery = 'sms'): array
    {
        $c = $this->auth->issueChallenge($this->app, ['purpose' => $purpose, 'binding' => $binding, 'target' => $target, 'delivery' => $delivery], self::key());

        return $this->auth->verify($this->app, $c['challenge_id'], $this->messages->codeFor($to));
    }

    /** @return array<string, mixed> contracts authentication/sign-in */
    private function signIn(string $phone, ?string $device = null, string $channel = 'web', string $audience = 'client', ?string $country = null): array
    {
        $device ??= 'device-' . bin2hex(random_bytes(6));
        $g = $this->grant('sign_in', ['action' => 'auth.sign_in', 'channel' => $channel, 'audience' => $audience], ['phone' => $phone], $phone);

        return $this->auth->startSession($this->app, ['grant' => $g['grant'], 'audience' => $audience, 'channel' => $channel, 'device_id' => $device]
            + ($country === null ? [] : ['ip_country' => $country]));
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

    public function testFirstSignInCreatesThePersonAndLaterSignInsFindIt(): void
    {
        $first = $this->signIn(self::PHONE);
        self::assertContract($first, 'authentication/sign-in');
        self::assertTrue($first['first_sign_in']);
        self::assertSame('active', $first['session']['status']);
        $personId = $first['session']['person_id'];

        $refs = self::$hub->prepare('SELECT provider, subject FROM silokit_auth_refs WHERE person_id = :p');
        $refs->execute(['p' => $personId]);
        $ref = $refs->fetch();
        self::assertSame('silokit.phone', $ref['provider']);
        self::assertMatchesRegularExpression('/^aus_/', $ref['subject'], 'the subject is opaque, never the number');

        $again = $this->signIn(self::PHONE);
        self::assertFalse($again['first_sign_in']);
        self::assertSame($personId, $again['session']['person_id'], 'one phone, one person');

        $claims = $this->auth->verifyAccess($again['tokens']['access']['token'], 'client');
        self::assertSame($personId, $claims['sub']);
        self::assertContract($claims, 'authentication/access-claims');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->verifyAccess($again['tokens']['access']['token'], 'admin'));
    }

    public function testNothingStoredOrPublishedCarriesTheCodeOrThePhone(): void
    {
        $phone = self::phone();
        $this->signIn($phone);
        $code = $this->messages->codeFor($phone);
        $digits = substr($phone, 1);
        foreach (['silokit_hub_outbox' => 'event', 'silokit_hub_audit_records' => 'record'] as $table => $column) {
            $all = implode("\n", self::$hub->query("SELECT {$column}::text FROM {$table}")->fetchAll(\PDO::FETCH_COLUMN));
            self::assertStringNotContainsString($digits, $all, "{$table} holds the phone");
            self::assertDoesNotMatchRegularExpression('/"' . $code . '"/', $all, "{$table} holds the code");
        }
        $rows = self::$hub->query('SELECT * FROM auth_challenges')->fetchAll();
        foreach ($rows as $r) {
            self::assertStringNotContainsString($digits, json_encode(array_map(static fn ($v) => \is_resource($v) ? '' : $v, $r)));
        }
        $sealed = self::$hub->query("SELECT count(*) FROM auth_challenges WHERE target_sealed IS NOT NULL AND status = 'verified'")->fetchColumn();
        self::assertSame(0, (int) $sealed, 'a used challenge keeps no sealed phone');
    }

    public function testWrongCodesUseAttemptsThenFailAndBlockTheTarget(): void
    {
        $phone = self::phone();
        $c = $this->auth->issueChallenge($this->app, ['purpose' => 'sign_in', 'binding' => ['action' => 'auth.sign_in', 'channel' => 'web', 'audience' => 'client'],
            'target' => ['phone' => $phone], 'delivery' => 'sms'], self::key());
        self::assertContract($c, 'authentication/challenge');
        $right = $this->messages->codeFor($phone);
        $wrong = $right === '0000' ? '1111' : '0000';
        foreach ([2, 1] as $left) {
            self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->verify($this->app, $c['challenge_id'], $wrong));
            self::assertSame($left, $this->auth->challenge($this->app, $c['challenge_id'])['attempts_left']);
        }
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->verify($this->app, $c['challenge_id'], $wrong));
        self::assertSame('failed', $this->auth->challenge($this->app, $c['challenge_id'])['status']);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->verify($this->app, $c['challenge_id'], $right), 'a failed challenge never verifies');
        self::assertContains('auth.challenge_failed', $this->signals->types);

        self::refused(ErrorCode::RateLimited, fn () => $this->auth->issueChallenge($this->app, ['purpose' => 'sign_in',
            'binding' => ['action' => 'auth.sign_in', 'channel' => 'web', 'audience' => 'client'], 'target' => ['phone' => $phone], 'delivery' => 'sms'], self::key()));
        $this->clock->advance(601);
        $this->signIn($phone);
    }

    public function testExpiredCodesExpire(): void
    {
        $phone = self::phone();
        $c = $this->auth->issueChallenge($this->app, ['purpose' => 'sign_in', 'binding' => ['action' => 'auth.sign_in', 'channel' => 'web', 'audience' => 'client'],
            'target' => ['phone' => $phone], 'delivery' => 'sms'], self::key());
        $this->clock->advance(301);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->verify($this->app, $c['challenge_id'], $this->messages->codeFor($phone)));
        self::assertSame('expired', $this->auth->challenge($this->app, $c['challenge_id'])['status']);
    }

    public function testAGrantAuthorisesOnlyTheActionItWasIssuedFor(): void
    {
        $phone = self::phone();
        $session = $this->signIn($phone)['session'];
        $binding = ['action' => 'rankini.handshake.confirm', 'resource_ref' => 'trip:TR-1042', 'amount' => ['amount' => '5000', 'currency' => 'ZAR'],
            'session_id' => $session['session_id'], 'scope' => 'rank:park-station'];
        $g = $this->grant('rankini:handshake', $binding, ['session_id' => $session['session_id']], $phone);
        self::assertContract($g, 'authentication/grant');

        foreach ([['rankini:handshake', ['amount' => ['amount' => '5001', 'currency' => 'ZAR']] + $binding],
            ['rankini:meal', $binding], ['rankini:handshake', ['resource_ref' => 'trip:TR-1043'] + $binding]] as [$purpose, $other]) {
            self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->consume($this->app, $g['grant'], $purpose, $other));
        }
        $done = $this->auth->consume($this->app, $g['grant'], 'rankini:handshake', array_reverse($binding, true));
        self::assertContract($done, 'authentication/consumed-grant');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->consume($this->app, $g['grant'], 'rankini:handshake', $binding));
    }

    public function testRefreshRotatesAndAReusedTokenRevokesTheSession(): void
    {
        $signIn = $this->signIn(self::phone());
        $first = $signIn['tokens']['refresh']['token'];
        $second = $this->auth->refresh($this->app, $first);
        self::assertContract($second, 'authentication/token-pair');
        $third = $this->auth->refresh($this->app, $second['refresh']['token']);

        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->refresh($this->app, $first));
        self::assertContains('auth.refresh_reuse', $this->signals->types);
        $s = $this->auth->sessions($this->app, Id::of(IdType::Person, $signIn['session']['person_id']))[0];
        self::assertSame(['revoked', 'refresh_reuse'], [$s['status'], $s['revoked_reason']]);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->refresh($this->app, $third['refresh']['token']), 'the whole family is gone');
    }

    public function testLogoutRevokes(): void
    {
        $signIn = $this->signIn(self::phone());
        $s = $this->auth->revoke($this->app, $signIn['session']['session_id'], 'logout');
        self::assertSame(['revoked', 'logout'], [$s['status'], $s['revoked_reason']]);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->refresh($this->app, $signIn['tokens']['refresh']['token']));
    }

    public function testANewDeviceAsksWasItYouAndNoDisownsIt(): void
    {
        $phone = self::phone();
        $home = $this->signIn($phone, 'device-home-0001');
        $thief = $this->signIn($phone, 'device-thief-001');
        self::assertSame('active', $thief['session']['status'], 'notify: usable at once');
        self::assertCount(1, $this->messages->notices($phone), '"was it you?" went to the phone');

        $answered = $this->auth->answer($this->app, $thief['session']['session_id'], false, $home['session']['session_id']);
        self::assertSame(['revoked', 'device_disowned'], [$answered['status'], $answered['revoked_reason']]);
        self::assertContains('auth.device_disowned', $this->signals->types);
        $devices = array_column($this->auth->devices($this->app, Id::of(IdType::Person, $home['session']['person_id'])), 'status', 'device_ref');
        self::assertContains('disowned', $devices);
        self::refused(ErrorCode::RateLimited, fn () => $this->signIn($phone, 'device-home-0001'), 'new sign-ins are locked for now');
    }

    public function testHoldModeKeepsANewDeviceUnusableUntilYes(): void
    {
        $this->boot(['policy' => ['code_length' => 4, 'max_attempts' => 3, 'new_device_mode' => 'hold']]);
        $phone = self::phone();
        $home = $this->signIn($phone, 'device-home-0002');
        $new = $this->signIn($phone, 'device-new-00002');
        self::assertSame('pending_confirmation', $new['session']['status']);
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->verifyAccess($new['tokens']['access']['token'], 'client'));
        self::refused(ErrorCode::PolicyDenied, fn () => $this->auth->answer($this->app, $new['session']['session_id'], true, $new['session']['session_id']));

        self::assertSame('active', $this->auth->answer($this->app, $new['session']['session_id'], true, $home['session']['session_id'])['status']);
        $tokens = $this->auth->refresh($this->app, $new['tokens']['refresh']['token']);
        self::assertSame('active', $tokens['session_status']);
        $this->auth->verifyAccess($tokens['access']['token'], 'client');
    }

    public function testASuspiciousSignInIsBlockedAndLocked(): void
    {
        $phone = self::phone();
        $this->signIn($phone, 'device-za-000003', 'web', 'client', 'ZA');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->signIn($phone, 'device-gb-000003', 'web', 'client', 'GB'));
        self::assertContains('auth.suspicious_sign_in', $this->signals->types);
        self::refused(ErrorCode::RateLimited, fn () => $this->signIn($phone, 'device-za-000003', 'web', 'client', 'ZA'));
    }

    public function testSessionsOnlyWhereConfiguredAndAdminIsItsOwnAudience(): void
    {
        $phone = self::phone();
        self::refused(ErrorCode::ValidationFailed, fn () => $this->signIn($phone, 'device-wa-000004', 'whatsapp', 'admin'));
        $admin = $this->signIn($phone, 'device-wb-000004', 'web', 'admin');
        $this->auth->verifyAccess($admin['tokens']['access']['token'], 'admin');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->verifyAccess($admin['tokens']['access']['token'], 'client'));
    }

    public function testIssueLimitsAndSnifferDog(): void
    {
        $this->boot(['limits' => ['per_target_hour' => 2]]);
        $phone = self::phone();
        $issue = fn () => $this->auth->issueChallenge($this->app, ['purpose' => 'sign_in', 'binding' => ['action' => 'auth.sign_in', 'channel' => 'web', 'audience' => 'client'],
            'target' => ['phone' => $phone], 'delivery' => 'sms'], self::key());
        $issue();
        $issue();
        self::refused(ErrorCode::RateLimited, $issue);
        $this->clock->advance(3600);
        $issue();

        $this->signals->answer = SignalDecision::Block;
        self::refused(ErrorCode::RateLimited, fn () => $this->signIn(self::phone()));
        $this->signals->answer = SignalDecision::Allow;
    }

    public function testAnIdempotentIssueReplays(): void
    {
        $phone = self::phone();
        $key = self::key();
        $request = ['purpose' => 'sign_in', 'binding' => ['action' => 'auth.sign_in', 'channel' => 'web', 'audience' => 'client'], 'target' => ['phone' => $phone], 'delivery' => 'sms'];
        $a = $this->auth->issueChallenge($this->app, $request, $key);
        $b = $this->auth->issueChallenge($this->app, $request, $key);
        self::assertSame($a, $b);
        self::assertCount(1, array_filter($this->messages->sent, static fn (array $m): bool => $m['recipient'] === $phone), 'one code sent');
        self::refused(ErrorCode::IdempotencyConflict, fn () => $this->auth->issueChallenge($this->app, ['target' => ['phone' => self::phone()]] + $request, $key));
    }

    public function testTwoPersonsPerDeviceAtMost(): void
    {
        $this->signIn(self::phone(), 'shared-device-05');
        $this->signIn(self::phone(), 'shared-device-05');
        self::refused(ErrorCode::RateLimited, fn () => $this->signIn(self::phone(), 'shared-device-05'));
    }

    public function testAChannelAssertionSignsInOnItsChannelOnly(): void
    {
        $wa = Id::generate(IdType::ServicePrincipal);
        $otherSilo = Id::generate(IdType::ServicePrincipal); // another Silo's integration principal: one per Silo
        $this->boot(['assertion_principals' => ['whatsapp' => [$otherSilo->value, $wa->value]]]);
        $webhook = Contexts::service($wa);
        $this->resolver->contexts[$wa->value] = $webhook;
        $phone = self::phone();
        $assert = fn (SiloContext $c, string $channel) => $this->auth->startSessionByAssertion($c, ['assertion' => ['channel' => $channel, 'phone' => $phone,
            'asserted_at' => $this->clock->now()->toString(), 'provider_message_ref' => 'wamid.1'], 'audience' => 'client', 'device_id' => 'whatsapp:' . $phone]);

        self::refused(ErrorCode::PolicyDenied, fn () => $assert($this->app, 'whatsapp'));
        self::refused(ErrorCode::PolicyDenied, fn () => $assert($webhook, 'web'));
        $s = $assert($webhook, 'whatsapp');
        self::assertSame(['whatsapp', 'channel_assertion'], [$s['session']['channel'], $s['session']['method']]);
        self::assertSame($s['session']['person_id'], $this->signIn($phone, 'whatsapp:' . $phone, 'whatsapp')['session']['person_id']);
        $this->resolver->contexts[$otherSilo->value] = Contexts::service($otherSilo);
        self::assertSame('channel_assertion', $assert(Contexts::service($otherSilo), 'whatsapp')['session']['method'], 'each listed principal asserts');
    }

    public function testAPersonsPhoneIsFoundForCommunicationsAndOnlyWhileBound(): void
    {
        $phone = self::phone();
        $personId = Id::of(IdType::Person, $this->signIn($phone, channel: 'whatsapp')['session']['person_id']);

        $found = $this->auth->phoneOf($this->app, $personId, 'whatsapp');
        self::assertNotNull($found);
        self::assertSame([$phone, 'whatsapp'], [$found->value(), $found->channel]);
        self::assertSame('sms', $this->auth->phoneOf($this->app, $personId, 'sms')?->channel);
        self::assertNull($this->auth->phoneOf($this->app, Id::generate(IdType::Person), 'whatsapp'), 'no such PERSON');
        self::refused(ErrorCode::ValidationFailed, fn () => $this->auth->phoneOf($this->app, $personId, 'email'));
        self::refused(ErrorCode::ValidationFailed, fn () => $this->auth->phoneOf($this->app, Id::generate(IdType::Persona), 'sms'));

        self::assertFalse($this->auth->holdsPersona($this->app, $personId), 'signed in, but no PERSONA in this Silo yet');
        self::$hub->exec("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref) VALUES
            ('SILO-RANKINI-ZA', 'tenant', 'active', 'ZA', 'Africa/Johannesburg', 'main') ON CONFLICT DO NOTHING");
        $this->persons->createPersona(new \SiloKit\Contracts\Context\AuthenticatedRequest($this->app->principal, $this->app->requestId,
            $this->app->correlationId, $this->app->security, $this->app->siloId->value), $personId, 'buyer', [], self::key());
        self::assertTrue($this->auth->holdsPersona($this->app, $personId));
        $elsewhere = Contexts::service(Id::generate(IdType::ServicePrincipal), 'SILO-RANKINI-ZW');
        $this->resolver->contexts[$elsewhere->principal->id()->value] = $elsewhere;
        self::assertFalse($this->auth->holdsPersona($elsewhere, $personId), 'a PERSONA in another Silo does not count');
        $buyer = Contexts::persona(['buyer']);
        $this->resolver->contexts[$buyer->principal->id()->value] = $buyer;
        self::assertFalse($this->auth->holdsPersona($buyer, $personId), 'a caller that may not read PERSONAs is told no');

        self::$hub->exec("UPDATE auth_phone_bindings SET status = 'retired' WHERE person_id = '{$personId->value}'");
        self::assertNull($this->auth->phoneOf($this->app, $personId, 'whatsapp'), 'a retired binding reaches no one');
    }

    public function testAttestedRecoveryMovesThePhoneAndKeepsThePerson(): void
    {
        $old = self::phone();
        $signedIn = $this->signIn($old);
        $personId = $signedIn['session']['person_id'];
        $subject = self::$hub->query("SELECT subject FROM auth_phone_bindings WHERE person_id = '{$personId}'")->fetchColumn();
        $new = self::phone();
        $marshal = Contexts::persona(['marshal']);
        $evidence = [(string) Id::generate(IdType::StorageObject)];

        self::refused(ErrorCode::PolicyDenied, fn () => $this->auth->startRecovery(Contexts::persona(['buyer']),
            ['path' => 'attested', 'person_id' => $personId, 'new_phone' => $new, 'evidence' => $evidence], self::key()));
        $r = $this->auth->startRecovery($marshal, ['path' => 'attested', 'person_id' => $personId, 'new_phone' => $new, 'evidence' => $evidence], self::key());
        self::assertContract($r, 'authentication/recovery');
        self::assertSame('awaiting_approval', $r['status']);
        self::refused(ErrorCode::InvalidTransition, fn () => $this->grant('recovery', ['action' => 'auth.recovery.complete', 'resource_ref' => $r['recovery_id']],
            ['recovery_id' => $r['recovery_id']], $new), 'no code before approval');

        $sameHuman = Contexts::persona(['rank_admin'], $marshal->principal->personId);
        self::refused(ErrorCode::PolicyDenied, fn () => $this->auth->decideRecovery($sameHuman, $r['recovery_id'], 'approve', 'Seen at the rank.'));
        self::refused(ErrorCode::PolicyDenied, fn () => $this->auth->decideRecovery(Contexts::persona(['marshal']), $r['recovery_id'], 'approve', 'Seen.'));
        self::assertSame('ready', $this->auth->decideRecovery(Contexts::persona(['rank_admin']), $r['recovery_id'], 'approve', 'ID and receipt match.')['status']);

        $g = $this->grant('recovery', ['action' => 'auth.recovery.complete', 'resource_ref' => $r['recovery_id']], ['recovery_id' => $r['recovery_id']], $new);
        $done = $this->auth->completeRecovery($this->app, $r['recovery_id'], $g['grant']);
        self::assertSame('completed', $done['status']);

        self::assertSame($subject, self::$hub->query("SELECT subject FROM auth_phone_bindings WHERE person_id = '{$personId}' AND status = 'active'")->fetchColumn(), 'the subject never changes');
        self::assertSame('revoked', $this->auth->sessions($this->app, Id::of(IdType::Person, $personId))[0]['status']);
        self::assertCount(1, $this->messages->notices($old), 'the old phone is told');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->signIn($old), 'the old phone is blocked');
        self::assertSame($personId, $this->signIn($new, 'device-new-phone')['session']['person_id'], 'same person, new phone');
    }

    public function testSelfServiceRecoveryNeedsTheEmailAndTheApplicationsProof(): void
    {
        $old = self::phone();
        $session = $this->signIn($old)['session'];
        $email = 'person' . random_int(1000, 9999) . '@example.com';
        $g = $this->grant('recovery', ['action' => 'auth.recovery_email.set', 'session_id' => $session['session_id']], ['email' => $email], $email, 'email');
        $set = $this->auth->setRecoveryEmail($this->app, $g['grant'], $session['session_id']);
        self::assertContract($set, 'authentication/recovery-email');

        $new = self::phone();
        $r = $this->auth->startRecovery($this->app, ['path' => 'self_service', 'recovery_email' => strtoupper($email), 'new_phone' => $new], self::key());
        self::assertSame(['awaiting_email', $session['person_id']], [$r['status'], $r['person_id']]);
        $ge = $this->grant('recovery', ['action' => 'auth.recovery.email', 'resource_ref' => $r['recovery_id']], ['recovery_id' => $r['recovery_id']], $email, 'email');
        self::assertSame('awaiting_proof', $this->auth->proveRecoveryEmail($this->app, $r['recovery_id'], $ge['grant'])['status']);
        self::assertSame('ready', $this->auth->recordRecoveryProof($this->app, $r['recovery_id'], true, 'last_order')['status']);
        $gp = $this->grant('recovery', ['action' => 'auth.recovery.complete', 'resource_ref' => $r['recovery_id']], ['recovery_id' => $r['recovery_id']], $new);
        $this->auth->completeRecovery($this->app, $r['recovery_id'], $gp['grant']);
        self::assertCount(1, $this->messages->notices($email), 'the recovery email is told too');

        $refused = $this->auth->startRecovery($this->app, ['path' => 'self_service', 'recovery_email' => $email, 'new_phone' => self::phone()], self::key());
        $ge2 = $this->grant('recovery', ['action' => 'auth.recovery.email', 'resource_ref' => $refused['recovery_id']], ['recovery_id' => $refused['recovery_id']], $email, 'email');
        $this->auth->proveRecoveryEmail($this->app, $refused['recovery_id'], $ge2['grant']);
        self::assertSame('rejected', $this->auth->recordRecoveryProof($this->app, $refused['recovery_id'], false, 'last_order')['status']);
    }

    /** D54: the email is read back masked; replacing or removing it takes a code to the phone and tells the old email. */
    public function testARecoveryEmailIsReadBackAndChangedOnlyWithACodeToThePhone(): void
    {
        $phone = self::phone();
        $session = $this->signIn($phone)['session'];
        $sid = $session['session_id'];
        $person = Id::of(IdType::Person, $session['person_id']);
        self::refused(ErrorCode::ResourceNotFound, fn () => $this->auth->recoveryEmail($this->app, $person));

        $first = 'first' . random_int(1000, 9999) . '@example.com';
        $set = ['action' => 'auth.recovery_email.set', 'session_id' => $sid];
        $this->auth->setRecoveryEmail($this->app, $this->grant('recovery', $set, ['email' => $first], $first, 'email')['grant'], $sid);
        $read = $this->auth->recoveryEmail($this->app, $person);
        self::assertContract($read, 'authentication/recovery-email');
        self::assertStringNotContainsString($first, json_encode($read), 'masked');
        self::assertStringStartsWith('f***@', $read['masked_email']);
        self::refused(ErrorCode::PolicyDenied, fn () => $this->auth->recoveryEmail(Contexts::persona(['buyer']), $person), 'Policy decides who reads it');

        // A signed-in browser alone cannot replace it: the new email's code is not enough once one is set.
        $second = 'second' . random_int(1000, 9999) . '@example.com';
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->setRecoveryEmail($this->app,
            $this->grant('recovery', $set, ['email' => $second], $second, 'email')['grant'], $sid));
        $remove = ['action' => 'auth.recovery_email.remove', 'session_id' => $sid];
        $removal = $this->grant('step_up', $remove, ['session_id' => $sid], $phone)['grant'];
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->setRecoveryEmail($this->app,
            $this->grant('recovery', $set, ['email' => $second], $second, 'email')['grant'], $sid, $removal), 'a step-up for removal does not replace');
        self::assertSame($read['email_fingerprint'], $this->auth->recoveryEmail($this->app, $person)['email_fingerprint'], 'unchanged');

        $replaced = $this->auth->setRecoveryEmail($this->app, $this->grant('recovery', $set, ['email' => $second], $second, 'email')['grant'], $sid,
            $this->grant('step_up', $set, ['session_id' => $sid], $phone)['grant']);
        self::assertStringStartsWith('s***@', $replaced['masked_email']);
        self::assertSame($replaced['email_fingerprint'], $this->auth->recoveryEmail($this->app, $person)['email_fingerprint']);
        $told = $this->messages->notices($first);
        self::assertCount(1, $told, 'the old email is told');
        self::assertStringContainsString($replaced['masked_email'], json_encode($told[0]['content'], JSON_UNESCAPED_UNICODE));

        // Removing: a code to the phone first, whatever the session holds.
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->removeRecoveryEmail($this->app,
            $this->grant('step_up', $set, ['session_id' => $sid], $phone)['grant'], $sid), 'a step-up for replacing does not remove');
        $gone = $this->auth->removeRecoveryEmail($this->app, $removal, $sid); // refused for replacing above, so not spent: it is for removal
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->removeRecoveryEmail($this->app, $removal, $sid), 'a grant works once');
        self::assertContract($gone, 'authentication/recovery-email-removed');
        self::refused(ErrorCode::ResourceNotFound, fn () => $this->auth->recoveryEmail($this->app, $person));
        self::assertCount(1, $this->messages->notices($second), 'the removed email is told');
        self::assertSame(0, (int) self::$hub->query("SELECT count(*) FROM auth_recovery_emails WHERE person_id = '{$person->value}'")->fetchColumn(), 'deleted');
        self::refused(ErrorCode::ResourceNotFound, fn () => $this->auth->removeRecoveryEmail($this->app,
            $this->grant('step_up', $remove, ['session_id' => $sid], $phone)['grant'], $sid), 'nothing left to remove');
        self::refused(ErrorCode::Unauthenticated, fn () => $this->auth->removeRecoveryEmail($this->app, 'grt_' . str_repeat('A', 43), $sid),
            'without a valid code nothing is said about the email');

        // Events and audit carry fingerprints, never an email.
        $events = self::$hub->query("SELECT event::text FROM silokit_hub_outbox WHERE event->>'event_type' IN ('RecoveryEmailChanged', 'RecoveryEmailRemoved')
            AND event->'data'->>'person_id' = '{$person->value}'")->fetchAll(\PDO::FETCH_COLUMN);
        self::assertCount(2, $events);
        $audit = implode("\n", self::$hub->query("SELECT record::text FROM silokit_hub_audit_records WHERE record -> 'resource' ->> 'id' = '{$person->value}'")->fetchAll(\PDO::FETCH_COLUMN));
        foreach ([$first, $second] as $email) {
            self::assertStringNotContainsString($email, implode("\n", $events) . $audit);
        }
        self::assertStringContainsString('REMOVE_RECOVERY_EMAIL', $audit);
    }

    public function testARecoveryPastItsDeadlineExpires(): void
    {
        $personId = $this->signIn(self::phone())['session']['person_id'];
        $r = $this->auth->startRecovery(Contexts::persona(['marshal']), ['path' => 'attested', 'person_id' => $personId, 'new_phone' => self::phone(),
            'evidence' => [(string) Id::generate(IdType::StorageObject)]], self::key());
        $this->clock->advance(86400);
        self::refused(ErrorCode::InvalidTransition, fn () => $this->auth->decideRecovery(Contexts::persona(['rank_admin']), $r['recovery_id'], 'approve', 'Late.'));
    }

    /** @param list<string> $candidates @return ?string the matched PERSON */
    private function match(SiloContext $caller, string $phone, array $candidates, ?string $asker = null, string $purpose = 'rankini:marshal_check'): ?string
    {
        $out = $this->auth->matchPhone($caller, ['phone' => $phone, 'candidates' => $candidates, 'purpose' => $purpose]
            + ($asker === null ? [] : ['asker_person_id' => $asker]));
        self::assertContract($out, 'authentication/phone-match');

        return $out['matched_person_id'];
    }

    public function testAPhoneMatchesOnlyACandidatesActiveBindingWithAPersonaHere(): void
    {
        [$pa, $pb, $px] = [self::phone(), self::phone(), self::phone()];
        [$a, $b, $x] = array_map(fn (string $p): string => $this->signIn($p)['session']['person_id'], [$pa, $pb, $px]);
        self::$hub->exec("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref) VALUES
            ('SILO-RANKINI-ZA', 'tenant', 'active', 'ZA', 'Africa/Johannesburg', 'main') ON CONFLICT DO NOTHING");
        foreach ([$a, $b] as $person) {
            $this->persons->createPersona(new \SiloKit\Contracts\Context\AuthenticatedRequest($this->app->principal, $this->app->requestId,
                $this->app->correlationId, $this->app->security, $this->app->siloId->value), Id::of(IdType::Person, $person), 'marshal', [], self::key());
        }

        self::assertSame($a, $this->match($this->app, $pa, [$a, $b]));
        self::assertNull($this->match($this->app, $pa, [$b]), 'its holder is not a candidate');
        self::assertNull($this->match($this->app, $px, [$a, $b]), 'a non-candidate\'s phone is answered as unknown');
        self::assertNull($this->match($this->app, $px, [$x]), 'a candidate with no PERSONA in this Silo');
        self::assertNull($this->match($this->app, self::phone(), [$a, $b]), 'a phone nobody holds');
        self::refused(ErrorCode::ValidationFailed, fn () => $this->match($this->app, $pa, [$a], purpose: 'sign_in'));
        self::refused(ErrorCode::ValidationFailed, fn () => $this->match($this->app, '0821230001', [$a]));
        $buyer = Contexts::persona(['buyer']);
        $this->resolver->contexts[$buyer->principal->id()->value] = $buyer;
        self::refused(ErrorCode::PolicyDenied, fn () => $this->match($buyer, $pa, [$a]));
        $asked = end($this->policy->asked);
        self::assertSame(['MATCH_PHONE', 'auth_phone', ['purpose' => 'rankini:marshal_check', 'candidate_count' => 1]],
            [$asked->action, $asked->resourceType, $asked->attributes]);

        // Nothing kept or audited carries the phone; the audit says what was asked and the answer.
        foreach (['silokit_hub_audit_records' => 'record', 'auth_phone_matches' => 'auth_phone_matches'] as $table => $column) {
            $all = json_encode(self::$hub->query("SELECT * FROM {$table}")->fetchAll(), JSON_THROW_ON_ERROR);
            self::assertStringNotContainsString(substr($pa, 1), $all, $table);
        }
        $audit = self::$hub->query("SELECT record::text FROM silokit_hub_audit_records WHERE record->>'action' = 'MATCH_PHONE' ORDER BY 1")->fetchAll(\PDO::FETCH_COLUMN);
        self::assertCount(5, $audit, 'every admitted call');
        self::assertNotEmpty(array_filter($audit, static fn (string $r): bool => str_contains($r, $a) && str_contains($r, 'matched')));

        // After a phone change the old number no longer matches its PERSON.
        self::$hub->exec("UPDATE auth_phone_bindings SET status = 'retired' WHERE person_id = '{$a}'");
        self::assertNull($this->match($this->app, $pa, [$a, $b]));
    }

    public function testPhoneMatchesAreLimitedPerAskerPhoneAndSilo(): void
    {
        $this->boot(['limits' => ['phone_match_per_asker_hour' => 2, 'phone_match_per_phone_hour' => 3, 'phone_match_per_silo_hour' => 10]]);
        $zw = Contexts::service(Id::generate(IdType::ServicePrincipal), 'SILO-RANKINI-ZW');
        $this->resolver->contexts[$zw->principal->id()->value] = $zw;
        $asker = Id::generate(IdType::Person)->value;
        $someone = [Id::generate(IdType::Person)->value];
        $phone = self::phone();

        $this->match($zw, $phone, $someone, $asker);
        $this->match($zw, $phone, $someone, $asker);
        self::refused(ErrorCode::RateLimited, fn () => $this->match($zw, $phone, $someone, $asker));
        $this->match($zw, $phone, $someone);
        self::refused(ErrorCode::RateLimited, fn () => $this->match($zw, $phone, $someone), 'the phone, by any asker');
        for ($i = 0; $i < 7; ++$i) {
            $this->match($zw, self::phone(), $someone);
        }
        self::assertNotContains(\SiloKit\Contracts\Authentication\AuthenticationRules::PHONE_MATCH_SIGNAL, $this->signals->types);
        self::refused(ErrorCode::RateLimited, fn () => $this->match($zw, self::phone(), $someone));
        self::assertContains(\SiloKit\Contracts\Authentication\AuthenticationRules::PHONE_MATCH_SIGNAL, $this->signals->types, 'Sniffer Dog hears the burst');
        self::assertSame(10, (int) self::$hub->query("SELECT count(*) FROM auth_phone_matches WHERE silo_id = 'SILO-RANKINI-ZW'")->fetchColumn(), 'refusals are not counted');

        // Rows older than two days go at the next match.
        self::$hub->exec("UPDATE auth_phone_matches SET created_at = created_at - interval '3 days' WHERE silo_id = 'SILO-RANKINI-ZW'");
        $this->match($zw, self::phone(), $someone);
        self::assertSame(1, (int) self::$hub->query("SELECT count(*) FROM auth_phone_matches WHERE silo_id = 'SILO-RANKINI-ZW'")->fetchColumn());
    }
}
