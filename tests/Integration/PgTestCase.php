<?php

declare(strict_types=1);

namespace SiloKit\Auth\Tests\Integration;

use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;
use SiloKit\Auth\AgentAuth;
use SiloKit\Auth\AuthConfig;
use SiloKit\Auth\Keys;
use SiloKit\Auth\PhoneAuth;
use SiloKit\Auth\Tests\Doubles\CapturedMessages;
use SiloKit\Auth\Tests\Doubles\EchoResolver;
use SiloKit\Auth\Tests\Doubles\RecordedSignals;
use SiloKit\Auth\Tests\Doubles\RolePolicy;
use SiloKit\Auth\Tests\Doubles\TestClock;
use SiloKit\Core\Database\Migrator;
use SiloKit\Core\Postgres\PgHubWork;
use SiloKit\Core\Postgres\PgPersonDirectory;

/**
 * Real PostgreSQL: a throwaway Hub database with Core's Hub migrations, then module-auth's in its own
 * namespace (as Operations::migrateHubModule() runs them), and an application role without superuser.
 * module-auth runs on Core's PgHubWork and Core's PgPersonDirectory over one Hub connection, as in
 * production; Policy, delivery and Sniffer Dog are doubles that record what they were asked.
 */
#[Group('pgsql')]
abstract class PgTestCase extends TestCase
{
    protected static string $db;
    protected static string $role;
    protected static string $password;
    protected static ?\PDO $hub = null;

    protected TestClock $clock;
    protected CapturedMessages $messages;
    protected RecordedSignals $signals;
    protected RolePolicy $policy;
    protected AgentAuth $agents;
    protected EchoResolver $resolver;
    protected PhoneAuth $auth;
    protected PgPersonDirectory $persons;

    public static function setUpBeforeClass(): void
    {
        $dsn = getenv('SILOKIT_TEST_PG_DSN');
        if ($dsn === false || $dsn === '') {
            if (getenv('SILOKIT_REQUIRE_PG') === '1') {
                self::fail('SILOKIT_REQUIRE_PG is set but SILOKIT_TEST_PG_DSN is not.');
            }
            self::markTestSkipped('PostgreSQL integration tests need SILOKIT_TEST_PG_DSN.');
        }
        $suffix = bin2hex(random_bytes(4));
        self::$db = "silokit_authhub_{$suffix}";
        self::$role = "silokit_authapp_{$suffix}";
        self::$password = bin2hex(random_bytes(12));
        $root = self::connect($dsn, (string) getenv('SILOKIT_TEST_PG_USER'), (string) getenv('SILOKIT_TEST_PG_PASSWORD'));
        $root->exec('CREATE DATABASE ' . self::$db);
        $root->exec('CREATE ROLE ' . self::$role . " LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD '" . self::$password . "'");
        $admin = self::connect(self::withDb($dsn, self::$db), (string) getenv('SILOKIT_TEST_PG_USER'), (string) getenv('SILOKIT_TEST_PG_PASSWORD'));
        (new Migrator())->migrate($admin, \dirname(__DIR__, 2) . '/vendor/silokit/module-core/database/migrations/hub');
        (new Migrator())->migrate($admin, \dirname(__DIR__, 2) . '/database/migrations/hub', 'module:auth');
        $admin->exec('GRANT USAGE ON SCHEMA public TO ' . self::$role);
        $admin->exec('GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO ' . self::$role);
        $admin->exec('GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ' . self::$role);
        $admin->exec('GRANT DELETE ON auth_recovery_emails TO ' . self::$role); // removal deletes it (D54)
        $admin->exec('GRANT DELETE ON auth_phone_matches TO ' . self::$role); // limit rows older than two days (D66)
        // PERSON erasure (D68) deletes the PERSON's rows.
        $admin->exec('GRANT DELETE ON auth_passkey_grants, auth_passkey_challenges, auth_passkey_sessions, auth_refresh_tokens, auth_sessions, auth_passkeys,
            auth_passkey_handles, auth_passkey_enrollments, auth_devices, auth_recoveries, auth_phone_bindings TO ' . self::$role);
        // D73: refresh tokens rotate, codes and delegations go with the PERSON, minute counts older than an hour go.
        $admin->exec('GRANT DELETE ON auth_agent_codes, auth_agent_refresh_tokens, auth_delegations, auth_agent_usage TO ' . self::$role);
        self::$hub = self::connect(self::withDb($dsn, self::$db), self::$role, self::$password);
    }

    public static function tearDownAfterClass(): void
    {
        if (!isset(self::$db)) {
            return;
        }
        self::$hub = null;
        $root = self::connect((string) getenv('SILOKIT_TEST_PG_DSN'), (string) getenv('SILOKIT_TEST_PG_USER'), (string) getenv('SILOKIT_TEST_PG_PASSWORD'));
        $root->exec('DROP DATABASE IF EXISTS ' . self::$db . ' WITH (FORCE)');
        $root->exec('DROP ROLE IF EXISTS ' . self::$role);
    }

    protected function setUp(): void
    {
        $this->boot();
    }

    /** @param array<string, mixed> $config */
    protected function boot(array $config = []): void
    {
        $this->clock ??= new TestClock();
        $this->messages ??= new CapturedMessages();
        $this->signals ??= new RecordedSignals();
        $this->policy ??= new RolePolicy(['marshal' => ['START_RECOVERY', 'READ'], 'rank_admin' => ['APPROVE', 'READ']]);
        $this->resolver ??= new EchoResolver();
        $hub = static fn (): \PDO => self::$hub;
        $this->persons = new PgPersonDirectory($hub, $this->resolver, $this->policy, $this->clock);
        $authConfig = AuthConfig::from($config + [
            'policy' => ['code_length' => 4, 'max_attempts' => 3],
            'sessions' => [['audience' => 'client', 'channel' => 'whatsapp', 'seconds' => 2592000],
                ['audience' => 'client', 'channel' => 'web', 'seconds' => 604800], ['audience' => 'admin', 'channel' => 'web', 'seconds' => 28800]],
            'agents' => ['per_delegation_minute' => 5, 'scopes' => [
                ['scope' => 'shop:orders.read', 'consent_text' => 'See your orders', 'covers' => [['action' => 'READ', 'resource_type' => 'order']]],
                ['scope' => 'shop:orders.write', 'consent_text' => 'Place orders for you', 'covers' => [['action' => 'CREATE', 'resource_type' => 'order'],
                    ['action' => 'CANCEL', 'resource_type' => 'order']]],
            ]],
        ]);
        $keys = new Keys(str_repeat('k', 32));
        $this->auth = new PhoneAuth(new PgHubWork($hub, $this->clock), $this->policy, $this->messages, $this->persons, $this->signals, $this->clock,
            $keys, $authConfig);
        $this->agents = new AgentAuth(new PgHubWork($hub, $this->clock), $this->policy, $this->signals, $this->clock, $keys, $authConfig);
    }

    protected static function connect(string $dsn, string $user, string $password): \PDO
    {
        return new \PDO($dsn, $user, $password, [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION, \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC]);
    }

    protected static function withDb(string $dsn, string $db): string
    {
        return preg_match('/dbname=[^;]*/', $dsn) === 1 ? (string) preg_replace('/dbname=[^;]*/', "dbname={$db}", $dsn) : "{$dsn};dbname={$db}";
    }
}
