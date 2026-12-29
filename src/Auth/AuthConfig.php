<?php

declare(strict_types=1);

namespace SiloKit\Auth;

use SiloKit\Contracts\Authentication\AuthenticationRules as Rules;
use SiloKit\Contracts\Authentication\DelegationScope;
use SiloKit\Contracts\Error\ContractViolation;

/**
 * module-auth's configuration (the `auth` section), checked at boot against the contract's bounds (rule
 * authentication.challenge-limits). Values not given take these defaults:
 *   policy: contracts authentication/code-policy;
 *   limits: contracts authentication/limits;
 *   sessions: [{audience, channel, seconds, assurance?}] — the only audiences and channels a session may have, so
 *             an audience left out of a channel cannot sign in there (Rankini: admin on web only); `assurance`
 *             `phishing_resistant` makes it need a passkey (D65, rule authentication.session-assurance);
 *   passkeys: {rp_id, rp_name, origins, enrollment_ttl?} (rule authentication.passkey-config); without it, passkey
 *             ceremonies are refused. `http://localhost` only outside production;
 *   assertion_principals: {channel: service principal id, or a list of them} — who may assert a phone on that
 *             channel (A7). Service principals belong to one Silo, so a deployment with several Silos names
 *             one per Silo; each asserts only in its own;
 *   access_kid: the key id in access tokens;
 *   texts: code, new_device, recovered, email_changed, email_removed, passkey_added, passkey_revoked,
 *          passkey_suspended: message text with {code}, {minutes}, {channel}, {email} (the masked new email),
 *          {name} (the passkey's label) (English defaults; an
 *          application that renders its own languages sets them).
 * Settings per Silo or place (module-configuration) are not read yet: one policy for the deployment.
 */
final readonly class AuthConfig
{
    public const DEFAULT_POLICY = ['code_length' => 6, 'code_ttl_seconds' => 300, 'max_attempts' => 3, 'failed_block_seconds' => 600,
        'lock_after_failed_challenges' => 5, 'lock_window_seconds' => 3600, 'lock_seconds' => 900, 'grant_ttl_seconds' => 120,
        'access_ttl_seconds' => 900, 'new_device_mode' => 'notify', 'suspicious_lock_seconds' => 1800,
        'retired_phone_block_seconds' => 7776000, 'recovery_deadline_seconds' => 86400];
    public const DEFAULT_LIMITS = ['per_target_hour' => 5, 'per_target_day' => 10, 'per_ip_minute' => 20, 'per_scope_minute' => 100,
        'global_minute' => 1000, 'persons_per_device' => 2, 'phone_match_per_asker_hour' => 20, 'phone_match_per_phone_hour' => 30,
        'phone_match_per_silo_hour' => 2000];
    private const LIMIT_BOUNDS = ['per_target_hour' => [1, 100], 'per_target_day' => [1, 500], 'per_ip_minute' => [1, 10000],
        'per_scope_minute' => [1, 100000], 'global_minute' => [1, 1000000], 'persons_per_device' => [1, 20],
        'phone_match_per_asker_hour' => [1, 1000], 'phone_match_per_phone_hour' => [1, 1000], 'phone_match_per_silo_hour' => [10, 100000]];
    public const DEFAULT_TEXTS = [
        'code' => 'Your code is {code}. It expires in {minutes} minutes. Never share it with anyone.',
        'new_device' => 'New sign-in to your account on {channel}. Was this you? If not, answer NO in your app now.',
        'recovered' => 'Your account was moved to a new phone number. If this was not you, contact support at once.',
        'email_changed' => 'Your recovery email was changed to {email}. If this was not you, contact support at once.',
        'email_removed' => 'This email is no longer your account\'s recovery email. If this was not you, contact support at once.',
        'passkey_added' => 'A passkey ({name}) was added to your account. If this was not you, contact support at once.',
        'passkey_revoked' => 'A passkey ({name}) was removed from your account. If this was not you, contact support at once.',
        'passkey_suspended' => 'Your passkey ({name}) was stopped because it may have been copied. Contact support to replace it.',
    ];

    /**
     * @param array<string, mixed> $policy
     * @param array<string, int> $limits
     * @param array<string, int> $sessions "<audience> <channel>" => seconds
     * @param array<string, string> $assurance "<audience> <channel>" => the assurance it needs
     * @param ?array{rp_id: string, rp_name: string, origins: list<string>, enrollment_ttl: int} $passkeys
     * @param array<string, list<string>> $assertionPrincipals channel => the service principal ids that may assert on it
     * @param array<string, string> $texts
     */
    private function __construct(
        public array $policy,
        public array $limits,
        public array $sessions,
        public array $assertionPrincipals,
        public string $accessKid,
        public array $texts,
        public array $assurance = [],
        public ?array $passkeys = null,
        /** @var array{scopes: list<DelegationScope>, max_days: int, code_seconds: int, per_delegation_minute: int, per_client_minute: int}|null D73 */
        public ?array $agents = null,
    ) {
    }

    /** @param array<string, mixed> $config */
    public static function from(array $config, bool $testMode = false): self
    {
        $policy = array_replace(self::DEFAULT_POLICY, self::map($config, 'policy'));
        Rules::checkCodePolicy($policy);
        $limits = array_replace(self::DEFAULT_LIMITS, self::map($config, 'limits'));
        if (array_keys($limits) !== array_keys(self::DEFAULT_LIMITS)) {
            throw ContractViolation::validation('auth.limits names only ' . implode(', ', array_keys(self::DEFAULT_LIMITS)) . '.');
        }
        foreach (self::LIMIT_BOUNDS as $name => [$lo, $hi]) {
            if (!\is_int($limits[$name]) || $limits[$name] < $lo || $limits[$name] > $hi) {
                throw ContractViolation::validation("auth.limits.{$name} is an integer from {$lo} to {$hi}.");
            }
        }
        $sessions = [];
        $assurance = [];
        foreach (\is_array($config['sessions'] ?? null) ? $config['sessions'] : [] as $s) {
            $audience = $s['audience'] ?? null;
            $channel = $s['channel'] ?? null;
            $seconds = $s['seconds'] ?? null;
            if (array_diff(array_keys($s), ['audience', 'channel', 'seconds', 'assurance']) !== []
                || (isset($s['assurance']) && !\in_array($s['assurance'], ['single_factor', 'phishing_resistant'], true))) {
                throw ContractViolation::validation('auth.sessions are {audience, channel, seconds, assurance?}; assurance is single_factor or phishing_resistant.');
            }
            if (!\is_string($audience) || !\is_string($channel) || preg_match(Rules::NAME, $audience) !== 1 || preg_match(Rules::NAME, $channel) !== 1
                || !\is_int($seconds) || $seconds < 300 || $seconds > 7776000) {
                throw ContractViolation::validation('auth.sessions are {audience, channel, seconds} with names and 300–7776000 seconds.');
            }
            $sessions["{$audience} {$channel}"] = $seconds;
            if (isset($s['assurance'])) {
                $assurance["{$audience} {$channel}"] = $s['assurance'];
            }
        }
        if ($sessions === []) {
            throw ContractViolation::validation('auth.sessions names at least one audience and channel.');
        }
        $assertions = [];
        foreach (self::map($config, 'assertion_principals') as $channel => $ids) {
            $ids = \is_array($ids) ? $ids : [$ids];
            if (!\is_string($channel) || preg_match(Rules::NAME, $channel) !== 1 || $ids === [] || !array_is_list($ids)
                || array_filter($ids, static fn (mixed $id): bool => !\is_string($id) || preg_match('/^spn_[0-9A-HJKMNP-TV-Z]{26}$/D', $id) !== 1) !== []) {
                throw ContractViolation::validation('auth.assertion_principals maps a channel to a service principal id, or a list of them.');
            }
            $assertions[$channel] = array_values(array_unique($ids));
        }
        $kid = $config['access_kid'] ?? 'k1';
        if (!\is_string($kid) || preg_match('/^[A-Za-z0-9_-]{1,32}$/D', $kid) !== 1) {
            throw ContractViolation::validation('auth.access_kid is 1–32 letters, digits, - or _.');
        }
        $texts = array_replace(self::DEFAULT_TEXTS, self::map($config, 'texts'));
        if (array_keys($texts) !== array_keys(self::DEFAULT_TEXTS) || array_filter($texts, static fn ($t): bool => !\is_string($t) || $t === '' || \strlen($t) > 300) !== []
            || !str_contains($texts['code'], '{code}')) {
            throw ContractViolation::validation('auth.texts are code (with {code}), new_device, recovered, email_changed, email_removed and the passkey notices, each 1–300 characters.');
        }
        $passkeys = isset($config['passkeys']) ? Rules::checkPasskeyConfig(self::map($config, 'passkeys'), $testMode) : null;
        if ($passkeys === null && \in_array('phishing_resistant', $assurance, true)) {
            throw ContractViolation::validation('auth.sessions requires phishing_resistant somewhere, so auth.passkeys must be configured.');
        }

        return new self($policy, $limits, $sessions, $assertions, $kid, $texts, $assurance, $passkeys,
            isset($config['agents']) ? self::agents(self::map($config, 'agents')) : null);
    }

    /**
     * D73: the application's delegation scopes and the agents' limits. Without this section agents can't be delegated to.
     *
     * @param array<string, mixed> $a
     * @return array{scopes: list<DelegationScope>, max_days: int, code_seconds: int, per_delegation_minute: int, per_client_minute: int}
     */
    private static function agents(array $a): array
    {
        $out = ['max_days' => 30, 'code_seconds' => 60, 'per_delegation_minute' => 60, 'per_client_minute' => 600];
        $bounds = ['max_days' => [1, 30], 'code_seconds' => [30, 600], 'per_delegation_minute' => [1, 10000], 'per_client_minute' => [1, 100000]];
        if (array_diff(array_keys($a), ['scopes', ...array_keys($bounds)]) !== []) {
            throw ContractViolation::validation('auth.agents names scopes, ' . implode(', ', array_keys($bounds)) . '.');
        }
        foreach ($bounds as $name => [$lo, $hi]) {
            $v = $a[$name] ?? $out[$name];
            if (!\is_int($v) || $v < $lo || $v > $hi) {
                throw ContractViolation::validation("auth.agents.{$name} is an integer from {$lo} to {$hi}.");
            }
            $out[$name] = $v;
        }
        $scopes = [];
        foreach (\is_array($a['scopes'] ?? null) ? $a['scopes'] : [] as $s) {
            if (!\is_array($s) || array_diff(array_keys($s), ['scope', 'consent_text', 'covers']) !== [] || !\is_array($s['covers'] ?? null)) {
                throw ContractViolation::validation('auth.agents.scopes are {scope, consent_text, covers: [{action, resource_type}]}.');
            }
            $scope = new DelegationScope((string) ($s['scope'] ?? ''), (string) ($s['consent_text'] ?? ''), array_values($s['covers'])); // refuses never-delegable covers (AG5)
            if (isset($scopes[$scope->scope])) {
                throw ContractViolation::validation("auth.agents.scopes names {$scope->scope} twice.");
            }
            $scopes[$scope->scope] = $scope;
        }
        if ($scopes === []) {
            throw ContractViolation::validation('auth.agents.scopes declares at least one scope.');
        }

        return ['scopes' => array_values($scopes)] + $out;
    }

    public function sessionSeconds(string $audience, string $channel): ?int
    {
        return $this->sessions["{$audience} {$channel}"] ?? null;
    }

    public function sessionAssurance(string $audience, string $channel): ?string
    {
        return $this->assurance["{$audience} {$channel}"] ?? null;
    }

    /** @return array<string, mixed> */
    private static function map(array $config, string $key): array
    {
        $v = $config[$key] ?? [];
        if (!\is_array($v)) {
            throw ContractViolation::validation("auth.{$key} is a map.");
        }

        return $v;
    }
}
