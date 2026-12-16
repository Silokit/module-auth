<?php

declare(strict_types=1);

namespace SiloKit\Auth;

use SiloKit\Contracts\Authentication\AuthenticationRules as Rules;
use SiloKit\Contracts\Error\ContractViolation;

/**
 * module-auth's configuration (the `auth` section), checked at boot against the contract's bounds (rule
 * authentication.challenge-limits). Values not given take these defaults:
 *   policy: contracts authentication/code-policy;
 *   limits: contracts authentication/limits;
 *   sessions: [{audience, channel, seconds}] — the only audiences and channels a session may have, so an
 *             audience left out of a channel cannot sign in there (Rankini: admin on web only);
 *   assertion_principals: {channel: service principal id, or a list of them} — who may assert a phone on that
 *             channel (A7). Service principals belong to one Silo, so a deployment with several Silos names
 *             one per Silo; each asserts only in its own;
 *   access_kid: the key id in access tokens;
 *   texts: code, new_device, recovered, email_changed, email_removed: message text with {code}, {minutes},
 *          {channel}, {email} (the masked new email) (English defaults; an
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
        'global_minute' => 1000, 'persons_per_device' => 2];
    private const LIMIT_BOUNDS = ['per_target_hour' => [1, 100], 'per_target_day' => [1, 500], 'per_ip_minute' => [1, 10000],
        'per_scope_minute' => [1, 100000], 'global_minute' => [1, 1000000], 'persons_per_device' => [1, 20]];
    public const DEFAULT_TEXTS = [
        'code' => 'Your code is {code}. It expires in {minutes} minutes. Never share it with anyone.',
        'new_device' => 'New sign-in to your account on {channel}. Was this you? If not, answer NO in your app now.',
        'recovered' => 'Your account was moved to a new phone number. If this was not you, contact support at once.',
        'email_changed' => 'Your recovery email was changed to {email}. If this was not you, contact support at once.',
        'email_removed' => 'This email is no longer your account\'s recovery email. If this was not you, contact support at once.',
    ];

    /**
     * @param array<string, mixed> $policy
     * @param array<string, int> $limits
     * @param array<string, int> $sessions "<audience> <channel>" => seconds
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
    ) {
    }

    /** @param array<string, mixed> $config */
    public static function from(array $config): self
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
        foreach (\is_array($config['sessions'] ?? null) ? $config['sessions'] : [] as $s) {
            $audience = $s['audience'] ?? null;
            $channel = $s['channel'] ?? null;
            $seconds = $s['seconds'] ?? null;
            if (!\is_string($audience) || !\is_string($channel) || preg_match(Rules::NAME, $audience) !== 1 || preg_match(Rules::NAME, $channel) !== 1
                || !\is_int($seconds) || $seconds < 300 || $seconds > 7776000) {
                throw ContractViolation::validation('auth.sessions are {audience, channel, seconds} with names and 300–7776000 seconds.');
            }
            $sessions["{$audience} {$channel}"] = $seconds;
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
            throw ContractViolation::validation('auth.texts are code (with {code}), new_device, recovered, email_changed and email_removed, each 1–300 characters.');
        }

        return new self($policy, $limits, $sessions, $assertions, $kid, $texts);
    }

    public function sessionSeconds(string $audience, string $channel): ?int
    {
        return $this->sessions["{$audience} {$channel}"] ?? null;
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
