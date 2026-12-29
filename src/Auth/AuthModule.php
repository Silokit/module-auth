<?php

declare(strict_types=1);

namespace SiloKit\Auth;

use SiloKit\Contracts\Authentication\AgentDelegations;
use SiloKit\Contracts\Authentication\Passkeys;
use SiloKit\Contracts\Authentication\PersonPhones;
use SiloKit\Contracts\Authentication\PhoneAuthentication;
use SiloKit\Contracts\Communications\Messages;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identity\ErasureAddresses;
use SiloKit\Contracts\Identity\ProvidesPersonErasers;
use SiloKit\Contracts\Module\Extension;
use SiloKit\Contracts\Module\HubServices;
use SiloKit\Contracts\Module\Provider;
use SiloKit\Contracts\Module\Services;

/**
 * Phone sign-in as an application gets it (D52): `$kit->extension('auth')->phone`, booted by Core after
 * the security and communications modules. Its records live in the Hub (A4), so it needs Core's Hub
 * services; its codes and notices leave through module-communications (A6).
 *
 * Configuration: the `auth` section (see AuthConfig), and at runtime, from the environment or a vault
 * (vault://auth), never silokit.yaml: secrets.master, at least 32 bytes, from which every key is derived.
 * Hub migrations: database/migrations/hub, run with Operations::migrateHubModule('auth', …).
 */
final class AuthModule implements Provider, Extension, ProvidesPersonErasers, ErasureAddresses
{
    /** @param PersonPhones $personPhones a PERSON's phone for module-communications only (D62), never for an application */
    /** @param AgentDelegations $agents agents acting for a person (D73); works only when auth.agents declares the application's scopes */
    private function __construct(public readonly PhoneAuthentication $phone, public readonly PersonPhones $personPhones, public readonly Passkeys $passkeys,
        public readonly AgentDelegations $agents)
    {
    }

    public static function name(): string
    {
        return 'auth';
    }

    public static function after(): array
    {
        return ['security', 'communications'];
    }

    public static function boot(Services $services): Extension
    {
        if (!$services instanceof HubServices) {
            throw ContractViolation::validation('auth keeps its records in the Hub and needs a Core that offers Hub services.');
        }
        $communications = $services->extension('communications');
        $messages = $communications !== null && property_exists($communications, 'messages') ? $communications->messages : null;
        if (!$messages instanceof Messages) {
            throw ContractViolation::validation('auth sends its codes through the communications module: install it.');
        }
        $config = $services->config();
        $master = $config['secrets']['master'] ?? null;
        if (!\is_string($master) || \strlen($master) < 32) {
            throw ContractViolation::validation('auth needs secrets.master (at least 32 bytes, from a vault).');
        }
        unset($config['secrets']);

        $keys = new Keys($master);
        $authConfig = AuthConfig::from($config, $services->environment() !== 'production');
        $auth = new PhoneAuth($services->hubWork(), $services->ownSessionAuthorization(), $messages, $services->persons(),
            $services->signals(), $services->clock(), $keys, $authConfig);
        $agents = new AgentAuth($services->hubWork(), $services->ownSessionAuthorization(), $services->signals(), $services->clock(), $keys, $authConfig);

        return new self($auth, $auth, $auth, $agents);
    }

    /** D68: phones, emails, sessions, devices, passkeys and agent delegations go with the PERSON (rule authentication.erasure). */
    public function personErasers(): array
    {
        return [new AuthPersonEraser(), new AuthFinalEraser()];
    }

    /** D68, phones erased last: the PERSON's addresses for Silo erasers, until the final Hub step. */
    public function erasureAddresses(SiloContext $operator, Id $personId): array
    {
        return $this->personPhones instanceof PhoneAuth ? $this->personPhones->erasureAddresses($operator, $personId) : [];
    }

    /** The module's Hub migrations, for Operations::migrateHubModule('auth', …). */
    public static function hubMigrations(): string
    {
        return \dirname(__DIR__, 2) . '/database/migrations/hub';
    }
}
