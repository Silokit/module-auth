# silokit/module-auth: Phone sign-in

> **Status: IN DEVELOPMENT ([D52](https://github.com/Silokit/docs/blob/main/decisions.md#d52), contracts amendment v12.1.19). The full suite (48 tests: unit, conformance and integration) passes on PostgreSQL 16. No real SMS provider has been tried, and WhatsApp delivery waits on module-communications (G1). Not released.**

| | |
| --- | --- |
| **Module ID** | `auth` (`$kit->extension('auth')->phone`) |
| **Composer** | `silokit/module-auth` |
| **Contracts** | domain `authentication` 0.1.0 (preliminary, gate 4); rules `authentication.*`; operations under `/auth` |
| **Records** | in the Hub (D52 A4): one person, one phone, across every Silo |
| **Needs** | module-core (`HubServices`), module-communications (code delivery) |
| **Status** | IN DEVELOPMENT, 0.1.0-dev, not released |

## 1. Purpose

Sign people in with their phone number and a one-time code. Keep their sessions and devices, ask "was it you?" on a new device, and move an account to a new number when the old one is lost.

## 2. What it does

- **Challenges** for a purpose (`sign_in`, `change_phone`, `confirm_action`, `recovery_email`, `recovery_new_phone`). Codes are drawn without bias, hashed with the challenge id and sent through module-communications. A challenge allows 3 attempts. Wrong codes block the target and then lock it, and sliding-window limits apply per target, per IP, per scope and globally.
- **Grants**: a verified code gives a short-lived grant bound to one purpose and one action (binding digest). The grant is consumed once, atomically.
- **Sessions** per audience and channel, with HS256 access tokens and rotating refresh tokens. Presenting an old refresh token revokes the session.
- **Devices**: a new device leads to a notice ("notify" mode) or a held session ("hold" mode) until another trusted session answers. A suspicious sign-in, from an untrusted device in a country unlike the recent ones, is always held.
- **The PERSON**: the first sign-in creates it in the Hub with auth_ref `silokit.phone` and an opaque subject `aus_<ULID>`. The subject does not change when the phone does.
- **Recovery**: by a proven recovery email, or attested by one person and approved by another before a deadline. The new phone then proves itself with a code.
- **Recovery email** (D54): set with a code sent to it; read back masked (`recoveryEmail`); replacing or removing it also takes a code to the phone (`step_up`), and the old email is told. A removed email is deleted.
- **Passkeys** (D65, WebAuthn L3): a PERSON's passkeys are a second factor beside the phone, never instead of it. A session pair may need `assurance: phishing_resistant`; then only the code **and** a passkey sign in (method `code_and_passkey`), and the phone alone gets `ASSURANCE_REQUIRED` before its grant is used. The first passkey needs an operator's enrollment (`issueEnrollment`, given to the person out of band) and a phone sign-in in the last 10 minutes; later ones need one of the person's passkeys, just asserted. Attestation `none`, user verification required, ES256, Ed25519 and RS256. A signature counter going backwards suspends the passkey and ends the sessions it started. Every change is told to the phone.
- **Phone match** (D66): `matchPhone` tells a caller which of its own candidate PERSONs holds a phone, or null. Only an active binding, only a candidate, only a PERSON with a PERSONA in the caller's Silo; a non-candidate's phone is answered as unknown, so it cannot find strangers. Limited per asker, per phone and per Silo per hour (`phone_match_*` in `limits`); the Silo limit also signals `auth.phone_match_burst`.
- **Agents acting for a person** (D73, `$kit->extension('auth')->agents`): outside AI agents register as public clients and start unverified; the Admin may verify or block one, and blocking ends every delegation it holds. The person consents on the application's page to some of the application's scopes (`<app>:<name>`) for at most `max_days` (≤ 30); the agent gets a single-use code bound to PKCE S256 and its redirect, then an access token (audience and channel `agent`, `amr` `delegated`, `act` {client, dlg}, `scp`) and a rotating refresh token. `verifyAgentAccess` checks the delegation live and returns a `PolicyDelegation` for the agent's `SiloContext`, so Policy refuses actions outside the scopes and the never-delegable ones. Requests are limited per delegation and per client by the minute. The person lists and revokes their delegations; erasure deletes them.
- **Secrecy**: codes, grants and tokens are never stored in clear, logged, audited, published or thrown. Phones and emails are sealed (XChaCha20-Poly1305) and kept as keyed fingerprints and masked forms.

## 3. Install and set up

```bash
composer require silokit/module-auth
```

Run its Hub migrations once, after Core's:

```php
$operations->migrateHubModule('auth', \SiloKit\Auth\AuthModule::hubMigrations());
```

Its database role needs SELECT, INSERT and UPDATE on its Hub tables (including the `auth_passkey_*` ones), DELETE on `auth_recovery_emails` (removing a recovery email deletes it, D54), and DELETE on `auth_phone_matches` (match counts older than two days, D66), and DELETE on the tables PERSON erasure empties (D68; listed in the CHANGELOG). With agents (D73), also DELETE on `auth_agent_codes`, `auth_agent_refresh_tokens`, `auth_delegations` and `auth_agent_usage`.

Configure it under `modules.auth` in `silokit.yaml`. The master secret comes from the vault (`vault://auth`, `secrets.master`, at least 32 bytes); every key is derived from it.

```yaml
modules:
  auth:
    sessions:                       # the only audience/channel pairs that may sign in
      - { audience: client, channel: web, seconds: 2592000 }
      - { audience: admin,  channel: web, seconds: 28800, assurance: phishing_resistant }   # needs passkeys
    policy: { new_device_mode: notify }   # code_length, code_ttl_seconds, max_attempts, … (contract bounds)
    limits: { per_target_hour: 5 }
    assertion_principals: { whatsapp: spn_… }   # channels allowed to assert a phone they have seen
    passkeys:                       # the relying party (rule authentication.passkey-config)
      rp_id: example.com
      rp_name: Example
      origins: [https://admin.example.com]   # https; http://localhost only outside production
      enrollment_ttl: 86400
    agents:                         # D73; without it agents are off
      scopes:                       # covers never name a never-delegable action
        - scope: shop:orders.read
          consent_text: See your orders
          covers: [{ action: READ, resource_type: shop_order }]
      max_days: 30                  # 1–30; also code_seconds (60), per_delegation_minute (60), per_client_minute (600)
    texts: { code: "Your code is {code}. It expires in {minutes} minutes." }   # also new_device, recovered, email_changed, email_removed, passkey_added, passkey_revoked, passkey_suspended
```

Policy decides every call. The resources and actions are listed in `PhoneAuthentication` (module-core-contracts). The application's integration service principal signs people in, and Policy roles decide who may attest or approve a recovery.

## 4. Use

```php
$auth = $kit->extension('auth')->phone;
$challenge = $auth->issueChallenge($svc, [
    'purpose' => 'sign_in',
    'binding' => ['action' => 'auth.sign_in', 'channel' => 'web', 'audience' => 'client'],
    'target' => ['phone' => '+27821234567'],
    'delivery' => 'sms',
], $key);
$grant = $auth->verify($svc, $challenge['challenge_id'], $code);
$signIn = $auth->startSession($svc, ['grant' => $grant['grant'], 'audience' => 'client', 'channel' => 'web', 'device_id' => $deviceId]);
$claims = $auth->verifyAccess($accessToken, 'client');   // on every request
```

Passkeys (`$kit->extension('auth')->passkeys`). The browser side is `navigator.credentials.create()/get()` with the `public_key` options returned, and posts back the credential's JSON (symfony-bundle ships a helper):

```php
$passkeys = $kit->extension('auth')->passkeys;
$enrollment = $passkeys->issueEnrollment($operator, $personId, 'new Admin');          // once, out of band
$options = $passkeys->beginRegistration($svc, $sessionId);                             // signed in by phone
$passkey = $passkeys->finishRegistration($svc, ['challenge_id' => $options['challenge_id'], 'session_id' => $sessionId,
    'name' => 'Laptop', 'credential' => $credentialJson, 'enrollment' => $enrollment['enrollment']]);

// Signing in where the pair needs phishing_resistant: the code grant first, then the passkey bound to it.
$binding = ['action' => 'auth.sign_in', 'channel' => 'web', 'audience' => 'admin'];
$options = $passkeys->beginAssertion($svc, ['purpose' => 'sign_in', 'binding' => $binding, 'grant' => $grant['grant']]);
$proof = $passkeys->finishAssertion($svc, ['challenge_id' => $options['challenge_id'], 'credential' => $credentialJson]);
$signIn = $auth->startSession($svc, ['grant' => $grant['grant'], 'passkey_grant' => $proof['grant'],
    'audience' => 'admin', 'channel' => 'web', 'device_id' => $deviceId]);

// Which of my marshals holds this phone? Policy decides MATCH_PHONE on auth_phone by purpose.
$match = $auth->matchPhone($svc, ['phone' => '+27821230001', 'candidates' => $marshalPersonIds,
    'purpose' => 'rankini:marshal_check', 'asker_person_id' => $askerPersonId]);   // ['matched_person_id' => 'per_…' or null]
```

Agents (`$kit->extension('auth')->agents`). symfony-bundle serves the registration, token and metadata endpoints and builds the agent's context; the application shows the consent page:

```php
$agents = $kit->extension('auth')->agents;
$client = $agents->registerClient($svc, ['client_name' => 'Example agent', 'redirect_uris' => ['https://agent.example/cb']]);
$scopes = $agents->scopes();                                    // what the consent page lists, with consent_text
$code = $agents->authorize($person, ['response_type' => 'code', 'client_id' => $clientId, 'redirect_uri' => $redirect,
    'scope' => ['shop:orders.read'], 'state' => $state, 'code_challenge' => $challenge, 'code_challenge_method' => 'S256'],
    $expiresAt);                                                // the person's choice, at most maxDays() ahead
$tokens = $agents->exchange($svc, $codeFromRedirect, $verifier, $clientId, $redirect);
$checked = $agents->verifyAgentAccess($svc, $accessToken);       // claims and the PolicyDelegation, on every agent request
$agents->revoke($person, $delegationId, DelegationRevokeReason::PersonRevoked);
```

## 5. Not yet

- Per-Silo or per-place policy through module-configuration: one deployment-wide policy for now.
- WhatsApp delivery of codes (module-communications sends email and SMS only).
- Notice texts in more than one language: the texts are the configured ones.

## 6. Tests

```bash
COMPOSER=composer.local.json composer install
vendor/bin/phpunit --testsuite unit,conformance
SILOKIT_TEST_PG_DSN=… SILOKIT_REQUIRE_PG=1 vendor/bin/phpunit --testsuite integration   # passkeys with a software authenticator
```
