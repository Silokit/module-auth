# silokit/module-auth: Phone sign-in

> **Status: IN DEVELOPMENT ([D52](https://github.com/Silokit/docs/blob/main/decisions.md#d52), contracts amendment v12.1.19). 20 PostgreSQL 16 integration tests and the unit and conformance tests pass. No real SMS provider has been tried, and WhatsApp delivery waits on module-communications (G1). Not released.**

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
- **Secrecy**: codes, grants and tokens are never stored in clear, logged, audited, published or thrown. Phones and emails are sealed (XChaCha20-Poly1305) and kept as keyed fingerprints and masked forms.

## 3. Install and set up

```bash
composer require silokit/module-auth
```

Run its Hub migrations once, after Core's:

```php
$operations->migrateHubModule('auth', \SiloKit\Auth\AuthModule::hubMigrations());
```

Its database role needs SELECT, INSERT and UPDATE on its Hub tables, and DELETE on `auth_recovery_emails` (removing a recovery email deletes it, D54).

Configure it under `modules.auth` in `silokit.yaml`. The master secret comes from the vault (`vault://auth`, `secrets.master`, at least 32 bytes); every key is derived from it.

```yaml
modules:
  auth:
    sessions:                       # the only audience/channel pairs that may sign in
      - { audience: client, channel: web, seconds: 2592000 }
      - { audience: admin,  channel: web, seconds: 28800 }
    policy: { new_device_mode: notify }   # code_length, code_ttl_seconds, max_attempts, … (contract bounds)
    limits: { per_target_hour: 5 }
    assertion_principals: { whatsapp: spn_… }   # channels allowed to assert a phone they have seen
    texts: { code: "Your code is {code}. It expires in {minutes} minutes." }   # also new_device, recovered, email_changed, email_removed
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

## 5. Not yet

- Per-Silo or per-place policy through module-configuration: one deployment-wide policy for now.
- WhatsApp delivery of codes (module-communications sends email and SMS only).
- Notice texts in more than one language: the texts are the configured ones.

## 6. Tests

```bash
COMPOSER=composer.local.json composer install
vendor/bin/phpunit --testsuite unit,conformance
SILOKIT_TEST_PG_DSN=… SILOKIT_REQUIRE_PG=1 vendor/bin/phpunit --testsuite integration
```
