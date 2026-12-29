# Changelog

## Unreleased (0.1.0-dev)

- **Fix: a delegation's expiry is kept in whole seconds**, as its `created_at` is. An expiry with microseconds exactly
  `max_days` ahead (the bundle's consent at 30 days) broke the table's 30-day check and failed with a 500. 50/50.

- **D73: `AgentAuth::clients()`**, the Admin's agent list (AG1, AG7): newest first, optionally of one status, each with the
  people holding a live delegation and its last use; Policy READ on `auth_agent_client`. 49/49 on PostgreSQL 16.

- **D73: `AgentAuth::scopes()` and `maxDays()`** from `auth.agents`, for the consent page. 48/48 on PostgreSQL 16.

- **Agents acting for a person (D73 AG1–AG8, contracts `9e02415`).** Module 0.6.0, capability `auth.agents`
  (`AgentDelegations` 0.1.0), new class `AgentAuth`, Hub migration `0004_agent_delegations`. Agents register
  themselves as public clients with https redirects and start unverified; blocking one ends every delegation it
  holds. The person consents on the application's own page and gets a single-use code bound to PKCE S256 and the
  redirect (60 s by default). Delegations last at most `auth.agents.max_days` (≤ 30) and are checked live by
  `verifyAgentAccess`, which returns the claims and a `PolicyDelegation` for `SiloContext::forAgent()`. Agent tokens
  have audience and channel `agent`, `amr` `delegated`, `act` {client, dlg} and `scp`; refresh tokens rotate, and an
  old one ends the chain. A code used twice stops what it issued from refreshing. Requests are counted per
  delegation and per client by the minute (RATE_LIMITED). Every bad code, verifier or token is the same
  UNAUTHENTICATED. Erasure deletes the PERSON's delegations with their codes and refresh tokens. Config: `auth.agents`
  declares the application's scopes (`<app>:<name>`, consent text, covers; never-delegable covers refused); without
  it agents are off. *Setup:* the role needs DELETE on `auth_agent_codes`, `auth_agent_refresh_tokens`,
  `auth_delegations`, `auth_agent_usage`. Policy actions: REGISTER, READ, SET_STATUS (sensitive) on
  `auth_agent_client`; DELEGATE, EXCHANGE, REFRESH, VERIFY, READ, REVOKE_OWN, REVOKE on `auth_delegation`. 48/48 on
  PostgreSQL 16.

- Manifest: requires `communications` `^0.2` (0.2.0 adds the D68 eraser; `^0.1` no longer matched it).

- **Phones erased last (D68, contracts `6bd431b`).** Module 0.5.0. The Hub step now retires the PERSON's phone
  bindings instead of deleting them: they no longer sign in or receive messages, and the phone may be bound again
  at once. The bindings and the recovery email are reported as retained. `AuthFinalEraser` (scope `hub_final`)
  deletes them once every Silo is erased. `AuthModule` implements `ErasureAddresses` through
  `PhoneAuth::erasureAddresses`: every phone bound, as `sms` and `whatsapp`, and the recovery email, for Core to give
  the Silo erasers. Needs module-core `ecb92b8`. 40/40 (PostgreSQL included).

- **PERSON erasure (D68, contracts pinned at `7ddaec7`).** Module 0.4.0, manifest `personal_data: true`;
  `AuthModule` provides `AuthPersonEraser` (Hub scope, rule authentication.erasure): the PERSON's phone bindings,
  recovery email, recoveries, devices, sessions and refresh tokens, passkeys with their user handle, passkey
  challenges, grants, enrollments and session links, and the phone matches they asked, deleted in foreign-key order;
  safe to repeat. *Setup:* the role needs DELETE on `auth_passkey_grants`, `auth_passkey_challenges`,
  `auth_passkey_sessions`, `auth_refresh_tokens`, `auth_sessions`, `auth_passkeys`, `auth_passkey_handles`,
  `auth_passkey_enrollments`, `auth_devices`, `auth_recoveries`, `auth_phone_bindings`. Needs module-core `1ed845f`
  (manifests with `personal_data`). PostgreSQL-tested (40/40).

- **Phone match (D66, contracts amendment v12.1.32, authentication 0.4.0, pinned at `7ecf939`).** Module 0.3.0;
  `auth.phone` 0.3.0. `PhoneAuth::matchPhone` answers which of the caller's candidate PERSONs holds a phone, or null:
  only an active binding, only a candidate, and only a PERSON with a PERSONA in the caller's Silo. A non-candidate's
  phone is answered like an unknown one. Policy action `MATCH_PHONE` on `auth_phone` with `purpose` and
  `candidate_count`.
  - Hub migration `hub/0003_phone_matches.sql`: one row per admitted match (fingerprint, asker, purpose; never the phone
    or the answer), deleted after two days. Limits `phone_match_per_asker_hour` (20), `phone_match_per_phone_hour`
    (30) and `phone_match_per_silo_hour` (2000) in `auth.limits`; checked before the match, refusals not counted;
    the Silo limit also signals `auth.phone_match_burst`. Audited with the fingerprint and the answer.
  - *Setup:* grant SELECT, INSERT, DELETE on `auth_phone_matches` (and its sequence). PostgreSQL-tested (39/39).

- **Passkeys (D65, contracts amendment v12.1.28, authentication 0.3.0, pinned at `8f0706d`).** `PhoneAuth` implements
  `Authentication\Passkeys` (trait `PasskeyCeremonies`); `AuthModule::$passkeys`; capability `auth.passkeys`.
  - Hub migration `hub/0002_passkeys.sql`: user handles, passkeys, ceremonies (challenges kept as keyed hashes),
    passkey grants, operator enrollments, and `auth_passkey_sessions` (which sessions a passkey started; the session
    row keeps `code`, its method reads `code_and_passkey` through this table).
  - WebAuthn registration and assertion checks in `Passkey\Ceremony` over a strict CBOR subset (`Passkey\Cbor`);
    signatures by `web-auth/cose-lib`. Matches the contracts reference on every vector.
  - `auth.sessions[].assurance` (`phishing_resistant` refuses the phone alone with `ASSURANCE_REQUIRED`, before any
    grant is used); `startSession` takes `passkey_grant`. `auth.passkeys` {rp_id, rp_name, origins, enrollment_ttl}.
  - A counter going back suspends the passkey (`clone_suspected`), ends its sessions (reason `administrative`) and
    signals `auth.passkey_clone_suspected`. Events PasskeyRegistered, PasskeyRevoked, PasskeySuspended; texts
    `passkey_added`, `passkey_revoked`, `passkey_suspended`.
  - *Setup:* grant SELECT, INSERT, UPDATE on the `auth_passkey_*` tables. New dependencies `web-auth/cose-lib` ^4.8.2,
    `spomky-labs/cbor-php` ^3.4.3 and `spomky-labs/pki-framework` ^1.6.4 (the earlier releases have advisories).
  PostgreSQL-tested with a software authenticator (37/37).

- **A PERSON's phone for module-communications (D62).** `PhoneAuth` implements `Authentication\PersonPhones`:
  `phoneOf` opens the active binding's phone for `sms` or `whatsapp` (null when none), `holdsPersona` asks Core's
  PERSON directory as the caller (false where its Policy may not read PERSONAs). `AuthModule::$personPhones`;
  capability `auth.person_phones`. Contracts pinned at `add8ae8`. PostgreSQL test included (28/28).
- `auth.assertion_principals.<channel>` takes one service principal id or a list (D52 A7, for D60). Service principals
  belong to one Silo, so a deployment with a Silo per country names each country's integration principal; each
  asserts only in its own Silo. Found building Rankini's WhatsApp handler (two countries).

- **Recovery email read, replace, remove (D54).** Contracts pinned at `1a1a15e` (`authentication` 0.2.0).
  - `recoveryEmail()` reads it back masked (Policy READ on `auth_recovery_email`), `RESOURCE_NOT_FOUND` when none.
  - `setRecoveryEmail()` replacing an existing email needs a `step_up` grant bound to the same action and
    session; the old email is told (`email_changed`) and `RecoveryEmailChanged` is published.
  - `removeRecoveryEmail()` needs a `step_up` grant bound `auth.recovery_email.remove`; the email is told
    (`email_removed`), deleted, audited, and `RecoveryEmailRemoved` is published.
  - *Setup:* the module's role needs DELETE on `auth_recovery_emails`. Texts gain `email_changed` and `email_removed`.
  PostgreSQL-tested.

- **First version (D52, contracts amendment v12.1.19, authentication 0.1.0, pinned at `29483fd`).**
  - Phone challenges for five purposes, unbiased codes, attempts, blocks, locks and sliding-window limits.
  - Purpose-bound grants consumed once.
  - Sessions with HS256 access tokens and rotating refresh tokens; reusing an old one revokes the session.
  - Devices with "was it you?" in notify and hold modes, and suspicious sign-ins.
  - The PERSON is created on first sign-in (auth_ref `silokit.phone`, subject `aus_<ULID>`).
  - Sessions started from a channel's assertion.
  - Recovery by email, or attested and approved, before a deadline.
  - Records in the Hub (migration `hub/0001_auth.sql`), Hub audit and Hub events, codes through
    module-communications.
  - Integration suite on PostgreSQL 16 (11 Dec 2026): 20 tests pass. Unit and conformance: 7 pass.
  - Needs module-core-contracts `8aae88a` and module-core `5e2df33`.
