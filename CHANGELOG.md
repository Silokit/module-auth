# Changelog

## Unreleased (0.1.0-dev)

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
