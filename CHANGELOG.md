# Changelog

## Unreleased (0.1.0-dev)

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
