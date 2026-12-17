-- Passkeys (D65, amendment v12.1.28): a PERSON's WebAuthn credentials, the ceremonies that make and use them,
-- the grants they give, operators' enrollment grants, and which sessions a passkey started. In the Hub, beside
-- phones, devices and sessions: sign-in is Hub-wide (D52). Credential ids, public keys, counters and user handles
-- never leave these tables; grants and challenges are kept only as keyed hashes.

-- The random 32-byte user handle given to authenticators for a PERSON: never the phone or the person_id.
CREATE TABLE auth_passkey_handles (
    person_id   text        PRIMARY KEY CHECK (person_id ~ '^per_[0-9A-HJKMNP-TV-Z]{26}$'),
    user_handle bytea       NOT NULL UNIQUE CHECK (octet_length(user_handle) = 32),
    created_at  timestamptz NOT NULL
);

CREATE TABLE auth_passkeys (
    passkey_id      text        PRIMARY KEY CHECK (passkey_id ~ '^pky_[0-9A-HJKMNP-TV-Z]{26}$'),
    person_id       text        NOT NULL REFERENCES auth_passkey_handles (person_id),
    rp_id           text        NOT NULL CHECK (char_length(rp_id) BETWEEN 1 AND 253),
    credential_id   bytea       NOT NULL CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    public_key      bytea       NOT NULL,                      -- the COSE key, as the authenticator gave it
    algorithm       integer     NOT NULL CHECK (algorithm IN (-8, -7, -257)),
    sign_count      bigint      NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    name            text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    backup_eligible boolean     NOT NULL,
    backed_up       boolean     NOT NULL,
    transports      jsonb       NOT NULL DEFAULT '[]'::jsonb,
    status          text        NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
    status_reason   text        NULL CHECK (status_reason IN ('clone_suspected', 'revoked_by_holder', 'revoked_by_operator')),
    created_at      timestamptz NOT NULL,
    last_used_at    timestamptz NULL,
    ended_at        timestamptz NULL,
    UNIQUE (rp_id, credential_id),                             -- a credential is registered once per relying party
    CHECK ((status = 'active') = (status_reason IS NULL))
);
CREATE INDEX auth_passkeys_person ON auth_passkeys (person_id, status);

-- One registration or assertion ceremony: its challenge as a keyed hash, used once, for one purpose and binding.
CREATE TABLE auth_passkey_challenges (
    challenge_id   text        PRIMARY KEY CHECK (challenge_id ~ '^pkc_[0-9A-HJKMNP-TV-Z]{26}$'),
    ceremony       text        NOT NULL CHECK (ceremony IN ('register', 'assert')),
    person_id      text        NOT NULL CHECK (person_id ~ '^per_[0-9A-HJKMNP-TV-Z]{26}$'),
    session_id     text        NULL REFERENCES auth_sessions (session_id),
    purpose        text        NULL CHECK (purpose IN ('sign_in', 'step_up')),
    binding_digest text        NULL CHECK (binding_digest ~ '^sha256:[0-9a-f]{64}$'),
    challenge_hash text        NOT NULL CHECK (challenge_hash ~ '^hmac-sha256:[0-9a-f]{64}$'),
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz NULL,
    created_at     timestamptz NOT NULL,
    CHECK ((ceremony = 'register') = (session_id IS NOT NULL AND purpose IS NULL)),
    CHECK ((ceremony = 'assert') = (purpose IS NOT NULL AND binding_digest IS NOT NULL))
);

-- What a valid assertion gives: single-use, 120 seconds, for the ceremony's purpose and binding.
CREATE TABLE auth_passkey_grants (
    token_hash     text        PRIMARY KEY CHECK (token_hash ~ '^hmac-sha256:[0-9a-f]{64}$'),
    passkey_id     text        NOT NULL REFERENCES auth_passkeys (passkey_id),
    person_id      text        NOT NULL,
    purpose        text        NOT NULL CHECK (purpose IN ('sign_in', 'step_up')),
    binding_digest text        NOT NULL CHECK (binding_digest ~ '^sha256:[0-9a-f]{64}$'),
    expires_at     timestamptz NOT NULL,
    consumed_at    timestamptz NULL
);

-- An operator's grant for a PERSON's first passkey: used once; a newer one voids an older unused one.
CREATE TABLE auth_passkey_enrollments (
    token_hash text        PRIMARY KEY CHECK (token_hash ~ '^hmac-sha256:[0-9a-f]{64}$'),
    person_id  text        NOT NULL CHECK (person_id ~ '^per_[0-9A-HJKMNP-TV-Z]{26}$'),
    issued_by  text        NOT NULL,
    reason     text        NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz NULL,
    voided_at  timestamptz NULL,
    created_at timestamptz NOT NULL
);
CREATE INDEX auth_passkey_enrollments_person ON auth_passkey_enrollments (person_id) WHERE used_at IS NULL AND voided_at IS NULL;

-- Sessions started with code and passkey: their method is `code_and_passkey` and their assurance
-- `phishing_resistant`. Kept beside auth_sessions because its method CHECK cannot be widened (Core's Migrator
-- refuses DROP), as D51 kept places beside configuration_versions.
CREATE TABLE auth_passkey_sessions (
    session_id text PRIMARY KEY REFERENCES auth_sessions (session_id),
    passkey_id text NOT NULL REFERENCES auth_passkeys (passkey_id)
);
CREATE INDEX auth_passkey_sessions_passkey ON auth_passkey_sessions (passkey_id);
