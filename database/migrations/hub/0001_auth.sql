-- module-auth (D52): phone bindings, recovery emails, challenges, grants, sessions, devices and recoveries,
-- in the Hub (A4). Phones and emails are sealed and looked up by keyed fingerprint; codes, grants and
-- refresh tokens are stored only as keyed hashes (rule authentication.code-secrecy).

-- A phone change retires one row and adds another with the same subject: the subject never changes.
CREATE TABLE auth_phone_bindings (
    binding_id        bigserial   PRIMARY KEY,
    subject           text        NOT NULL CHECK (subject ~ '^aus_[0-9A-HJKMNP-TV-Z]{26}$'),
    phone_fingerprint text        NOT NULL CHECK (phone_fingerprint ~ '^hmac-sha256:[0-9a-f]{64}$'),
    phone_sealed      bytea       NOT NULL,
    masked_phone      text        NOT NULL,
    person_id         text        NULL,
    status            text        NOT NULL CHECK (status IN ('pending', 'active', 'retired')),
    verified_at       timestamptz NULL,
    retired_at        timestamptz NULL,
    blocked_until     timestamptz NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    CHECK (status = 'pending' OR person_id IS NOT NULL)
);
-- One live binding per phone (rule authentication.phone-unique); a retired one may repeat.
CREATE UNIQUE INDEX auth_phone_live_idx ON auth_phone_bindings (phone_fingerprint) WHERE status IN ('pending', 'active');
CREATE UNIQUE INDEX auth_phone_person_idx ON auth_phone_bindings (person_id) WHERE status = 'active';
CREATE UNIQUE INDEX auth_phone_subject_idx ON auth_phone_bindings (subject) WHERE status IN ('pending', 'active');
CREATE INDEX auth_phone_retired_idx ON auth_phone_bindings (phone_fingerprint, blocked_until) WHERE status = 'retired';

CREATE TABLE auth_recovery_emails (
    person_id         text        PRIMARY KEY,
    email_fingerprint text        NOT NULL UNIQUE CHECK (email_fingerprint ~ '^hmac-sha256:[0-9a-f]{64}$'),
    email_sealed      bytea       NOT NULL,
    masked_email      text        NOT NULL,
    verified_at       timestamptz NOT NULL
);

CREATE TABLE auth_challenges (
    challenge_id       text        PRIMARY KEY CHECK (challenge_id ~ '^chl_[0-9A-HJKMNP-TV-Z]{26}$'),
    purpose            text        NOT NULL,
    binding_digest     text        NOT NULL CHECK (binding_digest ~ '^sha256:[0-9a-f]{64}$'),
    target_kind        text        NOT NULL CHECK (target_kind IN ('phone', 'email', 'session_id', 'person_id', 'recovery_id')),
    target_ref         text        NULL,
    target_fingerprint text        NOT NULL CHECK (target_fingerprint ~ '^hmac-sha256:[0-9a-f]{64}$'),
    target_sealed      bytea       NULL,
    delivery           text        NOT NULL CHECK (delivery IN ('sms', 'email')),
    masked_recipient   text        NOT NULL,
    code_hash          text        NOT NULL CHECK (code_hash ~ '^hmac-sha256:[0-9a-f]{64}$'),
    status             text        NOT NULL CHECK (status IN ('issued', 'verified', 'failed', 'expired')),
    attempts_left      integer     NOT NULL CHECK (attempts_left BETWEEN 0 AND 5),
    silo_id            text        NOT NULL,
    ip_fingerprint     text        NULL,
    scope              text        NULL,
    expires_at         timestamptz NOT NULL,
    created_at         timestamptz NOT NULL,
    ended_at           timestamptz NULL
);
CREATE INDEX auth_challenges_target_idx ON auth_challenges (target_fingerprint, created_at);
CREATE INDEX auth_challenges_ip_idx ON auth_challenges (ip_fingerprint, created_at);
CREATE INDEX auth_challenges_scope_idx ON auth_challenges (scope, created_at);
CREATE INDEX auth_challenges_created_idx ON auth_challenges (created_at);
CREATE INDEX auth_challenges_failed_idx ON auth_challenges (target_fingerprint, ended_at) WHERE status = 'failed';

CREATE TABLE auth_grants (
    token_hash         text        PRIMARY KEY CHECK (token_hash ~ '^hmac-sha256:[0-9a-f]{64}$'),
    challenge_id       text        NOT NULL UNIQUE REFERENCES auth_challenges (challenge_id),
    purpose            text        NOT NULL,
    binding_digest     text        NOT NULL,
    expires_at         timestamptz NOT NULL,
    consumed_at        timestamptz NULL
);

-- Locks that are not failed challenges: a disowned device's person, a suspicious sign-in.
CREATE TABLE auth_locks (
    target_fingerprint text        PRIMARY KEY CHECK (target_fingerprint ~ '^hmac-sha256:[0-9a-f]{64}$'),
    locked_until       timestamptz NOT NULL,
    reason             text        NOT NULL CHECK (reason IN ('device_disowned', 'suspicious'))
);

CREATE TABLE auth_devices (
    person_id     text        NOT NULL,
    device_ref    text        NOT NULL CHECK (device_ref ~ '^hmac-sha256:[0-9a-f]{64}$'),
    status        text        NOT NULL CHECK (status IN ('pending', 'trusted', 'disowned')),
    channel       text        NOT NULL,
    first_seen_at timestamptz NOT NULL,
    last_seen_at  timestamptz NOT NULL,
    PRIMARY KEY (person_id, device_ref)
);
CREATE INDEX auth_devices_ref_idx ON auth_devices (device_ref);

CREATE TABLE auth_sessions (
    session_id         text        PRIMARY KEY CHECK (session_id ~ '^ses_[0-9A-HJKMNP-TV-Z]{26}$'),
    person_id          text        NOT NULL,
    audience           text        NOT NULL,
    channel            text        NOT NULL,
    device_ref         text        NOT NULL,
    method             text        NOT NULL CHECK (method IN ('code', 'channel_assertion')),
    status             text        NOT NULL CHECK (status IN ('pending_confirmation', 'active', 'revoked', 'expired')),
    ip_country         text        NULL,
    refresh_generation integer     NOT NULL DEFAULT 1,
    authenticated_at   timestamptz NOT NULL,
    expires_at         timestamptz NOT NULL,
    created_at         timestamptz NOT NULL,
    revoked_reason     text        NULL CHECK (revoked_reason IN ('logout', 'refresh_reuse', 'device_disowned', 'recovery', 'administrative'))
);
CREATE INDEX auth_sessions_person_idx ON auth_sessions (person_id, created_at);
CREATE INDEX auth_sessions_device_idx ON auth_sessions (person_id, device_ref);

CREATE TABLE auth_refresh_tokens (
    token_hash text    PRIMARY KEY CHECK (token_hash ~ '^hmac-sha256:[0-9a-f]{64}$'),
    session_id text    NOT NULL REFERENCES auth_sessions (session_id),
    generation integer NOT NULL,
    UNIQUE (session_id, generation)
);

CREATE TABLE auth_recoveries (
    recovery_id           text        PRIMARY KEY CHECK (recovery_id ~ '^arc_[0-9A-HJKMNP-TV-Z]{26}$'),
    person_id             text        NOT NULL,
    path                  text        NOT NULL CHECK (path IN ('self_service', 'attested')),
    status                text        NOT NULL CHECK (status IN ('requested', 'awaiting_email', 'awaiting_proof', 'awaiting_approval', 'ready', 'completed', 'rejected', 'expired')),
    new_phone_fingerprint text        NOT NULL,
    new_phone_sealed      bytea       NOT NULL,
    masked_new_phone      text        NOT NULL,
    evidence              jsonb       NOT NULL DEFAULT '[]'::jsonb,
    requested_by          text        NOT NULL,
    decided_by            text        NULL,
    deadline              timestamptz NOT NULL,
    created_at            timestamptz NOT NULL,
    completed_at          timestamptz NULL
);
CREATE INDEX auth_recoveries_person_idx ON auth_recoveries (person_id, created_at);

CREATE TABLE auth_idempotency (
    principal_id text NOT NULL,
    operation    text NOT NULL,
    key_hash     text NOT NULL,
    request_hash text NOT NULL,
    result       text NOT NULL, -- exactly as returned: a replay is byte-identical
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (principal_id, operation, key_hash)
);
