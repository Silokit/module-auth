-- Agents acting for a person (D73, amendment v12.1.38; rule authentication.delegation). Agent clients register
-- themselves and start unverified (AG1); a person delegates on the application's own consent page (AG2); a delegation
-- lasts at most 30 days and is resolved live on every request (AG3), kept here in the Hub beside sessions (§7).
CREATE TABLE auth_agent_clients (
    agent_client_id   text        PRIMARY KEY CHECK (agent_client_id ~ '^agc_[0-9A-HJKMNP-TV-Z]{26}$'),
    client_name       text        NOT NULL CHECK (char_length(client_name) BETWEEN 1 AND 80),
    client_uri        text        NULL CHECK (client_uri ~ '^https://'),
    redirect_uris     jsonb       NOT NULL CHECK (jsonb_typeof(redirect_uris) = 'array' AND jsonb_array_length(redirect_uris) BETWEEN 1 AND 10),
    status            text        NOT NULL CHECK (status IN ('unverified', 'verified', 'blocked')),
    blocked_reason    text        NULL CHECK (char_length(blocked_reason) BETWEEN 1 AND 500),
    registered_at     timestamptz NOT NULL,
    status_changed_at timestamptz NOT NULL,
    CHECK ((status = 'blocked') = (blocked_reason IS NOT NULL))
);

CREATE TABLE auth_delegations (
    delegation_id      text        PRIMARY KEY CHECK (delegation_id ~ '^dlg_[0-9A-HJKMNP-TV-Z]{26}$'),
    person_id          text        NOT NULL CHECK (person_id ~ '^per_[0-9A-HJKMNP-TV-Z]{26}$'),
    agent_client_id    text        NOT NULL REFERENCES auth_agent_clients (agent_client_id),
    scopes             jsonb       NOT NULL CHECK (jsonb_typeof(scopes) = 'array' AND jsonb_array_length(scopes) >= 1),
    session_id         text        NOT NULL UNIQUE CHECK (session_id ~ '^ses_[0-9A-HJKMNP-TV-Z]{26}$'),
    refresh_generation integer     NOT NULL DEFAULT 0,
    created_at         timestamptz NOT NULL,
    expires_at         timestamptz NOT NULL,
    last_used_at       timestamptz NULL,
    revoked_at         timestamptz NULL,
    revoked_reason     text        NULL CHECK (revoked_reason IN ('person_revoked', 'client_blocked', 'person_erased')),
    CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '30 days')
);
CREATE INDEX auth_delegations_person_idx ON auth_delegations (person_id, created_at);
CREATE INDEX auth_delegations_client_idx ON auth_delegations (agent_client_id) WHERE revoked_at IS NULL;

-- The authorization code (AG2): single use, bound to its PKCE S256 challenge and redirect URI, short-lived.
CREATE TABLE auth_agent_codes (
    code_hash      text        PRIMARY KEY CHECK (code_hash ~ '^hmac-sha256:[0-9a-f]{64}$'),
    delegation_id  text        NOT NULL REFERENCES auth_delegations (delegation_id),
    code_challenge text        NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    redirect_uri   text        NOT NULL,
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz NULL
);

CREATE TABLE auth_agent_refresh_tokens (
    token_hash    text    PRIMARY KEY CHECK (token_hash ~ '^hmac-sha256:[0-9a-f]{64}$'),
    delegation_id text    NOT NULL REFERENCES auth_delegations (delegation_id),
    generation    integer NOT NULL,
    UNIQUE (delegation_id, generation)
);

-- AG8: requests per delegation and per client, counted by the minute; rows older than an hour are deleted.
CREATE TABLE auth_agent_usage (
    usage_key text        NOT NULL CHECK (usage_key ~ '^(dlg|agc)_[0-9A-HJKMNP-TV-Z]{26}$'),
    minute    timestamptz NOT NULL,
    requests  integer     NOT NULL,
    PRIMARY KEY (usage_key, minute)
);
