-- Phone matches (D66, amendment v12.1.32): one row per admitted match, only to count the limits per asker, per
-- phone and per Silo (rule authentication.phone-match). No phone and no answer; rows older than two days are deleted.
CREATE TABLE auth_phone_matches (
    match_id          bigserial   PRIMARY KEY,
    silo_id           text        NOT NULL CHECK (char_length(silo_id) BETWEEN 1 AND 64),
    phone_fingerprint text        NOT NULL CHECK (phone_fingerprint ~ '^hmac-sha256:[0-9a-f]{64}$'),
    asker_person_id   text        NULL CHECK (asker_person_id ~ '^per_[0-9A-HJKMNP-TV-Z]{26}$'),
    purpose           text        NOT NULL CHECK (purpose ~ '^[a-z][a-z0-9_]{0,31}:[a-z][a-z0-9_]{0,47}$'),
    created_at        timestamptz NOT NULL
);
CREATE INDEX auth_phone_matches_silo_idx ON auth_phone_matches (silo_id, created_at);
CREATE INDEX auth_phone_matches_phone_idx ON auth_phone_matches (silo_id, phone_fingerprint, created_at);
CREATE INDEX auth_phone_matches_asker_idx ON auth_phone_matches (asker_person_id, created_at) WHERE asker_person_id IS NOT NULL;
