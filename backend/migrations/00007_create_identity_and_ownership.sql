-- +goose Up
-- Reserved IDs keep legacy rows usable until bootstrap provisioning adopts this
-- organisation and administrator. Defaults also preserve compatibility while
-- ownership-aware repository APIs are introduced in the next phase.
CREATE TABLE organisations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT organisations_name_valid CHECK (char_length(name) BETWEEN 1 AND 200),
    CONSTRAINT organisations_timestamp_order CHECK (updated_at >= created_at)
);

CREATE UNIQUE INDEX organisations_name_unique ON organisations (lower(name));

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisations(id) ON DELETE RESTRICT,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    disabled_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT users_email_valid CHECK (
        char_length(email) BETWEEN 3 AND 254
        AND email = lower(email)
        AND email !~ '[[:space:][:cntrl:]]'
    ),
    CONSTRAINT users_display_name_valid CHECK (char_length(display_name) BETWEEN 1 AND 200),
    CONSTRAINT users_password_hash_valid CHECK (char_length(password_hash) BETWEEN 1 AND 1024),
    CONSTRAINT users_role_valid CHECK (role IN ('admin', 'member')),
    CONSTRAINT users_timestamp_order CHECK (updated_at >= created_at)
);

CREATE UNIQUE INDEX users_email_unique ON users (lower(email));
CREATE INDEX users_organisation_idx ON users (organisation_id, created_at, id);

CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL,
    csrf_token_hash BYTEA NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT sessions_token_hash_unique UNIQUE (token_hash),
    CONSTRAINT sessions_token_hash_length CHECK (octet_length(token_hash) = 32),
    CONSTRAINT sessions_csrf_hash_length CHECK (octet_length(csrf_token_hash) = 32),
    CONSTRAINT sessions_expiry_valid CHECK (expires_at > created_at),
    CONSTRAINT sessions_last_seen_valid CHECK (last_seen_at >= created_at)
);

CREATE INDEX sessions_user_idx ON sessions (user_id, expires_at DESC);
CREATE INDEX sessions_active_expiry_idx ON sessions (expires_at) WHERE revoked_at IS NULL;

CREATE TABLE audit_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organisation_id UUID NOT NULL REFERENCES organisations(id) ON DELETE RESTRICT,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    subject_type TEXT,
    subject_id TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT audit_events_action_valid CHECK (
        char_length(action) BETWEEN 1 AND 128
        AND action ~ '^[a-z0-9][a-z0-9._-]*$'
    ),
    CONSTRAINT audit_events_subject_type_valid CHECK (
        subject_type IS NULL OR (
            char_length(subject_type) BETWEEN 1 AND 64
            AND subject_type ~ '^[a-z0-9][a-z0-9._-]*$'
        )
    ),
    CONSTRAINT audit_events_subject_id_valid CHECK (
        subject_id IS NULL OR char_length(subject_id) BETWEEN 1 AND 256
    ),
    CONSTRAINT audit_events_metadata_valid CHECK (
        jsonb_typeof(metadata) = 'object' AND octet_length(metadata::text) <= 16384
    )
);

CREATE INDEX audit_events_organisation_time_idx
    ON audit_events (organisation_id, occurred_at DESC, id DESC);
CREATE INDEX audit_events_actor_time_idx
    ON audit_events (actor_user_id, occurred_at DESC, id DESC)
    WHERE actor_user_id IS NOT NULL;

INSERT INTO organisations (id, name)
VALUES ('00000000-0000-4000-8000-000000000001', 'WebGuard Legacy');

-- This deliberately unusable password value is atomically replaced by
-- bootstrap-admin provisioning before authentication is enabled.
INSERT INTO users (id, organisation_id, email, display_name, password_hash, role)
VALUES (
    '00000000-0000-4000-8000-000000000002',
    '00000000-0000-4000-8000-000000000001',
    'bootstrap-pending@invalid.invalid',
    'Bootstrap administrator pending',
    'bootstrap-pending',
    'admin'
);

ALTER TABLE targets
    ADD COLUMN organisation_id UUID NOT NULL
        DEFAULT '00000000-0000-4000-8000-000000000001'
        REFERENCES organisations(id) ON DELETE RESTRICT,
    ADD COLUMN owner_user_id UUID NOT NULL
        DEFAULT '00000000-0000-4000-8000-000000000002'
        REFERENCES users(id) ON DELETE RESTRICT;

CREATE INDEX targets_organisation_created_idx
    ON targets (organisation_id, created_at DESC, id DESC);
CREATE INDEX targets_owner_created_idx
    ON targets (owner_user_id, created_at DESC, id DESC);

ALTER TABLE scans
    ADD COLUMN organisation_id UUID NOT NULL
        DEFAULT '00000000-0000-4000-8000-000000000001'
        REFERENCES organisations(id) ON DELETE RESTRICT,
    ADD COLUMN owner_user_id UUID NOT NULL
        DEFAULT '00000000-0000-4000-8000-000000000002'
        REFERENCES users(id) ON DELETE RESTRICT;

CREATE INDEX scans_organisation_created_idx
    ON scans (organisation_id, created_at DESC, id DESC);
CREATE INDEX scans_owner_created_idx
    ON scans (owner_user_id, created_at DESC, id DESC);

-- +goose Down
DROP INDEX scans_owner_created_idx;
DROP INDEX scans_organisation_created_idx;
ALTER TABLE scans DROP COLUMN owner_user_id, DROP COLUMN organisation_id;

DROP INDEX targets_owner_created_idx;
DROP INDEX targets_organisation_created_idx;
ALTER TABLE targets DROP COLUMN owner_user_id, DROP COLUMN organisation_id;

DROP TABLE audit_events;
DROP TABLE sessions;
DROP TABLE users;
DROP TABLE organisations;
