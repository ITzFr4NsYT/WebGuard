-- +goose Up
CREATE TABLE targets (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL DEFAULT gen_random_uuid(),
    display_name TEXT NOT NULL,
    original_url TEXT NOT NULL,
    normalised_url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    environment TEXT NOT NULL,
    owner TEXT,
    authorisation_confirmed BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT targets_public_id_unique UNIQUE (public_id),
    CONSTRAINT targets_display_name_length CHECK (char_length(display_name) BETWEEN 1 AND 200),
    CONSTRAINT targets_original_url_length CHECK (char_length(original_url) BETWEEN 1 AND 2048),
    CONSTRAINT targets_normalised_url_length CHECK (char_length(normalised_url) BETWEEN 1 AND 2048),
    CONSTRAINT targets_hostname_length CHECK (char_length(hostname) BETWEEN 1 AND 253),
    CONSTRAINT targets_environment_length CHECK (char_length(environment) BETWEEN 1 AND 50),
    CONSTRAINT targets_owner_length CHECK (owner IS NULL OR char_length(owner) BETWEEN 1 AND 200),
    CONSTRAINT targets_authorisation_confirmed CHECK (authorisation_confirmed IS TRUE),
    CONSTRAINT targets_timestamp_order CHECK (updated_at >= created_at)
);

-- +goose Down
DROP TABLE targets;
