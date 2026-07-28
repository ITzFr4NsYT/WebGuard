-- +goose Up
CREATE TABLE tls_certificate_observations (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL DEFAULT gen_random_uuid(),
    scan_id BIGINT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    source_url TEXT NOT NULL,
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    serial_number TEXT NOT NULL,
    not_before TIMESTAMPTZ,
    not_after TIMESTAMPTZ,
    dns_names JSONB NOT NULL DEFAULT '[]'::jsonb,
    signature_algorithm TEXT NOT NULL,
    public_key_algorithm TEXT NOT NULL,
    public_key_bits INTEGER NOT NULL,
    hostname_verified BOOLEAN NOT NULL,
    chain_verified BOOLEAN NOT NULL,
    self_signed BOOLEAN NOT NULL,
    verification_status TEXT NOT NULL,
    verification_error_category TEXT,
    observed_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT tls_certificate_observations_public_id_unique UNIQUE (public_id),
    CONSTRAINT tls_certificate_observations_scan_sequence_unique UNIQUE (scan_id, sequence),
    CONSTRAINT tls_certificate_observations_sequence_valid CHECK (sequence BETWEEN 0 AND 5),
    CONSTRAINT tls_certificate_observations_source_url_valid CHECK (
        char_length(source_url) BETWEEN 1 AND 2048
        AND source_url ~ '^https://'
        AND source_url !~ '[?#]'
    ),
    CONSTRAINT tls_certificate_observations_subject_valid CHECK (
        char_length(subject) <= 1024 AND subject !~ '[[:cntrl:]]'
    ),
    CONSTRAINT tls_certificate_observations_issuer_valid CHECK (
        char_length(issuer) <= 1024 AND issuer !~ '[[:cntrl:]]'
    ),
    CONSTRAINT tls_certificate_observations_serial_valid CHECK (
        char_length(serial_number) <= 128 AND serial_number !~ '[[:cntrl:]]'
    ),
    CONSTRAINT tls_certificate_observations_validity_order CHECK (
        not_before IS NULL OR not_after IS NULL OR not_after >= not_before
    ),
    CONSTRAINT tls_certificate_observations_dns_names_valid CHECK (
        jsonb_typeof(dns_names) = 'array'
        AND jsonb_array_length(dns_names) <= 100
        AND octet_length(dns_names::text) <= 32768
    ),
    CONSTRAINT tls_certificate_observations_signature_algorithm_valid CHECK (
        char_length(signature_algorithm) <= 64 AND signature_algorithm !~ '[[:cntrl:]]'
    ),
    CONSTRAINT tls_certificate_observations_public_key_algorithm_valid CHECK (
        char_length(public_key_algorithm) <= 64 AND public_key_algorithm !~ '[[:cntrl:]]'
    ),
    CONSTRAINT tls_certificate_observations_public_key_bits_valid CHECK (
        public_key_bits BETWEEN 0 AND 1048576
    ),
    CONSTRAINT tls_certificate_observations_status_valid CHECK (
        verification_status IN ('verified', 'failed')
    ),
    CONSTRAINT tls_certificate_observations_error_valid CHECK (
        (
            verification_status = 'verified'
            AND verification_error_category IS NULL
            AND chain_verified
            AND hostname_verified
        )
        OR (
            verification_status = 'failed'
            AND verification_error_category IN (
                'hostname_mismatch',
                'untrusted_chain',
                'expired',
                'not_yet_valid',
                'malformed_certificate',
                'invalid_certificate',
                'other_verification_failure'
            )
            AND NOT chain_verified
        )
    )
);

CREATE INDEX tls_certificate_observations_scan_sequence_idx
    ON tls_certificate_observations (scan_id, sequence);

-- +goose StatementBegin
CREATE FUNCTION reject_tls_certificate_observation_update() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'historical TLS certificate observations are immutable';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER tls_certificate_observations_immutable
BEFORE UPDATE ON tls_certificate_observations
FOR EACH ROW EXECUTE FUNCTION reject_tls_certificate_observation_update();

-- +goose Down
DROP TRIGGER tls_certificate_observations_immutable ON tls_certificate_observations;
DROP FUNCTION reject_tls_certificate_observation_update();
DROP TABLE tls_certificate_observations;
