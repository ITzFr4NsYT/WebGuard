-- +goose Up
CREATE TABLE scan_score_snapshots (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id BIGINT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    model_version INTEGER NOT NULL,
    overall_score INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT scan_score_snapshots_scan_unique UNIQUE (scan_id),
    CONSTRAINT scan_score_snapshots_model_valid CHECK (model_version > 0),
    CONSTRAINT scan_score_snapshots_overall_valid CHECK (overall_score BETWEEN 0 AND 100)
);

CREATE TABLE scan_score_category_scores (
    snapshot_id BIGINT NOT NULL REFERENCES scan_score_snapshots(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    score INTEGER NOT NULL,
    PRIMARY KEY (snapshot_id, category),
    CONSTRAINT scan_score_category_name_valid CHECK (category IN (
        'transport_security',
        'browser_protections',
        'cookie_security',
        'cross_origin_security',
        'information_exposure',
        'tls_configuration'
    )),
    CONSTRAINT scan_score_category_score_valid CHECK (score BETWEEN 0 AND 100)
);

CREATE TABLE scan_score_deductions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    snapshot_id BIGINT NOT NULL REFERENCES scan_score_snapshots(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    root_issue TEXT NOT NULL,
    category TEXT NOT NULL,
    points INTEGER NOT NULL,
    severity TEXT NOT NULL,
    CONSTRAINT scan_score_deductions_snapshot_sequence_unique UNIQUE (snapshot_id, sequence),
    CONSTRAINT scan_score_deductions_root_unique UNIQUE (snapshot_id, root_issue),
    CONSTRAINT scan_score_deductions_sequence_valid CHECK (sequence BETWEEN 0 AND 4095),
    CONSTRAINT scan_score_deductions_root_valid CHECK (
        char_length(root_issue) BETWEEN 1 AND 128 AND root_issue ~ '^[a-z0-9][a-z0-9._-]*$'
    ),
    CONSTRAINT scan_score_deductions_category_valid CHECK (category IN (
        'transport_security',
        'browser_protections',
        'cookie_security',
        'cross_origin_security',
        'information_exposure',
        'tls_configuration'
    )),
    CONSTRAINT scan_score_deductions_points_valid CHECK (points IN (0, 3, 8, 15, 25)),
    CONSTRAINT scan_score_deductions_severity_valid CHECK (
        severity IN ('info', 'low', 'medium', 'high', 'critical')
    )
);

CREATE TABLE scan_score_deduction_rule_ids (
    deduction_id BIGINT NOT NULL REFERENCES scan_score_deductions(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    PRIMARY KEY (deduction_id, sequence),
    CONSTRAINT scan_score_rule_ids_value_unique UNIQUE (deduction_id, rule_id),
    CONSTRAINT scan_score_rule_ids_sequence_valid CHECK (sequence BETWEEN 0 AND 255),
    CONSTRAINT scan_score_rule_ids_value_valid CHECK (
        char_length(rule_id) BETWEEN 1 AND 128 AND rule_id ~ '^[a-z0-9][a-z0-9._-]*$'
    )
);

CREATE TABLE scan_score_deduction_urls (
    deduction_id BIGINT NOT NULL REFERENCES scan_score_deductions(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    affected_url TEXT NOT NULL,
    PRIMARY KEY (deduction_id, sequence),
    CONSTRAINT scan_score_urls_value_unique UNIQUE (deduction_id, affected_url),
    CONSTRAINT scan_score_urls_sequence_valid CHECK (sequence BETWEEN 0 AND 255),
    CONSTRAINT scan_score_urls_value_valid CHECK (
        char_length(affected_url) BETWEEN 1 AND 2048
        AND affected_url ~ '^https?://'
        AND affected_url !~ '[?#]'
    )
);

CREATE TABLE cookie_observations (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id BIGINT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    hop_sequence INTEGER NOT NULL,
    name TEXT NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    secure BOOLEAN NOT NULL,
    http_only BOOLEAN NOT NULL,
    same_site TEXT NOT NULL DEFAULT '',
    partitioned BOOLEAN NOT NULL,
    host_only BOOLEAN NOT NULL,
    prefix TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT cookie_observations_scan_sequence_unique UNIQUE (scan_id, sequence),
    CONSTRAINT cookie_observations_sequence_valid CHECK (sequence BETWEEN 0 AND 383),
    CONSTRAINT cookie_observations_hop_sequence_valid CHECK (hop_sequence BETWEEN 0 AND 5),
    CONSTRAINT cookie_observations_name_valid CHECK (
        char_length(name) BETWEEN 1 AND 256 AND name !~ '[[:cntrl:]]'
    ),
    CONSTRAINT cookie_observations_domain_valid CHECK (
        char_length(domain) <= 1024 AND domain !~ '[[:cntrl:]]'
    ),
    CONSTRAINT cookie_observations_path_valid CHECK (
        char_length(path) <= 1024 AND path !~ '[[:cntrl:]]'
    ),
    CONSTRAINT cookie_observations_same_site_valid CHECK (same_site IN ('', 'strict', 'lax', 'none')),
    CONSTRAINT cookie_observations_prefix_valid CHECK (prefix IN ('', '__Secure-', '__Host-')),
    CONSTRAINT cookie_observations_host_scope_valid CHECK (
        (host_only AND domain = '') OR (NOT host_only AND domain <> '')
    )
);

CREATE INDEX cookie_observations_scan_sequence_idx ON cookie_observations (scan_id, sequence);

-- +goose StatementBegin
CREATE FUNCTION reject_phase15_snapshot_mutation() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    -- Preserve the existing target/scan cascade lifecycle while rejecting
    -- direct attempts to rewrite or selectively delete historical snapshots.
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'historical scan snapshots are immutable';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER scan_score_snapshots_immutable
BEFORE UPDATE OR DELETE ON scan_score_snapshots
FOR EACH ROW EXECUTE FUNCTION reject_phase15_snapshot_mutation();
CREATE TRIGGER scan_score_category_scores_immutable
BEFORE UPDATE OR DELETE ON scan_score_category_scores
FOR EACH ROW EXECUTE FUNCTION reject_phase15_snapshot_mutation();
CREATE TRIGGER scan_score_deductions_immutable
BEFORE UPDATE OR DELETE ON scan_score_deductions
FOR EACH ROW EXECUTE FUNCTION reject_phase15_snapshot_mutation();
CREATE TRIGGER scan_score_deduction_rule_ids_immutable
BEFORE UPDATE OR DELETE ON scan_score_deduction_rule_ids
FOR EACH ROW EXECUTE FUNCTION reject_phase15_snapshot_mutation();
CREATE TRIGGER scan_score_deduction_urls_immutable
BEFORE UPDATE OR DELETE ON scan_score_deduction_urls
FOR EACH ROW EXECUTE FUNCTION reject_phase15_snapshot_mutation();
CREATE TRIGGER cookie_observations_immutable
BEFORE UPDATE OR DELETE ON cookie_observations
FOR EACH ROW EXECUTE FUNCTION reject_phase15_snapshot_mutation();

-- +goose Down
DROP TRIGGER cookie_observations_immutable ON cookie_observations;
DROP TRIGGER scan_score_deduction_urls_immutable ON scan_score_deduction_urls;
DROP TRIGGER scan_score_deduction_rule_ids_immutable ON scan_score_deduction_rule_ids;
DROP TRIGGER scan_score_deductions_immutable ON scan_score_deductions;
DROP TRIGGER scan_score_category_scores_immutable ON scan_score_category_scores;
DROP TRIGGER scan_score_snapshots_immutable ON scan_score_snapshots;
DROP FUNCTION reject_phase15_snapshot_mutation();
DROP TABLE cookie_observations;
DROP TABLE scan_score_deduction_urls;
DROP TABLE scan_score_deduction_rule_ids;
DROP TABLE scan_score_deductions;
DROP TABLE scan_score_category_scores;
DROP TABLE scan_score_snapshots;
