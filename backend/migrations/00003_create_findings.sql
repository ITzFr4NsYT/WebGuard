-- +goose Up
CREATE TABLE findings (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL DEFAULT gen_random_uuid(),
    scan_id BIGINT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    affected_url TEXT NOT NULL,
    evidence JSONB NOT NULL,
    explanation TEXT NOT NULL,
    impact TEXT NOT NULL,
    remediation TEXT NOT NULL,
    reference_urls JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT findings_public_id_unique UNIQUE (public_id),
    CONSTRAINT findings_scan_sequence_unique UNIQUE (scan_id, sequence),
    CONSTRAINT findings_result_unique UNIQUE (scan_id, rule_id, rule_version, affected_url, title),
    CONSTRAINT findings_sequence_valid CHECK (sequence >= 0),
    CONSTRAINT findings_rule_id_valid CHECK (
        char_length(rule_id) BETWEEN 1 AND 128
        AND rule_id ~ '^[a-z0-9][a-z0-9._-]*$'
    ),
    CONSTRAINT findings_rule_version_valid CHECK (
        char_length(rule_version) BETWEEN 1 AND 64
        AND rule_version ~ '^[A-Za-z0-9][A-Za-z0-9._+-]*$'
    ),
    CONSTRAINT findings_title_valid CHECK (char_length(title) BETWEEN 1 AND 200 AND title !~ '[[:cntrl:]]'),
    CONSTRAINT findings_category_valid CHECK (
        char_length(category) BETWEEN 1 AND 64
        AND category ~ '^[a-z0-9][a-z0-9._-]*$'
    ),
    CONSTRAINT findings_severity_valid CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    CONSTRAINT findings_confidence_valid CHECK (confidence IN ('low', 'medium', 'high')),
    CONSTRAINT findings_affected_url_valid CHECK (
        char_length(affected_url) BETWEEN 1 AND 2048
        AND affected_url ~ '^https?://'
        AND affected_url !~ '[?#]'
    ),
    CONSTRAINT findings_evidence_valid CHECK (
        jsonb_typeof(evidence) = 'object'
        AND evidence <> '{}'::jsonb
        AND octet_length(evidence::text) <= 16384
    ),
    CONSTRAINT findings_explanation_valid CHECK (
        char_length(explanation) BETWEEN 1 AND 4000 AND explanation !~ '[[:cntrl:]]'
    ),
    CONSTRAINT findings_impact_valid CHECK (
        char_length(impact) BETWEEN 1 AND 4000 AND impact !~ '[[:cntrl:]]'
    ),
    CONSTRAINT findings_remediation_valid CHECK (
        char_length(remediation) BETWEEN 1 AND 4000 AND remediation !~ '[[:cntrl:]]'
    ),
    CONSTRAINT findings_references_valid CHECK (
        jsonb_typeof(reference_urls) = 'array'
        AND jsonb_array_length(reference_urls) BETWEEN 1 AND 16
        AND octet_length(reference_urls::text) <= 32768
    )
);

CREATE INDEX findings_scan_sequence_idx ON findings (scan_id, sequence);

-- +goose StatementBegin
CREATE FUNCTION reject_finding_update() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'historical findings are immutable';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER findings_immutable
BEFORE UPDATE ON findings
FOR EACH ROW EXECUTE FUNCTION reject_finding_update();

-- +goose Down
DROP TRIGGER findings_immutable ON findings;
DROP FUNCTION reject_finding_update();
DROP TABLE findings;
