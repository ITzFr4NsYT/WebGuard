-- +goose Up
CREATE TABLE scans (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL DEFAULT gen_random_uuid(),
    target_id BIGINT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    initial_url TEXT NOT NULL,
    final_url TEXT,
    final_http_status INTEGER,
    resolved_ip INET,
    error_code TEXT,
    error_message TEXT,
    scanner_version TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT scans_public_id_unique UNIQUE (public_id),
    CONSTRAINT scans_status_valid CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    CONSTRAINT scans_initial_url_length CHECK (char_length(initial_url) BETWEEN 1 AND 2048),
    CONSTRAINT scans_final_url_length CHECK (final_url IS NULL OR char_length(final_url) BETWEEN 1 AND 2048),
    CONSTRAINT scans_final_status_valid CHECK (final_http_status IS NULL OR final_http_status BETWEEN 100 AND 599),
    CONSTRAINT scans_error_code_length CHECK (error_code IS NULL OR char_length(error_code) BETWEEN 1 AND 64),
    CONSTRAINT scans_error_message_length CHECK (error_message IS NULL OR char_length(error_message) BETWEEN 1 AND 256),
    CONSTRAINT scans_scanner_version_length CHECK (char_length(scanner_version) BETWEEN 1 AND 64),
    CONSTRAINT scans_completion_consistent CHECK (
        (status IN ('queued', 'running') AND completed_at IS NULL)
        OR (status IN ('completed', 'failed', 'cancelled') AND completed_at IS NOT NULL)
    ),
    CONSTRAINT scans_timestamp_order CHECK (completed_at IS NULL OR completed_at >= started_at)
);

CREATE INDEX scans_target_created_idx ON scans (target_id, created_at DESC, id DESC);

CREATE TABLE http_transactions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id BIGINT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    request_url TEXT NOT NULL,
    method TEXT NOT NULL,
    resolved_ip INET,
    response_status INTEGER NOT NULL,
    response_headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    response_timestamp TIMESTAMPTZ NOT NULL,
    redirect_location TEXT,
    duration_ms BIGINT NOT NULL,
    tls_used BOOLEAN NOT NULL,
    cross_host BOOLEAN NOT NULL,
    https_downgrade BOOLEAN NOT NULL,
    CONSTRAINT http_transactions_scan_sequence_unique UNIQUE (scan_id, sequence),
    CONSTRAINT http_transactions_sequence_valid CHECK (sequence >= 0),
    CONSTRAINT http_transactions_request_url_length CHECK (char_length(request_url) BETWEEN 1 AND 2048),
    CONSTRAINT http_transactions_method_valid CHECK (method IN ('GET', 'HEAD')),
    CONSTRAINT http_transactions_status_valid CHECK (response_status BETWEEN 100 AND 599),
    CONSTRAINT http_transactions_redirect_length CHECK (redirect_location IS NULL OR char_length(redirect_location) <= 2048),
    CONSTRAINT http_transactions_duration_valid CHECK (duration_ms >= 0),
    CONSTRAINT http_transactions_headers_object CHECK (jsonb_typeof(response_headers) = 'object')
);

CREATE INDEX http_transactions_scan_sequence_idx ON http_transactions (scan_id, sequence);

-- +goose Down
DROP TABLE http_transactions;
DROP TABLE scans;
