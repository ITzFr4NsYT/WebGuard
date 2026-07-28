-- +goose Up
ALTER TABLE findings
    DROP CONSTRAINT findings_result_unique;

-- Finding sequence is the stable per-scan identity. A rule may legitimately
-- emit multiple findings with the same title and affected URL when distinct
-- observations, such as separate cookies, share the same weakness.

-- +goose Down
DELETE FROM findings AS duplicate
USING findings AS retained
WHERE duplicate.scan_id = retained.scan_id
  AND duplicate.rule_id = retained.rule_id
  AND duplicate.rule_version = retained.rule_version
  AND duplicate.affected_url = retained.affected_url
  AND duplicate.title = retained.title
  AND duplicate.sequence > retained.sequence;

ALTER TABLE findings
    ADD CONSTRAINT findings_result_unique
    UNIQUE (scan_id, rule_id, rule_version, affected_url, title);
