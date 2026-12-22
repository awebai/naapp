-- A released assignment carries credentials sealed to the runner. It is kept
-- only while it can still be re-sent (until its expiry). Afterwards recovery
-- replaces the sealed bytes with nothing and keeps their digest as the
-- delivery evidence. That one change is the only exception to write-once.
ALTER TABLE {{tables.run_deliveries}} ADD COLUMN assignment_sha256 BYTEA
    CHECK (octet_length(assignment_sha256)=32);
ALTER TABLE {{tables.run_deliveries}} ADD CONSTRAINT run_delivery_erased_assignment
    CHECK (assignment_sha256 IS NULL OR octet_length(assignment)=0);
CREATE INDEX run_deliveries_unerased ON {{tables.run_deliveries}} (expires_at)
    WHERE assignment IS NOT NULL AND assignment_sha256 IS NULL;
CREATE OR REPLACE FUNCTION {{tables.secrets_run_delivery_once}}() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    erased BOOLEAN := OLD.assignment_sha256 IS NULL
        AND NEW.assignment_sha256 IS NOT NULL
        AND octet_length(OLD.assignment) > 0
        AND octet_length(NEW.assignment) = 0
        AND NEW.assignment_sha256 = sha256(OLD.assignment)
        AND (OLD.issued_at,OLD.expires_at) IS NOT DISTINCT FROM (NEW.issued_at,NEW.expires_at);
BEGIN
    IF OLD.dispatch_id IS DISTINCT FROM NEW.dispatch_id
       OR (OLD.assignment IS NOT NULL AND NOT erased AND
           (OLD.assignment,OLD.issued_at,OLD.expires_at) IS DISTINCT FROM
           (NEW.assignment,NEW.issued_at,NEW.expires_at))
       OR (OLD.assignment_sha256 IS NOT NULL AND
           OLD.assignment_sha256 IS DISTINCT FROM NEW.assignment_sha256)
       OR (OLD.started_at IS NOT NULL AND OLD.started_at IS DISTINCT FROM NEW.started_at)
       OR (OLD.report_sha256 IS NOT NULL AND OLD.report_sha256 IS DISTINCT FROM NEW.report_sha256)
    THEN RAISE EXCEPTION 'run delivery evidence is write-once'; END IF;
    RETURN NEW;
END;
$$;
