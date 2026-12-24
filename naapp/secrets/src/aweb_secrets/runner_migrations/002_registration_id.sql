-- Each registration of a runner's keys has its own identity, never reused, so
-- a restore tombstone names the registration a rotation or a deregistration
-- ended and never a later one, even of the same key (aweb-acyp head 5d).
--
-- A registered row that exists when this runs gets an id derived from its
-- runner id and signing key: every database that runs this on the same row, a
-- backup taken before it included, gives it the same id. Every later
-- registration draws a random id, assigned by a trigger whenever the signing
-- key is set, so no writer can register keys under an earlier registration's id.

ALTER TABLE {{tables.runners}} ADD COLUMN registration_id UUID UNIQUE;
UPDATE {{tables.runners}}
    SET registration_id = md5('runner-registration|' || runner_id || '|' || signing_key)::uuid
    WHERE signing_key IS NOT NULL;

CREATE OR REPLACE FUNCTION {{tables.runner_new_registration}}() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.signing_key IS NOT NULL
       AND (TG_OP = 'INSERT' OR OLD.signing_key IS DISTINCT FROM NEW.signing_key
            OR OLD.signing_key IS NULL) THEN
        NEW.registration_id := gen_random_uuid();
    ELSIF TG_OP = 'UPDATE' THEN
        -- Ended keys keep the id of the registration that ended, for its tombstone.
        NEW.registration_id := OLD.registration_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER runners_registration
    BEFORE INSERT OR UPDATE ON {{tables.runners}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.runner_new_registration}}();
