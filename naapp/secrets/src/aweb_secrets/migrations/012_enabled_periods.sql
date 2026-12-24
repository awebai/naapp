-- Each period in which a secret or an installation is enabled has its own
-- identity, never reused, so a restore tombstone names the period a disable
-- ended and never a later one (aweb-acyp head 5d).
--
-- A row that exists when this runs gets an id derived from its natural key:
-- every database that runs this on the same row, a backup taken before it
-- included, gives it the same id. Every later period draws a random id; a
-- sequence would be rolled back by a restore and mint ids again. A trigger
-- assigns the new id on each return to the enabled state, so no writer can
-- re-enable and keep the old period's id.

ALTER TABLE {{tables.secrets}} ADD COLUMN enabled_id UUID;
UPDATE {{tables.secrets}}
    SET enabled_id = md5('secret-enabled|' || installation_id || '|' || team_id || '|' || secret_id)::uuid;
ALTER TABLE {{tables.secrets}} ALTER COLUMN enabled_id SET DEFAULT gen_random_uuid();
ALTER TABLE {{tables.secrets}} ALTER COLUMN enabled_id SET NOT NULL;
ALTER TABLE {{tables.secrets}} ADD CONSTRAINT secrets_enabled_id_key UNIQUE (enabled_id);

CREATE OR REPLACE FUNCTION {{tables.secrets_new_enabled_period}}() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.state = 'disabled' AND NEW.state = 'active' THEN
        NEW.enabled_id := gen_random_uuid();
    ELSE
        NEW.enabled_id := OLD.enabled_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER secrets_enabled_period
    BEFORE UPDATE ON {{tables.secrets}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.secrets_new_enabled_period}}();

-- An installation that was never disabled has no row here: the id of its
-- first enabled period is derived from its key, by this migration for a row
-- that exists and by the trigger for the row its first disable inserts.
ALTER TABLE {{tables.containment_installations}} ADD COLUMN enabled_id UUID;
UPDATE {{tables.containment_installations}}
    SET enabled_id = md5('installation-enabled|' || installation_id || '|' || team_id)::uuid;
ALTER TABLE {{tables.containment_installations}} ALTER COLUMN enabled_id SET NOT NULL;
ALTER TABLE {{tables.containment_installations}}
    ADD CONSTRAINT containment_installations_enabled_id_key UNIQUE (enabled_id);

CREATE OR REPLACE FUNCTION {{tables.installation_new_enabled_period}}() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.enabled_id IS NULL THEN
            NEW.enabled_id := md5(
                'installation-enabled|' || NEW.installation_id || '|' || NEW.team_id
            )::uuid;
        END IF;
    ELSIF OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS NULL THEN
        NEW.enabled_id := gen_random_uuid();
    ELSE
        NEW.enabled_id := OLD.enabled_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER containment_installations_enabled_period
    BEFORE INSERT OR UPDATE ON {{tables.containment_installations}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.installation_new_enabled_period}}();
