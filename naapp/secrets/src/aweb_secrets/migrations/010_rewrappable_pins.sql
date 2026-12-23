-- A custody-key rotation (aweb-acyp) rewraps a run pin's data key under the
-- new key-encryption key. That is the only change a pin accepts: its key id
-- and wrapped data key; everything else, the ciphertext included, stays
-- immutable.
CREATE OR REPLACE FUNCTION {{tables.secrets_refuse_change_except_rewrap}}() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - 'key_id' - 'wrapped_key') = (to_jsonb(OLD) - 'key_id' - 'wrapped_key') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION '% is immutable', TG_TABLE_NAME;
END;
$$;

DROP TRIGGER run_redaction_pins_immutable ON {{tables.run_redaction_pins}};
CREATE TRIGGER run_redaction_pins_immutable BEFORE UPDATE ON {{tables.run_redaction_pins}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.secrets_refuse_change_except_rewrap}}();
