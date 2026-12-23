-- A custody-key rotation (aweb-acyp) rewraps a sealed repeat request's data
-- key under the new key-encryption key; nothing else of the row changes.
DROP TRIGGER broker_repeat_requests_immutable ON {{tables.broker_repeat_requests}};
CREATE TRIGGER broker_repeat_requests_immutable BEFORE UPDATE ON {{tables.broker_repeat_requests}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.secrets_refuse_change_except_rewrap}}();
