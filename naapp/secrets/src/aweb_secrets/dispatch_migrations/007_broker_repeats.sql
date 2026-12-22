-- The one automatic repeat of an uncertain broker call (design/secrets.md §11.4).
--
-- An operation whose frozen terms opt in has its canonical request sealed at
-- admission, with the delay from those terms and the member's signing team
-- key, so the repeat can send the original effect and check the recorded
-- member. The row is deleted as soon as no repeat can follow: when the
-- original settles or ends, when its repeat ends, when the repeat becomes
-- impossible, or past the ceiling. It is never updated.
CREATE TABLE {{tables.broker_repeat_requests}} (
    dispatch_id UUID PRIMARY KEY REFERENCES {{tables.use_contexts}} (dispatch_id),
    team_did_key TEXT NOT NULL,
    delay_s INTEGER NOT NULL CHECK (delay_s BETWEEN 1 AND 60),
    sealed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    key_id TEXT NOT NULL,
    wrapped_key BYTEA NOT NULL,
    nonce BYTEA NOT NULL CHECK (octet_length(nonce)=12),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 17 AND 16400)
);
CREATE TRIGGER broker_repeat_requests_immutable BEFORE UPDATE ON {{tables.broker_repeat_requests}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.secrets_refuse_change}}();

-- A repeat's own dispatch and the original it repeats. Its use and audit
-- context are the original's. Inserted before S3 claims the continuation, in
-- the same transaction, so the claim's first transition can resolve it.
CREATE TABLE {{tables.broker_continuations}} (
    dispatch_id UUID PRIMARY KEY REFERENCES {{tables.dispatches}} (dispatch_id)
        DEFERRABLE INITIALLY DEFERRED,
    original_dispatch_id UUID NOT NULL UNIQUE REFERENCES {{tables.use_contexts}} (dispatch_id)
);
CREATE TRIGGER broker_continuations_immutable BEFORE UPDATE ON {{tables.broker_continuations}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.secrets_refuse_change}}();
CREATE TRIGGER broker_continuations_no_delete BEFORE DELETE ON {{tables.broker_continuations}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.secrets_refuse_change}}();
CREATE TRIGGER broker_continuations_no_truncate BEFORE TRUNCATE ON {{tables.broker_continuations}}
    FOR EACH STATEMENT EXECUTE FUNCTION {{tables.secrets_refuse_change}}();
