-- A reduction deferred inside a ledger transaction, staged in the act's own
-- transaction or savepoint: a savepoint that rolls back takes it with it. The
-- ledger transaction moves what survives to the ledger and deletes it before
-- its commit, so a committed database never holds a row here.
CREATE TABLE {{tables.restore_deferred}} (
    ord BIGSERIAL PRIMARY KEY,
    txid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    kind TEXT NOT NULL,
    key JSONB NOT NULL,
    record JSONB NOT NULL,
    recoverable_until TIMESTAMPTZ
);
CREATE INDEX restore_deferred_txid ON {{tables.restore_deferred}} (txid);
