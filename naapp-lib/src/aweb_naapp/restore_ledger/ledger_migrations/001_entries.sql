-- Never restore this database from a content backup: it is what a restored
-- content database is reduced against before it serves.
CREATE TABLE {{tables.restore_entries}} (
    seq BIGSERIAL PRIMARY KEY,
    kind TEXT NOT NULL,
    key JSONB NOT NULL,
    record JSONB NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    recoverable_until TIMESTAMPTZ
);
CREATE INDEX restore_entries_prunable ON {{tables.restore_entries}} (recoverable_until)
    WHERE recoverable_until IS NOT NULL;

-- The highest sequence pruning has deleted. A content database that has not
-- seen it may hold what a pruned entry reduced: it is older than the ledger.
CREATE TABLE {{tables.restore_pruned}} (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    through BIGINT NOT NULL CHECK (through > 0)
);
