-- Each ledger sequence a committed content transaction applied, exactly: the
-- high-water alone cannot tell a crashed transaction from a later committed one.
CREATE TABLE {{tables.restore_applied}} (
    seq BIGINT PRIMARY KEY CHECK (seq > 0)
);
