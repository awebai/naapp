-- The highest ledger sequence this content database has seen applied. A
-- backup carries the value it had, so a restore shows how old it is.
CREATE TABLE {{tables.restore_high_water}} (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    seq BIGINT NOT NULL CHECK (seq > 0)
);
