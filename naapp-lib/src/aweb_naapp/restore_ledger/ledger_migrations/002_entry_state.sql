-- An entry recorded inside a content transaction is pending until that
-- transaction's commit returns (confirmed) or fails (abandoned). A crash in
-- between leaves it pending; reapply settles it against the content database.
ALTER TABLE {{tables.restore_entries}}
    ADD COLUMN state TEXT NOT NULL DEFAULT 'confirmed'
        CHECK (state IN ('pending', 'confirmed', 'abandoned'));
