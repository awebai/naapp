-- An approver record's own identity, never reused, so a restore tombstone names
-- the record it removed and never a later approver of the same reference, whose
-- scope is the same. A record that exists when this runs gets an id derived
-- from its scope, unique at that moment: every database that runs this on the
-- same record, a backup taken before it included, gives it the same id. A record
-- inserted afterwards draws a random id; a sequence would be rolled back by a
-- restore and mint ids again.
ALTER TABLE {{tables.approvers}} ADD COLUMN approver_id UUID;
UPDATE {{tables.approvers}} SET approver_id = md5('approver|' || scope)::uuid;
ALTER TABLE {{tables.approvers}} ALTER COLUMN approver_id SET DEFAULT gen_random_uuid();
ALTER TABLE {{tables.approvers}} ALTER COLUMN approver_id SET NOT NULL;
ALTER TABLE {{tables.approvers}} ADD CONSTRAINT approvers_approver_id_key UNIQUE (approver_id);
