-- An assignment's own identity, never reused, so a restore tombstone names the
-- assignment it removed and never a later one of the same principal and role.
-- A row that exists when this runs gets an id derived from its natural key,
-- (team, principal, role), unique at that moment: every database that runs this
-- on the same row, a backup taken before it included, gives it the same id. A
-- row inserted afterwards, a re-assignment after a removal included, draws a
-- random id; a sequence would be rolled back by a restore and mint ids again.
ALTER TABLE {{tables.role_assignments}} ADD COLUMN assignment_id UUID;
UPDATE {{tables.role_assignments}}
    SET assignment_id = md5('role-assignment|' || team_id || '|' || principal_did || '|' || role)::uuid;
ALTER TABLE {{tables.role_assignments}} ALTER COLUMN assignment_id SET DEFAULT gen_random_uuid();
ALTER TABLE {{tables.role_assignments}} ALTER COLUMN assignment_id SET NOT NULL;
ALTER TABLE {{tables.role_assignments}} ADD CONSTRAINT role_assignments_assignment_id_key UNIQUE (assignment_id);
