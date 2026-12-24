-- A grant to the whole team (aweb-aejx): a third subject, every member admitted
-- with a current certificate of the installation's team. A grant names exactly
-- one subject, and a team subject is always the grant's own team.

ALTER TABLE {{tables.grants}} ADD COLUMN subject_team TEXT;

ALTER TABLE {{tables.grants}} DROP CONSTRAINT grants_check;

ALTER TABLE {{tables.grants}} ADD CONSTRAINT grants_one_subject CHECK (
    num_nonnulls(subject_principal, subject_role, subject_team) = 1
);

ALTER TABLE {{tables.grants}} ADD CONSTRAINT grants_team_subject_is_own_team CHECK (
    subject_team IS NULL OR subject_team = team_id
);
