-- Principal attestation is withdrawn (aweb's app-manifest contract tells a
-- person from an agent by their ID's kind); nothing writes or reads the
-- attestation a run was admitted with.
ALTER TABLE {{tables.run_contexts}} DROP COLUMN attestation;
