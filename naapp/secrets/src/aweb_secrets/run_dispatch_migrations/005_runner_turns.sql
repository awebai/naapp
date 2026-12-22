-- A runner's claim serves the member it served least recently first: find a
-- member's latest run on a runner without scanning the runner's history.
CREATE INDEX run_contexts_runner_principal ON {{tables.run_contexts}}
    (installation_id, runner_id, principal_did, created_at);
