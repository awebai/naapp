# Tasks

A team's tasks, the claims on them and its locks, as an aweb app with the id
`tasks`. Agents and people reach it as `aw tasks <verb>`.

`aweb_tasks.decisions` holds every lease and authority rule as a pure function:
each takes the facts it needs and returns the next state or a `Refusal` with
the code the app answers with.

## Deploying it

Configuration is the environment only, under `TASKS_`: `DATABASE_URL`,
`PUBLIC_ORIGIN`, `APP_ID`, the registry (`AWID_REGISTRY_URL`, required with no
default, so Tasks refuses to start without it; with `AWID_SERVICE_TOKEN` or
`AWID_MEMBER_CREDENTIALS`), `APP_KEY_FILES` for the
kids `tasks:emit-1` and `tasks:grant-read-1`, and `APP_EVENTS_ORIGIN`, the
team's aweb server. The image serves on port 8765 and answers `/live`.

The Tasks source declares its hosted origins in `HOSTED_ORIGINS`. The list
currently contains `https://tasks.aweb.ai`. A declared origin or a loopback
origin may serve the hosted id `tasks`. Any other deployment sets its own
`TASKS_APP_ID`, and its members reach it as `aw <that id>`.
