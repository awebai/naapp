# The board move (one-off)

This moves our own team's board from the aweb server's task store into the
Tasks app, once. It carries out steps 3 to 6 of section 8 of the Tasks app
specification (draft 9).
- It ships in the app's image only for the move's releases, so that it runs inside the Tasks deployment. The deployment's keys never leave it.
- The change made after the old board is archived (step 7) removes it.

**Three parts:**
- The operator runs `export.sql` against the aweb server's database on her host, and loads the export into the Tasks database with `load_export.sql`.
- Every other step is a one-off job of the Tasks service: `/app/.venv/bin/python -m aweb_tasks.board_move <command>`.
- Someone other than the script's author verifies step 5.

## What a job needs

A job inherits the Tasks service's own environment. Nothing is set by hand:
- `TASKS_DATABASE_URL`: a role that can create and drop a schema in the Tasks database.
- `TASKS_DB_SCHEMA`: the live schema; `public` when unset.
- `TASKS_APP_ID` and `TASKS_PUBLIC_ORIGIN`: the deployment's app id and origin.
- `TASKS_AWID_REGISTRY_URL` with `TASKS_AWID_SERVICE_TOKEN` or `TASKS_AWID_MEMBER_CREDENTIALS`: the registry.
- `TASKS_APP_KEY_FILES`: the deployment's keys, including the grant-read key.
- `TASKS_APP_EVENTS_ORIGIN`: the team's aweb server, which the app's runtime is started with.

**The staging schema is `<TASKS_DB_SCHEMA>_board_move`,** for example `public_board_move`. The operator's psql files take it as `-v schema=...`.

**No database URL is ever on a command line.** The operator's psql commands name services from the operator's psql service file (mode 0600), so no URL appears in the process list:
- `service=tasks`: the Tasks database, with its owner URL;
- for the export, a service naming the aweb production database (for example `service=aweb`).

**The destination is never typed in.** The board moves from our team on the frozen service, `aweb:juan.aweb.ai`, to the `aweb` team on awebai.org, `aweb:awebai.org` (Tasks spec section 8, draft 10). The pair is the reviewed file `board_move/mapping.json`, which ships with the code and names exactly one source and one destination team. No job takes it as an argument.
- Every job that names the installation (list-export, stage and open) reads **the destination team's** live grant with the deployment's grant-read key, as the running app does, and starts the app's runtime to do so.
- It refuses unless the export's team is the mapping's source and the installation it finds is on the mapping's destination. A destination team that doesn't exist yet has no installation, so every such job refuses.
- Each task's import entry records both team ids and the mapping's sha256. The listing's source facts carry the pair beside the export's sha256 and the destination's installation and generation, so the verifier's approval binds all of them. open refuses staging made under another mapping.
- Refs keep the source team's slug, as the server formed them. Actors and assignees carry over exactly as stored: as history, granting nothing on the destination.
- That start is the app's own. It runs the outbox drains, so a job can deliver the app's pending events, even while the service is suspended.
- It writes nothing in the installation's dataset. It refuses (exit 3) unless that grant is active and grants exactly `tasks.read`. The listings name the installation id and generation it found.

**A job's log is its receipt.** A listing is stored in the staging schema, and the log shows one line for it: `<name> sha256 <hex> bytes <n> lines <m>`. The operator fetches the stored listing with `fetch_listing.sql`, and the verifier recomputes its sha256 against that line. Exit status 2 is a stop on the export; 3 is a step the move refuses.

## Before step 3

- **The Tasks service runs this commit.** The job's image contains the script.
- **Step 1:** the app is installed on the team, granting only `tasks.read`.
- **Step 2:** every writer is stopped, and that has been shown. **Keep the old writers quiesced until the recorded move and readback,** that is, until after step 6's open and its readback.

## Step 3: export, load and check

On the operator's host. The export is read-only and runs in one snapshot, against the aweb server's database:

    psql "service=aweb" -X -q -At -v ON_ERROR_STOP=1 -v team_id=<team id> \
      -f naapp/tasks/src/aweb_tasks/board_move/export.sql -o export.json

The query stops, writing nothing, if any task table has columns other than those of aweb 1.27.55.

    psql "service=tasks" -X -q -At -v ON_ERROR_STOP=1 \
      -v schema=<staging schema> -v file=export.json -f naapp/tasks/src/aweb_tasks/board_move/load_export.sql

- This creates the staging schema and loads the export into it.
- It prints `loaded export sha256 <hex>`, the sha256 of the file's text without its final newline: `printf %s "$(cat export.json)" | shasum -a 256`.
- It refuses if the staging schema exists.

Then, as a job, from `naapp/tasks` with `APPLY=1` and `CONFIRM_SERVICE_ID`:

    make prod-job JOB_NAME=board-move-check

- Prints `no stops in export sha256 <hex>`, or one JSON line per stop (`code`, `reason`, `subjects`) and exits 2.
- **Go on only on both:** `outcome: succeeded`, and the `no stops in export sha256` receipt naming the sha256 the load printed.
- **A stop isn't printed.** Its JSON is free text, so prod-job only counts it, and the job shows `outcome: failed` with no receipt but any refusal.
- **To read the stops,** the operator runs the same check from their own host, at the deployed commit, the way they run `load_export.sql`:

      TASKS_DATABASE_URL=<the Tasks database URL, from the psql service file> TASKS_DB_SCHEMA=<the job's TASKS_DB_SCHEMA> \
        uv run --project naapp/tasks python -m aweb_tasks.board_move check

  It needs only those two variables: it reads the loaded export and nothing else, with no grant, no app key and no app runtime. Each stop prints in full as its JSON line.
- A stop needs an explicit disposition with its reason before the board moves. The script never decides one by itself.
- After a disposition, either the source is put right and a new export is loaded (discard first), or a reviewed change to the script handles the stop.

## Step 4: stage

    make prod-job JOB_NAME=board-move-stage

- **Go on only on both:** `outcome: succeeded`, and the receipt `staged <installation> generation <n> in <staging schema>`, naming the installation and generation step 1 installed.
- A refusal shows as `outcome: failed` and its `refused:` receipt.

- This writes the board into the staging schema, built by the app's own migrations.
- Nothing in the live tables changes, so `tasks.read` can't reach the staged rows.
- It refuses (exit 3) if the export has stops, if the team's grant isn't active and read-only, or if the schema is already staged.
- A stage that fails discards the schema, export included.

## Step 5: verify

As jobs, from `naapp/tasks` with `APPLY=1` and `CONFIRM_SERVICE_ID`:

    make prod-job JOB_NAME=board-move-list-export
    make prod-job JOB_NAME=board-move-list-staged

They store the listings `export` and `staged`. `list-staged` also logs a `dataset` line for the listing's first lines, before its source facts: the rollback baseline.
- **Go on only on `outcome: succeeded`** and the job's receipts: `export sha256 … bytes … lines …` from the first; `staged sha256 …` and `dataset sha256 …` from the second.
- A refusal shows as `outcome: failed` and its `refused:` receipt, including one naming the team whose installation `list-export` reads.
- `outcome: receipts_incomplete` means no result line was read in time: rerun.
- An unavailable installation authority carries its error's free text, so it is only counted and also ends `receipts_incomplete`. It is transient: rerun once the authority is back.

The operator fetches each listing with:

    psql "service=tasks" -X -q -At -v ON_ERROR_STOP=1 -v schema=<staging schema> \
      -v name=<export | staged> -f naapp/tasks/src/aweb_tasks/board_move/fetch_listing.sql \
      | base64 --decode > <name>.jsonl

**`export` and `staged` must be identical, byte for byte, and each must match its job's log line.** One line per row, in a fixed order:
- the counter
- tasks
- claims
- locks
- comments
- dependencies
- the event log
- then the ref-to-number map
- then the source facts the app doesn't hold:
  - the destination: team, app id, installation id and generation
  - the export: its team, its sha256, the export time and the board's last write time
  - the root task counter
  - each deleted task
  - each expired lock

**The export fact names the file the operator exported.** Its sha256 must equal both the load's `loaded export sha256` line and `printf %s "$(cat export.json)" | shasum -a 256` on the operator's file. Every job recomputes the sha256 of the loaded text and refuses if it differs from the recorded one.

Read the board's last write time again with a fresh export, as a cross-check.

**What the comparison proves.** The export-side listing goes through the same mapping the import used. So equal listings prove the staged rows are what the mapping produces from this export. They don't prove the mapping is right. The verifier reads the mapping in `move.py` (`dataset`) against the rulings listed in the pull request.

**The verifier approves the staging listing by its sha256.** Step 6 opens only the staging contents with that digest.

**The verifier also derives the rollback baseline from the approved listing.** It is the `staged` listing's first `<lines>` lines, `<lines>` being the count on the `dataset` log line:

    head -n <lines> staged.jsonl | shasum -a 256

It must match the `dataset` line's sha256 and bytes, and every remaining line must be a source fact.

**If verification fails,** discard. The old board stays authoritative, and a retry starts from a new export and load:

    make prod-job JOB_NAME=board-move-discard

Go on on `outcome: succeeded` and its receipt, `<staging schema> dropped` or `<staging schema> did not exist`.

## Step 6: open

    make prod-job JOB_NAME=board-move-open JOB_ARGS=listing_sha256=<the approved digest>

- **Its receipt `opened <installation>; <staging schema> dropped`, with `outcome: succeeded`, means open committed.** It is not yet the go-ahead for writes: the readback below is.
- A refusal shows as `outcome: failed` and its `refused:` receipt, and copies nothing.
- Two refusals print the whole installation they compared, which the receipt types refuse: "the installation changed while open waited" and "was staged for". They are only counted, and end `receipts_incomplete`.
- **A rerun after a committed open refuses, and creates no second import.** It refuses because open dropped the staging schema with the export it held, so the rerun stops at `<staging schema> does not exist: load the export first`. That is the same receipt as a load that never happened, so it says nothing about whether open committed.

**If open's receipt is missing, incomplete or a refusal, don't rerun open to find out.** The old writers stay quiesced and the grant stays `tasks.read` only. The suspended readback below decides:
- Its digest matches the approved `dataset` line: open committed. Go on as below.
- Otherwise nothing more runs. The verifier decides between rolling back and a new attempt, with `list-staged` showing whether staging still exists.

It reads the team's grant afresh, then in one transaction:
- locks the staging tables, so nothing changes them until the transaction ends;
- reads the grant again once it holds the locks, so an installation change made while it waited refuses it;
- refuses unless the staging lists with the approved digest, was staged for the installation and generation the grant names now, and the installation has no live rows;
- copies the staged rows into the live tables;
- drops the staging schema.

A refusal copies and drops nothing.

**Operator hold: make no installation change from step 4 until the write grant below.** The grant can't be read in the same transaction as the copy, so a change after open's last read and before its commit is outside what open can refuse. list-live reads the installation it is named and no grant, so a change during the readback is outside what it can refuse too.

**Then read the installation back, suspended, before any grant changes or any agent switches.** The old writers stay quiesced and the grant stays `tasks.read` only throughout. With the grant at `tasks.read` no member can write, but the running app's own processes can still hold an owner transaction, which C3 refuses, or touch the event log. Suspending makes the readback a reading of the move alone. Nobody is served meanwhile: the destination is read-only until the readback passes.

1. **Suspend** with `make prod-suspend`, as in [rolling back](#rolling-back)'s step 1: go on only on `outcome: suspended`, with its `while_suspended` observations showing that the app is no longer served.
2. **List the installation,** as rolling back's step 4 does: the same command, with the installation id in the approved listing, and the same reading of its result.

       make prod-job JOB_NAME=board-move-list-live JOB_ARGS=installation_id=<the installation id in the approved listing>

   - **Go on only on both:** `outcome: succeeded`, and a `sha256` receipt whose sha256, bytes and lines equal the approved `dataset` line from step 5. A digest receipt alone isn't enough: one can come back from a job that failed.
   - `outcome: receipts_incomplete`: rerun the job. A refusal: nothing more runs until the verifier has read it, and the service stays suspended.
3. **Bring the service back** by the path P0, the resume-safety observation, established. Its result is the deciding receipt; this runbook does not choose between the two:
   - `make prod-rollback ALLOW_SUSPENDED=1` to the recorded deploy, if P0 showed that Render brings a suspended service up from its artifact without a build;
   - or `make prod-resume` with `PROD_COMMIT`, under its tip guard (rolling back's step 6) and the merge freeze.
4. **Only then grant `tasks.write` and `tasks.override`.** Our agents switch to `aweb tasks`, the new client's tasks commands (Tasks spec, draft 10), from their awebai.org identities. The old writers stay stopped from then on: the rollback below returns to them.

## Rolling back

**The rollback boundary is the app's first write after opening.** To roll back before it, in this order:

1. **Suspend the Tasks service** with `make prod-suspend`, from `naapp/tasks`. Like every production target that changes the service, it needs `APPLY=1` and `CONFIRM_SERVICE_ID` (see the Makefile).
   - Go on only on its `outcome: suspended`, which means Render reads the service back as suspended.
   - Its `while_suspended` URL observations must show that the app is no longer served. The tool records them, but they don't decide its outcome.
   - Suspension doesn't check that requests or database transactions have ended. Step 4's locked checks, P and C3 (prepared transactions and sessions), are what show the database is quiet when the comparison runs.
2. **Set the installation's grant back to `tasks.read` only.**
3. **Stay suspended for at least 60 seconds after step 2.** A process judges scopes against the grant answer it last read, and reuses an answer for at most 60 seconds. That bound is aweb's `get_app_grant_max_age_seconds` (aweb `config.py`): 60 by default, and the server refuses values outside 1..60. The installation fence row holds no scopes.
   - This step does not rely on what Render does on resume.
   - `tests/test_board_move.py::test_a_rolled_back_installation_refuses_every_write_once_resumed` shows that a process reading the read-only grant refuses the write. A process that had already read the write grant kept admitting writes from it.
4. **Compare, while still suspended.** From `naapp/tasks`, with `APPLY=1` and `CONFIRM_SERVICE_ID` as in step 1:

       make prod-job JOB_NAME=board-move-list-live JOB_ARGS=installation_id=<the installation id in the approved listing>

   A one-off job runs on a suspended service; rehearsal R3 observed one. The job runs `list-live`. `make prod-job` prints one JSON result: the job's `outcome`, and in its log summary the typed receipt lines it found. Those are `platform roles: none`, then either `sha256 <hex> bytes <n> lines <m>` or `refused: code|principal|role|object` lines. Render exposes no exit code.
   - **Go on only on both:** `outcome: succeeded`, and a `sha256` receipt whose sha256, bytes and lines equal the approved `dataset` line from step 5. Then no write committed. A digest receipt alone isn't enough: one can come back from a job that failed.
   - **The receipts are what the tool observed, not a complete record.** It keeps only lines that match a reviewed template whole, and stops reading after the first read that holds any completing receipt. So a failed job may show only some of its reasons, or none.
   - **`outcome: receipts_incomplete`** means the tool found no completing receipt within its read budget. That can follow an unavailable log read, a log not yet indexed, or output the templates reject, such as a refusal naming an unusual role or object. Rerun the job.
   - The psql form below checks the current database and shows all of the check's reasons, but it lists nothing. Step 4 still needs the job's successful digest.
   - **It reads no grant and starts no app runtime,** so no drain runs. Its one transaction, run as the owner, runs the writer check and then lists:
     1. `lock.sql` takes the seven dataset tables' EXCLUSIVE locks and holds them. It waits at most 10 s for each table's lock in turn, so a transaction that has written the dataset makes it refuse with `lock_timeout`. It also turns JIT off for the transaction.
     2. `writer_authority.sql` reads S and A3, the dataset's shape and every principal's write authority, as [the write-authority preflight](#the-write-authority-preflight) describes.
     3. `sessions.sql` first checks that this transaction holds the EXCLUSIVE lock on each of the seven tables, as their names resolve now (`lock_not_held`). `lock.sql` skips a name that was missing when it ran, so a table that appeared later would otherwise pass S unlocked. A held lock keeps its table from being renamed or dropped until the listing ends. Then it reads P and C3:
        - **P:** no prepared transaction in the database.
        - **C3:** every other backend attached to the database, classified by its role id.
          - The owner's refuses while it is inside a transaction, active or idle.
          - A superuser's refuses whenever connected.
          - A platform role's is allowed.
          - Any other role's refuses whenever connected. The role a session acts as after SET ROLE doesn't show, so a session that took the owner's role and kept it after losing the membership is caught only here.
          - A role id that names no role refuses as unattributed.
          - A backend with no role id is allowed. PostgreSQL 17 sets the role id of every client backend, WAL sender and background worker, and of no other backend ([backend_status.c](https://github.com/postgres/postgres/blob/REL_17_STABLE/src/backend/utils/activity/backend_status.c#L292-L305)). Attached to a database, that leaves an autovacuum worker, or a standby's slot-sync worker ([slotsync.c](https://github.com/postgres/postgres/blob/REL_17_STABLE/src/backend/replication/logical/slotsync.c#L10-L16)).
          - The owner can't read another role's `backend_type`, so the check never uses it. What autovacuum runs as each table's owner is covered by the preflight's maintenance rules.
   - **Platform roles** are login roles allowed to stay connected, named with `--platform-roles <name,...>`.
     - The job first echoes them, as `platform roles: <names>` or `platform roles: none`.
     - Each must be an existing login role, neither the owner nor a superuser, so A3 checks it as a principal.
     - **On Render the set is empty.** In four reads of tasks-db's sessions, no platform role kept a session there.
   - **How long the locks are held,** once taken, is the time of the check and the listing. That is apart from the wait to take them.
     - On tasks-db, before JIT was turned off, the check held the locks for about 36 s a run.
     - A read-only EXPLAIN of `writer_authority.sql` then spent 36.1 s of its 36.5 s compiling the plan (JIT), and the read-only preflight without JIT took 318 ms. So the check's transaction runs with JIT off.
     - With JIT off, the rehearsal's runs held them 578 ms (R1) and 553 ms (R3, with the service suspended), as seen from the operator's host, round trips included.
   - **A refusal** fails the job, and its `refused: code|principal|role|object` receipts show the reasons the tool read, which may not be all of them. A refusal changes nothing.
   - **A superuser's session makes it refuse at random.** On Render one comes and goes in tasks-db. Refusing is right, because a superuser can write. Rerun the whole command while the hold of steps 1 to 3 remains in effect.
   - **The installation id is taken from the approved listing, not from the grant.** Every dataset row of that listing carries it, so another installation's listing can never equal the baseline. A wrong id can only fail the comparison, never pass it.
   - **The fallback** is the same check, run by the operator with psql on the Tasks database itself:

           PGOPTIONS='-c search_path=<TASKS_DB_SCHEMA>' psql "service=tasks" -X -At -v ON_ERROR_STOP=1 -c 'BEGIN' \
             -f naapp/tasks/src/aweb_tasks/board_move/lock.sql \
             -f naapp/tasks/src/aweb_tasks/board_move/writer_authority.sql \
             -f naapp/tasks/src/aweb_tasks/board_move/sessions.sql -c 'ROLLBACK'

     - A pass prints `BEGIN`, `SET`, `SET`, `DO` and `ROLLBACK`, and nothing else.
     - A refusal prints one `code|principal|role|object` line for each reason, before `ROLLBACK`.
     - A lock timeout stops it with an error instead, and exit status 3.
     - To name platform roles, add `-c board_move.platform_roles=<name,...>` to PGOPTIONS.
     - It must be shown to refuse while another session is connected to the database, and to pass without one.
     - It checks, but doesn't list. The digest line to compare comes only from the job.
5. **Return the agents to the old board,** which is untouched.
6. **Resume** with `make prod-resume`. It needs `APPLY=1`, `CONFIRM_SERVICE_ID`, and the approved build's full 40-character commit SHA in `PROD_COMMIT`. Without `PROD_COMMIT` it stops before sending anything, with exit status 2.
   - It succeeds only on `outcome: resumed`. That means Render reads the service as not suspended, its single live deploy is that commit, and every configured health URL serves the app at that commit.
   - A SHA seen on `/live` alone doesn't clear the step. Another build can go live before the tool reports `resume_unconfirmed`.
   - **Resume doesn't restore the suspended build.** In rehearsal R3, `prod-resume` built a new deploy from the branch tip (dep-dc5haqki at 546598cd), not the suspended 09ebfb89, with autoDeploy off.
   - **So prod-resume refuses unless the configured branch's tip is `PROD_COMMIT`,** read from the remote with nothing sent. Render's rebuild is then of the approved commit. Two limits it cannot cover, which it also prints:
     - **Keep a merge freeze on naapp main for the whole window.** A merge after the check and before Render's build would still be built, and its startup would run.
     - **A same-commit rebuild can resolve newer base layers,** that is, the base image tag and system packages. It is the same source, not necessarily the same image. Pinned images (aweb-advk.10) are the lasting fix.

   Then one probe write (`aweb tasks create`) must be refused with `scope_denied`. The installation stays read-only.

## The write-authority preflight

`writer_authority.sql` proves that no role but the dataset's owner can write the seven dataset tables. It checks these things:
- **S, the dataset's shape.** Each table is an ordinary table owned by the owner, with no inheritance parent or child. No foreign key leads from it to a table outside the seven with an ON DELETE or ON UPDATE action that writes.
- **A3, every principal's write authority.** The principals are every login role that is neither the owner nor a superuser, and every subscription owner in the database. No role a principal reaches through any membership may:
  - be the owner, a superuser or `pg_write_all_data`, or own a dataset table;
  - hold a write privilege on a dataset table, or TRIGGER on one;
  - be able to maintain a relation a writer owns: hold MAINTAIN on it or on a partition ancestor of it, own such an ancestor, or own the database or the schema of the relation or of an ancestor. Maintenance and a materialized view's refresh run code as the relation's owner. A partitioned table's maintenance reaches every partition without checking the partitions, and a database's or schema's owner may reindex every table in it.
- **Nothing a writer owns acts for others.** These are the writers:
  - the owner, each dataset table's owner and the database's owner, whatever their privileges show, because an owner can grant back what it revoked;
  - every role with a write or TRIGGER privilege on a dataset table, every superuser included;
  - and, applied again to each writer found, every member of a writer and every role able to maintain a relation a writer owns, as above.

  No writer may own a view or materialized view, a SECURITY DEFINER function or procedure, or a rule but a view's.
- **Maintenance runs nothing from outside PostgreSQL as a writer.** ANALYZE, which autovacuum runs at any time with no principal, acts as each relation's owner. So no relation a writer owns may have:
  - a column whose type is outside `pg_catalog`, or reaches a type outside it, at any depth, through an array's element, a domain's base, a range's subtype or a multirange's range. A superuser can put a type in `pg_catalog` over one from another schema, so the column's own type is not enough;
  - a column collation, index operator class or index collation outside `pg_catalog`;
  - a table or index access method PostgreSQL doesn't ship;
  - a foreign partition or inheritance descendant, which ANALYZE samples through its wrapper;
  - expression statistics, since PostgreSQL accepts a volatile statistics expression;
  - an expression or partial index with any recorded dependency (`pg_depend`) other than its indexed table, that table's columns, and the parent partitioned index it is attached to. A user function, operator, collation or type refuses, and so does another relation.
    - PostgreSQL records no dependency on its pinned core objects. So an expression of core functions and operators passes, as the app runtime's own partial indexes do.
    - The two allowed dependencies are structural: what the index is on, and what it is attached to.
- **What isn't checked.** Objects in `pg_catalog` and `information_schema` are not checked. The trust assumption is that PostgreSQL's shipped objects there write no dataset row. Every other object is checked, an extension's included.

It is one read-only statement. Each row it returns is a refusal: `code`, `principal`, `role` (the role the principal reaches) and `object`. No row means nothing refuses. It returns only codes and the names of roles and database objects, never a secret.

**The operator runs it on the Tasks database as the owner,** once its exact text and sha256 are approved:

    shasum -a 256 naapp/tasks/src/aweb_tasks/board_move/writer_authority.sql
    PGOPTIONS='-c search_path=<TASKS_DB_SCHEMA>' psql "service=tasks" -X -At -v ON_ERROR_STOP=1 \
      -c 'BEGIN READ ONLY' -c 'SET LOCAL jit = off' -f naapp/tasks/src/aweb_tasks/board_move/writer_authority.sql -c 'ROLLBACK'

- psql reads the SQL from the file, so none of it is on the command line.
- A pass prints `BEGIN`, `SET` and `ROLLBACK`, and nothing else, with exit status 0. JIT is off because it would spend tens of seconds compiling the plan.
- A refusal prints one `code|principal|role|object` line for each refusal, before `ROLLBACK`.

## What the check can't prove

The check proves that, inside its transaction, nothing but the owner can write the dataset. After the listing, the proof rests on the operational fence:
- the Tasks service is suspended;
- the grant is cut back to `tasks.read` and drained for at least the 60 s cache bound;
- the operator holds every other job on the Tasks service, and any direct write with the owner's URL, until the handoff to the old board.

Within that fence, these are what the check can't prove. **The platform assumption** covers them: Render's platform roles don't write customer rows.
- **`postgres`, Render's superuser,** can write anything, at any time after the check. The locks block it only while the listing runs, and C3 refuses while one of its sessions is connected.
- **A role holding ADMIN on the owner, or CREATEROLE,** could grant itself membership after the check. On tasks-db no role but `postgres` holds either.
- **A role or grant created after the check.** Only the platform can make one, since the owner has no power over other roles.

The platform's roles, as read on tasks-db on 2026-11-28:
- `datadog`: a login whose only membership is `pg_monitor`;
- `primaryuser`: a login with no membership;
- `render_conn`: a NOINHERIT login with no membership;
- `postgres`: the superuser.

None of the first three can become the owner or holds ADMIN on it, and none can write any of the owner's tables. A3 checks each as a principal. None kept a session in tasks-db in four reads, so `--platform-roles` stays empty, and C3 refuses any session of theirs. That includes a session that ran SET ROLE before a membership was revoked.

## What the move carries

- **Numbers and the saved task counter** (`task_counters`) are kept. Each task's old id and ref go into its first history entry, `imported`.
- **Actors are carried exactly as stored,** with nothing derived. No claim and no lock is imported as live: each live one becomes a history entry whose holder is not proven.
- **Not carried:** the server's revision counters (`rev`, `question_rev`), `root_task_seq`, `picked_up` and comment ids. The root task counter is in the listing's source facts.
