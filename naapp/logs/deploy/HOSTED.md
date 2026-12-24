# Hosted Logs on Render: the operator's page

This page is everything needed to run the hosted Logs service at
`logs.aweb.ai`. It names every file and setting to create, never a value. Its
twin is [Secrets' page](../../secrets/deploy/HOSTED.md): **Logs is deployed with
Secrets or before it**, because Logs accepts only the hook catalogue it was
built with and Secrets delivers to it. The two are separate releases, each from
its own commit, deployed together ([section 7](#7-the-release-to-deploy)).

The service's settings are recorded in [`render.yaml`](../render.yaml), and the
production manifest the `prod-*` targets operate is
[`ops/render-production.json`](../ops/render-production.json). Tests hold both to
the settings the app starts from. Where this page and `render.yaml` disagree,
`render.yaml` is right; report the difference.

## 1. What runs

One Render **web service**, image-backed:

| Field | Value |
| --- | --- |
| Name | `logs` |
| Source | Existing image: `ghcr.io/awebai/logs@sha256:<digest>`, the digest the release record gives for tag `logs-vX.Y.Z` ([section 7](#7-the-release-to-deploy)). Public; no registry credential. |
| Region | Virginia |
| Plan | Starter, one instance |
| Start command | Empty: the image's own. The `prod-*` tool refuses a service that sets one. |
| Health check path | `/live` |
| Auto-deploy | Off. Deploys go only through `make prod-deploy`. |
| Custom domains | `logs.aweb.ai` and `logs-console.aweb.ai` |

Render sets `PORT`; the image listens on it. Render never builds this service:
it pulls the released image by digest, the one the release qualified.

## 2. Domains and DNS

| Host | Serves | DNS record |
| --- | --- | --- |
| `logs.aweb.ai` | Ingest, the manifest, health and the member tools. Team-auth only, never a cookie. | `CNAME` to the service's `onrender.com` host, as Render's custom-domain page shows it |
| `logs-console.aweb.ai` | The reader console: designated readers enrol, sign in with passkeys and read. Never team-auth. | `CNAME` to the same `onrender.com` host |

Both hosts reach the one listener, which picks the app by `Host`. Any other
host gets `421`, except `GET /live`, which answers on every host for Render's
health check.

**These two hosts are fixed.** `logs-console.aweb.ai` is the passkey relying
party: once a reader registers a passkey, changing it locks every reader out.
`logs.aweb.ai` with the app id `logs` is the identity teams install; changing
either orphans every installation.

## 3. Databases

Logs uses two PostgreSQL databases. **Each is its own Render PostgreSQL
instance**, because Render restores a whole instance at once and these two must
never be restored together.

| Order | Instance | Database name | Holds |
| --- | --- | --- | --- |
| 1 | `logs-purge-ledger` | `logs_purge_ledger` | The purge ledger: one tombstone per purged event (its id, hash and the act that purged it). No event content. |
| 2 | `logs-content` | `logs_content` | Every team's chain, receipts, checkpoints, readers and retained event content. |

- Same region as the service (Virginia). Give each a plan with point-in-time
  recovery.
- The two database names must differ: startup refuses a ledger that names the
  content database.
- Use each instance's own role. Nothing else to create: each start runs both
  databases' migrations, in schema `public`, before it serves.
- **The first start must be on the live content database**, never on a restored
  one: it records the purges the content database already holds.
- **A ledger is never restored together with its content database, never
  restored from a content backup, and never restored to an earlier state.** To
  restore content, restore the content instance alone to a new instance, point
  `logs-database-url` at it, keep the live ledger, start, and wait for
  readiness: Logs purges again everything the ledger records before it serves.
  Losing the ledger is not survivable for erasure: a restore without it can
  bring purged content back. Back it up on its own.
- Backups of the content database hold every retained event's content until
  they expire.
- Logs has no backup-age setting like Secrets' `SECRETS_MAX_BACKUP_AGE_SECONDS`;
  the ledger rule above is all a restore needs.

## 4. Settings

Environment values, exactly as `render.yaml` lists them. Set nothing else.

| Setting | Value | From |
| --- | --- | --- |
| `LOGS_APP_ID` | `logs` | fixed |
| `LOGS_PUBLIC_ORIGIN` | `https://logs.aweb.ai` | fixed |
| `LOGS_CONSOLE_ORIGIN` | `https://logs-console.aweb.ai` | fixed |
| `LOGS_AWID_REGISTRY_URL` | `https://api.awdid.org` | fixed: the registry the new product's teams are registered at |
| `LOGS_EGRESS_DENIED_NETWORKS` | `[]` | fixed: private, loopback, link-local and metadata ranges are always refused |
| `LOGS_DATABASE_URL_FILE` | `/etc/secrets/logs-database-url` | fixed path |
| `LOGS_PURGE_LEDGER_DATABASE_URL_FILE` | `/etc/secrets/logs-purge-ledger-database-url` | fixed path |
| `LOGS_APP_KEY_FILES` | The JSON in `render.yaml`, mapping the four kids to their files | fixed paths |

Never set a credential as an environment value: no `LOGS_DATABASE_URL`, no
`LOGS_EMAIL_PASSWORD`. Setting both a setting and its `_FILE` refuses startup.
Leave unset `LOGS_AWID_SERVICE_TOKEN` and its `_FILE` (the service holds no
registry credential, below), `LOGS_CLIENT_ADDRESS_HEADER` and every
`LOGS_HOOK_*` ([section 9](#9-not-supported-yet)). The defaults stand for the
checkpoint interval (300 s), the retention interval (3600 s) and the client
quotas.

**No registry credential.** Every registry read the service makes is public
(a team's key act, a certificate's status, an identity's current key, a team
server's signed record), private teams included, so it holds no token.

### Mail

The descriptor sets no mail, and the service runs without it. Its health label
then reads `mail: not_configured` on `/live`, `/ready` and `/health`. No act of
Logs owes mail today: the owner's act binds a reader's passkey directly, with no
enrolment link, and a reader takes no notice contact. Designating a reader,
signing in, reading and replacing a reader's credential all work without mail.

Mail stays optional. To set it, set all of these together; half-set mail refuses
startup.

| Setting | Value |
| --- | --- |
| `LOGS_EMAIL_SMTP_HOST` | The transactional SMTP host |
| `LOGS_EMAIL_SMTP_PORT` | `587` (STARTTLS) |
| `LOGS_EMAIL_TLS` | `starttls` |
| `LOGS_EMAIL_FROM` | The sender address, plain: one the mail provider sends for |
| `LOGS_EMAIL_USERNAME_FILE` | `/etc/secrets/logs-smtp-username`, the SMTP login |
| `LOGS_EMAIL_PASSWORD_FILE` | `/etc/secrets/logs-smtp-password`, the SMTP password |

### Member verification today, and at the cutover

Today the service runs in the fleet's current mode, the certificate path: it
checks each presented certificate's status at the registry, cached for at
most 60 seconds, and refuses when it cannot. `AWEB_MEMBER_STANDING` and
`AWEB_STANDING_KEY_PINS` stay unset.

The fleet cuts over to member standing together. Before that day: deploy the
release that carries aweb-aekd and, for members whose identity and team are
at different registries, aweb-adyx.23.2; set `AWEB_MEMBER_STANDING=true` and
`AWEB_STANDING_KEY_PINS` (a JSON object mapping `https://api.awdid.org` to the
registry's standing signing key, a `did:key`, obtained from the registry's
operator out of band, never from the registry's own answer; its key must be
exactly `https://api.awdid.org`, because the service does not refuse a missing
or mismatched pin, it then trusts the registry's own key, so check the value
against this page before setting `AWEB_MEMBER_STANDING`); and read the
service's start log for the standing clock line, which must say `trusted`. On
Render the kernel clock state was observed readable once from the hosted worker
(`adjtimex` gave `TIME_OK`, status `0x0`, maximum error about 7 ms). The start
log at the cutover is still the proof.

## 5. Secret files

Each is a Render **secret file** of this service, mounted at
`/etc/secrets/<name>`.

| Name | Holds | Made by |
| --- | --- | --- |
| `logs-purge-ledger-database-url` | The ledger instance's whole internal connection URL, password included | Render's connection-info API for the ledger instance (below) |
| `logs-database-url` | The content instance's whole internal connection URL | Render's connection-info API for the content instance (below) |
| `logs-chain` | Key (format below): signs every receipt and checkpoint | operator, new |
| `logs-resolve` | Key: resolves hook registrations | operator, new |
| `logs-grants` | Key: reads each team's installation grant | operator, new |
| `logs-governance` | Key: signs Logs' own governance hook events | operator, new |

**Database URLs.** Read each instance's internal connection URL from Render's
connection-info API and copy it, in memory, straight into its secret file.
Never write it anywhere else: not to a local file, a log or a message.

**File mode on Render.** Both apps refuse a key file that is not a regular file
(a symlink to one is followed) or that is writable by group or others; read
permission is not checked. Render mounts each secret file as `0640 root:1000`
behind a symlink, which passes, and the service reads it with group 1000.

**Key format.** Exactly 64 lowercase hexadecimal characters (a 32-byte seed),
optionally followed by one newline. Each key is generated new and on its own.
On a private machine, write each with a secure random source, for example
`openssl rand -hex 32 > <name>`, so the key never appears on a command line or
in a log. Keep a copy of every key only in the operator's own secret store;
never in a repository, a message, a ticket or evidence.

**What a key holder can do.** Whoever holds `logs-chain` and write access to
the content database can rewrite a team's history so that it still verifies;
only receipts and checkpoints held outside that boundary detect it. Logs has no
KMS mode: its keys are as safe as the secret files and the operator's store.

## 6. Order of first deployment

Logs goes first, or with Secrets.

1. The two Logs databases, ledger first ([section 3](#3-databases)).
2. The secret files ([section 5](#5-secret-files)).
3. The web service with the settings and files above, from the release image
   by digest ([section 1](#1-what-runs)). Its first start migrates both
   databases and serves.
4. The two custom domains and their DNS records; wait until Render shows both
   verified.
5. Fill in `ops/render-production.json`: `service_id` (the `srv-...` id) and
   `origin_url` (`https://<service>.onrender.com`). Every `prod-*` target
   refuses until both are set. Land it as an ordinary reviewed change.
6. Read back ([below](#read-back)), then `make prod-verify` with
   `PROD_DEPLOY_ID`, `PROD_IMAGE_DIGEST` and `PROD_COMMIT`.
7. Then Secrets, through its page.

### Read back

Each of these must hold before the service is called up.

- `https://logs.aweb.ai/live` answers 200 with `service` `logs`,
  `build.git_sha` the release commit, and `deployment.service_id` the service.
- `https://logs.aweb.ai/ready` answers 200: the database and the outbox are ok.
  `https://logs.aweb.ai/health` answers the same with detail.
- `https://logs.aweb.ai/.well-known/aweb-app-versions.json` lists the manifest,
  and `https://logs.aweb.ai/manifests/v2.json` serves it with `app.id` `logs`,
  the origin `https://logs.aweb.ai`, and a `did_key` for each of the four kids.
- `https://logs-console.aweb.ai/live` answers 200: the console host is routed
  and its TLS certificate is valid.
- `make prod-verify` passes.

Readiness does not prove mail delivery, an installed registration, reader
designation or an export; those are proved by using them.

## 7. The release to deploy

Deploy only a released image, by digest, never a branch. A release is a
`logs-vX.Y.Z` tag, cut from one commit; Secrets has its own `secrets-vX.Y.Z`
releases, and the two are deployed together. A release publishes
`ghcr.io/awebai/logs:X.Y.Z`. The release owner sends the release record by
aweb mail: the tag, the source commit and the image index digest. Check the
image before deploying it:

```sh
docker pull 'ghcr.io/awebai/logs@sha256:<digest>'
docker image inspect 'ghcr.io/awebai/logs@sha256:<digest>' \
  --format '{{index .Config.Labels "org.opencontainers.image.revision"}}'
```

The revision must be the record's commit.

**The first deployment** runs Secrets `secrets-v0.2.0` and Logs `logs-v0.2.1`.
They come from two naapp commits, so each service has its own `PROD_COMMIT`:

| Image | Tag | Digest (`PROD_IMAGE_DIGEST`) | Commit (`PROD_COMMIT`) |
| --- | --- | --- | --- |
| `ghcr.io/awebai/logs` | `logs-v0.2.1` | `sha256:b1fc3d50270cbb8fe9863dab85d97d7b07349d3dbba1cbd0034a355fed06031d` | `96a782e39b6e77138b1f5d9b4f971a1ce42380c5` |
| `ghcr.io/awebai/secrets` | `secrets-v0.2.0` | `sha256:8503b2e3d5c906da0a6ed121de7b1573232c6f5f696580e560a72a5ca47e7215` | `8137682bfa02146d0340f4b44962625db4699eb9` |

Both are public multi-platform indexes (linux/amd64 and linux/arm64); check
the revision label as above before deploying.

**Upgrade** to a later tag: Logs first, then Secrets, each with
`make prod-deploy APPLY=1 CONFIRM_SERVICE_ID=<srv id>` and `PROD_IMAGE_DIGEST`,
`PROD_COMMIT`, `ROLLBACK_DEPLOY_ID`, `ROLLBACK_IMAGE_DIGEST`, `ROLLBACK_COMMIT`
([docs/render-image-backed.md](../../../docs/render-image-backed.md)). The
deploy checks every platform's revision label against the commit, waits until
the new commit serves, and the migrations run on start. A released migration
never changes. `make prod-rollback` re-points to an earlier image; it does not
undo a migration.

## 8. Troubleshooting

- **Members get 503 and the log shows 429 on certificate status reads.** Each
  distinct certificate costs one anonymous status read a minute, and the
  registry limits anonymous reads to 60 a minute per public IP. A refused read
  refuses the member with 503, never a wrong admission. The remedy is a rate
  allowance from the registry's operator, never a shared registry token.

## 9. Not supported yet

- **Signing-key rotation** has no qualified procedure: never replace a key file
  on a running service.
- **Internal hook destinations** (`LOGS_HOOK_INTERNAL_*`): hosted production
  delivers to public origins only.
- **A client-address header** for the console login limit (12 a minute): unset,
  the limit is kept per Render proxy address, so every reader shares it. Set
  `LOGS_CLIENT_ADDRESS_HEADER` only to a header Render's edge overwrites, once
  that is established.
- **Operator chain verification and customer audit export** as operator tools.
- **Restore drills**: the restore rule above is the app's; no hosted restore has
  been exercised.
- **More than one instance**: the descriptor runs one.
- **Another registry.** The service reads one AWID registry. An organisation
  whose namespace selects its own registry cannot use this hosted deployment;
  it runs the app itself.
