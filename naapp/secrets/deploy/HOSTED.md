# Hosted Secrets on Render: the operator's page

This page is everything needed to run the hosted Secrets service at
`secrets.aweb.ai`. It names every file and setting to create, never a value.
Its twin is [Logs' page](../../logs/deploy/HOSTED.md): **Logs is deployed with
Secrets or before it**, from the same release commit, because Secrets delivers
its audit events to Logs.

The service's settings are recorded in [`render.yaml`](../render.yaml), and the
production manifest the `prod-*` targets operate is
[`ops/render-production.json`](../ops/render-production.json). Tests hold both to
the settings the app starts from. Where this page and `render.yaml` disagree,
`render.yaml` is right; report the difference.

## 1. What runs

One Render **web service**, image-backed:

| Field | Value |
| --- | --- |
| Name | `secrets` |
| Source | Existing image: `ghcr.io/awebai/secrets@sha256:<digest>`, the digest the release record gives for tag `secrets-vX.Y.Z` ([section 8](#8-the-release-to-deploy)). Public; no registry credential. |
| Region | Virginia |
| Plan | Starter, one instance |
| Start command | Empty: the image's own. The `prod-*` tool refuses a service that sets one. |
| Health check path | `/live` |
| Auto-deploy | Off. Deploys go only through `make prod-deploy`. |
| Custom domains | `secrets.aweb.ai` and `secrets-console.aweb.ai` |

Render sets `PORT`; the image listens on it. Render never builds this
service: it pulls the released image by digest, the one the release
qualified.

## 2. Domains and DNS

| Host | Serves | DNS record |
| --- | --- | --- |
| `secrets.aweb.ai` | The agent API: manifest, health, tools. Team-auth only, never a cookie. | `CNAME` to the service's `onrender.com` host, as Render's custom-domain page shows it |
| `secrets-console.aweb.ai` | The human console: owners sign in with passkeys. Never team-auth. | `CNAME` to the same `onrender.com` host |

Both hosts reach the one listener, which picks the app by `Host`. Any other host
gets `421`, except `GET /live`, which answers on every host for Render's
health check.

**These two hosts are fixed.** `secrets-console.aweb.ai` is the passkey relying
party: once an owner registers a passkey, changing it locks every owner out.
`secrets.aweb.ai` with the app id `secrets` is the identity teams install;
changing either orphans every installation.

## 3. Databases

Secrets uses two PostgreSQL databases. **Each is its own Render PostgreSQL
instance**, because Render restores a whole instance at once and these two must
never be restored together.

| Order | Instance | Database name | Holds |
| --- | --- | --- | --- |
| 1 | `secrets-custody-ledger` | `secrets_custody_ledger` | The custody restore ledger: every value version allocated and destroyed. No secret values. |
| 2 | `secrets-content` | `secrets_content` | Everything else, including every stored value, encrypted under the custody key. |

- Same region as the service (Virginia). Give each a plan with point-in-time
  recovery.
- The two database names must differ: startup compares names and refuses a
  ledger named like its content database.
- Use each instance's own role. Nothing else to create: each start runs both
  databases' migrations, in schema `public`, before it serves.
- **A ledger is never restored together with its content database, and never
  restored from a content backup.** To restore content, restore the content
  instance alone to a new instance, point `secrets-database-url` at it, keep the
  live ledger, and start: Secrets reapplies the ledger to the restored
  database before it serves anything. Back the ledger up on its own, and keep
  it at least as recent as any content backup you might restore: startup
  refuses a ledger older than the content database.
- `SECRETS_MAX_BACKUP_AGE_SECONDS` is the longest any backup of the content
  database is kept, counting Render's point-in-time window and any export.
  Startup refuses a content database older than that.

## 4. Settings

Environment values, exactly as `render.yaml` lists them. Set nothing else.

| Setting | Value | From |
| --- | --- | --- |
| `SECRETS_APP_ID` | `secrets` | fixed |
| `SECRETS_PUBLIC_ORIGIN` | `https://secrets.aweb.ai` | fixed |
| `SECRETS_CONSOLE_ORIGIN` | `https://secrets-console.aweb.ai` | fixed |
| `SECRETS_AWID_REGISTRY_URL` | `https://api.awdid.org` | fixed: the registry the new product's teams are registered at |
| `SECRETS_MAX_BACKUP_AGE_SECONDS` | Seconds, a positive integer | the operator's backup policy ([section 3](#3-databases)) |
| `SECRETS_EMAIL_SMTP_HOST` | The transactional SMTP host | the operator's mail provider |
| `SECRETS_EMAIL_SMTP_PORT` | `587` | fixed (STARTTLS) |
| `SECRETS_EMAIL_TLS` | `starttls` | fixed |
| `SECRETS_EMAIL_FROM` | The sender address, plain | an address the mail provider sends for |
| `SECRETS_EGRESS_DENIED_NETWORKS` | `[]` | fixed: private, loopback, link-local and metadata ranges are always refused |
| `SECRETS_DATABASE_URL_FILE` | `/etc/secrets/secrets-database-url` | fixed path |
| `SECRETS_CUSTODY_LEDGER_DATABASE_URL_FILE` | `/etc/secrets/secrets-custody-ledger-database-url` | fixed path |
| `SECRETS_APP_KEY_FILES` | The JSON in `render.yaml`, mapping the four kids to their files | fixed paths |
| `SECRETS_SECRET_REQUEST_KEY_FILE` | `/etc/secrets/secrets-request-seal-key` | fixed path |
| `SECRETS_SECRET_PARAMS_KEY_FILE` | `/etc/secrets/secrets-params-seal-key` | fixed path |
| `SECRETS_RESPONSE_KEY_FILE` | `/etc/secrets/secrets-response-seal-key` | fixed path |
| `SECRETS_RUNNER_SERVICE_KEY_FILE` | `/etc/secrets/secrets-runner-service-key` | fixed path |
| `SECRETS_CUSTODY_KEY_FILE` | `/etc/secrets/secrets-custody-key` | fixed path |
| `SECRETS_EMAIL_USERNAME_FILE` | `/etc/secrets/secrets-smtp-username` | fixed path |
| `SECRETS_EMAIL_PASSWORD_FILE` | `/etc/secrets/secrets-smtp-password` | fixed path |

Never set a credential as an environment value: no `SECRETS_DATABASE_URL`, no
`SECRETS_EMAIL_PASSWORD`. Setting both a setting and its `_FILE` refuses
startup. Leave unset `SECRETS_AWID_SERVICE_TOKEN` and its `_FILE`: the service
holds no registry credential (below). Leave unset
`SECRETS_CLIENT_ADDRESS_HEADER`, every `SECRETS_HOOK_*` and
`SECRETS_INTERNAL_DESTINATIONS` ([section 10](#10-not-supported-yet)).

**No registry credential.** Every registry read the service makes is public
(a team's key act, a certificate's status, an identity's current key, a team
server's signed record), private teams included, so it holds no token.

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
service's start log for the standing clock line, which must say `trusted`. A
managed platform may not let a container read the kernel's clock state; on
Render this is not yet known.

## 5. Secret files

Each is a Render **secret file** of this service, mounted at
`/etc/secrets/<name>`. Create them in this order, the custody key last.

| Name | Holds | Made by |
| --- | --- | --- |
| `secrets-custody-ledger-database-url` | The ledger instance's whole internal connection URL, password included | copied from the ledger instance |
| `secrets-database-url` | The content instance's whole internal connection URL | copied from the content instance |
| `secrets-hook-event` | Key (format below): signs hook events | operator, new |
| `secrets-hook-delivery` | Key: signs hook deliveries | operator, new |
| `secrets-grant-read` | Key: reads each team's installation grant | operator, new |
| `secrets-hook-resolve` | Key: resolves hook registrations | operator, new |
| `secrets-request-seal-key` | Key: seals stored requests | operator, new |
| `secrets-params-seal-key` | Key: seals stored parameters | operator, new |
| `secrets-response-seal-key` | Key: seals stored responses | operator, new |
| `secrets-runner-service-key` | Key: the service's runner signing key | operator, new |
| `secrets-smtp-username` | The SMTP login | the mail provider |
| `secrets-smtp-password` | The SMTP password | the mail provider |
| `secrets-custody-key` | The custody key: every stored value is encrypted under it | `key_init`, last (below) |

**Key format.** Exactly 64 lowercase hexadecimal characters (a 32-byte seed),
optionally followed by one newline. Every key is generated new and on its own:
startup refuses two files with the same key. On a private machine, write each
with a secure random source, for example `openssl rand -hex 32 > <name>`, so the
key never appears on a command line or in a log. Keep a copy of every key only
in the operator's own secret store; never in a repository, a message, a ticket
or evidence.

**The custody key, last.** When every other file and both databases exist,
make the custody key with the command the image carries, from the image you are
about to deploy, offline, as the image's user, into a fresh directory only that
user can write:

```sh
install -d -m 0700 -o 10001 -g 10001 custody   # as root, on Linux
docker run --rm --network none --read-only --user 10001:10001 \
  --mount type=bind,src="$PWD/custody",dst=/out \
  ghcr.io/awebai/secrets@sha256:<digest> \
  /app/.venv/bin/python -m aweb_secrets.key_init --path /out/secrets-custody-key
```

It writes a new key, mode 0400, refuses to replace an existing file, and prints
no key material. Put its content in the secret file `secrets-custody-key`,
store one copy in the operator's secret store, and delete the local file.
**Losing the custody key loses every stored value; anyone holding it with a
copy of the content database can read every value.**

## 6. Custody: what this first deployment is

This first deployment keeps the custody key as a mounted file
(`local_key_file`), which the design allows in production. Readiness reports
`labels.custody_mode: local_key_file`. **AWS KMS custody replaces the key file
before any customer stores a value.** Moving to KMS is its own change and
procedure, not covered here. Until then the service holds no customer's
values.

## 7. Order of first deployment

1. Logs, through its page, up to its read-back.
2. The two Secrets databases, ledger first ([section 3](#3-databases)).
3. The secret files, custody key last ([section 5](#5-secret-files)).
4. The web service with the settings and files above, from the release image
   by digest ([section 1](#1-what-runs)). Its first start migrates both
   databases and serves.
5. The two custom domains and their DNS records; wait until Render shows both
   verified.
6. Fill in `ops/render-production.json`: `service_id` (the `srv-...` id) and
   `origin_url` (`https://<service>.onrender.com`). Every `prod-*` target
   refuses until both are set. Land it as an ordinary reviewed change.
7. Read back ([below](#read-back)), then `make prod-verify` with
   `PROD_DEPLOY_ID`, `PROD_IMAGE_DIGEST` and `PROD_COMMIT`.

### Read back

Each of these must hold before the service is called up.

- `https://secrets.aweb.ai/live` answers 200 with `service` `secrets`,
  `build.git_sha` the release commit, and `deployment.service_id` the service.
- `https://secrets.aweb.ai/ready` answers 200: the database, the custody canary
  (`checks.kms`, which checks the selected provider) and the outbox are ok.
  `https://secrets.aweb.ai/health` answers the same with detail, and
  `labels.custody_mode` is `local_key_file`.
- `https://secrets.aweb.ai/.well-known/aweb-app-versions.json` lists the
  manifest, and `https://secrets.aweb.ai/manifests/v2.json` serves it with
  `app.id` `secrets`, the origin `https://secrets.aweb.ai`, and a `did_key` for
  each of the four kids.
- `https://secrets-console.aweb.ai/live` answers 200: the console host is routed
  and its TLS certificate is valid.
- `make prod-verify` passes.

Readiness does not prove mail delivery, a Logs registration or an owner
ceremony; those are proved by using them.

## 8. The release to deploy

Deploy only a released image, by digest, never a branch. A release is a
`secrets-vX.Y.Z` tag, cut from one commit together with `logs-vX.Y.Z`; it
publishes `ghcr.io/awebai/secrets:X.Y.Z`. The release owner sends the release
record by aweb mail: the tag, the source commit and the image index digest.
Check the image before deploying it:

```sh
docker pull 'ghcr.io/awebai/secrets@sha256:<digest>'
docker image inspect 'ghcr.io/awebai/secrets@sha256:<digest>' \
  --format '{{index .Config.Labels "org.opencontainers.image.revision"}}'
```

The revision must be the record's commit.

**The first deployment** runs Secrets `secrets-v0.2.0` and Logs `logs-v0.2.1`.
They come from two naapp commits, so each service has its own `PROD_COMMIT`:

| Image | Tag | Digest (`PROD_IMAGE_DIGEST`) | Commit (`PROD_COMMIT`) |
| --- | --- | --- | --- |
| `ghcr.io/awebai/secrets` | `secrets-v0.2.0` | `sha256:8503b2e3d5c906da0a6ed121de7b1573232c6f5f696580e560a72a5ca47e7215` | `8137682bfa02146d0340f4b44962625db4699eb9` |
| `ghcr.io/awebai/logs` | `logs-v0.2.1` | `sha256:b1fc3d50270cbb8fe9863dab85d97d7b07349d3dbba1cbd0034a355fed06031d` | `96a782e39b6e77138b1f5d9b4f971a1ce42380c5` |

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

## 9. Troubleshooting

- **Members get 503 and the log shows 429 on certificate status reads.** Each
  distinct certificate costs one anonymous status read a minute, and the
  registry limits anonymous reads to 60 a minute per public IP. A refused read
  refuses the member with 503, never a wrong admission. The remedy is a rate
  allowance from the registry's operator, never a shared registry token.

## 10. Not supported yet

- **KMS custody.** Required before any customer value ([section 6](#6-custody-what-this-first-deployment-is)).
- **Custody-key rotation** has no qualified procedure: never replace or
  remove `secrets-custody-key` on a running service.
- **Internal hook destinations** (`SECRETS_HOOK_INTERNAL_*`): hosted production
  delivers to public origins only, and must not set them while that hold stands.
- **A client-address header** for the console login limit: unset, the limit is
  kept per Render proxy address. Set `SECRETS_CLIENT_ADDRESS_HEADER` only to a
  header Render's edge overwrites, once that is established.
- **A secrets runner**: none runs in this service; runner jobs are not offered.
- **Restore drills**: the restore rule above is the app's; no hosted restore has
  been exercised.
- **More than one instance**: the descriptor runs one.
- **Another registry.** The service reads one AWID registry. An organisation
  whose namespace selects its own registry cannot use this hosted deployment;
  it runs the app itself.
