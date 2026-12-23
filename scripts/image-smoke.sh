#!/usr/bin/env bash
# Builds an app's service image as the release does (its Dockerfile, the
# repository root as the build context), starts it with a minimal
# configuration against the PostgreSQL that IMAGE_SMOKE_DATABASE_URL names, and
# requires /live to answer with the app's id and the build commit in
# IMAGE_SMOKE_SHA. The e2e stacks run the apps from the checkout, so this is
# the check that the image itself imports and serves.
#
# It runs the image twice, as the two kinds of Render service do:
# - built with the release's SOURCE_COMMIT and revision label, image-backed:
#   Render's service metadata and no RENDER_GIT_* fields, so the only build
#   identity is the commit the image baked in, which must equal its label;
# - built with no SOURCE_COMMIT, repository-backed: Render's full metadata,
#   whose RENDER_GIT_COMMIT is the build.
#
# Secrets runs only image-backed (its image requires SOURCE_COMMIT), on
# Render's PORT, against two disposable databases made here (content and
# custody ledger). It must also be ready on its agent host, answer /live on
# any host (/live is asked of curl's own host, as a platform health check
# names a host of its choosing), and answer nothing else on another host.
set -euo pipefail

app=${1:?usage: image-smoke.sh <app>}
sha=${IMAGE_SMOKE_SHA:?IMAGE_SMOKE_SHA names the build commit}
database_url=${IMAGE_SMOKE_DATABASE_URL:?IMAGE_SMOKE_DATABASE_URL names the PostgreSQL to start against}
prefix=$(printf '%s' "$app" | tr '[:lower:]' '[:upper:]')
image="naapp-image-smoke-$app"
container="$image-$$"
render_service_id=srv-imagesmoke0000000000
render_hostname="$app-image-smoke.onrender.com"
keys=$(mktemp -d)
port=8765
databases=()
run_env=()

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    docker logs "$container" 2>&1 | tail -n 60 || true
  fi
  docker rm -f "$container" >/dev/null 2>&1 || true
  for database in ${databases[@]+"${databases[@]}"}; do
    psql "$database_url" --quiet --no-psqlrc -c "DROP DATABASE IF EXISTS \"$database\" WITH (FORCE)" >/dev/null || true
  done
  rm -rf "$keys"
  exit "$status"
}
trap cleanup EXIT

# The release's build arguments and revision label (scripts/publish_release.py).
docker build --file "naapp/$app/Dockerfile" \
  --build-arg "SOURCE_COMMIT=$sha" \
  --label "org.opencontainers.image.revision=$sha" \
  --tag "$image" .
revision=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")
[ "$revision" = "$sha" ] || { echo "the $app image's revision label is $revision, not $sha" >&2; exit 1; }
docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$image" \
  | grep -qx "${prefix}_GIT_SHA=$sha" \
  || { echo "the $app image does not bake ${prefix}_GIT_SHA=$sha" >&2; exit 1; }
if [ "$app" != secrets ]; then
  docker build --file "naapp/$app/Dockerfile" --tag "$image-unpinned" .
fi

# The kids the app's manifest declares; throwaway seeds, readable by the
# image's user and writable by no one else (the key-file reader's rule).
case "$app" in
  folio)
    printf '%064d' 1 | tr 0 1 > "$keys/emit.hex"
    printf '%064d' 2 | tr 0 2 > "$keys/grant.hex"
    key_files='{"folio:emit-1": "/keys/emit.hex", "folio:grant-read-1": "/keys/grant.hex"}'
    ;;
  library)
    printf '%064d' 2 | tr 0 2 > "$keys/grant.hex"
    key_files='{"library:grant-read-1": "/keys/grant.hex"}'
    ;;
  tasks)
    printf '%064d' 1 | tr 0 1 > "$keys/emit.hex"
    printf '%064d' 2 | tr 0 2 > "$keys/grant.hex"
    key_files='{"tasks:emit-1": "/keys/emit.hex", "tasks:grant-read-1": "/keys/grant.hex"}'
    ;;
  secrets)
    for role in content ledger; do
      databases+=("naapp_image_smoke_secrets_${role}_$$")
      psql "$database_url" --quiet --no-psqlrc -c "CREATE DATABASE \"${databases[${#databases[@]}-1]}\"" >/dev/null
    done
    url_of() {
      python3 -c 'import sys, urllib.parse as u; p=u.urlsplit(sys.argv[1]); print(u.urlunsplit(p._replace(path="/"+sys.argv[2])))' \
        "$database_url" "$1"
    }
    # Every key independent: the service refuses shared key material.
    n=0
    for name in hook-event hook-delivery grant-read hook-resolve custody request params response runner; do
      n=$((n + 1))
      printf '%064d' 0 | tr 0 "$n" > "$keys/$name.hex"
    done
    printf 'smoke\n' > "$keys/smtp-password"
    key_files='{"secrets.hook-event-1": "/keys/hook-event.hex", "secrets.hook-delivery-1": "/keys/hook-delivery.hex", "secrets:grant-read-1": "/keys/grant-read.hex", "secrets:hook-resolve-1": "/keys/hook-resolve.hex"}'
    port=10000
    public_host=secrets.aweb.ai
    console_host=secrets-console.aweb.ai
    run_env=(
      --env "PORT=$port"
      --env "SECRETS_DATABASE_URL=$(url_of "${databases[0]}")"
      --env "SECRETS_CUSTODY_LEDGER_DATABASE_URL=$(url_of "${databases[1]}")"
      --env SECRETS_MAX_BACKUP_AGE_SECONDS=2592000
      --env SECRETS_APP_ID=secrets
      --env "SECRETS_PUBLIC_ORIGIN=https://$public_host"
      --env "SECRETS_CONSOLE_ORIGIN=https://$console_host"
      --env SECRETS_AWID_REGISTRY_URL=https://api.awid.ai
      --env "SECRETS_APP_KEY_FILES=$key_files"
      --env SECRETS_CUSTODY_KEY_FILE=/keys/custody.hex
      --env SECRETS_SECRET_REQUEST_KEY_FILE=/keys/request.hex
      --env SECRETS_SECRET_PARAMS_KEY_FILE=/keys/params.hex
      --env SECRETS_RESPONSE_KEY_FILE=/keys/response.hex
      --env SECRETS_RUNNER_SERVICE_KEY_FILE=/keys/runner.hex
      --env SECRETS_EMAIL_SMTP_HOST=smtp.image-smoke.test
      --env SECRETS_EMAIL_USERNAME=smoke
      --env SECRETS_EMAIL_PASSWORD_FILE=/keys/smtp-password
      --env SECRETS_EMAIL_FROM=secrets@image-smoke.test
    )
    ;;
  *)
    echo "image-smoke.sh: no smoke configuration for $app" >&2
    exit 2
    ;;
esac
chmod 0755 "$keys"
chmod 0644 "$keys"/*
if [ "${#run_env[@]}" -eq 0 ]; then
  run_env=(--env "${prefix}_DATABASE_URL=$database_url" --env "${prefix}_APP_KEY_FILES=$key_files")
fi

# serve <image> <expected deployment JSON> <docker run options...>: starts the
# image, requires /live to report the app, IMAGE_SMOKE_SHA and the deployment,
# and removes the container.
serve() {
  local served_image=$1 deployment=$2 live=
  shift 2
  docker run --detach --name "$container" --network host \
    --volume "$keys:/keys:ro" \
    "${run_env[@]}" \
    --env "RENDER_SERVICE_ID=$render_service_id" \
    --env "RENDER_SERVICE_NAME=$app" \
    --env "RENDER_EXTERNAL_HOSTNAME=$render_hostname" \
    "$@" "$served_image" >/dev/null
  for _ in $(seq 60); do
    if live=$(curl --silent --fail --max-time 2 "http://127.0.0.1:$port/live"); then
      break
    fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$container")" != true ]; then
      echo "the $app image exited before it served /live" >&2
      exit 1
    fi
    sleep 1
  done
  [ -n "$live" ] || { echo "the $app image did not serve /live within 60 s" >&2; exit 1; }
  python3 - "$app" "$sha" "$deployment" "$live" <<'PY'
import json, sys
app, sha, deployment, body = sys.argv[1:]
live = json.loads(body)
assert live.get("service") == app, live
assert live.get("build") == {"git_sha": sha}, live
assert live.get("deployment") == json.loads(deployment), live
print(f"the {app} image serves /live as {app} at {sha}: {sorted(live['deployment'])}")
PY
  if [ -n "${public_host:-}" ]; then
    curl --silent --fail --max-time 5 --header "Host: $public_host" "http://127.0.0.1:$port/ready" >/dev/null \
      || { echo "the $app image is not ready on $public_host" >&2; exit 1; }
    curl --silent --fail --max-time 5 --header "Host: $console_host" "http://127.0.0.1:$port/live" >/dev/null \
      || { echo "the $app image does not answer /live on $console_host" >&2; exit 1; }
    misdirected=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 5 "http://127.0.0.1:$port/ready")
    [ "$misdirected" = 421 ] || { echo "the $app image answered /ready on another host with $misdirected" >&2; exit 1; }
    echo "the $app image is ready on $public_host at port $port and answers /live on any host"
  fi
  docker rm -f "$container" >/dev/null
}

service_deployment=$(python3 -c 'import json,sys; print(json.dumps({"service_id": sys.argv[1], "service_name": sys.argv[2], "hostname": sys.argv[3], "origin_url": "https://" + sys.argv[3]}))' \
  "$render_service_id" "$app" "$render_hostname")
serve "$image" "$service_deployment"
[ "$app" != secrets ] || exit 0

repository_deployment=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d.update(repo="awebai/naapp", branch="main", commit=sys.argv[2]); print(json.dumps(d))' \
  "$service_deployment" "$sha")
serve "$image-unpinned" "$repository_deployment" \
  --env RENDER_GIT_REPO_SLUG=awebai/naapp \
  --env RENDER_GIT_BRANCH=main \
  --env "RENDER_GIT_COMMIT=$sha"
