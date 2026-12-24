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
# Secrets and Logs run only image-backed (their images require SOURCE_COMMIT),
# as their hosted descriptors (naapp/<app>/render.yaml) configure them, on
# Render's PORT, against two disposable databases made here (content and
# ledger). Each must also be ready on its agent host, answer /live on any host
# (/live is asked of curl's own host, as a platform health check names a host
# of its choosing), and answer nothing else on another host.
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
  rm -rf "$keys" "$keys.env"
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
if [ "$app" != secrets ] && [ "$app" != logs ]; then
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
  secrets | logs)
    # Exactly the hosted descriptor's settings (naapp/<app>/render.yaml): the
    # operator's sync: false ones in shape only, a throwaway file at each
    # /etc/secrets path it names, and Render's PORT.
    for role in content ledger; do
      databases+=("naapp_image_smoke_${app}_${role}_$$")
      psql "$database_url" --quiet --no-psqlrc -c "CREATE DATABASE \"${databases[${#databases[@]}-1]}\"" >/dev/null
    done
    url_of() {
      python3 -c 'import sys, urllib.parse as u; p=u.urlsplit(sys.argv[1]); print(u.urlunsplit(p._replace(path="/"+sys.argv[2])))' \
        "$database_url" "$1"
    }
    content=$(url_of "${databases[0]}")
    ledger=$(url_of "${databases[1]}")
    if [ "$app" = secrets ]; then
      operator='{"AWEB_STANDING_KEY_PINS": "{\"https://api.awdid.org\": \"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\"}", "SECRETS_MAX_BACKUP_AGE_SECONDS": "2592000", "SECRETS_EMAIL_SMTP_HOST": "smtp.image-smoke.test", "SECRETS_EMAIL_FROM": "secrets@image-smoke.test"}'
      ledger_file=secrets-custody-ledger-database-url
    else
      operator='{"AWEB_STANDING_KEY_PINS": "{\"https://api.awdid.org\": \"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\"}", "LOGS_EMAIL_SMTP_HOST": "smtp.image-smoke.test", "LOGS_EMAIL_FROM": "logs@image-smoke.test"}'
      ledger_file=logs-purge-ledger-database-url
    fi
    files=$(python3 -c 'import json, sys; print(json.dumps({sys.argv[1] + "-database-url": sys.argv[2], sys.argv[3]: sys.argv[4]}))' \
      "$app" "$content" "$ledger_file" "$ledger")
    env_file="$keys.env"
    uv run --frozen --no-sync --project "naapp/$app" python -m aweb_naapp_testing.render_descriptor \
      "naapp/$app/render.yaml" "$keys" "$operator" "$files" > "$env_file"
    # Hermetic: the registry a start might read is unresolvable, as SMTP is;
    # the descriptor test proves the app reads the descriptor's own.
    sed -i.bak "s|^${prefix}_AWID_REGISTRY_URL=.*|${prefix}_AWID_REGISTRY_URL=https://registry.image-smoke.test|" "$env_file"
    rm -f "$env_file.bak"
    grep -qx "${prefix}_AWID_REGISTRY_URL=https://registry.image-smoke.test" "$env_file"
    port=10000
    public_host=$(sed -n "s|^${prefix}_PUBLIC_ORIGIN=https://||p" "$env_file")
    console_host=$(sed -n "s|^${prefix}_CONSOLE_ORIGIN=https://||p" "$env_file")
    run_env=(--env-file "$env_file" --env "PORT=$port" --volume "$keys:/etc/secrets:ro")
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
case "$app" in secrets | logs) exit 0 ;; esac

repository_deployment=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d.update(repo="awebai/naapp", branch="main", commit=sys.argv[2]); print(json.dumps(d))' \
  "$service_deployment" "$sha")
serve "$image-unpinned" "$repository_deployment" \
  --env RENDER_GIT_REPO_SLUG=awebai/naapp \
  --env RENDER_GIT_BRANCH=main \
  --env "RENDER_GIT_COMMIT=$sha"
