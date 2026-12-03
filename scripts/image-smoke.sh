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
# With IMAGE_SMOKE_IMAGE set to a published image by digest
# (ghcr.io/awebai/<app>@sha256:...), it pulls that image instead of building
# one and checks it as the release built it: its revision label and baked
# commit are IMAGE_SMOKE_SHA, it serves image-backed, and with one RENDER_GIT_*
# field beside the service metadata (partial git metadata) it refuses to start.
set -euo pipefail

app=${1:?usage: image-smoke.sh <app>}
sha=${IMAGE_SMOKE_SHA:?IMAGE_SMOKE_SHA names the build commit}
database_url=${IMAGE_SMOKE_DATABASE_URL:?IMAGE_SMOKE_DATABASE_URL names the PostgreSQL to start against}
published=${IMAGE_SMOKE_IMAGE:-}
prefix=$(printf '%s' "$app" | tr '[:lower:]' '[:upper:]')
image="naapp-image-smoke-$app"
container="$image-$$"
render_service_id=srv-imagesmoke0000000000
render_hostname="$app-image-smoke.onrender.com"
keys=$(mktemp -d)

cleanup() {
  status=$?
  # A failure before the image started leaves no container to show.
  if [ "$status" -ne 0 ] && docker container inspect "$container" >/dev/null 2>&1; then
    docker logs "$container" 2>&1 | tail -n 60 || true
  fi
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$keys"
  exit "$status"
}
trap cleanup EXIT

if [ -n "$published" ]; then
  case "$published" in
    *@sha256:*) ;;
    *) echo "IMAGE_SMOKE_IMAGE must name an image by digest, not $published" >&2; exit 2 ;;
  esac
  docker pull --platform linux/amd64 "$published"
  docker tag "$published" "$image"
else
  # The release's build arguments and revision label (scripts/publish_release.py).
  docker build --file "naapp/$app/Dockerfile" \
    --build-arg "SOURCE_COMMIT=$sha" \
    --label "org.opencontainers.image.revision=$sha" \
    --tag "$image" .
fi
revision=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")
[ "$revision" = "$sha" ] || { echo "the $app image's revision label is $revision, not $sha" >&2; exit 1; }
docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$image" \
  | grep -qx "${prefix}_GIT_SHA=$sha" \
  || { echo "the $app image does not bake ${prefix}_GIT_SHA=$sha" >&2; exit 1; }
[ -n "$published" ] || docker build --file "naapp/$app/Dockerfile" --tag "$image-unpinned" .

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
  *)
    echo "image-smoke.sh: no smoke configuration for $app" >&2
    exit 2
    ;;
esac
chmod 0755 "$keys"
chmod 0644 "$keys"/*.hex

# start <image> <docker run options...>: starts the image in the background with
# the smoke configuration and Render's service metadata.
start() {
  local served_image=$1
  shift
  docker run --detach --name "$container" --network host \
    --volume "$keys:/keys:ro" \
    --env "${prefix}_DATABASE_URL=$database_url" \
    --env "${prefix}_APP_KEY_FILES=$key_files" \
    --env "RENDER_SERVICE_ID=$render_service_id" \
    --env "RENDER_SERVICE_NAME=$app" \
    --env "RENDER_EXTERNAL_HOSTNAME=$render_hostname" \
    "$@" "$served_image" >/dev/null
}

# serve <image> <expected deployment JSON> <docker run options...>: starts the
# image, requires /live to report the app, IMAGE_SMOKE_SHA and the deployment,
# and removes the container.
serve() {
  local served_image=$1 deployment=$2 live=
  shift 2
  start "$served_image" "$@"
  for _ in $(seq 60); do
    if live=$(curl --silent --fail --max-time 2 http://127.0.0.1:8765/live); then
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
  docker rm -f "$container" >/dev/null
}

# refuses <image> <expected message> <docker run options...>: starts the image,
# requires it to exit without serving /live and to log the message,
# and removes the container.
refuses() {
  local served_image=$1 message=$2
  shift 2
  start "$served_image" "$@"
  for _ in $(seq 60); do
    if curl --silent --fail --max-time 2 http://127.0.0.1:8765/live >/dev/null; then
      echo "the $app image served /live with partial git metadata" >&2
      exit 1
    fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$container")" != true ]; then
      break
    fi
    sleep 1
  done
  [ "$(docker inspect --format '{{.State.Running}}' "$container")" != true ] \
    || { echo "the $app image kept running with partial git metadata" >&2; exit 1; }
  docker logs "$container" 2>&1 | grep -qF "$message" \
    || { echo "the $app image exited without refusing: $message" >&2; exit 1; }
  echo "the $app image refuses to start: $message"
  docker rm -f "$container" >/dev/null
}

service_deployment=$(python3 -c 'import json,sys; print(json.dumps({"service_id": sys.argv[1], "service_name": sys.argv[2], "hostname": sys.argv[3], "origin_url": "https://" + sys.argv[3]}))' \
  "$render_service_id" "$app" "$render_hostname")
serve "$image" "$service_deployment"

if [ -n "$published" ]; then
  refuses "$image" "missing automatic Render metadata: RENDER_GIT_REPO_SLUG, RENDER_GIT_COMMIT" \
    --env RENDER_GIT_BRANCH=main
  exit 0
fi

repository_deployment=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d.update(repo="awebai/naapp", branch="main", commit=sys.argv[2]); print(json.dumps(d))' \
  "$service_deployment" "$sha")
serve "$image-unpinned" "$repository_deployment" \
  --env RENDER_GIT_REPO_SLUG=awebai/naapp \
  --env RENDER_GIT_BRANCH=main \
  --env "RENDER_GIT_COMMIT=$sha"
