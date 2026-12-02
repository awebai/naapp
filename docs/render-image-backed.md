# Image-backed Render services

An app can run on Render as an image-backed service, pinned to a released image
by digest (`ghcr.io/awebai/<app>@sha256:...`), so the image that was tested is
the one that runs. Render pulls the image; it never builds it.

## The build identity

The release builds every app image with `SOURCE_COMMIT` and labels it
`org.opencontainers.image.revision` (`scripts/publish_release.py`). The image
bakes the same commit as `<APP>_GIT_SHA`, and `/live` reports it as
`build.git_sha`.

At start-up (`aweb_naapp.runtime.build_identity`):

- Render's service fields (`RENDER_SERVICE_ID`, `RENDER_SERVICE_NAME`,
  `RENDER_EXTERNAL_HOSTNAME`) without any `RENDER_GIT_*` field describe an
  image-backed service. Its build is the baked `<APP>_GIT_SHA`; without one the
  app refuses to start.
- With the full `RENDER_GIT_*` set the service is repository-backed, and
  `RENDER_GIT_COMMIT` is the build. A baked value may confirm it, never
  override it.
- A partial `RENDER_GIT_*` set is refused.

A Tasks, Folio or Library image built without `SOURCE_COMMIT` still builds; it
reports the platform's commit, as a repository-backed service does. The Logs
and Secrets images require it.

## Operations by digest

An image-backed service's `ops/render-production.json` names
`image_repository` in place of `root_dir`, `dockerfile_path` and
`docker_context`:

```json
{
  "service_id": "srv-...",
  "service_name": "tasks",
  "region": "virginia",
  "repo": "https://github.com/awebai/naapp",
  "branch": "main",
  "image_repository": "ghcr.io/awebai/tasks",
  "origin_url": "https://tasks-....onrender.com",
  "public_url": "https://tasks.aweb.ai",
  "health_path": "/live"
}
```

`repo` and `branch` still name the source: a deploy moves production forward
along it. Each image is named by its digest beside the commit it was built
from:

| Target | Inputs |
|---|---|
| `prod-deploy` | `PROD_IMAGE_DIGEST`, `PROD_COMMIT`; the live deploy as `ROLLBACK_DEPLOY_ID`, `ROLLBACK_IMAGE_DIGEST`, `ROLLBACK_COMMIT` |
| `prod-verify` | `PROD_DEPLOY_ID`, `PROD_IMAGE_DIGEST`, `PROD_COMMIT` |
| `prod-rollback` | `ROLLBACK_DEPLOY_ID`, `ROLLBACK_IMAGE_DIGEST`, `ROLLBACK_COMMIT`; the live deploy as `CURRENT_DEPLOY_ID`, `CURRENT_IMAGE_DIGEST`, `CURRENT_COMMIT` |

- **deploy** requires the named live deploy, of the named image, with the app
  serving the named live commit, and the new commit strictly ahead of it on the
  branch. The new image must be built from that commit: before anything is
  written, the image index and each platform's config are read from the
  registry by digest, each checked against its hash; every entry's
  `org.opencontainers.image.revision` label must equal the commit, and no
  platform may be listed twice. It then
  writes the service's image, reads the write back, and only then creates a
  deploy. It waits until that deploy is live and every service URL
  serves the new commit.
- **verify** requires the service configured for the image, the named deploy of
  it live, and the app serving its commit.
- **rollback** requires an earlier deploy of the named image that went live,
  with every platform's revision label equal to the named rollback commit,
  points the service back at that image and deploys it, with the same read-back
  and waits. Nothing is rebuilt.

`prod-wait`, `prod-resume` and `ALLOW_SUSPENDED` are for repository-backed
services, and are refused for an image-backed one before any key is read; a
deploy by digest waits for itself.

## Provider facts for the hosted rehearsal

None of these were observed against Render from this repository: the tests run
against a fake Render API. "Pilot" means the image-backed release client of a
service already deployed this way. A rehearsal on a throwaway image-backed
service should confirm each assumed fact before a production service moves.

| Fact | Status |
|---|---|
| An image-backed service's runtime has `RENDER_SERVICE_ID`, `RENDER_SERVICE_NAME` and `RENDER_EXTERNAL_HOSTNAME`, and no `RENDER_GIT_*` | Assumed. Render's documentation does not settle it. The start-up rule refuses a partial git set, so a surprise fails at start, not silently. |
| Render exposes no image digest to the running service | Assumed. Nothing depends on it: the build identity is the baked commit. |
| The service object carries the configured image as a top-level `imagePath`, `<repository>@sha256:<digest>` when pinned by digest | Assumed, as the pilot reads it. |
| The image is written by `PATCH /v1/services/{id}` with a nested `{"image": {"ownerId", "imagePath", "registryCredentialId"}}`; a bare top-level `imagePath` is silently ignored | Assumed, as the pilot writes it. The tool reads the write back before any deploy, so an ignored write creates none. |
| The service object names its registry credential as `registryCredential.id`; a public GHCR image needs none | Assumed. The tool passes a credential only when the service has one. |
| `POST /v1/services/{id}/deploys` with an empty body deploys the configured image | Assumed, as the pilot deploys. |
| A deploy of an image-backed service reports `image.ref` as the configured `<repository>@sha256:<digest>` | Assumed, as the pilot compares it. If Render reports a resolved per-platform digest instead, deploy and verify refuse; they do not pass. |
| Given a multi-platform index digest, Render runs its `linux/amd64` member | Assumed, as the pilot deploys the index digest. |
| Render's router can serve the previous instance briefly after a deploy reads live | Observed by the pilot. Deploy and rollback poll the app's commit within a deadline. |
| An image-backed service's `serviceDetails` carries `region` and `url` as a repository-backed one does, and `autoDeploy` can be `no` | Assumed. The tool refuses a service whose `autoDeploy` is not `no`. |
| A start command set on the service (`serviceDetails.envSpecificDetails.dockerCommand`) overrides the image's own | Assumed, as the pilot reads it. The tool refuses a service that sets one. |
| An image's registry answers anonymous reads with a Bearer challenge whose realm hands out a pull token, serves manifests and configs by digest, and may redirect a blob to its storage | Assumed from the registry API's standard token flow. The release documentation requires anonymous retrieval of a public image to be verified before it is declared pullable. Every read is checked against its digest, so a redirect cannot change the content. |
| The release image index lists linux/amd64 and linux/arm64, each config labelled with the source commit | Built so by `scripts/publish_release.py:188-191`, and checked before publication by `scripts/oci-exact-publish.sh`. |
| `POST /v1/services/{id}/rollback` for an image-backed service | Not used: a rollback by digest re-points the image instead, so the configured image always names what runs. |
