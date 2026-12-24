# Shipping naapp artifacts

`main` remains the reviewed synchronization branch and never publishes by
itself. Each artifact is released by an immutable tag on one exact tested
commit.

| Tag | Published artifact |
|---|---|
| `secrets-vX.Y.Z` | `ghcr.io/awebai/secrets` image, and PyPI `aweb-naapp-journey-support` (`naapp/secrets/e2e/`) at the same version |
| `logs-vX.Y.Z` | `ghcr.io/awebai/logs` image |
| `folio-vX.Y.Z` | `ghcr.io/awebai/folio` image |
| `library-vX.Y.Z` | `ghcr.io/awebai/library` image |
| `tasks-vX.Y.Z` | `ghcr.io/awebai/tasks` image |
| `aweb-secrets-runner-vX.Y.Z` | PyPI `aweb-secrets-values`, then `aweb-secrets-runner`, at the same version |
| `aweb-naapp-vX.Y.Z` | PyPI `aweb-naapp` (`naapp-lib/`), then `aweb-naapp-testing` (`naapp-lib/testing/`), at the same version |

Manifest-backed tags must equal the version in their package manifest. A tag
that publishes two packages requires both manifests at the tag version:
`aweb-naapp-journey-support` versions with Secrets, and the runner and values
manifests must have equal versions, with the runner requiring exactly that
values version.

A migration released by a tag never changes. Migrations apply forward at
startup and pgdbm refuses a store whose applied file changed, so every later
head carries the `.sql` files of the latest `secrets-v`, `logs-v` and
`aweb-naapp-v` tags unchanged, and a change is a new migration. The full check
enforces it (`make check-migrations`, `scripts/check_migrations.py`).

The [customer Secrets/Logs/runner procedure](../naapp/secrets/deploy/RELEASE.md)
uses these same entry points. Neither an image recipe nor these tag mappings
alone qualifies a customer release or a target platform.

## Release candidate spellings

The Python lanes also accept strict `X.Y.ZrcN` versions, with `N >= 1`:
`aweb-secrets-runner-v0.1.0rc1`, for example. The manifest versions, including
the runner's lockstep values package, must equal the tag. The image lanes accept
final versions only.

RCs are optional: a final needs no prior RC. The full check green on merak
qualifies the exact tree that is tagged, and that tree is what publishes. Python
RCs publish to PyPI. On every image lane only a final published by its own tag
push moves `latest`. A `workflow_dispatch` of the image workflow publishes an
existing tag's image again as a recovery (`--recovery`): it publishes and reads
back the version only and reports `latest unchanged (recovery)`. Images are
published by the tag workflow. A direct `publish_release.py` or
`make release-publish` run without `--recovery` behaves like a tag push and
moves `latest` for a final, with no serialization against workflow runs.

Tags are immutable. Run `git fetch --tags` before either entry point.

## 1. Run the full check on merak

A release needs the full check green on merak at the exact commit it tags.
GitHub runs no tests for a release: it is used only for the publication
workflows. The full check is one command at the repository root:

```sh
make release-checks SHA=<commit> DATABASE_URL=<postgresql url>
```

It runs, for every package, everything `.github/workflows/ci.yml` runs:
locked syncs, the test browsers and the page renderer's packages, `make lint`
(with Secrets' shard check), the repository scripts' lint and tests, the
released-migration check, Library's AATK check, the PyPI release files (built
twice, identical, each lane installed and imported), `make test` (with the
browser tests), the page renderer's tests, the Secrets mailbox rehearsal with
the pinned aw, Library's and Folio's developer targets, the Folio, Library, Tasks, Secrets and Logs image
smokes, and the Folio, Library, Secrets and Tasks real-stack journeys. `SHA`
names the commit for the image smokes, and `DATABASE_URL` the PostgreSQL the
image smokes and the two dev servers start against. The host needs
PostgreSQL with `max_prepared_transactions` above 0 (Tasks) and its client of
the same major version, Redis, Docker, Node 22, the network for the syncs, and
the release tags (for `check-migrations`).

Dispatch (`aweb-expert-gate-dispatch`) runs it from a packet: the repository,
the exact commit and that command. Its receipt names the commit, the tree and
the sha256 of the archive the run tested, and the release packet cites it.

## 2. Tag the qualified commit

Choose every artifact tag the commit should publish, then run one command
(`SOURCE` defaults to `HEAD`) with the receipt's three fields:

```sh
make release-candidate SOURCE=<sha> TAGS='secrets-v0.2.0 logs-v0.2.0' \
  RECEIPT='<commit> <tree> <archive sha256>'
```

The commit must be on `origin/main`, every tag must match its manifests at that
commit, and no tag may already exist. The receipt's commit must be that commit
and its tree that commit's tree. The command then creates the annotated tags
locally on that SHA, each citing the receipt.

A tag of a PyPI lane (`aweb-naapp-v`, `aweb-secrets-runner-v`, `secrets-v`)
also needs `FILES=<directory>`:

```sh
make release-candidate SOURCE=<sha> TAGS='secrets-v0.2.0' FILES=~/naapp-release-files \
  RECEIPT='<commit> <tree> <archive sha256>'
```

The command builds the release files from a detached checkout of the commit,
with that commit's `scripts/release_files.py build`, the same build the full
check runs: the wheel and sdist of every PyPI package twice, refused unless
both builds are byte for byte the same, each lane's wheels installed by path
into a clean environment that imports them, and a `SHA256SUMS`. It then
copies exactly the tag's lane files (one wheel and one sdist of each of its
packages at the tag version) into `<directory>/<tag>/`. The annotated tag's
message lists each of those files as a `sha256sum` line, the lowercase sha256,
two spaces and the file's basename, so
`git tag -l --format='%(contents)' <tag> | grep -E '^[0-9a-f]{64}  ' | sha256sum -c`
checks a local copy.

## 3. Publish the tested tags

Push the tags explicitly, one command at a time:

```sh
git push origin refs/tags/secrets-v0.2.0
git push origin refs/tags/logs-v0.2.0
```

GitHub omits tag-push events when more than three tags are pushed together, so
never batch this step.

A PyPI tag publishes to PyPI only through its GitHub release. After pushing it,
create the release with exactly the files the command kept (it prints the line):

```sh
gh release create secrets-v0.2.0 --verify-tag --notes-from-tag ~/naapp-release-files/secrets-v0.2.0/*
```

Publishing the release starts `.github/workflows/pypi-release.yml`; a tag push
alone uploads nothing to PyPI. The workflow fetches the annotated tag, downloads
every release asset and runs `publish_release.py --only pypi --assets <dir> <tag>`.
That refuses unless the tag is annotated, its message lists files, and the assets
are exactly those files with those sha256 digests, and the lane's own files: a
missing file, an extra file or a different digest refuses before anything is
uploaded. It also installs the lane's wheels together, by path, into a clean
environment that takes every other dependency from PyPI, and imports them: a
lane that needs another lane's release PyPI does not serve yet uploads nothing,
and its workflow can be rerun once that release is out. So release
`aweb-naapp-v` before `secrets-v` (`aweb-naapp-journey-support` requires
`aweb-naapp-testing`) and before an `aweb-secrets-runner-v` whose `aweb-naapp`
floor it raises. It then uploads each package's files in lane order, only those PyPI
does not yet serve, so a rerun after a partial upload adopts what is there, and
reads PyPI back. A file PyPI already serves with other bytes refuses permanently.
The upload uses the repository's `PYPI_TOKEN` secret; no PyPI token lives on the
operator's machine. Nothing in a release builds a Python package again.

Each tag starts only its owning thin publisher. Publishers stage the exact
tagged source (the PyPI publisher, the locked release files), publish or adopt
exact bytes, verify registry readback, and stop. They do not run product suites, move a branch, infer changed artifacts or
create another tag.

A `secrets-v*` tag has both a Python and an image publisher. The image workflow
runs on the tag push and selects `--only oci`; the PyPI workflow runs on the
published release and selects `--only pypi`, so each needs only its own
registry credentials. Both selectors still validate the tagged manifest
versions first.

## Runnerless publication

Every registry-backed tag can publish from the operator machine using the same
tag dispatcher:

```sh
make release-publish TAG=logs-v0.2.0
```

Provide the credential required by the destination:

- GHCR: `GHCR_USERNAME` and `GHCR_TOKEN`

The runnerless path builds images from a detached worktree at the local tag and
refuses a same-version byte conflict. PyPI is not runnerless: only the release
workflow uploads, with the repository's PyPI secret, so a runnerless
`secrets-v` uses `python3 scripts/publish_release.py --only oci <tag>`.

## App images

An image tag publishes its app's image from `naapp/<app>/Dockerfile` and the
repository root, to `<namespace>/<app>`. The namespace is `NAAPP_IMAGE_NAMESPACE`:
the workflow sets it to `ghcr.io/<repository owner>` (`ghcr.io/awebai`) unless the
repository variable of that name gives another GHCR namespace, as a dry run under
throwaway names does. A runnerless publication without it uses `ghcr.io/awebai`. It builds Linux amd64 and arm64 into one OCI archive, checked
before the registry is touched. The exact OCI helper validates the archive and
each platform's version/source labels. Version tags are immutable: a conflicting
digest refuses, an identical one is adopted, and each published index is read
back. The printed `release-index` receipt carries the repository, digest, source
SHA and version. Deployments, and aweb's gate journeys that run Folio and
Library, pin `ghcr.io/awebai/<app>@sha256:...` from that receipt.

An unavailable tag listing remains a refusal; a 403 or 404 is not permission to
assume absence. GHCR's "name unknown" for a repository that does not exist yet
is never taken as absence on its own either: a new repository is published only
by a `workflow_dispatch` whose `first_publication` input names it
(`--first-publication <repository>`), and then only if the listing says exactly
that. A named repository that already lists tags refuses as "not a first
publication"; a tag push never passes the flag. `ghcr.io/awebai/folio` and
`ghcr.io/awebai/library` are first published that way.

Before declaring an image publicly pullable, the coordinator must arrange public
package visibility and verify anonymous retrieval in an environment with no
registry credentials: read the immutable version tag, require its index digest
to equal the publication receipt, and fetch both platform manifests, configs and
layers by digest. Authenticated publication success alone does not complete this
acceptance step.

## Repository boundary

This repository never changes or deploys aweb, aweb-cloud or the servers
repository. They pin this repository's published images by digest and its
packages by version.

There are no release-intent tags, done tags, release branches, workflow
monitors, or cross-repository release transactions.
