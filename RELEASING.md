# Releasing

A release is a `v*` tag on `main`. Pushing the tag runs
[`.github/workflows/release.yml`](.github/workflows/release.yml), which builds,
signs and attests everything the release ships. Nothing is published by hand.

Before it builds anything, the workflow checks that the tagged commit is on
`main` and that the required checks have succeeded on it there. It waits up to
two hours for checks that are still running; if they have not finished by then,
or one failed, the run stops and says what to rerun. The checks are the ones
`REQUIRED_CHECKS` names in `scripts/ci/release_gate.py`: the branch protection's
own, as the push to `main` ran them. A pull request's runs on the same commit do
not count.

This guards against a mistaken tag, not against an account that may push one:
the tagged commit brings its own `release.yml` and its own gate. Who may create
a `v*` tag is decided by the tag ruleset
([owner steps](docs/scorecard-owner-steps.md#release-tags)).

## What a release ships

| Artefact | Where | Signed | Provenance |
|---|---|---|---|
| sdist and wheel | the GitHub release | `<file>.sigstore.json` beside each (cosign keyless) | `malspark-<tag>.intoto.jsonl` on the release, and GitHub's attestation store |
| `SHA256SUMS` | the GitHub release | through the files it lists | |
| container images `ghcr.io/root0ne/malspark-<name>` | GitHub Container Registry, tagged `<version>`, `<major>.<minor>` and `latest` | cosign keyless, signature in the registry | GitHub attestation, pushed to the registry |

The images are the ones the compose stack builds: `backend`, `frontend`,
`minio`, and the tool sidecars `die-mcp`, `goresym-mcp`, `ilspy-mcp`,
`jadx-mcp`, `oletools-mcp`, `unblob-mcp`, `webcrack-mcp` and `yarax-mcp`. The
`frontend` image bakes compose's default `NEXT_PUBLIC_*` values (the API on
`localhost:8000`, authentication on), so it works only in a browser on the
machine that publishes the API's port. Its labels `com.malspark.console.api-url`
and `com.malspark.console.ws-url` name the addresses it was built for. A
deployment that needs others builds the console itself, with
`NEXT_PUBLIC_API_URL` and `NEXT_PUBLIC_WS_URL` as build arguments or, on the
compose stack, in `docker/.env` followed by `make fe-rebuild`.

Each image is a manifest list for `linux/amd64` and `linux/arm64`, each
architecture built on a GitHub runner of its own without emulation, except
`die-mcp`, which is `linux/amd64` only because Detect It Easy publishes no
arm64 Linux build. The list's digest, which the tags name, is signed together
with each architecture's image (`cosign sign --recursive`), and the list and
each architecture's image carry a provenance attestation of their own.

No image gets a tag before every image is built and the sdist and the wheel are
signed, so a build that fails uses no version up. A published `<version>` tag
keeps its digest: the workflow fails rather than push another build under it.
`<major>.<minor>` moves only for the highest version of its line and `latest`
only for the highest version of all, so a fix for an older line, or a rerun of
an older release, moves neither backwards.

The sdist and the wheel are built in a job that can neither sign nor attest,
with the build backend and what it needs held to the hashes in
`scripts/ci/build-requirements.txt`; a second job signs what it handed over.

Every signature is keyless: the signing certificate is issued by Sigstore to
the release workflow's GitHub OIDC identity and the signature is recorded in
the Rekor transparency log. There is no signing key to hold or rotate.

## Steps

1. On `dev`, set the version in `pyproject.toml` (`[project] version`), fold
   the changelog fragments (`python scripts/changelog/fold.py`) and turn
   *Unreleased* in `CHANGELOG.md` into the version's heading with the date.
   Merge that through a pull request like any other change.
2. Promote `dev` to `main` through the promotion pull request.
3. Tag the promotion commit on `main` and push the tag:

   ```bash
   git switch main && git pull --ff-only
   git tag -a v1.2.3 -m "v1.2.3"
   git push origin v1.2.3
   ```

   With a signing key configured in git, `git tag -s` signs the tag as well.
   The workflow refuses a tag that does not name the version in
   `pyproject.toml`. The tag may be pushed while the commit's checks still
   run; the workflow waits for them.
4. Wait for the Release workflow to go green. If the tag had no release yet,
   it leaves a draft release with the artefacts attached and notes generated
   from the merged pull requests.
5. Edit the draft's notes to the version's `CHANGELOG.md` section and publish
   it.
6. The first time an image name is pushed, its package on GitHub is private:
   set each `malspark-*` package to public under the account's *Packages*
   and link it to the repository.

A failed run is finished from the Actions tab with *Re-run failed jobs*, within
seven days, while the digests and packages the finished jobs handed over are
kept: the artefacts are replaced on the release (`--clobber`), and an image
that is already published goes on under its digest. *Re-run all jobs* builds
anew, so it fails once an image of that version is published. A tag that
shipped something wrong is not moved: release the fix as the next version.

## Verifying a release

The wheel or sdist against its provenance and its signature:

```bash
gh attestation verify malspark-1.2.3-py3-none-any.whl --repo Root0ne/Malspark \
  --signer-workflow Root0ne/Malspark/.github/workflows/release.yml \
  --source-ref refs/tags/v1.2.3

cosign verify-blob malspark-1.2.3-py3-none-any.whl \
  --bundle malspark-1.2.3-py3-none-any.whl.sigstore.json \
  --certificate-identity "https://github.com/Root0ne/Malspark/.github/workflows/release.yml@refs/tags/v1.2.3" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

An image:

```bash
gh attestation verify oci://ghcr.io/root0ne/malspark-backend:1.2.3 --repo Root0ne/Malspark \
  --signer-workflow Root0ne/Malspark/.github/workflows/release.yml \
  --source-ref refs/tags/v1.2.3

cosign verify ghcr.io/root0ne/malspark-backend:1.2.3 \
  --certificate-identity "https://github.com/Root0ne/Malspark/.github/workflows/release.yml@refs/tags/v1.2.3" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
