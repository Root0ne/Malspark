"""What a release checks before it builds anything, and before it names an image.

    release_gate.py commit --sha SHA         fails unless the commit is on ``main`` and its
                                             required checks have succeeded there
    release_gate.py moving --tag vX.Y.Z      prints whether the tag is the highest release of
                                             its ``major.minor`` line (``line=true``) and of all
                                             lines (``latest=true``), so may move those tags
    release_gate.py image --image I --version V --digests DIR
                                             prints the digest already published as ``I:V``, or
                                             nothing when that version is not published

``commit`` reads the checks of the push to ``main``, not those of a pull request
with the same head. It waits for checks that are still running, up to
``--wait-minutes``; a check that failed ends the wait at once. ``image`` fails when the version is
published with other images than the ones in ``DIR``: a published version keeps
its digest. The release workflow (``.github/workflows/release.yml``) runs all
three; ``moving`` and ``image`` print ``name=value`` lines for ``GITHUB_OUTPUT``.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, NamedTuple

# The checks a commit on ``main`` must have passed to be released, by the names
# their jobs carry: the branch protection's required checks as a push to
# ``main`` runs them. CodeQL reports there as its three analysis jobs.
# "Dependency review" is required too and is not here: it compares a pull
# request with its base and runs on nothing else.
REQUIRED_CHECKS = (
    "Lint & Format",
    "Semgrep",
    "Test Suite (Python 3.13)",
    "Qdrant Live Tests",
    "Frontend (tsc, eslint, next build)",
    "E2E Tests (Playwright)",
    "Analyze (python)",
    "Analyze (javascript-typescript)",
    "Analyze (actions)",
)

RERUN = "then rerun this workflow's failed jobs"

POLL_SECONDS = 60

_RELEASE_TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)")

_MANIFEST_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)


class Refused(Exception):
    """The release stops here; the message says why and what to do."""


# ---------------------------------------------------------------- the commit


def on_main(sha: str, main: str = "origin/main", cwd: Path | None = None) -> bool:
    """Whether ``sha`` is ``main``'s head or an ancestor of it."""
    done = subprocess.run(
        ["git", "merge-base", "--is-ancestor", sha, main],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    # 0 and 1 are git's two answers; anything else is a question it could not read.
    if done.returncode not in (0, 1):
        raise Refused(f"git could not compare {sha} with {main}: {done.stderr.strip()}")
    return done.returncode == 0


class Checks(NamedTuple):
    """The required checks that failed (with their conclusion) and those not finished."""

    failed: dict[str, str]
    waiting: list[str]


def read_checks(runs: Iterable[dict[str, Any]]) -> Checks:
    """Where the required checks stand, each by its newest run among ``runs``.

    Only GitHub Actions' own runs count: any app with access may post a check
    under any name. A check with no run yet is waiting, since a job appears
    only once the jobs it needs are done.
    """
    newest: dict[str, dict[str, Any]] = {}
    for run in runs:
        name = run["name"]
        if name not in REQUIRED_CHECKS or run["app"]["slug"] != "github-actions":
            continue
        if name not in newest or run["id"] > newest[name]["id"]:
            newest[name] = run
    failed: dict[str, str] = {}
    waiting: list[str] = []
    for name in REQUIRED_CHECKS:
        run = newest.get(name, {})
        if run.get("status") != "completed":
            waiting.append(name)
        elif run["conclusion"] != "success":
            failed[name] = str(run["conclusion"])
    return Checks(failed, waiting)


def wait_for_checks(
    fetch: Callable[[], Iterable[dict[str, Any]]],
    *,
    wait_seconds: float,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Return once every required check has succeeded; raise ``Refused`` otherwise."""
    deadline = clock() + wait_seconds
    while True:
        try:
            failed, waiting = read_checks(fetch())
            state = f"not finished: {', '.join(waiting)}"
        except OSError as exc:
            # A refused request will be refused again; an outage may pass.
            if isinstance(exc, urllib.error.HTTPError) and exc.code < 500 and exc.code != 429:
                raise Refused(f"the commit's checks could not be read: {exc}") from exc
            failed, waiting = {}, list(REQUIRED_CHECKS)
            state = f"the commit's checks could not be read: {exc}"
        if failed:
            said = ", ".join(f"{name} ({why})" for name, why in failed.items())
            raise Refused(
                f"required checks did not succeed on this commit: {said}. Rerun them on main "
                f"until they pass, {RERUN}; a commit they cannot pass on is not released"
            )
        if not waiting:
            return
        if clock() >= deadline:
            raise Refused(
                f"after {wait_seconds / 60:.0f} minutes, {state}. Wait until they have "
                f"succeeded on main, {RERUN}"
            )
        print(state, flush=True)
        sleep(POLL_SECONDS)


def _open(request: urllib.request.Request) -> tuple[bytes, dict[str, str]]:
    # Each caller's host is a constant or the runner's own API endpoint, never
    # a value from the tree, so the dynamic-URL audit does not apply.
    with urllib.request.urlopen(request, timeout=60) as response:  # nosemgrep
        return response.read(), {k.lower(): v for k, v in response.headers.items()}


def _listed(url: str, query: dict[str, str], key: str, token: str) -> list[dict[str, Any]]:
    """The entries under ``key`` in GitHub's answer, over all pages."""
    found: list[dict[str, Any]] = []
    page = 1
    while True:
        paged = urllib.parse.urlencode({**query, "per_page": 100, "page": page})
        body, _headers = _open(
            urllib.request.Request(
                f"{url}?{paged}",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
        )
        entries = json.loads(body)[key]
        found.extend(entries)
        if len(entries) < 100:
            return found
        page += 1


def check_runs(repository: str, sha: str, token: str, api_url: str) -> list[dict[str, Any]]:
    """The check runs of the workflows a push to ``main`` started on the commit.

    A pull request whose head is the same commit leaves runs under the same
    names, on a merge with its base; those say nothing about ``main``. Without
    a push run the list is empty, so every check is waiting.
    """
    repo = f"{api_url}/repos/{repository}"
    push = {"head_sha": sha, "event": "push", "branch": "main"}
    pushed = _listed(f"{repo}/actions/runs", push, "workflow_runs", token)
    suites = {run["check_suite_id"] for run in pushed}
    runs = _listed(f"{repo}/commits/{sha}/check-runs", {"filter": "latest"}, "check_runs", token)
    return [run for run in runs if run["check_suite"]["id"] in suites]


# ---------------------------------------------------------------- the tags


def release_version(tag: str) -> tuple[int, int, int] | None:
    """``(major, minor, patch)`` of a release tag; ``None`` for a pre-release or another tag."""
    match = _RELEASE_TAG.fullmatch(tag)
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def moving_tags(tag: str, tags: Iterable[str]) -> dict[str, bool]:
    """Whether ``tag`` is the highest of ``tags`` in its ``major.minor`` line, and of all lines.

    A pre-release moves neither tag, and no pre-release holds a release back.
    """
    own = release_version(tag)
    if own is None:
        return {"line": False, "latest": False}
    released = [version for t in tags if (version := release_version(t))]
    return {
        "line": all(version <= own for version in released if version[:2] == own[:2]),
        "latest": all(version <= own for version in released),
    }


def remote_tags(cwd: Path | None = None) -> list[str]:
    """The tag names ``origin`` holds now."""
    listed = subprocess.run(
        ["git", "ls-remote", "--tags", "--refs", "origin"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [line.split("refs/tags/", 1)[1] for line in listed.splitlines()]


class Published(NamedTuple):
    """An image version in the registry: its digest and the images its list names."""

    digest: str
    images: frozenset[str]


def published(image: str, version: str, user: str, token: str) -> Published | None:
    """What ``image:version`` names in the registry; ``None`` when it holds no such tag."""
    registry, _, name = image.partition("/")
    credentials = base64.b64encode(f"{user}:{token}".encode()).decode()
    scope = urllib.parse.urlencode({"scope": f"repository:{name}:pull", "service": registry})
    body, _headers = _open(
        urllib.request.Request(
            f"https://{registry}/token?{scope}", headers={"Authorization": f"Basic {credentials}"}
        )
    )
    request = urllib.request.Request(
        f"https://{registry}/v2/{name}/manifests/{version}",
        headers={
            "Authorization": f"Bearer {json.loads(body)['token']}",
            "Accept": ", ".join(_MANIFEST_TYPES),
        },
    )
    try:
        body, headers = _open(request)
    except urllib.error.HTTPError as exc:
        # Only the registry's own "no such tag" is an absence.
        if exc.code == 404:
            return None
        raise
    listed = json.loads(body).get("manifests") or []
    return Published(headers["docker-content-digest"], frozenset(m["digest"] for m in listed))


def digest_to_keep(image: str, version: str, found: Published | None, built: set[str]) -> str:
    """The published digest a rerun goes on with, or ``""`` when the version is to be created."""
    if not built:
        raise Refused(f"no digest of {image} was handed over by the build jobs")
    if found is None:
        return ""
    if found.images != built:
        raise Refused(
            f"{image}:{version} is already published as {found.digest}, from another build, and "
            "a published version is not overwritten. To finish a release that failed part of the "
            "way, rerun only its failed jobs; to change what it ships, release the next version"
        )
    return found.digest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    action = parser.add_subparsers(dest="action", required=True)
    commit = action.add_parser("commit")
    commit.add_argument("--sha", required=True)
    commit.add_argument("--wait-minutes", type=float, default=120)
    moving = action.add_parser("moving")
    moving.add_argument("--tag", required=True)
    image = action.add_parser("image")
    image.add_argument("--image", required=True)
    image.add_argument("--version", required=True)
    image.add_argument("--digests", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == "commit":
            if not on_main(args.sha):
                raise Refused(
                    f"commit {args.sha} is not on main, and only a commit on main is released: "
                    "delete the tag, promote the commit and tag it there"
                )
            repository = os.environ["GITHUB_REPOSITORY"]
            token = os.environ["GITHUB_TOKEN"]
            api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
            wait_for_checks(
                lambda: check_runs(repository, args.sha, token, api_url),
                wait_seconds=args.wait_minutes * 60,
            )
            print(f"{args.sha} is on main and its required checks succeeded")
        elif args.action == "moving":
            for name, moves in moving_tags(args.tag, remote_tags()).items():
                print(f"{name}={str(moves).lower()}")
        else:
            found = published(
                args.image,
                args.version,
                os.environ["GITHUB_ACTOR"],
                os.environ["GITHUB_TOKEN"],
            )
            built = {f"sha256:{path.name}" for path in args.digests.iterdir()}
            print(f"digest={digest_to_keep(args.image, args.version, found, built)}")
    except Refused as exc:
        # stderr: stdout may be the job's output file.
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
