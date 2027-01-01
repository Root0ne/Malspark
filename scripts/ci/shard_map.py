"""Split the test suites into CI shards of about equal duration.

A shard's unit is a test file. The files the suite's weights name are placed
longest first, each on the shard with the least time so far (ties go to the
lower shard number); a file without a weight follows them with the mean of its
directory's. The map is a pure function of the tree and the weights, and a test
file added, moved or deleted leaves every measured file in its shard until the
weights are written anew.

The weights are seconds by test file, one generated file per suite in
``scripts/ci/shard_weights/``.

    shard_map.py --suite linux --shard 3   the paths shard 3 of 6 runs, one a line,
                                           as pytest reads them from ``@file``
    shard_map.py --suite linux --list      every shard's seconds and number of files
    shard_map.py --suite linux --check     fails unless the shards together collect
                                           every test of the suite exactly once
    shard_map.py --suite linux --weigh junit-*.xml
                                           writes the suite's weights from the JUnit
                                           reports of one run or of several

The workflows' shard matrices must list 1..``Suite.shards``; a unit test holds
them to it.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import NamedTuple

from defusedxml import ElementTree

ROOT = Path(__file__).resolve().parents[2]

WEIGHTS = Path(__file__).resolve().parent / "shard_weights"

# pytest's default ``python_files``; pyproject.toml does not change it.
TEST_FILE_PATTERNS = ("test_*.py", "*_test.py")

# The least a file weighs: a report does not count the seconds of its import.
LEAST = 0.1


def read_weights(path: Path) -> dict[str, float]:
    """Seconds by test file, from the directories and file names ``path`` holds."""
    held: dict[str, dict[str, float]] = json.loads(path.read_text(encoding="utf-8"))
    return {f"{top}/{name}": s for top, files in held.items() for name, s in files.items()}


def write_weights(path: Path, weights: dict[str, float]) -> None:
    held: dict[str, dict[str, float]] = {}
    for file, seconds in sorted(weights.items()):
        top, _, name = file.rpartition("/")
        held.setdefault(top, {})[name] = max(LEAST, round(seconds, 1))
    path.write_text(json.dumps(held, indent=1) + "\n", encoding="utf-8", newline="\n")


class Suite(NamedTuple):
    # Directories, or a pattern for the test files lying directly in one.
    roots: tuple[str, ...]
    shards: int
    weights: dict[str, float]


SUITES = {
    # ci.yml: the whole suite on ubuntu-latest.
    "linux": Suite(roots=("tests",), shards=6, weights=read_weights(WEIGHTS / "linux.json")),
    # macos.yml: the unit and API suites on macos-15. Four shards and the map
    # check fill the five macOS runners an account runs at once.
    "macos": Suite(
        roots=("tests/unit", "tests/api"),
        shards=4,
        weights=read_weights(WEIGHTS / "macos.json"),
    ),
    # platforms.yml: the host-side suites on windows-latest. Its first weights
    # are the seconds each directory took there, divided among its files as
    # macOS measured them.
    "windows": Suite(
        roots=(
            "tests/unit/analysis",
            "tests/unit/pipeline",
            "tests/unit/scripts",
            "tests/unit/servers",
            "tests/unit/tools",
            "tests/unit/test_*.py",
        ),
        shards=5,
        weights=read_weights(WEIGHTS / "windows.json"),
    ),
}


def _is_test_file(path: Path) -> bool:
    return any(path.match(pattern) for pattern in TEST_FILE_PATTERNS)


def suite_files(root: Path = ROOT, roots: tuple[str, ...] = ("tests",)) -> list[str]:
    """Every test file below ``roots``, relative to ``root``, in a stable order."""
    found: set[str] = set()
    for top in roots:
        below = (root / top).rglob("*.py") if (root / top).is_dir() else root.glob(top)
        for path in below:
            if "__pycache__" not in path.parts and _is_test_file(path):
                found.add(path.relative_to(root).as_posix())
    return sorted(found)


def estimates(files: list[str], weights: dict[str, float]) -> dict[str, float]:
    """Seconds for each of ``files`` that has no weight: its directory's mean, or the suite's."""
    by_directory: dict[str, list[float]] = {}
    for path, seconds in weights.items():
        by_directory.setdefault(path.rpartition("/")[0], []).append(seconds)
    every = list(weights.values()) or [1.0]
    found = {}
    for path in files:
        if path not in weights:
            near = by_directory.get(path.rpartition("/")[0], every)
            found[path] = sum(near) / len(near)
    return found


def assign(files: list[str], shards: int, weights: dict[str, float]) -> list[list[str]]:
    """The files of each shard, in the tree's order.

    A weight whose file is gone still takes its place, so the others keep theirs.
    """
    guessed = estimates(files, weights)
    order = [
        *sorted(weights.items(), key=lambda item: (-item[1], item[0])),
        *sorted(guessed.items()),
    ]
    here = set(files)
    loads = [0.0] * shards
    placed: list[list[str]] = [[] for _ in range(shards)]
    for path, seconds in order:
        index = min(range(shards), key=lambda i: (loads[i], i))
        loads[index] += seconds
        if path in here:
            placed[index].append(path)
    return [sorted(paths) for paths in placed]


def shard_paths(suite: Suite, shard: int, root: Path = ROOT) -> list[str]:
    """The paths shard ``shard`` (1-based) of ``suite`` hands pytest."""
    if not 1 <= shard <= suite.shards:
        raise SystemExit(f"shard {shard} is outside 1..{suite.shards}")
    paths = assign(suite_files(root, suite.roots), suite.shards, suite.weights)[shard - 1]
    if not paths:
        # pytest given no path would run its whole test path: never hand it none.
        raise SystemExit(f"shard {shard} of {suite.shards} has no test file")
    return paths


def collect(paths: list[str], root: Path = ROOT) -> list[str]:
    """The node ids ``pytest --collect-only`` finds under ``paths``."""
    with tempfile.TemporaryDirectory() as scratch:
        # By a file, as the workflows do: a shard's paths are longer than a
        # command line may be on Windows.
        listed = Path(scratch) / "paths"
        listed.write_text("\n".join(paths), encoding="utf-8")
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"]
            + [f"@{listed}"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
    if done.returncode != 0:
        sys.stderr.write(done.stdout + done.stderr)
        raise SystemExit(
            f"collecting {paths[0]} and {len(paths) - 1} more failed "
            f"with exit code {done.returncode}"
        )
    return [line.rstrip("\n") for line in done.stdout.splitlines() if "::" in line]


def check(suite: Suite, root: Path = ROOT) -> int:
    """0 when the shards together collect every test of the suite exactly once."""
    whole: list[str] = []
    for top in suite.roots:
        # A pattern is spelled out: pytest expands none.
        whole += [top] if (root / top).is_dir() else suite_files(root, (top,))
    full = Counter(collect(whole, root))
    sharded: Counter[str] = Counter()
    for shard in range(1, suite.shards + 1):
        ids = collect(shard_paths(suite, shard, root), root)
        print(f"shard {shard}/{suite.shards}: {len(ids)} tests")
        sharded.update(ids)
    missing = sorted(full - sharded)
    extra = sorted(sharded - full)
    print(f"full collection: {sum(full.values())} tests; shards together: {sum(sharded.values())}")
    for node in missing:
        print(f"in no shard: {node}")
    for node in extra:
        print(f"run twice or outside the suite: {node}")
    return 1 if missing or extra else 0


def weigh(reports: list[Path], root: Path = ROOT) -> dict[str, float]:
    """Seconds by test file from JUnit reports (``pytest --junitxml``).

    A file runs in one shard of a run, so each report that holds it is another
    run, and its seconds are the mean of theirs.

    A test case's ``classname`` is its module's dotted path followed by any
    class names. The module is the longest dotted prefix that names a test
    file in the tree, which holds whatever case the class names are in. A case
    whose module is no longer in the tree is named on stderr and left out.
    """
    modules = {path.removesuffix(".py").replace("/", "."): path for path in suite_files(root)}
    runs: dict[str, list[float]] = {}
    for report in reports:
        seconds: dict[str, float] = {}
        for case in ElementTree.parse(report).iter("testcase"):
            file = case.get("file") or ""
            if not file:
                parts = (case.get("classname") or "").split(".")
                prefixes = (".".join(parts[:end]) for end in range(len(parts), 0, -1))
                file = next((modules[p] for p in prefixes if p in modules), "")
            if not file:
                sys.stderr.write(f"no test file in the tree for {case.get('classname')}\n")
                continue
            seconds[file] = seconds.get(file, 0.0) + float(case.get("time") or 0)
        for file, total in seconds.items():
            runs.setdefault(file, []).append(total)
    return {file: sum(totals) / len(totals) for file, totals in runs.items()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--suite", choices=sorted(SUITES), default="linux")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--shard", type=int, help="print the paths of this shard (1-based)")
    action.add_argument("--list", action="store_true", help="print every shard's seconds")
    action.add_argument("--check", action="store_true", help="compare the shards to the suite")
    action.add_argument(
        "--weigh", nargs="+", type=Path, metavar="JUNIT_XML", help="write the suite's weights"
    )
    args = parser.parse_args()
    suite = SUITES[args.suite]

    if args.shard is not None:
        print("\n".join(shard_paths(suite, args.shard)))
        return 0
    if args.list:
        files = suite_files(ROOT, suite.roots)
        guessed = estimates(files, suite.weights)
        seconds = suite.weights | guessed
        for number, paths in enumerate(assign(files, suite.shards, suite.weights), 1):
            total = sum(seconds[path] for path in paths)
            print(f"shard {number}/{suite.shards}: {total:.0f} s, {len(paths)} files")
        print(f"{len(guessed)} files without a weight of their own")
        return 0
    if args.check:
        return check(suite)
    target = WEIGHTS / f"{args.suite}.json"
    write_weights(target, weigh(args.weigh))
    print(f"wrote {target.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
