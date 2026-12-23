"""One way to skip a golden case whose source is absent, and one count of every such skip.

A golden suite compares today's output with a frozen answer, and some of the
sources those answers were captured from are kept only on the machine that
captured them (they are large, or not ours to publish). Where a source is
missing the case is skipped, never failed. Left at that, a run without the
sources reports hundreds of quiet skips and a drift in the frozen answers goes
unseen for as long as nobody runs the suite with them, so every such skip
carries one reason prefix and the session ends with their number.

The tests that read a whole stored run are skipped the same way where the runs
are not kept, and the session ends with their number too, on a line of its own.

On GitHub Actions each number is also a warning annotation and a line in the
job summary, so a run that compared nothing against a golden or a stored run
says so where the run is read.
"""

from __future__ import annotations

import gzip
import json
import os
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest

ABSENT_FIXTURE_REASON = "golden fixture absent"
# How a test that reads a stored run says that the run is not here.
ABSENT_RUN_REASON = re.compile(r"\bstored (?:benchmark )?runs?\b.*\bnot on this machine\b", re.S)

# A golden is ``<stem>.json``, or ``<stem>.json.gz`` when its capture script
# found it too large to keep as text; both read the same.
_GOLDEN_SUFFIXES = (".json", ".json.gz")


def golden_stems(directory: Path) -> list[str]:
    """The stems of every golden in ``directory``, whichever form each is stored in."""
    stems: set[str] = set()
    for suffix in _GOLDEN_SUFFIXES:
        stems.update(p.name[: -len(suffix)] for p in directory.glob(f"*{suffix}"))
    return sorted(stems)


def read_golden(directory: Path, stem: str) -> Any:
    """The parsed golden ``stem`` in ``directory``, decompressed where it is stored gzipped."""
    plain, packed = directory / f"{stem}.json", directory / f"{stem}.json.gz"
    if packed.is_file():
        return json.loads(gzip.decompress(packed.read_bytes()).decode("utf-8"))
    return json.loads(plain.read_text(encoding="utf-8"))


def skip_absent_fixture(detail: str) -> None:
    """Skip this golden case because its source was not read in this session."""
    pytest.skip(f"{ABSENT_FIXTURE_REASON}: {detail}")


def _skip_reason(report: Any) -> str:
    longrepr = getattr(report, "longrepr", None)
    if isinstance(longrepr, tuple) and len(longrepr) == 3:
        return str(longrepr[2])
    return str(longrepr or "")


def absent_fixture_skips(skipped: Iterable[Any]) -> int:
    """How many of the ``skipped`` test reports are golden cases without their source."""
    return sum(1 for report in skipped if ABSENT_FIXTURE_REASON in _skip_reason(report))


def absent_fixture_summary(count: int) -> str:
    """The session's closing line about golden cases that compared nothing."""
    noun = "test" if count == 1 else "tests"
    return (
        f"{count} golden {noun} skipped: {ABSENT_FIXTURE_REASON} "
        "(their source reports were not read in this session, so these goldens were not compared)"
    )


def absent_run_skips(skipped: Iterable[Any]) -> int:
    """How many of the ``skipped`` test reports are tests of a stored run that is not here."""
    return sum(1 for report in skipped if ABSENT_RUN_REASON.search(_skip_reason(report)))


def absent_run_summary(count: int) -> str:
    """The session's closing line about the tests that had no stored run to read."""
    noun = "test" if count == 1 else "tests"
    return f"{count} stored-run {noun} skipped: the stored runs are not on this machine"


def report_absent_fixture_skips(terminalreporter: Any) -> int:
    """Write both counts at the end of the session; on GitHub Actions also annotate the run."""
    skipped = terminalreporter.stats.get("skipped", [])
    goldens, runs = absent_fixture_skips(skipped), absent_run_skips(skipped)
    if goldens:
        _close_with(terminalreporter, "Golden fixtures absent", absent_fixture_summary(goldens))
    if runs:
        _close_with(terminalreporter, "Stored runs absent", absent_run_summary(runs))
    return goldens + runs


def _close_with(terminalreporter: Any, title: str, line: str) -> None:
    terminalreporter.write_sep("=", line, yellow=True, bold=True)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        terminalreporter.write_line(f"::warning title={title}::{line}")
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            try:
                with open(summary_path, "a", encoding="utf-8") as handle:
                    handle.write(f"- {line}\n")
            except OSError:
                terminalreporter.write_line("the job summary could not be written")
