"""A golden case skipped for want of its source is counted, and the count is said aloud."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tests.golden_fixtures import (
    ABSENT_FIXTURE_REASON,
    ABSENT_RUN_REASON,
    absent_fixture_skips,
    absent_fixture_summary,
    absent_run_skips,
    absent_run_summary,
    report_absent_fixture_skips,
    skip_absent_fixture,
)

# A home folder, on Linux and on macOS.
HOME = re.compile(r"/(?:home|Users)/\w+/")


def _skipped(reason: str) -> SimpleNamespace:
    return SimpleNamespace(longrepr=("tests/x.py", 1, f"Skipped: {reason}"))


class _Reporter:
    def __init__(self, skipped: list[Any]) -> None:
        self.stats = {"skipped": skipped}
        self.lines: list[str] = []

    def write_sep(self, sep: str, title: str, **_markup: Any) -> None:
        self.lines.append(title)

    def write_line(self, line: str, **_markup: Any) -> None:
        self.lines.append(line)


def test_the_skip_carries_the_reason_the_count_reads() -> None:
    with pytest.raises(pytest.skip.Exception) as caught:
        skip_absent_fixture("raw report r1.json")
    assert str(caught.value).startswith(f"{ABSENT_FIXTURE_REASON}: ")


def test_only_skips_for_an_absent_source_are_counted() -> None:
    skipped = [
        _skipped(f"{ABSENT_FIXTURE_REASON}: raw report a.json"),
        _skipped(f"{ABSENT_FIXTURE_REASON}: raw report b.json"),
        _skipped("needs a live service"),
        SimpleNamespace(longrepr=None),
    ]
    assert absent_fixture_skips(skipped) == 2


def test_the_summary_names_the_number() -> None:
    assert absent_fixture_summary(1).startswith("1 golden test skipped: ")
    assert absent_fixture_summary(776).startswith("776 golden tests skipped: ")


def test_a_session_without_such_skips_writes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    reporter = _Reporter([_skipped("needs a live service")])
    assert report_absent_fixture_skips(reporter) == 0
    assert reporter.lines == []


def test_off_ci_the_count_closes_the_session(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    reporter = _Reporter([_skipped(f"{ABSENT_FIXTURE_REASON}: x")] * 3)
    assert report_absent_fixture_skips(reporter) == 3
    assert reporter.lines == [absent_fixture_summary(3)]


def test_on_github_actions_the_count_is_an_annotation_and_a_summary_line(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    reporter = _Reporter([_skipped(f"{ABSENT_FIXTURE_REASON}: x")] * 2)

    assert report_absent_fixture_skips(reporter) == 2

    line = absent_fixture_summary(2)
    assert reporter.lines == [line, f"::warning title=Golden fixtures absent::{line}"]
    assert summary.read_text(encoding="utf-8") == f"- {line}\n"


def test_a_skip_list_ten_times_larger_with_long_reasons_is_counted_whole() -> None:
    reason = f"{ABSENT_FIXTURE_REASON}: " + "x" * 1000
    small = [_skipped(reason)] * 2_000
    large = [_skipped(reason)] * 20_000
    assert absent_fixture_skips(small) == 2_000
    assert absent_fixture_skips(large) == 20_000


def test_a_stored_run_that_is_not_here_is_counted_on_a_line_of_its_own(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    skipped = [
        _skipped("the stored benchmark runs are not on this machine"),
        _skipped("the stored run r1 is not on this machine"),
        _skipped("git is not on this machine"),
        _skipped(f"{ABSENT_FIXTURE_REASON}: x"),
    ]
    assert absent_run_skips(skipped) == 2
    reporter = _Reporter(skipped)

    assert report_absent_fixture_skips(reporter) == 3

    goldens, runs = absent_fixture_summary(1), absent_run_summary(2)
    assert runs.startswith("2 stored-run tests skipped: ")
    assert reporter.lines == [
        goldens,
        f"::warning title=Golden fixtures absent::{goldens}",
        runs,
        f"::warning title=Stored runs absent::{runs}",
    ]
    assert summary.read_text(encoding="utf-8") == f"- {goldens}\n- {runs}\n"


def _skip_reasons(tree: ast.AST) -> list[str]:
    """The text of every ``pytest.skip`` and ``skipif`` reason, a formatted value read as ``x``."""
    found: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "attr", getattr(node.func, "id", ""))
        if name not in ("skip", "skipif"):
            continue
        given = [*node.args, *(k.value for k in node.keywords if k.arg == "reason")]
        for part in given:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                found.append(part.value)
            elif isinstance(part, ast.JoinedStr):
                pieces = (p.value if isinstance(p, ast.Constant) else "x" for p in part.values)
                found.append("".join(map(str, pieces)))
    return found


# A skip that names a stored run, and the ones that say something else than that it is not here.
NAMES_A_STORED_RUN = re.compile(r"\b(?:stored|kept|recorded)\b.*\bruns?\b", re.S)
NOT_AN_ABSENT_RUN = {
    # The runs are read; none of them holds the case.
    "no stored run states hashes of this kind",
    # The variable that asks for the replay is not set.
    "no stored run named (MALSPARK_REPLAY_RUN)",
    # The run is read; its export is empty.
    "the recorded run's export carries no indicator",
}


def test_every_skip_that_names_a_stored_run_says_its_absence_in_the_counted_words() -> None:
    root = Path(__file__).resolve().parents[1]
    named = [
        (path.relative_to(root).as_posix(), reason)
        for path in sorted(root.rglob("test_*.py"))
        if path.name != Path(__file__).name and "skip" in (text := path.read_text(encoding="utf-8"))
        for reason in _skip_reasons(ast.parse(text))
        if NAMES_A_STORED_RUN.search(reason)
    ]
    uncounted = [(path, said) for path, said in named if not ABSENT_RUN_REASON.search(said)]
    assert len(named) > 10
    assert {said for _, said in uncounted} == NOT_AN_ABSENT_RUN, uncounted


def test_every_test_that_reads_the_stored_runs_says_their_absence_in_the_counted_words() -> None:
    read = 0
    unread: list[str] = []
    root = Path(__file__).resolve().parents[1]
    for path in sorted(root.rglob("test_*.py")):
        text = path.read_text(encoding="utf-8")
        if path.name == Path(__file__).name or "skip" not in text:
            continue
        if "stored_runs(" not in text and '".superpowers"' not in text:
            continue
        read += 1
        if not any(ABSENT_RUN_REASON.search(reason) for reason in _skip_reasons(ast.parse(text))):
            unread.append(path.relative_to(root).as_posix())
    assert read > 10
    assert unread == []


def test_no_test_opens_a_path_of_the_machine_it_was_written_on() -> None:
    """A file beside the checkout is found from the test's own place, never by a home folder."""
    root = Path(__file__).resolve().parents[1]
    opened = [
        f"{path.relative_to(root).as_posix()}:{node.lineno}"
        for path in sorted(root.rglob("*.py"))
        if HOME.search(text := path.read_text(encoding="utf-8"))
        for node in ast.walk(ast.parse(text))
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("Path", "open")
        for given in node.args
        if isinstance(given, ast.Constant) and HOME.match(str(given.value))
    ]
    assert opened == []
