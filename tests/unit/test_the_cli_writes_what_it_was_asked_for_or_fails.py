"""``malspark analyze`` checks its output files before the run and fails when one is not written."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from click import unstyle
from typer.testing import CliRunner, Result

from malspark import cli
from malspark.core.config import reset_settings_cache


@pytest.fixture(autouse=True)
def _no_settings_left() -> Iterator[None]:
    yield
    reset_settings_cache()


BUNDLE = {"type": "bundle", "objects": []}
FINISHED = {
    "final_decision": "Suspicious",
    "stix_output": BUNDLE,
    "malware_report_markdown": "# Report\n",
}


def _analyze(
    monkeypatch: pytest.MonkeyPatch, args: list[str], outcome: Any = None
) -> tuple[Result, list[str]]:
    """The command over an application that answers ``outcome`` (called where it is a function)."""
    ran: list[str] = []

    class _App:
        container = None

        def __init__(self, **_options: Any) -> None:
            pass

        def run(self, **_options: Any) -> dict[str, Any]:
            ran.append("run")
            return dict(outcome() if callable(outcome) else outcome or FINISHED)

        def remember_the_run(self) -> None:
            pass

    monkeypatch.setattr(cli, "MalsparkApp", _App)
    monkeypatch.setattr(cli, "_release", lambda app: None)
    return CliRunner().invoke(cli.app, ["analyze", "abc", "--mock", *args]), ran


@pytest.mark.parametrize("option", ["--output", "--report"])
@pytest.mark.parametrize("name", ["missing/file.out", "."])
def test_a_file_that_cannot_be_written_is_refused_before_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, option: str, name: str
) -> None:
    result, ran = _analyze(monkeypatch, [option, str(tmp_path / name)])
    assert result.exit_code == 2
    # The hint is styled on a terminal, or where the environment asks for one.
    assert option in unstyle(result.output)
    assert ran == []


@pytest.mark.parametrize("name", ["evidence-bundle.html", "evidence-bundle.json"])
def test_a_file_written_beside_the_report_is_checked_with_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str
) -> None:
    (tmp_path / name).mkdir()
    result, ran = _analyze(monkeypatch, ["--report", str(tmp_path / "r.md")])
    assert result.exit_code == 2
    assert "--report" in unstyle(result.output)
    assert ran == []


def test_a_report_in_a_folder_that_takes_no_new_file_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The report is there and writable; the two files beside it could not be made."""
    report = tmp_path / "r.md"
    report.write_text("earlier", encoding="utf-8")
    allowed = cli.os.access
    monkeypatch.setattr(
        cli.os, "access", lambda path, mode: Path(path) != tmp_path and allowed(path, mode)
    )
    result, ran = _analyze(monkeypatch, ["--report", str(report)])
    assert result.exit_code == 2
    assert ran == []
    assert report.read_text(encoding="utf-8") == "earlier"


def test_an_empty_path_asks_for_no_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    result, ran = _analyze(
        monkeypatch, ["--output", "", "--report", ""], {"final_decision": "Suspicious"}
    )
    assert result.exit_code == 0, result.output
    assert ran == ["run"]
    assert list(tmp_path.iterdir()) == []


def test_both_files_are_written_and_the_command_succeeds(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    bundle, report = tmp_path / "b.json", tmp_path / "r.md"
    result, _ = _analyze(monkeypatch, ["--output", str(bundle), "--report", str(report)])
    assert result.exit_code == 0, result.output
    assert '"bundle"' in bundle.read_text(encoding="utf-8")
    assert report.read_text(encoding="utf-8") == "# Report\n"


@pytest.mark.parametrize("option", ["--output", "--report"])
def test_a_write_that_fails_after_the_run_ends_non_zero_and_is_said(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, option: str
) -> None:
    folder = tmp_path / "out"
    folder.mkdir()

    def _the_folder_goes_during_the_run() -> dict[str, Any]:
        folder.rmdir()
        return FINISHED

    result, ran = _analyze(
        monkeypatch, [option, str(folder / "file.out")], _the_folder_goes_during_the_run
    )
    assert ran == ["run"]
    assert result.exit_code == 1 and isinstance(result.exception, SystemExit)
    assert "not written" in result.output
    # The verdict is still printed: the analysis was done.
    assert "VERDICT: Suspicious" in result.output


def test_a_bundle_that_was_asked_for_and_never_made_ends_non_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    result, _ = _analyze(
        monkeypatch, ["--output", str(tmp_path / "b.json")], {"final_decision": "Suspicious"}
    )
    assert result.exit_code == 1
    assert "No STIX output generated." in result.output


def test_a_report_without_its_evidence_bundle_ends_non_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    outcome = {**FINISHED, "malware_report": {"not": "a report"}}
    result, _ = _analyze(monkeypatch, ["--report", str(tmp_path / "r.md")], outcome)
    assert (tmp_path / "r.md").read_text(encoding="utf-8") == "# Report\n"
    assert result.exit_code == 1
    assert "evidence bundle were not written" in result.output
