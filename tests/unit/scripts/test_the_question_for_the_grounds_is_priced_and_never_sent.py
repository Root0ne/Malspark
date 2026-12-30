"""``scripts/replay/verdict_grounds.py``: the question over a stored run, counted and priced."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest
from scripts.replay import verdict_grounds

from malspark.schemas.evidence import build_entry


@pytest.fixture
def run(tmp_path: Path) -> Path:
    """A stored run of one analyst and one entry, all of it synthetic."""
    root = tmp_path / "family" / "1"
    root.mkdir(parents=True)
    entry = build_entry(
        entry_id="ev_0001",
        seq=1,
        agent="static",
        tool="some_reader",
        args={},
        server=None,
        output=json.dumps({"calls": ["OpenThing"]}),
    )
    assessment = {
        "verdict": "Malware",
        "severity": {"rating": "High", "rationale": "It opens the thing it should not."},
    }
    stored: dict[str, Any] = {
        "report.json": {"verdict": "Malware", "identity": {"file_name": "sample.bin"}},
        "report-byjob.json": {
            "agent_reports": {"static": "It calls OpenThing [ev_0001]."},
            "negotiation_log": {
                "discussion_history": [{"agent_name": "Mediator", "finding": "All agree here."}]
            },
        },
        "stix-judge.json": {
            "bundle": {"type": "bundle", "objects": [], "x_malspark_assessment": assessment}
        },
        "evidence.json": {"items": [{**entry.model_dump(mode="json"), "entry_id": "ev_0001"}]},
    }
    for name, value in stored.items():
        (root / name).write_text(json.dumps(value), encoding="utf-8")
    return root


def test_it_counts_and_prices_and_opens_no_connection(
    run: Path, tmp_path: Path, capsys: Any, monkeypatch: Any
) -> None:
    def refused(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("a connection was opened")

    monkeypatch.setattr(socket.socket, "connect", refused)
    before = {path.name: path.read_bytes() for path in run.iterdir()}
    assert verdict_grounds.main([str(run), "--write", str(tmp_path / "out")]) == 0

    line, last = capsys.readouterr().out.strip().splitlines()
    row = json.loads(line)
    assert last == "nothing was sent"
    assert (row["run"], row["verdict"], row["a part is shown"]) == ("family-1", "Malware", False)
    assert 0 < row["usd expected"] < row["usd at most"]
    question = (tmp_path / "out" / "family-1.txt").read_text(encoding="utf-8")
    for shown in ("It calls OpenThing", "All agree here.", "It opens the thing it should not."):
        assert shown in question
    assert {path.name: path.read_bytes() for path in run.iterdir()} == before


def test_a_small_window_shows_a_part(run: Path, capsys: Any) -> None:
    held = json.loads((run / "report-byjob.json").read_text(encoding="utf-8"))
    held["agent_reports"]["static"] = "\n".join(f"- It calls Thing{n}." for n in range(4_000))
    (run / "report-byjob.json").write_text(json.dumps(held), encoding="utf-8")
    verdict_grounds.main([str(run), "--window", "20000", "--reply", "4000"])
    row = json.loads(capsys.readouterr().out.splitlines()[0])
    assert row["a part is shown"] is True
    assert row["characters"] <= 16_000 * 2


def test_a_model_without_a_price_says_so(run: Path, capsys: Any) -> None:
    verdict_grounds.main([str(run), "--model", "a-model-nobody-priced"])
    assert "no price is known" in capsys.readouterr().out


def test_a_run_without_a_verdict_of_the_judge_is_refused(run: Path) -> None:
    (run / "stix-judge.json").unlink()
    with pytest.raises(SystemExit, match="no stored verdict of the judge"):
        verdict_grounds.main([str(run)])
