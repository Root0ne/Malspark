"""``scripts/replay/statement_round.py``: a plan sends nothing, and a run keeps every answer.

The model is a server of the test's own on 127.0.0.1, asked with a made-up key.
"""

from __future__ import annotations

import http.server
import json
import re
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from scripts.replay import statement_round

from malspark.reporting.models import (
    FileHashes,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.schemas.evidence import build_entry
from tests.unit.llm.anthropic_wire import message, streamed


@pytest.fixture
def run(tmp_path: Path) -> Path:
    """A stored run of one section and one entry, all of it synthetic."""
    root = tmp_path / "family" / "1"
    root.mkdir(parents=True)
    report = MalwareReport(
        generated_at=datetime(2026, 1, 2, tzinfo=UTC),
        identity=SampleIdentity(
            hashes=FileHashes(sha256="a" * 64, md5="b" * 32, sha1="c" * 40),
            file_name="sample.bin",
            file_size_bytes=4096,
        ),
        technical_analysis=TechnicalAnalysis(
            discovery=TechnicalSubsection(
                title="Discovery", body="It calls OpenThing [ev_0001]. It calls ReadThing."
            )
        ),
    )
    entry = build_entry(
        entry_id="ev_0001",
        seq=1,
        agent="static",
        tool="some_reader",
        args={},
        server=None,
        output=json.dumps({"calls": ["OpenThing"]}),
    )
    (root / "report.json").write_text(report.model_dump_json(), encoding="utf-8")
    rows = {"items": [{**entry.model_dump(mode="json"), "entry_id": "ev_0001"}]}
    (root / "evidence.json").write_text(json.dumps(rows), encoding="utf-8")
    return root


@pytest.fixture
def stand_in() -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """A server in the provider's place: it finds no row for a unit's last
    sentence, and names one for it."""
    seen: list[dict[str, Any]] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None: ...

        def do_POST(self) -> None:
            asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append({"key": self.headers.get("x-api-key"), "asked": asked})
            said = json.dumps(asked["messages"])
            ids = re.findall(r"UNIT (u\d+)", said)
            row = {"entry": "ev_0001", "row": '"calls": ["OpenThing"'}
            words = {"answer": "not_in_entry", "words": "ReadThing", "rows": [row]}
            none = {"answer": "no_finding"}
            answers = [
                {"id": one, **(words if at == len(ids) - 1 else none)} for at, one in enumerate(ids)
            ]
            text = {"type": "text", "text": json.dumps({"answers": answers})}
            usage = {"input_tokens": 1000, "output_tokens": 200}
            body = streamed(message([text], stop="end_turn", usage=usage))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", seen
    server.shutdown()
    server.server_close()


def test_a_plan_is_counted_and_priced_and_nothing_is_sent(
    run: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert statement_round.main([str(run)]) == 0
    row, last = capsys.readouterr().out.strip().splitlines()
    said = json.loads(row)
    assert (said["plan"]["requests"], said["plan"]["statements"]) == (1, 2)
    assert said["plan"]["usd"] > 0 and said["report unchanged"] is True
    assert last == "nothing was sent"


@pytest.mark.parametrize(
    "more", [["--go"], ["--stand-in", "http://192.0.2.1:80"], ["--go", "--limit-usd", "1"]]
)
def test_a_paid_run_needs_a_limit_a_folder_and_a_key(
    run: Path, more: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(statement_round.KEY_VARIABLE, raising=False)
    with pytest.raises(SystemExit) as refused:
        statement_round.main([str(run), *more])
    assert refused.value.code == 2


def test_a_run_keeps_every_answer_and_says_what_it_changed(
    run: Path, tmp_path: Path, stand_in: tuple[str, list[dict[str, Any]]]
) -> None:
    url, seen = stand_in
    before = (run / "report.json").read_bytes()
    out = tmp_path / "out"
    asked = [
        str(run),
        "--model",
        "claude-haiku-5-5",
        "--stand-in",
        url,
        "--limit-usd",
        "9",
        "--out",
        str(out),
    ]
    assert statement_round.main(asked) == 0
    assert {(one["key"], one["asked"]["model"]) for one in seen} == {
        ("stand-in", "claude-haiku-5-5")
    }
    kept = [
        json.loads(line) for line in (out / "family-1" / "answers.jsonl").open(encoding="utf-8")
    ]
    # The row named does not show the sentence, so its writer is asked once more.
    assert [row["call"] for row in kept] == ["statement reading", *["statement question"] * 2]
    assert all(row["usage"]["input_tokens"] == 1000 for row in kept)
    assert 0 < kept[0]["usd spent so far"] < kept[1]["usd spent so far"]
    changes = json.loads((out / "family-1" / "changes.json").read_text(encoding="utf-8"))
    assert [row["code"] for row in changes] == ["statement.without_evidence"]
    assert "ReadThing" in (out / "family-1" / "report-before.md").read_text(encoding="utf-8")
    assert "ReadThing" in (out / "family-1" / "report-after.md").read_text(encoding="utf-8")
    assert (run / "report.json").read_bytes() == before
