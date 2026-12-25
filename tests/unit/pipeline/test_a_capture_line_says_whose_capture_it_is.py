"""A capture of one task of several says so, on the pack's line and in the capture tools' answers.

A provider that fetches one task's capture states the task and how many there
were (``SandboxProvider.capture_of``); none has to. The capture is then
compared with that task's flows alone, and a flow of another task is never
said to be missing from its conversations. The TLS names a capture holds
follow its conversations in the room the line has left. The rows are made up.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from langchain_core.tools import StructuredTool
from pydantic import BaseModel

from malspark.agents.tool_pinning import pin_paths
from malspark.analysis.pcap_summary import (
    CAPTURE_OF_KEY,
    capture_of,
    capture_of_words,
    with_capture_of,
)
from malspark.app import _state_whose_capture
from malspark.pipeline import triage_pack
from malspark.pipeline.nodes import job_capture_of
from malspark.providers.base import SandboxProvider
from malspark.reporting import ledger_projection
from malspark.tools.errors import NO_SUCH_FILE, tool_error
from tests.unit.pipeline import (
    test_the_capture_line_says_what_the_sandbox_rows_say_of_each_address as shapes,
)
from tests.unit.providers.sandbox.test_triage_provider import _provider

_capture, _capture_line = shapes._capture, shapes._capture_line
_entry, _rows, _view = shapes._entry, shapes._rows, shapes._view

OWN, OTHER, NOWHERE = "198.51.100.1", "198.51.100.2", "198.51.100.3"
ONE_OF_TWO = {"task": "behavioral1", "tasks": 2}
SAID = "capture of behavioral1, one of 2 tasks; the others' captures were not fetched"
FLOWS = {
    "tcp": [
        {"dst": OWN, "dport": 80, "platform_task": "behavioral1", "sample_process_tree": True},
        {"dst": OTHER, "dport": 80, "platform_task": "behavioral2", "sample_process_tree": True},
    ],
    "tcp_total": 2,
}
NAMES = {"a.example.test": 2, "b.example.test": 1}


def _of_one_task(*addresses: str, **more: Any) -> dict[str, Any]:
    return {**_capture(*addresses), CAPTURE_OF_KEY: ONE_OF_TWO, **more}


class TestTheLine:
    def test_says_whose_capture_it_is(self) -> None:
        line = _capture_line(_view(FLOWS), capture=_of_one_task(OWN))
        assert f": {SAID}: 400 of 400 packets" in line
        assert "all 1 external conversations of this capture by volume" in line

    def test_a_flow_of_another_task_is_said_to_be_that(self) -> None:
        rows = _capture_line(_view(FLOWS), capture=_of_one_task(OWN, OTHER, NOWHERE)).split(" | ")
        assert rows[0].endswith(f"; {ledger_projection.SAMPLE_TREE_FLOW}")
        assert rows[1].endswith(f"; {ledger_projection.OTHER_TASK_FLOW}")
        assert f"; {ledger_projection.NO_FLOW_ROW}" in rows[2]

    @pytest.mark.parametrize("stated", [None, {"task": "behavioral1", "tasks": 1}])
    def test_a_provider_that_names_none_or_one_task_reads_as_it_did(self, stated: Any) -> None:
        plain = _capture_line(_view(FLOWS), capture=_capture(OWN))
        held = _capture(OWN) if stated is None else {**_capture(OWN), CAPTURE_OF_KEY: stated}
        assert _capture_line(_view(FLOWS), capture=held) == plain
        assert "capture of" not in plain and "of this capture" not in plain

    def test_an_empty_capture_says_whose_it_is(self) -> None:
        line = _capture_line(capture={"empty": True, CAPTURE_OF_KEY: ONE_OF_TWO})
        assert line.endswith(f"{SAID}: empty capture")


class TestTheTlsNames:
    def test_follow_the_conversations(self) -> None:
        line = _capture_line(capture=_capture(OWN, OTHER) | {"sni": NAMES})
        assert line.index(OTHER) < line.index("; TLS names a.example.test, b.example.test")
        assert set(_rows(line)) == {OWN, OTHER}

    def test_a_long_room_holds_them_and_a_short_one_costs_no_conversation(self) -> None:
        def _block(room: int, sni: dict[str, int]) -> str:
            entries = [_entry("pcap_summary", _capture(OWN, OTHER) | {"sni": sni}, 17)]
            return triage_pack.render_pack(entries, room)

        plain = _block(0, {})
        whole = _block(0, NAMES)
        assert _block(len(whole), NAMES) == whole
        counted = _block(len(whole) - 1, NAMES)
        assert "; 2 TLS names, listed in the entry" in counted or counted == plain
        assert len(counted) < len(whole)
        # No room beside the conversations: the line as it is without the names.
        assert _block(len(plain), NAMES) == plain

    def test_many_names_are_counted_where_they_do_not_fit(self) -> None:
        names = {f"host-{n:03d}.example.test": 1 for n in range(200)}
        entry = _entry("pcap_summary", _capture(OWN, OTHER) | {"sni": names}, 17)
        bare = _entry("pcap_summary", _capture(OWN, OTHER), 17)
        room = len(triage_pack.render_pack([bare], 0)) + 60
        text = triage_pack.render_pack([entry], room)
        assert "; 200 TLS names, listed in the entry" in text and len(text) <= room


class TestWhatAProviderStates:
    def test_none_must(self) -> None:
        assert SandboxProvider.capture_of(SimpleNamespace(), "t") is None  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "stated",
        [
            "x",
            {},
            {"task": "", "tasks": 2},
            {"task": "a"},
            {"task": "a", "tasks": True},
            {"task": "a", "tasks": 0},
        ],
    )
    def test_what_is_no_statement_states_nothing(self, stated: Any) -> None:
        assert capture_of(stated) is None and capture_of_words(stated) == ""

    def test_a_task_s_name_is_one_bounded_line(self) -> None:
        held = capture_of({"task": "a\nb" + "c" * 500, "tasks": 2})
        assert held is not None and "\n" not in held["task"] and len(held["task"]) < 200

    def test_the_run_keeps_it_beside_the_capture(self) -> None:
        network: dict[str, Any] = {CAPTURE_OF_KEY: "a sandbox's own"}
        _state_whose_capture(network, SimpleNamespace(capture_of=lambda _t: ONE_OF_TWO), "t")
        assert network == {CAPTURE_OF_KEY: ONE_OF_TWO}
        assert job_capture_of({"sandbox_report": {"network": network}}) == ONE_OF_TWO

        def _raises(_task: str) -> Any:
            raise RuntimeError("no")

        for provider in (SimpleNamespace(), SimpleNamespace(capture_of=_raises)):
            network = {CAPTURE_OF_KEY: "a sandbox's own"}
            _state_whose_capture(network, provider, "t")
            assert network == {}

    def test_the_first_of_two_tasks_is_the_one_fetched(self, tmp_path: Any) -> None:
        tasks = [{"name": f"behavioral{n}", "kind": "behavioral"} for n in (1, 2)]

        def _answer(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("overview.json"):
                return httpx.Response(200, json={"tasks": tasks})
            return httpx.Response(200, content=b"\xd4\xc3\xb2\xa1" + b"\x00" * 40)

        provider = _provider(_answer)
        assert provider.capture_of("s1") is None
        assert provider.fetch_pcap("s1", tmp_path) is not None
        assert provider.capture_of("s1") == ONE_OF_TWO


class _Args(BaseModel):
    pcap_path: str


def _asked(reply: Any, stated: Any = ONE_OF_TWO) -> Any:
    tool = StructuredTool.from_function(
        func=lambda **_kw: reply,
        name="extract_dns",
        description="extract_dns",
        args_schema=_Args,
        infer_schema=False,
        metadata={"malspark_server": "network"},
    )
    [pinned] = pin_paths(
        [tool], default_path=None, captures=("/s/captures/r.pcap",), capture_of=stated
    )
    return pinned.func()


class TestTheToolsAnswers:
    def test_a_text_ends_with_it(self) -> None:
        assert _asked("3 packets read.\na.example.test") == (
            f"3 packets read.\na.example.test\nC{SAID[1:]}."
        )

    def test_an_object_holds_it(self) -> None:
        for reply in ({"packets_read": 3}, json.dumps({"packets_read": 3})):
            said = _asked(reply)
            held = said if isinstance(said, dict) else json.loads(said)
            assert held["packets_read"] == 3 and held[CAPTURE_OF_KEY]["said"] == SAID

    def test_a_summary_says_it_too(self) -> None:
        facts = _capture(OWN)
        out = with_capture_of(facts, ONE_OF_TWO)
        assert f"C{SAID[1:]}. " in out["summary"]

    def test_a_failure_and_an_unstated_capture_are_as_they_were(self) -> None:
        failure = json.dumps(tool_error(NO_SUCH_FILE, "none", tool="extract_dns"))
        assert SAID not in _asked(failure)
        assert _asked("ok", None) == "ok"
        assert _asked("ok", {"task": "behavioral1", "tasks": 1}) == "ok"
