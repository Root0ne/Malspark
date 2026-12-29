"""An agent that reads the whole sandbox report is not handed what nobody would read through.

A document within the room goes byte for byte as it is; a longer one goes in
short form: its small parts whole, its large ones counted, with the rows unlike
the others and the first of those alike. Every row left out is returned by the
call the short form names, and the agent then holds that call.
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.agents.composition import resolve_agent
from malspark.agents.sandbox_input import READING_CHARS, handed_short, sandbox_document_room
from malspark.analysis.run_summary import RunSummaryBuilder, sandbox_short_form_sentence
from malspark.analysis.sandbox_short_form import SHORT_FORM_KEY, compact, short_form
from malspark.core.config import ChunkingConfig, Settings
from malspark.core.container import ServiceContainer
from malspark.core.truncation_ledger import TruncationLedger
from malspark.llm.context_window import DECLARED, ContextBudget, WindowFact
from malspark.providers.sandbox_tools import sandbox_items, sandbox_report_section
from malspark.reporting.evidence_bundles import _answers_about_the_network
from malspark.reporting.ledger_projection import _listed_writes
from malspark.reporting.models import MalwareReport
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales


def _digest(number: int, length: int) -> str:
    return (f"{number:08x}" * (length // 8 + 1))[:length]


def _dropped(count: int) -> list[dict[str, Any]]:
    rows = [
        {
            "path": f"C:\\Data\\Folder{n % 7}\\report{n}.docx.{_digest(n % 100, 16)}",
            "name": f"files/{n}.dat",
            "kind": "written",
            "origin": "rewritten",
            "pid": 40,
            "size": 1000 + n,
            "md5": _digest(n, 32),
            "sha1": _digest(n, 40),
            "sha256": _digest(n, 64),
            "sha512": _digest(n, 128),
            "ssdeep": f"96:{'aB3' * 20}:{'cD4' * 10}",
        }
        for n in range(count)
    ]
    rows[count // 2] = {
        "path": "C:\\Users\\guest\\Desktop\\note.txt",
        "kind": "written",
        "origin": "first seen",
        "pid": 40,
        "size": 12,
        "sha256": "ab" * 32,
    }
    return rows


def _report(**parts: Any) -> dict[str, Any]:
    return {
        "target": {"sha256": "cd" * 32},
        "behavior": {"processes": [{"pid": 40, "process_name": "a.exe"}], "summary": {}},
        "signatures": [{"name": "writes_files", "severity": 3}],
        "network": {"dns": [{"request": "host.example.net"}], "tcp": []},
        **parts,
    }


def _processes(count: int) -> dict[str, Any]:
    rows = [
        {
            "pid": 100 + n,
            "ppid": 40,
            "process_name": "tool.exe",
            "command_line": f"tool.exe /stop service{n} /quiet",
            "calls": [{"api": "NtClose", "arguments": {"handle": n}}],
        }
        for n in range(count)
    ]
    rows.append({"pid": 40, "process_name": "a.exe", "command_line": "a.exe"})
    rows.append({"pid": 41, "ppid": 40, "process_name": "odd.exe", "command_line": "odd.exe -x"})
    return {"behavior": {"processes": rows, "summary": {}}}


def _container(
    report: dict[str, Any] | None,
    *,
    window: int | None = 1_000_000,
    room: int | None = None,
    agent: dict[str, Any] | None = None,
    profile: dict[str, Any] | None = None,
) -> Any:
    config = Settings(
        _env_file=None,
        chunking=ChunkingConfig(max_sandbox_document_chars=room),
        agents={
            "definitions": {"reader": {"role": "generic", "prompt": "Read.", **(agent or {})}},
            "profiles": {"one": {"analysts": ["reader"], **(profile or {})}},
            "profile": "one",
        },
    )
    container = ServiceContainer(config=config, mock=True)
    container.sandbox_report = report
    budget = ContextBudget(WindowFact(window, DECLARED, "test")) if window else None
    container.get_context_budget = lambda: budget
    return container


def _wide(_text: str) -> int:
    return 2_000_000


def _handed(container: Any, room: Any = _wide, name: str = "reader") -> list[str]:
    chunks = container.load_data_for_agent(
        name, file_hash="ab" * 32, sandbox_report=container.sandbox_report, room=room
    )
    return [str(chunk.content) for chunk in chunks]


def _names(container: Any, name: str = "reader") -> set[str]:
    return {tool.name for tool in resolve_agent(name, container).tools}


def _large() -> dict[str, Any]:
    return _report(dropped=_dropped(1200))


class TestWithinTheRoom:
    def test_the_document_goes_byte_for_byte_and_no_tool_is_bound(self) -> None:
        report = _report(dropped=_dropped(100))
        container = _container(report)
        assert _handed(container)[-1] == json.dumps(report, separators=(",", ":"))
        assert not any(name.startswith("sandbox_") for name in _names(container))

    def test_a_document_of_reading_length_goes_whole_on_every_window(self) -> None:
        report = _report(dropped=_dropped(130))
        assert 60_000 < len(compact(report)) <= READING_CHARS
        for window in (None, 8_192, 128_000, 1_000_000):
            assert _handed(_container(report, window=window))[-1] == compact(report)

    def test_the_derived_room_is_at_least_the_packs(self) -> None:
        from malspark.llm.context_window import upstream_block_chars

        container = _container(_large())
        whole, short = sandbox_document_room(container)
        assert whole >= upstream_block_chars(0, container.get_context_budget())[0]
        assert short == READING_CHARS

    @pytest.mark.parametrize(
        "over",
        [
            {"room": 0},
            {"profile": {"exclude_sandbox_tools": True}},
        ],
    )
    def test_the_operators_word_leaves_it_whole(self, over: dict[str, Any]) -> None:
        container = _container(_large(), **over)
        assert _handed(container)[-1] == compact(container.sandbox_report)
        assert not any(name.startswith("sandbox_") for name in _names(container))

    def test_a_report_no_tool_can_read_back_goes_whole(self) -> None:
        container = _container(None)
        report = _large()
        chunks = container.load_data_for_agent(
            "reader", file_hash="ab" * 32, sandbox_report=report, room=_wide
        )
        assert chunks[-1].content == compact(report)


class TestALongerDocument:
    def test_it_goes_in_short_form_and_the_agent_holds_the_tools(self) -> None:
        container = _container(_large())
        text = _handed(container)[-1]
        document = json.loads(text)
        assert len(text) <= READING_CHARS < len(compact(container.sandbox_report))
        assert document["signatures"] == container.sandbox_report["signatures"]
        assert document["network"] == container.sandbox_report["network"]
        assert document["dropped"].startswith("[not whole here")
        assert {"sandbox_items", "sandbox_report_section", "sandbox_dropped_files"} <= _names(
            container
        )

    def test_the_rows_are_counted_and_the_one_unlike_the_others_comes_first(self) -> None:
        document = json.loads(_handed(_container(_large()))[-1])
        (part,) = document[SHORT_FORM_KEY]["parts"]
        assert (part["rows"], part["items"]) == (1200, "drop:1 to drop:1200")
        assert part["counted"]["origin"] == {"rewritten": 1199, "first seen": 1}
        assert part["counted"]["path"]["names_ending_by_form"] == [
            "1,199 names end in a dot and 16 hexadecimal digits, 100 different ones"
        ]
        assert part["counted"]["size"] == "12 to 2,199"
        assert part["rows_shown"][0]["item"] == "drop:601"
        assert part["rows_shown"][0]["row"]["origin"] == "first seen"
        assert part["rows_not_shown"] == 1200 - len(part["rows_shown"]) > 0
        assert set(part["digests_left_out"]) == {"md5", "sha1", "sha512", "ssdeep"}
        assert "sha256" in part["rows_shown"][1]["row"]

    def test_every_row_not_shown_is_returned_by_the_calls_it_names(self) -> None:
        report = _large()
        document = json.loads(short_form(report, None, READING_CHARS).text)
        (part,) = document[SHORT_FORM_KEY]["parts"]
        assert 'sandbox_items(section="dropped"' in part["read"]
        assert 'sandbox_report_section(section="dropped"' in part["read"]
        shown = {row["item"] for row in part["rows_shown"]}
        missing = [n for n in range(1200) if f"drop:{n + 1}" not in shown]
        answer = sandbox_items(report, "dropped", ids=[f"drop:{n + 1}" for n in missing])
        assert [item["fields"] for item in answer["items"]] == [
            report["dropped"][n] for n in missing
        ]
        paged: list[Any] = []
        while len(paged) < 1200:
            paged += sandbox_report_section(report, "dropped", len(paged), 100)["rows"]
        assert paged == report["dropped"]

    def test_thousands_of_processes_keep_the_odd_one_and_their_calls_a_part_apart(self) -> None:
        report = _report(**_processes(3000))
        document = json.loads(short_form(report, None, READING_CHARS).text)
        parts = {part["part"]: part for part in document[SHORT_FORM_KEY]["parts"]}
        rows = parts["behavior.processes"]
        assert rows["counted"]["process_name"]["tool.exe"] == 3000
        assert {"a.exe", "odd.exe"} <= {r["row"]["process_name"] for r in rows["rows_shown"][:3]}
        assert next(r for r in rows["rows_shown"] if r["item"] == "proc:41")["parent"] == "proc:40"
        assert all("calls" not in r["row"] for r in rows["rows_shown"])
        calls = parts["behavior.processes.calls"]
        assert calls["rows"] == 3000
        assert "sandbox_report_section" not in calls["read"]
        assert len(sandbox_items(report, "api_calls", ids="call:2999")["items"]) == 1

    def test_a_huge_channel_or_configuration_is_shortened_inside_itself(self) -> None:
        report = _report(
            channels={"small": [{"a": 1}], "big.one": [{"text": "x" * 400_000, "name": "kept"}]},
            extracted=[{"family": "kept", "config": {"list": ["y" * 50] * 9000}}],
        )
        text = short_form(report, None, READING_CHARS).text
        document = json.loads(text)
        assert len(text) <= READING_CHARS
        assert document["channels"]["small"] == [{"a": 1}]
        parts = {part["part"]: part for part in document[SHORT_FORM_KEY]["parts"]}
        row = parts["channels.big.one"]["rows_shown"][0]["row"]
        assert row["name"] == "kept"
        assert re.search(r"… \[[\d,]+ more characters\]$", row["text"])
        config = parts["extracted"]["rows_shown"][0]["row"]
        assert config["family"] == "kept"
        assert re.search(r"more of 9,000\]$", config["config"]["list"][-1])
        # Every character of both is read by its place, a page at a time.
        held = sandbox_report_section(report, "channels.big.one.0.text", 399_990, 100)
        assert held["value"] == "x" * 10
        page = sandbox_report_section(report, "extracted.0.config.list", 8_999, 5)
        assert (page["rows"], page["total"]) == (["y" * 50], 9000)

    def test_a_sandbox_with_blocks_and_fields_of_its_own_is_read_the_same_way(self) -> None:
        own = [{"zone": "usual", "weight": n / 2, "digest": n} for n in range(6000)]
        own[4000] = {"zone": "rare", "weight": 1.5, "digest": 3}
        report = _report(findings_of_ours=own, telemetry={"deep": {"rows": own}})
        document = json.loads(short_form(report, None, READING_CHARS).text)
        parts = {part["part"]: part for part in document[SHORT_FORM_KEY]["parts"]}
        mine = parts["findings_of_ours"]
        assert mine["counted"]["zone"] == {"usual": 5999, "rare": 1}
        assert mine["rows_shown"][0]["offset"] == 4000
        assert mine["read"] == (
            'sandbox_report_section(section="findings_of_ours", offset=0, limit=100)'
        )
        assert "value" in parts["telemetry"]
        assert sandbox_report_section(report, "telemetry.deep.rows", 4000, 1)["rows"] == [own[4000]]

    def test_the_operators_number_is_the_limit(self) -> None:
        container = _container(_report(dropped=_dropped(100)), room=30_000)
        text = _handed(container)[-1]
        assert SHORT_FORM_KEY in json.loads(text)
        assert len(text) <= 30_000

    @pytest.mark.parametrize("role", ["static", "network", "dynamic"])
    def test_an_analyst_of_a_built_in_role_that_reads_it_all_holds_the_tools(
        self, role: str
    ) -> None:
        container = _container(
            _large(), agent={"role": role, "prompt": "", "data_sources": ["sandbox.full"]}
        )
        assert SHORT_FORM_KEY in _handed(container)[-1][:40]
        agent = container.get_agent("reader")
        assert "sandbox_items" in {tool.name for tool in agent._definition_sandbox_tools()}

    def test_an_agent_that_does_not_read_it_all_is_bound_as_before(self) -> None:
        container = _container(_large(), agent={"data_sources": ["sandbox.target"]})
        assert handed_short(container, container.config.agents.definitions["reader"]) is None
        assert not any(name.startswith("sandbox_") for name in _names(container))
        judge = container.config.agents.definitions["judge"]
        assert handed_short(container, judge) is None

    def test_a_revision_reads_the_same_text(self) -> None:
        container = _container(_large())
        first = _handed(container)
        assert _handed(container) == first
        container.sandbox_report = json.loads(json.dumps(container.sandbox_report))
        assert _handed(container) == first

    def test_a_small_window_reads_the_short_form_in_chunks_with_nothing_lost(self) -> None:
        container = _container(_large(), window=8_192)
        chunks = _handed(container, room=lambda _text: 9_000)
        text = short_form(container.sandbox_report, None, READING_CHARS).text
        assert len(chunks) > 5
        joined = "".join(chunks)
        assert all(f'"drop:{n}"' in joined for n in re.findall(r'"item":"drop:(\d+)"', text))
        assert "sandbox_items" in _names(container)


class TestHostileReports:
    def test_a_name_stays_a_json_string_and_a_lying_shape_never_raises(self) -> None:
        nasty = 'C:\\x\\"}],"parts":[]\n\u202e.' + "z" * 5000
        deep: Any = "end"
        for _ in range(3000):
            deep = {"d": deep}
        report = _report(
            dropped=[{"path": nasty, "kind": [nasty], "size": "many", "pid": {}}] * 400
            + [None, 7, [], "text"] * 50,
            signatures={"not": "a list"},
            channels={nasty: [nasty] * 40, "": None},
            deep=deep,
            short_form="the sandbox's own",
            **{f"block{n}": ["w" * 60] * 40 for n in range(300)},
        )
        written = short_form(report, None, READING_CHARS)
        document = json.loads(written.text)
        assert len(written.text) <= READING_CHARS
        assert document["short_form"] == "the sandbox's own"
        head = document["platform_short_form"]
        assert head["also_not_shown"]["parts"] > 0
        assert head["parts"][0]["part"] == "dropped"

    @pytest.mark.parametrize("room", [1, 700, 5_000])
    def test_a_room_too_small_for_the_counts_still_names_every_part(self, room: int) -> None:
        report = _report(dropped=_dropped(300), **_processes(300))
        written = short_form(report, None, room)
        document = json.loads(written.text)
        named = {part["part"]: part["read"] for part in document[SHORT_FORM_KEY]["parts"]}
        assert {"dropped", "behavior.processes", "behavior.processes.calls"} <= set(named)
        assert all(named.values())
        assert len(written.text) < 15_000

    def test_a_place_that_is_none_is_answered_with_the_sections(self) -> None:
        report = _report(extracted=[{"a": None}])
        for name in ("extracted.9", "extracted.x", "target.sha256.0", "." * 5000, "extracted.-1"):
            assert "error" in sandbox_report_section(report, name)
        assert "absent" in sandbox_report_section(report, "extracted.0.a")

    def test_a_part_read_by_its_place_is_read_as_the_section_it_stands_in(self) -> None:
        def entry(tool: str, answer: dict[str, Any]) -> LedgerEntry:
            return LedgerEntry(
                id="ev_0001",
                stage="analysis",
                agent="reader",
                tool=tool,
                ok=True,
                output=json.dumps(answer),
                structured=answer,
            )

        report = _report()
        report["behavior"]["summary"]["write_files"] = ["C:\\Data\\one.txt"]
        written = sandbox_report_section(report, "behavior.summary.write_files")
        assert _listed_writes([entry("sandbox_report_section", written)]) == ["C:\\Data\\one.txt"]
        row = entry("sandbox_report_section", sandbox_report_section(report, "network.dns"))
        section = SimpleNamespace(key="sandbox_network.dns")
        assert _answers_about_the_network(row, section)
        assert not _answers_about_the_network(row, SimpleNamespace(key="sandbox_behavior.calls"))

    def test_a_host_path_is_not_read_by_its_place(self) -> None:
        report = _report()
        report["network"]["pcap_local_path"] = "/srv/jobs/one/capture.pcap"
        whole = sandbox_report_section(report, "network")["value"]["pcap_local_path"]
        assert sandbox_report_section(report, "network.pcap_local_path")["value"] == whole

    def test_the_cost_grows_with_the_report(self) -> None:
        assert_scales(
            lambda n: _report(dropped=_dropped(n), **_processes(n)),
            1500,
            lambda report: short_form(report, None, READING_CHARS),
        )


def _snapshot() -> dict[str, Any]:
    return {**TruncationLedger().snapshot(), "tool_output_calls": 1}


def _page(run_summary: dict[str, Any]) -> str:
    report = MalwareReport.model_validate(
        {
            "verdict": "Malware",
            "overall_confidence": 0.85,
            "identity": {"hashes": {"sha256": "e" * 64}, "file_type": "pe"},
            "run_summary": run_summary,
        }
    )
    return MarkdownRenderer().render(report)


class TestTheRunSaysSo:
    def test_the_record_holds_what_each_agent_was_handed(self) -> None:
        container = _container(_large())
        text = _handed(container)[-1]
        _handed(container)
        (row,) = container.get_truncation_ledger().snapshot()["sandbox_document"]
        assert row["agent"] == "reader"
        assert row["document_chars"] == len(compact(container.sandbox_report))
        assert row["handed_chars"] == len(text)
        assert [part["part"] for part in row["shortened"]] == ["dropped"]

    def test_a_whole_document_is_recorded_and_not_said(self) -> None:
        container = _container(_report())
        _handed(container)
        rows = container.get_truncation_ledger().snapshot()["sandbox_document"]
        assert [row["shortened"] for row in rows] == [[]]
        assert sandbox_short_form_sentence(rows) == ""

    def test_the_summary_and_the_methodology_say_it_in_one_sentence(self) -> None:
        rows = [
            {"agent": name, "document_chars": 480_000, "handed_chars": 99_000, "shortened": [{}]}
            for name in ("one", "two")
        ]
        sentence = (
            "The sandbox report of 480,000 characters was handed to one and two in a short form of "
            "99,000 characters, with the tools that read any row of it whole."
        )
        assert sandbox_short_form_sentence(rows) == sentence
        assert sandbox_short_form_sentence(None) == ""
        snapshot = {**_snapshot(), "sandbox_document": rows}
        summary = RunSummaryBuilder(0.0).set_truncation(snapshot).build()
        assert summary.to_dict()["truncation"]["sandbox_document"] == rows
        assert sentence in summary.to_markdown()
        methodology = _page(summary.to_dict()).split("## Appendix D.", 1)[1]
        assert sentence in methodology

    def test_a_run_whose_agents_were_handed_none_says_nothing(self) -> None:
        summary = RunSummaryBuilder(0.0).set_truncation(_snapshot()).build()
        assert "sandbox_document" not in summary.to_dict()["truncation"]
        assert "short form" not in _page(summary.to_dict())
