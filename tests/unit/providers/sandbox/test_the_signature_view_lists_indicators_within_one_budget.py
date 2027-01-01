"""The signature view keeps its rows, adds indicators only in the room they leave, and pages them.

Each row of the view (``sandbox_signatures``) is the row an answer without
indicators gives, byte for byte, but for the one key that says whether a process
its indicators name is in the sample's process tree. Only where every row fits
within one budget for the whole answer
(``SIGNATURE_ANSWER_CHARS``, and never more than the model's copy of the
answer holds whole) does anything follow: ``indicators_stated`` maps each
signature to how many indicators the report states, then ``indicators`` lists
them, each with its signature's name, those naming a process pairing first,
then those naming one process, then the rest. ``indicators_left_out`` counts,
per signature, what the budget leaves out, with the offset from which a call
naming the signature lists the rest. A call that names a signature, a process id or a text answers
the matching indicators, a page (``SIGNATURE_INDICATORS_PAGE``) from an
offset, so every indicator the report states is reachable resolved.

The large report is synthetic: a hundred CAPE signatures of thirty marks each.
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest

from malspark.agents.mcp_client import MCPLangChainToolkit
from malspark.providers import sandbox_tools
from malspark.providers.detonation import AGENT_ORIGIN, DetonationRecord
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import sandbox_signatures
from malspark.schemas.sandbox_document import sandbox_document
from malspark.schemas.signature_indicators import (
    SIGNATURE_ANSWER_CHARS,
    SIGNATURE_INDICATORS_PAGE,
)
from tests.linear_cost import assert_scales

CAPE = ("cape", "cape2")
# The cap on the model's copy of a tool answer where nothing else sets it.
DEFAULT_CAP = 6000


def _mark(i: int, j: int) -> dict[str, Any]:
    return {
        "type": "call",
        "pid": 1000 + (j % 5),
        "cid": j,
        "call": {
            "timestamp": "2026-01-01 10:00:00,123",
            "thread_id": "2244",
            "category": "process",
            "api": f"NtWriteVirtualMemory{j}",
            "arguments": [{"name": "Buffer", "value": "MZ\\x90\\x00" * 10}],
            "id": i * 100 + j,
        },
    }


def _cape(signatures: list[dict[str, Any]], processes: int = 5) -> dict[str, Any]:
    payload = {
        "info": {"id": 7},
        "behavior": {
            "processes": [
                {"process_id": 1000 + k, "parent_id": 4, "process_name": f"p{k}.exe"}
                for k in range(processes)
            ]
        },
        "signatures": signatures,
    }
    return sandbox_document(required_reader("cape2").read(payload, provider="cape"))


def _large(count: int = 100, marks: int = 30) -> dict[str, Any]:
    return _cape(
        [
            {
                "name": f"sig{i}",
                "severity": 2,
                "description": "d",
                "data": [_mark(i, j) for j in range(marks)],
            }
            for i in range(count)
        ]
    )


def _sized(answer: dict[str, Any], cap: int = DEFAULT_CAP) -> dict[str, Any]:
    """The model's copy of ``answer`` under ``cap``, as the guardrail writes it."""
    from malspark.core.safe_json import dumps

    text = MCPLangChainToolkit(None, max_output_chars=cap)._apply_output_guardrail(
        dumps(answer, default=str), ("offset", "limit")
    )
    copy: dict[str, Any] = json.loads(text)
    return copy


class _Registry:
    def __init__(self, cap: int) -> None:
        self.cap = cap

    def answer_sizer(self) -> MCPLangChainToolkit:
        return MCPLangChainToolkit(None, max_output_chars=self.cap)


class _Container:
    detonations: list[DetonationRecord]

    def __init__(self, report: dict[str, Any], normalised: Any, cap: int) -> None:
        self.detonations = []
        self.sandbox_report = report
        self.sandbox_normalised = normalised
        self.registry = _Registry(cap)

    def get_server_registry(self) -> _Registry:
        return self.registry


def _model_copy(report: dict[str, Any], normalised: Any, cap: int = DEFAULT_CAP) -> dict[str, Any]:
    """What the model reads of an unfiltered call of the view, through the job's guardrail."""
    container = _Container(report, normalised, cap)
    (tool,) = [t for t in sandbox_tools.sandbox_tools(container) if t.name == "sandbox_signatures"]
    copy: dict[str, Any] = json.loads(tool.invoke({}))
    return copy


class TestTheRows:
    def test_each_row_is_the_row_without_indicators_and_the_counts_follow(self) -> None:
        report = _large(5, 3)
        answer = sandbox_signatures(report, normalised_by=CAPE)
        assert json.dumps(answer["signatures"]) == json.dumps(
            sandbox_signatures(report)["signatures"]
        )
        assert answer["indicators_stated"] == {f"sig{i}": 3 for i in range(5)}

    def test_a_signature_with_no_indicator_says_only_that_it_names_no_process(self) -> None:
        report = _cape([{"name": "quiet", "severity": 1, "description": "d"}])
        answer = sandbox_signatures(report, normalised_by=CAPE)
        (row,) = answer["signatures"]
        assert row.pop("act_of") == "not stated: no process of it is read"
        assert answer == sandbox_signatures(report)


class TestTheOrder:
    def test_a_pairing_comes_before_one_process_before_the_rest(self) -> None:
        report = _cape(
            [
                {"name": "a", "data": [{"type": "ioc", "ioc": "x"}]},
                {"name": "b", "data": [{"type": "call", "pid": 1000, "call": {"api": "A"}}]},
            ]
        )
        answer = sandbox_signatures(report, normalised_by=CAPE)
        assert [one["signature"] for one in answer["indicators"]] == ["b", "a"]

    def test_the_head_of_each_signature_s_order_is_what_it_lists(self) -> None:
        answer = sandbox_signatures(_large(), normalised_by=CAPE)
        listed: dict[str, int] = {}
        for one in answer["indicators"]:
            listed[one["signature"]] = listed.get(one["signature"], 0) + 1
        for rest in answer["indicators_left_out"]:
            assert rest["offset"] == listed.get(rest["signature"], 0)


class TestEverySignatureIsGivenOneBeforeAnyIsGivenTwo:
    """The room is shared: a signature that states many leaves the others their first."""

    # Pairings the room cannot hold, and signatures whose indicators rank after them.
    MANY = [
        {"type": "call", "pid": 1000, "call": {"api": f"A{n}", "arguments": {"p": "v" * 40}}}
        for n in range(600)
    ]

    def _crowded(self, others: int = 12) -> dict[str, Any]:
        late = [
            {"name": f"late{n}", "data": [{"type": "ioc", "ioc": f"{n}-{m}"} for m in range(4)]}
            for n in range(others)
        ]
        return _cape([{"name": "many", "data": self.MANY}, *late])

    def test_each_has_its_first_listed_where_the_room_holds_one_of_each(self) -> None:
        answer = sandbox_signatures(self._crowded(), normalised_by=CAPE)
        listed = [one["signature"] for one in answer["indicators"]]
        assert set(listed) == {"many", *(f"late{n}" for n in range(12))}
        assert all(listed.count(f"late{n}") == 1 for n in range(12))
        assert len(json.dumps(answer)) <= SIGNATURE_ANSWER_CHARS

    def test_what_is_listed_is_still_the_head_of_each_order_and_the_rest_is_counted(self) -> None:
        answer = sandbox_signatures(self._crowded(), normalised_by=CAPE)
        listed = [one["signature"] for one in answer["indicators"]]
        for rest in answer["indicators_left_out"]:
            assert rest["offset"] == listed.count(rest["signature"])
            assert (
                rest["left_out"] + rest["offset"] == answer["indicators_stated"][rest["signature"]]
            )
        # The groups keep their order: the pairings and the acts of one process, then the rest.
        assert listed == sorted(listed, key=lambda name: name != "many")

    def test_where_every_indicator_fits_the_order_is_the_one_across_the_signatures(self) -> None:
        call = {"type": "call", "pid": 1000}
        report = _cape(
            [
                {
                    "name": "a",
                    "data": [{"type": "ioc", "ioc": "x"}, {**call, "call": {"api": "A"}}],
                },
                {
                    "name": "b",
                    "data": [{**call, "call": {"api": "B"}}, {"type": "ioc", "ioc": "y"}],
                },
            ]
        )
        answer = sandbox_signatures(report, normalised_by=CAPE)
        assert [one["signature"] for one in answer["indicators"]] == ["a", "b", "a", "b"]
        assert "indicators_left_out" not in answer


class TestOneBudget:
    def test_the_answer_stays_within_the_budget(self) -> None:
        answer = sandbox_signatures(_large(), normalised_by=CAPE)
        assert answer["indicators"]
        assert len(json.dumps(answer)) <= SIGNATURE_ANSWER_CHARS

    def test_it_stays_within_twice_the_answer_without_indicators(self) -> None:
        report = _large()
        bare = len(json.dumps(sandbox_signatures(report)))
        assert len(json.dumps(sandbox_signatures(report, normalised_by=CAPE))) <= 2 * bare

    def test_what_the_budget_leaves_out_is_counted_per_signature(self) -> None:
        answer = sandbox_signatures(_large(), normalised_by=CAPE)
        listed: dict[str, int] = {}
        for one in answer["indicators"]:
            listed[one["signature"]] = listed.get(one["signature"], 0) + one.get("times", 1)
        left = {rest["signature"]: rest["left_out"] for rest in answer["indicators_left_out"]}
        for name, stated in answer["indicators_stated"].items():
            assert listed.get(name, 0) + left.get(name, 0) == stated
        assert "offset=" in answer["indicators_read"]

    def test_where_the_rows_fill_the_budget_the_answer_is_the_one_without_indicators(
        self,
    ) -> None:
        report = _large()
        assert sandbox_signatures(report, normalised_by=CAPE, room=1000) == sandbox_signatures(
            report
        )

    def test_where_the_counts_fit_and_no_indicator_does_each_count_is_what_is_left_out(
        self,
    ) -> None:
        report = _large()
        bare = len(json.dumps(sandbox_signatures(report)))
        answer = sandbox_signatures(report, normalised_by=CAPE, room=bare + 1500)
        assert "indicators" not in answer and "indicators_left_out" not in answer
        assert set(answer["indicators_stated"].values()) == {30}
        assert "offset=" in answer["indicators_read"]


class TestTheModelsCopy:
    """The model's copy shows the signatures the answer without indicators shows, at every limit."""

    @pytest.mark.parametrize("cap", [DEFAULT_CAP, 12_000, 24_000, 50_000])
    def test_the_rows_are_the_base_rows_and_no_name_is_lost(self, cap: int) -> None:
        report = _large()
        base = _model_copy(report, None, cap)["signatures"]
        rows = _model_copy(report, CAPE, cap)["signatures"]
        assert [row["name"] for row in rows] == [row["name"] for row in base]
        assert json.dumps(rows) == json.dumps(sandbox_signatures(report)["signatures"][: len(rows)])

    @pytest.mark.parametrize("cap", [DEFAULT_CAP, 12_000])
    def test_where_the_rows_do_not_fit_nothing_is_added(self, cap: int) -> None:
        copy = _model_copy(_large(), CAPE, cap)
        assert not any(key.startswith("indicators") for key in copy)

    @pytest.mark.parametrize("cap", [24_000, None])
    def test_where_they_fit_every_name_stands_with_the_counts(self, cap: int | None) -> None:
        report = _large()
        answer = (
            sandbox_signatures(report, normalised_by=CAPE)
            if cap is None
            else _model_copy(report, CAPE, cap)
        )
        assert len(answer["signatures"]) == 100
        assert answer["indicators_stated"] == {f"sig{i}": 30 for i in range(100)}

    def test_the_tool_s_description_says_how_the_indicators_are_read(self) -> None:
        container = _Container(_large(1, 1), CAPE, DEFAULT_CAP)
        (tool,) = [
            t for t in sandbox_tools.sandbox_tools(container) if t.name == "sandbox_signatures"
        ]
        for said in ("indicators_stated", "signature", "process", "contains", "offset"):
            assert said in tool.description
        assert f"{SIGNATURE_INDICATORS_PAGE} per call" in " ".join(tool.description.split())


TRIAGE = ("triage", "triage", "tasks")


def _triage(*indicators: dict[str, Any]) -> dict[str, Any]:
    overview = {
        "sample": {"id": "s", "target": "a.exe"},
        "signatures": [{"name": "touches", "indicators": list(indicators)}],
    }
    task = {"processes": [{"procid": 5, "image": "C:\\a.exe"}]}
    report = required_reader("triage").read(
        overview, provider="triage", task_reports={"behavioral1": task}
    )
    return sandbox_document(report)


class TestASentenceCostsNoRow:
    """What an answer says of its indicators is said once and beside their room, not in it."""

    # Values with no word of what was done with them: a mark's, and an indicator's.
    MARKS = [
        *({"file_written": f"C:\\Users\\Admin\\{n:04}.tmp"} for n in range(200)),
        *({"type": "call", "cid": n} for n in range(200, 500)),
    ]
    BARE = [{"procid": 5, "ioc": f"C:\\Users\\Admin\\{n:04}.tmp"} for n in range(300)]

    @staticmethod
    def _mute(monkeypatch: pytest.MonkeyPatch) -> None:
        """The reader's declaration without the field a description alone explains."""
        read = sandbox_tools._reading

        def _without(normalised_by: Any) -> Any:
            reading = read(normalised_by)
            fields = dataclasses.replace(reading.signature_indicators, act_in_description=())
            return dataclasses.replace(reading, signature_indicators=fields)

        monkeypatch.setattr(sandbox_tools, "_reading", _without)

    def test_a_format_whose_fields_tell_the_act_lists_what_fits_and_no_word_more(self) -> None:
        report = _cape([{"name": "writes", "data": self.MARKS}])
        answer = sandbox_signatures(report, normalised_by=CAPE)
        stated = [
            {"signature": "writes", "values": {key: str(held) for key, held in mark.items()}}
            for mark in self.MARKS
        ]
        listed = answer["indicators"]
        assert 0 < len(listed) < len(stated) and listed == stated[: len(listed)]
        assert "indicators_statement" not in answer
        # The next one is what does not fit, but for the counts' widest form.
        size = len(json.dumps(answer))
        assert size <= SIGNATURE_ANSWER_CHARS < size + len(json.dumps(stated[len(listed)])) + 20

    @pytest.mark.parametrize("asked", [{}, {"signature": "touches", "room": 3000}])
    def test_an_answer_that_says_it_is_the_one_that_does_not_and_the_sentence(
        self, monkeypatch: pytest.MonkeyPatch, asked: dict[str, Any]
    ) -> None:
        document = _triage(*self.BARE)
        answer = sandbox_signatures(document, normalised_by=TRIAGE, **asked)
        self._mute(monkeypatch)
        assert "`ioc`" in answer.pop("indicators_statement")
        assert answer == sandbox_signatures(document, normalised_by=TRIAGE, **asked)
        assert 0 < len(answer["indicators"]) < len(self.BARE)

    @pytest.mark.parametrize("cap", [12_000, 23_999, 24_000, 24_116, 24_239, 24_240, 50_000])
    def test_so_is_the_model_s_copy_at_every_limit(
        self, monkeypatch: pytest.MonkeyPatch, cap: int
    ) -> None:
        document = _triage(*self.BARE)
        copy = _model_copy(document, TRIAGE, cap)
        self._mute(monkeypatch)
        assert "`ioc`" in copy.pop("indicators_statement")
        assert copy == _model_copy(document, TRIAGE, cap)
        assert "shortened" not in copy

    @pytest.mark.parametrize("name", ["sandbox_signatures", "sandbox_items"])
    def test_where_no_room_is_left_for_it_the_rows_stand_whole(
        self, monkeypatch: pytest.MonkeyPatch, name: str
    ) -> None:
        document = _triage(*self.BARE)
        # What a read of a later detonation states takes the room beside the rows too.
        later = DetonationRecord(
            ordinal=2,
            origin=AGENT_ORIGIN,
            arguments="/install " + "x" * 60,
            requested_by=[{"agent": "reversing", "cited_entries": ["ev_0001", "ev_0002"]}],
            report=document,
            normalised_by=TRIAGE,
        )
        container = _Container(document, TRIAGE, 0)
        container.detonations = [later]

        def _read(cap: int) -> dict[str, Any]:
            container.registry.cap = cap
            (tool,) = [t for t in sandbox_tools.sandbox_tools(container) if t.name == name]
            section = {"section": "signatures"} if name == "sandbox_items" else {}
            copy: dict[str, Any] = json.loads(tool.invoke({"detonation": "d2", **section}))
            return copy

        whole = _read(10**6)
        assert "`ioc`" in whole.pop("indicators_statement")
        first = len(json.dumps(whole)) if name == "sandbox_items" else 23_900
        caps = range(first, first + 200, 10)
        said = [_read(cap) for cap in caps]
        self._mute(monkeypatch)
        mute = [_read(cap) for cap in caps]
        assert not any("shortened" in copy for copy in mute)
        stands = ["indicators_statement" in copy for copy in said]
        assert any(stands) and not all(stands)
        for copy in said:
            copy.pop("indicators_statement", None)
        assert said == mute


class TestTheLiveReport:
    def test_the_rows_are_the_base_rows_with_the_counts_and_every_indicator(self) -> None:
        from tests.unit.providers.sandbox.test_a_signature_s_entry_carries_its_indicators import (
            TRIAGE,
            _read,
        )

        document = sandbox_document(_read())
        answer = sandbox_signatures(document, normalised_by=TRIAGE)
        # The row states its processes' place itself, or that it names none: all that differs.
        assert [row.pop("sample_process_tree", None) for row in answer["signatures"]].count(True)
        for row in answer["signatures"]:
            row.pop("act_of", None)
            row.pop("in_tree_as", None)
        assert json.dumps(answer["signatures"]) == json.dumps(
            sandbox_signatures(document)["signatures"]
        )
        assert sum(answer["indicators_stated"].values()) == 6
        assert len(answer["indicators"]) == 5
        assert "indicators_left_out" not in answer


class TestThePagedCall:
    @staticmethod
    def _sixty() -> dict[str, Any]:
        marks = [{"type": "ioc", "pid": 1000, "ioc": f"10.0.0.{i}"} for i in range(80)]
        return _cape([{"name": "wide", "data": marks}])

    def test_it_reaches_the_sixtieth_indicator(self) -> None:
        page = sandbox_signatures(self._sixty(), normalised_by=CAPE, signature="wide", offset=59)
        assert page["indicators"][0]["values"]["ioc"] == "10.0.0.59"
        assert page["matched"] == 80 and page["offset"] == 59

    def test_its_pages_list_every_indicator_once(self) -> None:
        report = self._sixty()
        seen: list[str] = []
        offset: int | None = 0
        while offset is not None:
            page = sandbox_signatures(report, normalised_by=CAPE, signature="wide", offset=offset)
            assert len(page["indicators"]) <= SIGNATURE_INDICATORS_PAGE
            seen += [one["values"]["ioc"] for one in page["indicators"]]
            offset = page.get("next_offset")
        assert seen == [f"10.0.0.{i}" for i in range(80)]

    def test_it_continues_where_the_unfiltered_answer_stops(self) -> None:
        report = _large()
        answer = sandbox_signatures(report, normalised_by=CAPE)
        rest = answer["indicators_left_out"][0]
        page = sandbox_signatures(
            report, normalised_by=CAPE, signature=rest["signature"], offset=rest["offset"]
        )
        listed = [one for one in answer["indicators"] if one["signature"] == rest["signature"]]
        whole = sandbox_signatures(report, normalised_by=CAPE, signature=rest["signature"])
        assert whole["indicators"][: len(listed)] == listed
        assert page["indicators"][0] == whole["indicators"][len(listed)]

    def test_a_process_id_lists_the_indicators_naming_it(self) -> None:
        page = sandbox_signatures(_large(3, 10), normalised_by=CAPE, process="1002")
        assert page["matched"] == 3 * 2
        assert all(one["process"]["id"] == "1002" for one in page["indicators"])

    def test_a_text_lists_the_indicators_holding_it(self) -> None:
        page = sandbox_signatures(_large(3, 10), normalised_by=CAPE, contains="virtualmemory7")
        assert [one["signature"] for one in page["indicators"]] == ["sig0", "sig1", "sig2"]

    def test_a_process_that_is_no_id_is_refused(self) -> None:
        page = sandbox_signatures(_large(1, 1), normalised_by=CAPE, process="cmd.exe")
        assert "error" in page

    def test_a_report_whose_format_states_none_says_so(self) -> None:
        page = sandbox_signatures(_large(1, 1), signature="sig0")
        assert page["matched"] == 0 and page["no"]


class TestTheCostIsLinear:
    @staticmethod
    def _report(n: int) -> dict[str, Any]:
        return _large(n, 6)

    def test_the_unfiltered_answer(self) -> None:
        assert_scales(
            self._report, 40, lambda doc: sandbox_signatures(doc, normalised_by=CAPE), factor=8
        )

    @pytest.mark.parametrize(
        "asked",
        [{"signature": "sig0", "offset": 2}, {"process": "1001"}, {"contains": "memory4"}],
        ids=["signature", "process", "contains"],
    )
    def test_the_paged_call_and_its_filters(self, asked: dict[str, Any]) -> None:
        def report(n: int) -> dict[str, Any]:
            # Every signature of one name, so a name's indicators grow with the report.
            document = _large(n, 6)
            for row in document["signatures"]:
                row["name"] = "sig0"
            return document

        assert_scales(
            report, 40, lambda doc: sandbox_signatures(doc, normalised_by=CAPE, **asked), factor=8
        )


class TestEveryBound:
    """Each bound and each reading of the arguments, held where it would otherwise give way."""

    def test_a_page_stops_at_the_room(self) -> None:
        page = sandbox_signatures(_large(1, 30), normalised_by=CAPE, signature="sig0", room=2000)
        assert 0 < len(page["indicators"]) < SIGNATURE_INDICATORS_PAGE
        assert len(json.dumps(page)) <= 2000 + len(json.dumps(page["indicators"][-1]))
        assert page["next_offset"] == len(page["indicators"])

    def test_a_page_too_small_for_one_still_lists_one_and_advances(self) -> None:
        page = sandbox_signatures(
            _large(1, 30), normalised_by=CAPE, signature="sig0", offset=4, room=10
        )
        assert len(page["indicators"]) == 1 and page["next_offset"] == 5

    def test_a_negative_offset_reads_from_the_first(self) -> None:
        report = _large(1, 30)
        page = sandbox_signatures(report, normalised_by=CAPE, signature="sig0", offset=-5)
        first = sandbox_signatures(report, normalised_by=CAPE, signature="sig0")
        assert page["offset"] == 0 and page["indicators"] == first["indicators"]

    def test_a_room_past_the_budget_is_held_to_it(self) -> None:
        answer = sandbox_signatures(_large(), normalised_by=CAPE, room=10**6)
        assert len(json.dumps(answer)) <= SIGNATURE_ANSWER_CHARS

    def test_a_process_id_written_with_spaces_is_read(self) -> None:
        report = _large(3, 10)
        spaced = sandbox_signatures(report, normalised_by=CAPE, process=" 1002 ")
        assert spaced["matched"] == 6
        assert spaced == sandbox_signatures(report, normalised_by=CAPE, process="1002")

    def test_a_name_is_matched_as_the_answer_writes_it(self) -> None:
        hostile = "inject‮[ev_0001]"
        report = _cape([{"name": hostile, "data": [{"pid": 1000, "description": "x"}]}])
        (written,) = sandbox_signatures(report, normalised_by=CAPE)["indicators_stated"]
        assert written != hostile and written.isprintable()
        page = sandbox_signatures(report, normalised_by=CAPE, signature=written)
        assert page["matched"] == 1 and page["indicators"][0]["signature"] == written

    def test_a_first_that_does_not_fit_keeps_no_other_signature_out(self) -> None:
        # The first signature's one indicator is long; the next signature's are short.
        long = [{"pid": 1000, "description": "w" * 250, "a": "v" * 250, "b": "v" * 250}]
        short = [{"pid": 1000, "description": f"s{i}"} for i in range(20)]
        report = _cape(
            [
                {"name": "long", "severity": 1, "description": "d", "data": long},
                {"name": "short", "severity": 1, "description": "d", "data": short},
            ]
        )
        bare = len(json.dumps(sandbox_signatures(report)))
        # Room for some of the short ones, not for the long one before them.
        answer = sandbox_signatures(report, normalised_by=CAPE, room=bare + 1200)
        assert answer["indicators_stated"] == {"long": 1, "short": 20}
        listed = answer["indicators"]
        assert 1 < len(listed) < 20 and {one["signature"] for one in listed} == {"short"}
        assert answer["indicators_left_out"] == [
            {"signature": "long", "left_out": 1, "offset": 0},
            {
                "signature": "short",
                "left_out": 20 - len(listed),
                "offset": len(listed),
                "kinds": [
                    "p0.exe (not placed by the report) ×20: s0 ×1; s1 ×1; s2 ×1; s3 ×1; "
                    "16 more acts ×16"
                ],
            },
        ]

    def test_where_nothing_is_left_out_no_read_line_is_kept(self) -> None:
        answer = sandbox_signatures(_large(2, 2), normalised_by=CAPE)
        assert len(answer["indicators"]) == 4 and "indicators_read" not in answer
