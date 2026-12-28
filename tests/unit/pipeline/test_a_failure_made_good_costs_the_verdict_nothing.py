"""A failed pack step whose question the run answered later is no loss for the verdict.

The step's reason leaves the run's degradation reasons, the judge is not told
to weigh its confidence for it, and the run summary keeps the failed call among
the redone ones. A failure nothing redid, one redone only in part and one whose
later answer asked another question, came from another server's tool of no
declared kind or said nothing stay what they were.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from malspark.agents.evidence_recorder import EvidenceRecorder, record_tools
from malspark.agents.judge_agent import JudgeVerdict
from malspark.agents.mcp_client import MCPLangChainToolkit
from malspark.agents.tool_pinning import SERVER_METADATA_KEY
from malspark.core.declared_reading import facts_record, kind_of
from malspark.pipeline.nodes import evidence_summary, make_judge_node
from malspark.pipeline.triage_pack import NOT_RUN_PREFIX, STOPPED_BY_BUDGET, standing_reasons
from malspark.schemas.evidence import EvidenceCounter, LedgerEntry
from tests.stated_bundle import stated_bundle
from tests.unit.pipeline.test_degraded_mode_at_the_judge_node import _Container, _state
from tests.unit.pipeline.test_triage_pack import _pack, _pe, _write

_HASH = "c" * 64
_LOOKUP = "triage.reputation_failed"


def _entry(
    seq: int, tool: str, *, agent: str = "pipeline", ok: bool = True, **more: Any
) -> LedgerEntry:
    said = {"output": '{"found": true}'} if ok else {"output": "timed out", "error": "timed out"}
    return LedgerEntry(
        id=f"ev_{seq:04d}", seq=seq, agent=agent, tool=tool, ok=ok, **{**said, **more}
    )


def _lookup(seq: int, *, sha256: str = _HASH, **more: Any) -> LedgerEntry:
    if more.get("agent", "pipeline") == "pipeline":
        more["pack_step"] = {"v": 1, "id": "reputation"}
    return _entry(seq, "ask_the_vendor", args={"hash": sha256}, **{"server": "vendor", **more})


def _of_kind(seq: int, kind: str, **more: Any) -> LedgerEntry:
    """A call of a tool declared of ``kind``; the pack's own is filed under ``pipeline``."""
    tool = kind if more.get("agent", "pipeline") == "pipeline" else f"their_{kind}"
    facts = {"v": 1, "kind": kind}
    return _entry(seq, tool, facts=facts, **{"server": "pipeline", **more})


class TestAnAnswerOfTheSameKind:
    """The kind both tools declare decides, never the server, the name or who asked."""

    REASON = "triage.signature_failed"

    def _stands(self, *later: LedgerEntry, **failed: Any) -> bool:
        ledger = [_of_kind(10, "signature", ok=False, **failed), *later]
        return standing_reasons([self.REASON], ledger) == [self.REASON]

    def test_it_makes_the_step_good(self) -> None:
        assert self._stands()
        assert not self._stands(_of_kind(11, "signature", agent="static", server="analysis"))

    def test_another_kind_or_an_earlier_answer_does_not(self) -> None:
        assert self._stands(_of_kind(11, "hashes", agent="static", server="analysis"))
        assert self._stands(_of_kind(9, "signature", agent="static", server="analysis"))

    @pytest.mark.parametrize(
        "said",
        [
            {"output": "{}"},
            {"chars_dropped": 50, "truncated": True},
            {"output": '{"rows": [1], "next_offset": 1}', "structured": {"next_offset": 1}},
            {"args": {"filter": "a part"}},
            {"args": {"path": "/elsewhere/dropped.bin"}},
        ],
        ids=["empty", "cut", "a page", "a part", "another file"],
    )
    def test_an_answer_that_says_less_does_not(self, said: dict[str, Any]) -> None:
        assert self._stands(_of_kind(11, "signature", agent="static", server="analysis", **said))

    def test_the_sample_under_its_declared_argument_is_the_same_subject(self) -> None:
        def later(path: str) -> LedgerEntry:
            entry = _of_kind(11, "signature", agent="static", server="analysis")
            facts = {"v": 1, "kind": "signature", "arguments": {"path": "file"}}
            return entry.model_copy(update={"facts": facts, "args": {"file": path}})

        identity = _of_kind(5, "identity", args={"path": "/s/a.exe"})
        identity.facts["arguments"] = {"path": "path"}  # type: ignore[index]
        assert not self._stands(identity, later("/mnt/a.exe"))
        assert self._stands(identity, later("/elsewhere/dropped.bin"))

    def test_a_bound_it_left_out_is_no_other_question(self) -> None:
        later = _of_kind(11, "signature", agent="static", server="analysis")
        assert not self._stands(later, args={"limit": 200})
        assert self._stands(later, args={"member": "first"})


def _served(seq: int, tool: str, source: str = "mcp:analysis", **more: Any) -> LedgerEntry:
    """An agent's call of a server's tool, with what its source declares of it."""
    where = {"server": source.partition(":")[2], "source": source}
    return _entry(seq, tool, agent="static", facts=facts_record(source, tool), **where, **more)


class TestAnEqualKindIsNoEqualQuestion:
    """One kind may be several tools' of a source, and a kind read off a name says little."""

    REASON = "triage.identify_file_failed"

    @pytest.fixture
    def pack(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[LedgerEntry]:
        """A whole pack whose first step could not read the file's format."""

        def unread(_path: str) -> Any:
            raise OSError("the reader ended")

        monkeypatch.setattr("malspark.tools.identify.identify_file", unread)
        result = _pack(_write(tmp_path, "s.exe", _pe()), "pe")
        assert self.REASON in result.degradation_reasons
        return list(result.entries)

    def test_the_answer_to_another_step_of_the_pack_is_its_own(
        self, pack: list[LedgerEntry]
    ) -> None:
        which, digests = pack[:2]
        assert (which.tool, which.ok) == ("identify_file", False)
        assert (digests.tool, digests.ok, digests.args) == ("hashes", True, which.args)
        assert kind_of(which) == kind_of(digests) != ""
        assert standing_reasons([self.REASON], pack) == [self.REASON]

    def test_a_kind_of_two_tools_asks_for_the_same_one(self, pack: list[LedgerEntry]) -> None:
        after = pack[-1].seq + 1
        assert standing_reasons([self.REASON], [*pack, _served(after, "hashes")]) == [self.REASON]
        assert standing_reasons([self.REASON], [*pack, _served(after, "identify_file")]) == []

    def test_a_kind_of_one_tool_is_answered_by_any_of_it(self) -> None:
        facts = facts_record("pack", "yara_scan")
        failed = _entry(10, "yara_scan", ok=False, server="pipeline", source="pack", facts=facts)
        other = {"v": 1, "kind": kind_of(failed), "platform_read": []}
        later = _entry(11, "match_rules", agent="static", source="mcp:theirs", facts=other)
        assert standing_reasons(["triage.yara_scan_failed"], [failed, later]) == []

    @pytest.mark.parametrize(
        ("read", "source"),
        [(["kind"], "mcp:mine"), ([], "mcp:mine"), ([], None)],
        ids=["read off its name", "stated by a source not known now", "stated"],
    )
    def test_a_kind_read_off_a_name_asks_for_the_same_tool(
        self, read: list[str], source: str | None
    ) -> None:
        def listed(seq: int, tool: str, read: list[str], **more: Any) -> LedgerEntry:
            return _entry(
                seq, tool, facts={"v": 1, "kind": "listing", "platform_read": read}, **more
            )

        failed = listed(10, "list_data_items", read, ok=False, server="mine", source=source)
        theirs = {"agent": "static", "server": "theirs", "source": "mcp:theirs"}
        reason = "triage.list_data_items_failed"
        for other in ("get_version", "get_metadata"):
            assert standing_reasons([reason], [failed, listed(11, other, ["kind"], **theirs)]) == [
                reason
            ]
        same = listed(11, "list_data_items", ["kind"], **theirs)
        assert standing_reasons([reason], [failed, same]) == []


def _asked(properties: dict[str, Any], args: dict[str, Any]) -> LedgerEntry:
    """An agent's call of a tool listed with ``properties``, as its loop files it."""

    async def call_tool(_name: str, **_: Any) -> Any:
        said = SimpleNamespace(type="text", text='{"machine": "x86", "sections": [".text"]}')
        return SimpleNamespace(isError=False, content=[said], structuredContent=None)

    toolkit = MCPLangChainToolkit(None)
    toolkit.session = SimpleNamespace(call_tool=call_tool)  # type: ignore[assignment]
    schema = {"type": "object", "properties": properties}
    attached = toolkit._create_langchain_tool(
        SimpleNamespace(name="pe_info", description="d", inputSchema=schema, annotations=None)
    )
    attached.metadata = {**(attached.metadata or {}), SERVER_METADATA_KEY: "analysis"}
    recorder = EvidenceRecorder("static", counter=EvidenceCounter())
    (recorded,) = record_tools([attached], recorder)
    asyncio.run(recorded.ainvoke(args))
    (entry,) = recorder.entries
    assert entry.ok, entry.error
    return entry.model_copy(update={"id": "ev_0011", "seq": 11})


def _listed(kind: str, default: Any = None) -> dict[str, Any]:
    return {"type": kind} if default is None else {"type": kind, "default": default}


class TestACallThatHoldsItsToolsDefaults:
    """An agent's call holds every argument of its tool, whether or not the model set it."""

    REASON = "triage.pe_info_failed"
    FLAGS = {name: _listed("boolean", True) for name in ("sections", "imports", "exports")}

    def _stands(self, properties: dict[str, Any], args: dict[str, Any], **was: Any) -> bool:
        facts = facts_record("pack", "pe_info")
        failed = _entry(
            10,
            "pe_info",
            ok=False,
            server="pipeline",
            source="pack",
            facts=facts,
            args={"path": "/s/a.exe", **was},
        )
        ledger = [failed, _asked(properties, args)]
        return standing_reasons([self.REASON], ledger) == [self.REASON]

    def test_the_defaults_its_listing_states_ask_for_no_part(self) -> None:
        assert not self._stands(self.FLAGS, {})
        assert not self._stands(self.FLAGS, dict.fromkeys(self.FLAGS, True))
        assert self._stands(self.FLAGS, {"imports": False})

    @pytest.mark.parametrize(
        ("listed", "given", "stands"),
        [
            (_listed("boolean"), True, True),
            (_listed("string", "all"), "all", False),
            (_listed("string", "all"), "first", True),
            (_listed("integer", 50), 50, False),
            (_listed("integer", 1), 2, True),
            (_listed("integer", 0), 0, False),
            (_listed("integer"), 0, True),
        ],
        ids=[
            "no default stated",
            "a word",
            "another word",
            "a number",
            "another number",
            "a 0 stated",
            "a 0 not stated",
        ],
    )
    def test_only_the_value_the_listing_states_is_one(
        self, listed: dict[str, Any], given: Any, stands: bool
    ) -> None:
        assert self._stands({"index": listed}, {"index": given}) is stands

    @pytest.mark.parametrize("name", ["limit", "offset", "max_rows", "row_offset"])
    def test_a_0_that_pages_is_no_bound_whatever_the_listing_says(self, name: str) -> None:
        assert not self._stands({name: _listed("integer")}, {name: 0})
        assert self._stands({name: _listed("integer")}, {name: 5})

    def test_what_the_failed_call_set_is_not_let_go_for_a_default(self) -> None:
        listed = {"part": _listed("string", "all"), "limit": _listed("integer", 50)}
        assert self._stands(listed, {}, part="first")
        assert not self._stands(listed, {}, part="all")
        assert not self._stands(listed, {}, limit=200)

    @pytest.mark.parametrize(
        ("name", "was", "default"), [("index", 3, 0), ("detonation", 2, 1), ("pid", 412, 0)]
    )
    def test_a_default_that_names_another_item_is_another_question(
        self, name: str, was: int, default: int
    ) -> None:
        assert self._stands({name: _listed("integer", default)}, {}, **{name: was})
        assert not self._stands({name: _listed("integer", default)}, {}, **{name: default})

    def test_the_entry_names_them_as_the_server_does(self) -> None:
        from malspark.core.declared_reading import arguments_at_default

        listed = {"class": _listed("string", "all"), "deep": _listed("boolean", False)}
        entry = _asked({**listed, "note": _listed("string")}, {"note": "n"})
        assert arguments_at_default(entry) == {"class", "deep"}
        assert arguments_at_default(_asked(listed, {"class": "one", "deep": True})) == set()
        assert "at_default" not in (_asked(listed, {"class": "one", "deep": True}).facts or {})


class TestTheReasonsThatStand:
    def test_a_lookup_a_later_equal_call_answered_is_gone(self) -> None:
        ledger = [_lookup(10, ok=False), _lookup(11, agent="static")]
        assert standing_reasons([_LOOKUP, "triage.capa_failed"], ledger) == ["triage.capa_failed"]

    def test_a_step_a_later_equal_call_answered_is_gone(self) -> None:
        ledger = [
            _entry(10, "unpack", ok=False, args={"depth": 2}),
            _entry(11, "unpack", agent="static", args={"depth": 2}),
        ]
        assert standing_reasons(["triage.unpack_failed"], ledger) == []

    def test_the_order_is_the_run_s_and_not_the_list_s(self) -> None:
        ledger = [_lookup(11, ok=False), _lookup(10, agent="static")]
        assert standing_reasons([_LOOKUP], ledger) == [_LOOKUP]
        assert standing_reasons([_LOOKUP], [ledger[0], _lookup(12, agent="static")]) == []

    def test_another_question_makes_nothing_good(self) -> None:
        ledger = [_lookup(10, ok=False), _lookup(11, agent="static", sha256="d" * 64)]
        assert standing_reasons([_LOOKUP], ledger) == [_LOOKUP]

    def test_a_second_failure_or_a_cut_answer_makes_nothing_good(self) -> None:
        failed = _lookup(10, ok=False)
        assert standing_reasons([_LOOKUP], [failed, _lookup(11, ok=False)]) == [_LOOKUP]
        cut = _lookup(11, agent="static", chars_dropped=50, truncated=True)
        assert standing_reasons([_LOOKUP], [failed, cut]) == [_LOOKUP]

    def test_another_server_s_answer_makes_nothing_good(self) -> None:
        failed, other = _lookup(10, ok=False), _lookup(11, agent="static", server="other")
        assert standing_reasons([_LOOKUP], [failed, other]) == [_LOOKUP]
        own = _lookup(12, agent="static")
        assert standing_reasons([_LOOKUP], [failed, other, own]) == []

    @pytest.mark.parametrize("said", ["{}", "[]", "null", " { } ", '""', ""])
    def test_an_empty_answer_makes_nothing_good(self, said: str) -> None:
        failed, empty = _lookup(10, ok=False), _lookup(11, agent="static", output=said)
        assert standing_reasons([_LOOKUP], [failed, empty]) == [_LOOKUP]
        assert standing_reasons([_LOOKUP], [failed, empty, _lookup(12, agent="static")]) == []

    def test_a_step_redone_for_one_of_its_two_calls_still_stands(self) -> None:
        ledger = [
            _entry(10, "unpack", ok=False, args={"member": "first"}),
            _entry(11, "unpack", ok=False, args={"member": "second"}),
            _entry(12, "unpack", agent="static", args={"member": "first"}),
        ]
        assert standing_reasons(["triage.unpack_failed"], ledger) == ["triage.unpack_failed"]

    def test_an_agent_s_own_failure_or_a_call_never_made_decides_nothing(self) -> None:
        ledger = [
            _entry(10, "unpack", ok=False, args={"depth": 2}, error=f"{NOT_RUN_PREFIX} no server"),
            _entry(11, "unpack", ok=False, agent="static", args={"depth": 2}),
            _entry(12, "unpack", agent="static", args={"depth": 2}),
        ]
        assert standing_reasons(["triage.unpack_failed"], ledger) == ["triage.unpack_failed"]

    def test_a_call_the_budget_stopped_is_made_good_like_one_that_failed(self) -> None:
        stopped = _of_kind(10, "strings", ok=False, error=f"{STOPPED_BY_BUDGET}5 s was spent")
        assert standing_reasons(["triage.strings_failed"], [stopped]) == ["triage.strings_failed"]
        later = _of_kind(11, "strings", agent="static", server="analysis")
        assert standing_reasons(["triage.strings_failed"], [stopped, later]) == []

    def test_every_other_reason_is_kept_as_it_is(self) -> None:
        ledger = [_lookup(10, ok=False), _lookup(11, agent="static")]
        others = ["triage.pack_failed", "triage.apk_info_degraded", "analyst failures: static"]
        assert standing_reasons([*others, _LOOKUP], ledger) == others
        assert standing_reasons(None, ledger) == []

    def test_a_ledger_that_cannot_be_read_takes_no_reason_away(self) -> None:
        assert standing_reasons([_LOOKUP], [object()]) == [_LOOKUP]


def _judged(later: list[LedgerEntry]) -> tuple[dict[str, Any], str, list[LedgerEntry]]:
    state = _state([_LOOKUP])
    state["evidence_ledger"] = [*state["evidence_ledger"], _lookup(10, ok=False), *later]
    container = _Container(EvidenceCounter())
    judge = container.get_judge_agent(role="judge")
    judge.give_verdict = AsyncMock(
        return_value=JudgeVerdict(bundle=stated_bundle(), violations=[], retries=0, fed_back={})
    )
    update = asyncio.run(make_judge_node(container)(state))
    note = str(judge.give_verdict.call_args.kwargs.get("degradation_note") or "")
    return update, note, state["evidence_ledger"]


class TestTheJudgeNode:
    def test_a_lookup_made_good_neither_marks_the_run_nor_reaches_the_judge(self) -> None:
        update, note, ledger = _judged([_lookup(11, agent="static")])

        assert update["degraded_mode"] is False
        assert update["degradation_reasons"] == []
        assert update["run_summary"]["degraded_mode"] is False
        assert "Weigh your confidence" not in note and "reputation" not in note
        assert evidence_summary(ledger)["redone"] == [
            {"entry_id": "ev_0010", "tool": "ask_the_vendor", "answered_by": ["ev_0011"]}
        ]

    def test_a_lookup_nothing_redid_does_both(self) -> None:
        update, note, _ledger = _judged([])

        assert update["degraded_mode"] is True
        assert update["degradation_reasons"] == [_LOOKUP]
        assert "Weigh your confidence" in note
