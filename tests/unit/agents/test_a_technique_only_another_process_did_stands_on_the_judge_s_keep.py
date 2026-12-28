"""A technique whose every acting process is outside the sample's tree stands only on a keep.

A sandbox records the whole guest. Where at least one sandbox process stands
behind a technique, each of them is listed outside the sample's process tree,
and no static or code entry supports it, the judge is asked about it once with
that fact, carried by its bundle or not. It is published only where the judge
keeps it; a question that was never put withholds nothing.

Every value is synthetic.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from malspark.agents.judge_agent import (
    TECHNIQUE_ANSWER_FORM,
    TECHNIQUE_QUESTION_FOREIGN_NOTE,
    JudgeAgent,
    technique_question_text,
)
from malspark.analysis.evidence_roots import run_roots
from malspark.core.declared_reading import facts_record
from malspark.extractors.capability_matrix import build_capability_matrix, judge_questions
from malspark.extractors.foreign_techniques import SampleProcesses, foreign_techniques
from malspark.pipeline.feedback_mode import NOT_ASKED_IN_RECORD_ONLY
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import sandbox_signatures
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.renderers.stix_renderer import ExtendedSTIXRenderer
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import (
    JUDGE_NOT_ANSWERED_MARKER,
    AgentISR,
    ClaimEvidence,
    Finding,
)
from malspark.schemas.sandbox_document import sandbox_document
from malspark.schemas.stix_models import Bundle, TechniqueReview
from tests.linear_cost import assert_scales_grown

SAMPLE = "a1b2c3.exe"
SUBMITTED = {"file_name": SAMPLE, "sha256": "a" * 64}
TID = "T1112"  # Modify Registry
SIGNATURE = "Changes a shell setting"
FACT = "is outside the sample's process tree"
SHELL = "explorer.exe (sandbox process 104)"
SHELL_SETS_IT = "explorer.exe (pid 104) sets it"
STATED = "that could be read as acting behind it from the analysts' statements"
TAGGED = "that could be read as acting in the rows tagged with it"


def _entry(eid: str, tool: str, structured: Any, **kwargs: Any) -> LedgerEntry:
    return LedgerEntry(id=eid, tool=tool, structured=structured, agent="pipeline", **kwargs)


def _listing(*more: dict[str, Any], sample: str = SAMPLE) -> LedgerEntry:
    return _entry(
        "ev_0001",
        "sandbox_processes",
        {
            "processes": [
                {"pid": 85, "ppid": 56, "name": sample},
                {"pid": 87, "ppid": 85, "name": "child.exe"},
                {"pid": 104, "ppid": 60, "name": "C:\\Windows\\explorer.exe"},
                {"pid": 110, "ppid": 61, "name": "services.exe"},
                *more,
            ]
        },
    )


def _row(pid: int | None, target: int | None = None, **more: Any) -> dict[str, Any]:
    row: dict[str, Any] = {"signature": SIGNATURE, "description": "Key value set", **more}
    if pid is not None:
        row["process"] = {"id": str(pid)}
    if target is not None:
        row["target"] = {"id": str(target)}
    return row


def _signatures(*rows: dict[str, Any], eid: str = "ev_0002") -> LedgerEntry:
    return _entry(
        eid,
        "sandbox_signatures",
        {
            "signatures": [{"name": SIGNATURE, "technique_ids": [TID]}],
            "indicators": list(rows),
        },
    )


def _stated(
    sides: dict[str, bool | None],
    *rows: dict[str, Any],
    eid: str = "ev_0002",
    tid: str = "T1112",
) -> LedgerEntry:
    """An answer whose signatures state their side, listing ``rows`` and leaving out the rest."""
    signatures: list[dict[str, Any]] = []
    for name, side in sides.items():
        signatures.append({"name": name, "technique_ids": [tid]})
        if side is not None:
            signatures[-1]["sample_process_tree"] = side
    listed = [row["signature"] for row in rows]
    left = [name for name in sides if name not in listed]
    data: dict[str, Any] = {
        "signatures": signatures,
        "indicators_stated": {
            **{name: listed.count(name) for name in listed},
            **dict.fromkeys(left, 7),
        },
    }
    if rows:
        data["indicators"] = list(rows)
        data["indicators_left_out"] = [
            {"signature": name, "left_out": 7, "offset": 0} for name in left
        ]
    return _entry(eid, "sandbox_signatures", data)


def _report(*raised: tuple[str, int]) -> dict[str, Any]:
    """A sandbox report of the listing's processes, each signature raised by one process."""
    listed = [(85, 56, SAMPLE), (87, 85, "child.exe"), (104, 60, "explorer.exe")]
    payload = {
        "target": {"category": "file", "file": {"name": SAMPLE, "sha256": "a" * 64}},
        "behavior": {
            "processes": [
                {"process_id": pid, "parent_id": parent, "process_name": name}
                for pid, parent, name in listed
            ]
        },
        "signatures": [
            {
                "name": name,
                "ttp": [TID],
                "data": [{"type": "call", "pid": pid, "call": {"api": "A"}}],
            }
            for name, pid in raised
        ],
    }
    return sandbox_document(required_reader("cape2").read(payload, provider="cape"))


def _isrs(text: str = "", ref: str = "[ev_0002]") -> dict[str, AgentISR]:
    if not text:
        return {}
    claim = ClaimEvidence(claim=text, evidence_ref=ref, confidence=0.6, technique_id=TID)
    return {"dynamic": AgentISR(agent_id="dynamic", domain="dynamic", claims=[claim])}


def _claims(*stated: tuple[str, str]) -> dict[str, AgentISR]:
    claims = [
        ClaimEvidence(claim=text, evidence_ref=ref, confidence=0.6, technique_id=TID)
        for text, ref in stated
    ]
    return {"dynamic": AgentISR(agent_id="dynamic", domain="dynamic", claims=claims)}


def _acts(name: str, *rows: dict[str, Any], eid: str = "ev_0003") -> LedgerEntry:
    return _entry(
        eid,
        "sandbox_signatures",
        {
            "signatures": [{"name": name}],
            "indicators": [{**row, "signature": name} for row in rows],
        },
    )


def _further(entry: LedgerEntry, eid: str) -> LedgerEntry:
    """``entry`` as the platform's read of the run's second detonation."""
    data = {**entry.structured, "detonation": "d2", "launched_with": "/run"}
    facts = facts_record("sandbox", entry.tool)
    return entry.model_copy(
        update={"id": eid, "source": "sandbox", "facts": facts, "structured": data}
    )


def _bundle(*tids: str) -> Bundle:
    objects: list[dict[str, Any]] = [
        {
            "type": "malware",
            "id": "malware--0f1e2d3c-4b5a-4968-8776-655443332210",
            "name": "sample",
            "is_family": False,
        }
    ]
    for n, tid in enumerate(tids, 1):
        pattern = f"attack-pattern--0f1e2d3c-4b5a-4968-8776-65544333221{n}"
        objects.append(
            {
                "type": "attack-pattern",
                "id": pattern,
                "name": tid,
                "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
            }
        )
        objects.append(
            {
                "type": "relationship",
                "id": f"relationship--0f1e2d3c-4b5a-4968-8776-65544333222{n}",
                "relationship_type": "uses",
                "source_ref": objects[0]["id"],
                "target_ref": pattern,
            }
        )
    return Bundle.model_validate({"objects": objects})


def _asked(
    ledger: list[LedgerEntry],
    isrs: dict[str, AgentISR] | None = None,
    *,
    carried: tuple[str, ...] = (TID,),
    **kwargs: Any,
) -> dict[str, Any]:
    questions, _ = judge_questions(
        _bundle(*carried).model_dump(), isrs or {}, ledger=ledger, submitted=SUBMITTED, **kwargs
    )
    return {q.technique_id: q for q in questions}


FOREIGN = [_listing(), _signatures(_row(104))]


class TestWhichTechniqueIsAskedAbout:
    def test_one_the_bundle_carries_is_asked_once_with_the_fact(self) -> None:
        question = _asked(FOREIGN)[TID]

        assert question.kind == "foreign"
        assert FACT in question.foreign
        assert f"({SHELL}; its entries: ev_0002)" in question.foreign
        text = technique_question_text([question])
        assert f"whose act: every sandbox process {TAGGED} {FACT}" in text
        assert "not published if you leave it out" in text

    def test_the_answer_s_form_does_not_say_otherwise_than_the_technique_s_line(self) -> None:
        with_it = technique_question_text([_asked(FOREIGN)[TID]])
        without = technique_question_text(judge_questions({}, _others())[0])

        # Leaving one out withholds it, on its own line and in the form.
        assert "or one you leave out, is not published" in TECHNIQUE_ANSWER_FORM
        assert "is reported" not in TECHNIQUE_ANSWER_FORM
        assert with_it.endswith(TECHNIQUE_ANSWER_FORM)
        assert without.endswith(TECHNIQUE_ANSWER_FORM)

    def test_one_an_analyst_claimed_carries_the_fact_on_its_own_question(self) -> None:
        isrs = _isrs("explorer.exe (pid 104) sets a shell value")

        carried = _asked(FOREIGN, isrs)[TID]
        left_out = _asked(FOREIGN, isrs, carried=())[TID]

        assert (carried.kind, left_out.kind) == ("foreign", "claimed")
        assert carried.foreign == left_out.foreign and FACT in carried.foreign
        assert [agent for agent, _text, _ids in carried.mentions] == ["dynamic"]

    def test_one_only_a_tool_named_carries_the_fact_as_a_checked_one(self) -> None:
        question = _asked(FOREIGN, carried=())[TID]

        assert question.kind == "checked" and FACT in question.foreign

    def test_one_a_finding_names_is_shown_with_the_finding(self) -> None:
        finding = Finding(title="Shell", detail="A value is set", technique_ids=[TID])
        isrs = {"dynamic": AgentISR(agent_id="dynamic", domain="dynamic", findings=[finding])}

        assert _asked(FOREIGN, isrs)[TID].mentions == [("dynamic", "Shell — A value is set", [])]

    @pytest.mark.parametrize(
        "ledger",
        [
            pytest.param([_listing(), _signatures(_row(104), _row(87))], id="one row of the tree"),
            pytest.param([_listing(), _signatures(_row(None))], id="no process named"),
            pytest.param([_listing(), _signatures(_row(104), _row(999))], id="one not listed"),
            pytest.param(
                [_listing({"pid": 104, "name": "other.exe"}), _signatures(_row(104))],
                id="a number listed twice",
            ),
            pytest.param(
                [
                    _listing(),
                    _signatures(
                        _row(104),
                        {"signature": SIGNATURE, "process": {"id": "7", "not_listed": True}},
                    ),
                ],
                id="one the report does not settle",
            ),
            pytest.param([_signatures(_row(104))], id="no listing"),
            pytest.param(
                [_listing(sample="other.exe"), _signatures(_row(104))],
                id="a listing without the sample",
            ),
            pytest.param(
                [
                    *FOREIGN,
                    _entry(
                        "ev_0003",
                        "capa",
                        {"capabilities": [{"rule": "r", "attck": [TID], "addresses": ["0x1300"]}]},
                    ),
                ],
                id="a rule that matched the file",
            ),
        ],
    )
    def test_one_that_is_not_foreign_is_not_asked(self, ledger: list[LedgerEntry]) -> None:
        assert TID not in _asked(ledger)

    def test_code_an_analyst_cites_clears_it_and_code_cited_for_an_absence_does_not(self) -> None:
        code = _entry("ev_0003", "decompile_function", None, args={"address": "0x1100"})
        said = "explorer.exe (pid 104) sets a shell value"
        cites = _isrs(f"{said}, as the routine at 0x1100 does", "[ev_0002] [ev_0003]")
        denies = _isrs(said, "[ev_0002]; NOT IN: [ev_0003]")

        assert TID not in _asked([*FOREIGN, code], cites)
        assert FACT in _asked([*FOREIGN, code], denies)[TID].foreign

    def test_the_statements_rows_are_read_before_the_tagged_ones(self) -> None:
        # The tag's rows name a process of the tree too; the claim cites the other's.
        ledger = [_listing(), _signatures(_row(104), _row(87))]
        said = _isrs("explorer.exe (pid 104) sets it")

        fact = _asked(ledger, said)[TID].foreign

        assert fact == (
            "the analysts' statements that name it point only to processes outside the sample's "
            f"process tree ({SHELL}; its entries: ev_0002), and no static or code entry could be "
            "read as supporting it under this id; but a row tagged with it in ev_0002 names "
            "child.exe (sandbox process 87), in the sample's process tree"
        )
        assert _asked(FOREIGN, said)[TID].foreign.startswith(
            f"every sandbox process {STATED} {FACT} ({SHELL}; "
        )
        assert TID not in _asked(ledger, _isrs("the child (pid 87) sets it"))

    def test_the_tagged_rows_of_the_tree_are_named_with_their_entries(self) -> None:
        listing = _listing(*({"pid": 200 + n, "ppid": 85, "name": "c.exe"} for n in range(5)))
        ledger = [listing, _signatures(_row(104))]
        ledger += [_signatures(_row(200 + n), eid=f"ev_{n + 3:04d}") for n in range(5)]

        fact = _asked(ledger, _isrs("explorer.exe (pid 104) sets it"))[TID].foreign

        assert (
            "; but rows tagged with it in ev_0003, ev_0004, ev_0005 and 2 more name c.exe "
            "(sandbox process 200), c.exe (sandbox process 201), c.exe (sandbox process 202) and "
            "2 more, in the sample's process tree"
        ) in fact

    def test_a_tagged_row_is_named_in_the_entry_that_tags_it(self) -> None:
        # The first entry lists the signature's row with no technique beside it.
        first = _acts(SIGNATURE, _row(87), eid="ev_0002")
        ledger = [_listing(), first, _signatures(_row(104), _row(87), eid="ev_0003")]
        said = _isrs("explorer.exe (pid 104) sets it", "[ev_0003]")

        assert "a row tagged with it in ev_0003 names" in _asked(ledger, said)[TID].foreign

    def test_a_tagging_entry_that_lists_no_row_does_not_name_an_untagged_one(self) -> None:
        # The first entry lists the row with no technique; the next tags it and lists no row.
        first = _acts(SIGNATURE, _row(87), eid="ev_0002")
        ledger = [_listing(), first, _stated({SIGNATURE: None}, eid="ev_0003", tid=TID)]
        said = _isrs("explorer.exe (pid 104) sets it", "[ev_0004]")
        shell = _acts("Another act", _row(104), eid="ev_0004")

        alone = _asked([*ledger, shell], said)[TID].foreign
        also = _asked([*ledger, shell, _signatures(_row(87), eid="ev_0005")], said)[TID].foreign

        assert "but a row of a signature tagged with it in ev_0002 names child.exe" in alone
        # An entry that tags the signature and lists the row is the one named.
        assert "but a row tagged with it in ev_0005 names child.exe" in also

    def test_each_statement_is_read_for_the_process_it_names(self) -> None:
        # The second statement's words hold a negation of something else.
        ledger = [_listing(), _signatures(_row(104), _row(110), _row(87))]
        shell = ("explorer.exe (pid 104) sets it", "[ev_0002]")
        negates = "sets it, and no prompt was shown"

        own = _asked(ledger, _claims(shell, (f"the child (pid 87) {negates}", "[ev_0002]")))
        other = _asked(ledger, _claims(shell, (f"the service (pid 110) {negates}", "[ev_0002]")))

        assert TID not in own
        assert (
            f"({SHELL}, services.exe (sandbox process 110); its entries: ev_0002)"
            in other[TID].foreign
        )

    @pytest.mark.parametrize(
        "text",
        [
            "The child sets a value explorer.exe (pid 104) reads; no prompt was shown",
            "The setting was not seen from explorer.exe (pid 104); the sample sets it",
        ],
    )
    def test_a_negation_alone_is_not_read_over_a_tagged_row_of_the_tree(self, text: str) -> None:
        tagged = [_listing(), _signatures(_row(104), _row(87))]

        assert TID not in _asked(tagged, _isrs(text))
        # Beside a statement that says who acted, and where no tagged row names the tree's own.
        both = _claims(("explorer.exe (pid 104) sets it", "[ev_0002]"), (text, "[ev_0002]"))
        assert "but a row tagged with it" in _asked(tagged, both)[TID].foreign
        assert FACT in _asked(FOREIGN, _isrs(text))[TID].foreign
        # Nor over a tagged row of a process the listing does not hold.
        assert TID not in _asked([_listing(), _signatures(_row(104), _row(999))], _isrs(text))

    def test_an_entry_a_statement_marks_as_not_holding_it_names_no_process(self) -> None:
        ledger = [_listing(), _signatures(_row(104), _row(87))]
        isrs = _claims(
            ("explorer.exe (pid 104) sets it", "[ev_0002]"),
            ("the child (pid 87) does not set it", "NOT IN: [ev_0002]"),
        )

        assert f"({SHELL}; its entries: ev_0002)" in _asked(ledger, isrs)[TID].foreign

    def test_a_process_the_tree_acted_on_is_said_to_be_one(self) -> None:
        # The signature of the act is not tagged with the technique.
        acts = _acts("Writes  into\nanother process", _row(87, target=104))
        said = (
            '; a row of the signature "Writes into another process" in ev_0003 names child.exe '
            f"(sandbox process 87), in the sample's process tree, as acting on {SHELL}"
        )

        tagged = _asked([*FOREIGN, acts])[TID].foreign
        also = _asked(
            [_listing(), _signatures(_row(104), _row(87)), acts],
            _isrs("explorer.exe (pid 104) sets it"),
        )[TID].foreign

        assert tagged == _asked(FOREIGN)[TID].foreign + said
        assert f"under this id{said}; but a row tagged with it" in also

    def test_an_act_of_another_process_or_on_another_is_not_said(self) -> None:
        acts = _acts("Writes", _row(110, target=104), _row(87, target=110), _row(999, target=104))

        assert _asked([*FOREIGN, acts])[TID].foreign == _asked(FOREIGN)[TID].foreign

    def test_the_acts_are_bounded_and_the_rest_is_counted(self) -> None:
        acts = [_acts(f"Act {n} {'x' * 5000}", _row(87, target=104)) for n in range(5)]
        fact = _asked([*FOREIGN, *acts, *acts])[TID].foreign

        assert fact.count("as acting on") == 3 and fact.endswith("; and 2 more such acts")
        assert len(fact) < 2000

    def test_the_fact_speaks_only_of_what_could_be_read(self) -> None:
        # The claim cites a static entry too, whose rows give no place in the file.
        static = _entry("ev_0003", "strings", {"strings": [{"text": "one"}, {"text": "two"}]})
        isrs = _isrs("explorer.exe (pid 104) sets a shell value", "[ev_0002] [ev_0003]")

        assert _asked([*FOREIGN, static], isrs)[TID].foreign.endswith(
            "and no static or code entry could be read as supporting it under this id"
        )

    def test_a_process_the_sample_acted_on_is_read_as_the_sample_s_act(self) -> None:
        ledger = [_listing(), _signatures(_row(87, target=104))]

        assert TID not in _asked(ledger, _isrs("it writes into pid 104"))

    def test_record_only_puts_the_fact_to_nobody(self) -> None:
        questions, not_asked = judge_questions(
            _bundle(TID).model_dump(),
            {},
            ledger=FOREIGN,
            submitted=SUBMITTED,
            ask_undescribed=False,
        )

        assert questions == [] and not_asked == {TID: NOT_ASKED_IN_RECORD_ONLY}

    def test_without_what_the_tree_is_found_by_nothing_is_asked(self) -> None:
        assert judge_questions(_bundle(TID).model_dump(), {}, ledger=FOREIGN) == ([], {})


class TestASignatureWhoseRowsTheAnswerLeavesOut:
    """An answer lists a part of the indicators; each signature's row states the side of all."""

    def test_its_own_row_places_its_processes(self) -> None:
        # The room went to the rows of another signature, each between two processes of the tree.
        other = [{**_row(85, target=87), "signature": "Writes"} for _n in range(3)]
        ledger = [_listing(), _stated({SIGNATURE: False}, *other)]

        question = _asked(ledger)[TID]

        assert question.kind == "foreign"
        assert question.foreign == (
            f"every sandbox process {TAGGED} {FACT} (every process of the signature "
            f'"{SIGNATURE}"; its entries: ev_0002) and no static or code entry could be read as '
            "supporting it under this id"
        )
        # The same where the answer had no room for the counts.
        bare = _stated({SIGNATURE: False})
        del bare.structured["indicators_stated"]
        assert _asked([_listing(), bare])[TID].foreign == question.foreign

    @pytest.mark.parametrize(
        "sides",
        [
            pytest.param({SIGNATURE: True}, id="one of the tree"),
            pytest.param({SIGNATURE: None}, id="no side stated"),
            pytest.param({SIGNATURE: False, "Sets a value": True}, id="another one of the tree"),
            pytest.param({SIGNATURE: False, "Sets a value": None}, id="another one states no side"),
            pytest.param({SIGNATURE: False, " Sets a value ": None}, id="spaces around its name"),
        ],
    )
    def test_one_that_does_not_state_it_is_not_asked(self, sides: dict[str, bool | None]) -> None:
        assert TID not in _asked([_listing(), _stated(sides)])
        # The room lists another signature's row, or the counts did not fit either.
        assert TID not in _asked([_listing(), _stated(sides, {**_row(85), "signature": "Writes"})])
        bare = _stated(sides)
        del bare.structured["indicators_stated"]
        assert TID not in _asked([_listing(), bare])

    def test_one_with_no_side_holds_back_only_what_a_row_s_own_statement_places(self) -> None:
        # One that states no indicator, or none that names a process, is not unsettled; and a
        # listed process stands as it did.
        sides: dict[str, bool | None] = {SIGNATURE: False, "Sets a value": None}
        none = _stated(sides)
        none.structured["indicators_stated"].pop("Sets a value")
        whole = _stated(sides, {**_row(None), "signature": "Sets a value"})
        named = _stated(sides, _row(104))

        assert FACT in _asked([_listing(), none])[TID].foreign
        assert FACT in _asked([_listing(), whole])[TID].foreign
        assert f"({SHELL}; its entries: ev_0002)" in _asked([_listing(), named])[TID].foreign

    def test_one_a_statement_names_with_no_side_holds_back_the_tagged_one(self) -> None:
        # The row of the one with no side is tagged with another technique.
        answer = _stated({SIGNATURE: False, "Sets a value": None})
        answer.structured["signatures"][1]["technique_ids"] = ["T1486"]
        named = '"Sets a value" was raised'
        beside = _claims(
            (f'"{SIGNATURE}" was raised', "[ev_0002]"),
            (f"{named}; no prompt was shown", "[ev_0002]"),
        )

        assert FACT in _asked([_listing(), answer])[TID].foreign
        assert TID not in _asked([_listing(), answer], _isrs(named))
        assert TID not in _asked([_listing(), answer], beside)

    @pytest.mark.parametrize("second", [104, 87, 999])
    def test_the_view_s_answer_is_read_alike_with_the_rows_and_without(self, second: int) -> None:
        # Two signatures tagged with it: one of the shell's, one of the process given.
        report = _report((SIGNATURE, 104), ("Sets a value", second))
        whole, short = (
            sandbox_signatures(report, normalised_by=("cape", "cape2"), room=room)
            for room in (24_000, 900)
        )
        assert len(whole["indicators"]) == 2 and "indicators" not in short
        asked = [
            TID in _asked([_listing(), _entry("ev_0002", "sandbox_signatures", answer)])
            for answer in (whole, short)
        ]

        assert asked == [second == 104] * 2

    def test_one_of_the_tree_in_another_detonation_clears_it(self) -> None:
        first = [_listing(), _stated({SIGNATURE: False})]
        further = _further(_stated({SIGNATURE: True}), "ev_0004")

        assert FACT in _asked(first)[TID].foreign
        assert TID not in _asked([*first, _further(_listing(), "ev_0003"), further])

    def test_it_is_named_after_the_processes_that_are_listed(self) -> None:
        ledger = [
            _listing(),
            _stated({SIGNATURE: False, "Sets a value": False}, _row(104)),
            _further(_listing(), "ev_0003"),
            _further(_stated({SIGNATURE: False}), "ev_0004"),
        ]

        assert (
            f'({SHELL}, every process of the signature "Sets a value", every process of the '
            f'signature "{SIGNATURE}" in detonation 2; its entries: ev_0002, ev_0004)'
        ) in _asked(ledger)[TID].foreign

    def test_an_act_of_the_tree_on_a_process_outside_is_said_as_perhaps_one_of_them(self) -> None:
        # The rows that pair two processes took the room; which process raised it is not listed.
        writes = [{**_row(87, target=on), "signature": "Writes"} for on in (85, 104)]
        ledger = [
            _listing(),
            _stated({SIGNATURE: False}, *writes),
            _further(_listing(), "ev_0003"),
            _further(_acts("Writes", _row(87, target=110)), "ev_0004"),
        ]
        act = (
            '; a row of the signature "Writes" in ev_0002 names child.exe (sandbox process 87), '
            f"in the sample's process tree, as acting on {SHELL}"
        )

        assert _asked(ledger)[TID].foreign.endswith(f"{act}, which may be one of those processes")
        # A listed process is one of them, and is said first.
        both = _stated({SIGNATURE: False, "Sets a value": False}, _row(104), *writes)
        both.structured["indicators"].append({**_row(87, target=110), "signature": "Writes"})
        assert _asked([_listing(), both])[TID].foreign.endswith(
            f"{act}{act.replace(SHELL, 'services.exe (sandbox process 110)')}, "
            "which may be one of those processes"
        )

    def test_an_answer_that_lists_its_rows_later_names_the_process(self) -> None:
        page = _entry("ev_0003", "sandbox_signatures", {"indicators": [_row(104)]})

        fact = _asked([_listing(), _stated({SIGNATURE: False}), page])[TID].foreign

        assert f"({SHELL}; its entries: ev_0002)" in fact

    def test_a_name_with_spaces_around_it_is_one_with_its_rows(self) -> None:
        name = f" {SIGNATURE} "

        fact = _asked([_listing(), _stated({name: False}, {**_row(104), "signature": name})])

        assert f"({SHELL}; its entries: ev_0002)" in fact[TID].foreign

    def test_a_tagged_signature_of_the_tree_is_said_beside_a_statement_s_own(self) -> None:
        # The claim picks the shell; two more tagged signatures are the tree's, one of which lists
        # its process among other rows.
        sides: dict[str, bool | None] = {SIGNATURE: False, "Sets a value": True, "Adds a key": True}
        answer = _stated(sides, _row(104), {**_row(87), "signature": "Adds a key"})
        answer.structured["indicators_left_out"].append(
            {"signature": "Adds a key", "left_out": 7, "offset": 1}
        )

        fact = _asked([_listing(), answer], _isrs(SHELL_SETS_IT))[TID]

        assert fact.foreign == (
            "the analysts' statements that name it point only to processes outside the sample's "
            f"process tree ({SHELL}; its entries: ev_0002), "
            "and no static or code entry could be read as supporting it under this id; but rows "
            "tagged with it in ev_0002 name child.exe (sandbox process 87), a process of the "
            'signature "Sets a value", in the sample\'s process tree'
        )

    @pytest.mark.parametrize(("first", "tells"), [(False, "ev_0003"), (True, "ev_0002")])
    def test_one_answer_that_places_it_in_the_tree_is_enough(self, first: bool, tells: str) -> None:
        sides: dict[str, bool | None] = {SIGNATURE: False, "Sets a value": first}
        later = _stated({"Sets a value": not first}, eid="ev_0003")

        fact = _asked([_listing(), _stated(sides, _row(104)), later], _isrs(SHELL_SETS_IT))

        assert (
            f'but a row tagged with it in {tells} names a process of the signature "Sets a value"'
        ) in fact[TID].foreign

    def test_a_negation_alone_is_read_unless_a_tagged_row_lists_the_tree_acting(self) -> None:
        said = f"{SHELL_SETS_IT}; no prompt was shown"
        sides: dict[str, bool | None] = {SIGNATURE: False, "Adds a key": False}
        others = [_listing(), _stated(sides, _row(104))]
        sides["Sets a value"] = True
        acting = {**_row(87), "signature": "Sets a value"}
        states = [_listing(), _stated(sides, _row(104))]
        lists = [_listing(), _stated(sides, _row(104), acting)]
        named = _claims(('"Adds a key" was raised', "[ev_0002]"), (said, "[ev_0002]"))

        assert FACT in _asked(others, _isrs(said))[TID].foreign
        # Also where another statement names a signature that lists no process.
        for claims in (_isrs(said), named):
            assert TID not in _asked(lists, claims)
            # The row alone does not say whether the one of the tree acted.
            assert (
                "but a row tagged with it in ev_0002 names a process of the signature "
                '"Sets a value", in the sample\'s process tree'
            ) in _asked(states, claims)[TID].foreign

    def test_a_statement_with_a_negation_is_read_for_the_signature_it_names(self) -> None:
        sides: dict[str, bool | None] = {
            SIGNATURE: False,
            "Adds a key": False,
            "Sets a value": True,
        }
        said = _claims(
            (SHELL_SETS_IT, "[ev_0002]"),
            ('"Adds a key" was raised; no prompt was shown', "[ev_0002]"),
        )

        assert (
            f'({SHELL}, every process of the signature "Adds a key"; its entries: ev_0002)'
        ) in _asked([_listing(), _stated(sides, _row(104))], said)[TID].foreign

    @pytest.mark.parametrize("left", [0, 7])
    def test_a_process_of_the_tree_that_was_only_acted_on_did_nothing(self, left: int) -> None:
        # The shell acted on the child, so the row names a process of the tree.
        answer = _stated({SIGNATURE: True}, _row(104, target=87))
        if left:
            answer.structured["indicators_left_out"] = [
                {"signature": SIGNATURE, "left_out": left, "offset": 1}
            ]
        ledger = [_listing(), answer]

        for said in (SHELL_SETS_IT, f"{SHELL_SETS_IT}; no prompt was shown"):
            fact = _asked(ledger, _isrs(said))[TID].foreign
            assert FACT in fact and "but a row" not in fact
        assert TID not in _asked(ledger)

    def test_where_every_row_is_listed_they_say_all_it_names(self) -> None:
        # The report settles no process that acted in the second row.
        nameless = {**_row(None, target=87), "process": {"name": "a.exe"}}
        whole = _stated({SIGNATURE: True}, _row(104), nameless)
        target = _row(None, target=110)
        said = _isrs(f"{SHELL_SETS_IT}; no prompt was shown")

        assert "but a row" not in _asked([_listing(), whole], said)[TID].foreign
        # Nothing acted in a row that only names what was acted on.
        assert TID not in _asked([_listing(), _stated({SIGNATURE: False}, target)])

    def test_an_answer_that_lists_every_row_settles_what_another_left_out(self) -> None:
        first = _stated({SIGNATURE: False, "Sets a value": None})
        later = _stated(
            {"Sets a value": None}, {**_row(None), "signature": "Sets a value"}, eid="ev_0003"
        )

        assert TID not in _asked([_listing(), first])
        assert FACT in _asked([_listing(), first, later])[TID].foreign

    def test_a_statement_places_only_a_process_an_answer_lists(self) -> None:
        # One that only names a signature says which one was raised, not that it stands for the
        # technique alone: the tagged rows are read, and they place a process of the tree.
        said = _isrs(f'"{SIGNATURE}" was raised')

        assert TID not in _asked(
            [_listing(), _stated({SIGNATURE: False, "Sets a value": True})], said
        )
        assert TID not in _asked([_listing(), _stated({SIGNATURE: False}, tid="T1486")], said)
        assert (f'{TAGGED} {FACT} (every process of the signature "{SIGNATURE}"; ') in _asked(
            [_listing(), _stated({SIGNATURE: False})], said
        )[TID].foreign

    def test_a_tagged_process_that_is_listed_stands_beside_what_the_statements_name(self) -> None:
        # Neither signature the claims name lists a process, and one of them states no side.
        other = _stated({"Sets a value": False, "Adds a key": None}, eid="ev_0003", tid="T1486")
        said = _claims(
            ('"Sets a value" was raised', "[ev_0003]"), ('"Adds a key" was raised', "[ev_0003]")
        )

        fact = _asked([_listing(), _stated({SIGNATURE: False}, _row(104)), other], said)

        assert f"{TAGGED} {FACT} ({SHELL}; its entries: ev_0002)" in fact[TID].foreign

    def test_the_acts_left_out_are_counted_by_what_is_known_of_their_process(self) -> None:
        def more(*on: int) -> str:
            acts = [{**_row(87, target=pid), "signature": f"W{n}"} for n, pid in enumerate(on)]
            sides: dict[str, bool | None] = {SIGNATURE: False, "Sets a value": False}
            fact = _asked([_listing(), _stated(sides, _row(104), *acts)])[TID].foreign
            return fact.partition('"W2"')[2].partition("; and ")[2]

        # 104 is one of the processes behind it, and 110 may be one of them.
        perhaps = "on a process that may be one of those"
        assert more(104, 104, 104) == more(104, 104, 110) == ""
        assert more(104, 104, 104, 104, 104) == "2 more such acts"
        assert more(104, 104, 104, 110) == f"1 more act {perhaps}"
        assert more(104, 110, 110, 110, 110) == f"2 more acts {perhaps}"
        assert more(*[104] * 4, 110, 110) == f"1 more such act; and 2 more acts {perhaps}"

    def test_a_name_as_the_report_gives_it_is_cleaned_and_bounded(self) -> None:
        name = f"Changes\n a   setting {'and one more ' * 500}"

        fact = _asked([_listing(), _stated({name: False})])[TID].foreign

        assert 'of the signature "Changes a setting and one more' in fact and len(fact) < 1000


class TestTheRootsLine:
    def _line(self, text: str, ledger: list[LedgerEntry]) -> str:
        return str(_asked(ledger, _isrs(text), carried=())[TID].roots)

    def test_a_process_is_named_by_its_image_and_its_side(self) -> None:
        ledger = [_listing(), _signatures(_row(104), _row(87))]

        assert self._line("pid 104 sets it", ledger) == (
            "1 layer, one evidence root (explorer.exe (sandbox process 104, outside the "
            "sample's process tree))"
        )
        assert "child.exe (sandbox process 87, in the sample's process tree)" in self._line(
            "pid 87 sets it", ledger
        )

    def test_each_process_of_several_roots_is_named(self) -> None:
        line = self._line(
            "pid 104 and pid 87 set it", [_listing(), _signatures(_row(104), _row(87))]
        )

        assert line.startswith("1 layer, 2 evidence roots; its sandbox processes: ")
        assert "explorer.exe (sandbox process 104, outside" in line
        assert "child.exe (sandbox process 87, in" in line

    def test_a_process_of_a_further_detonation_names_it(self) -> None:
        second = [_further(_listing(), "ev_0003"), _further(_signatures(_row(104)), "ev_0004")]
        ledger = [*FOREIGN, *second]

        assert (
            f"({SHELL}, explorer.exe (sandbox process 104 of detonation 2); "
            "its entries: ev_0002, ev_0004)"
        ) in _asked(ledger)[TID].foreign
        # A root states no detonation: both name it alike.
        assert self._line("pid 104 sets it", ledger) == (
            "1 layer, one evidence root (explorer.exe (sandbox process 104, outside the "
            "sample's process tree))"
        )

    def test_a_process_the_listing_does_not_settle_has_no_side(self) -> None:
        line = self._line("pid 999 sets it", [_listing(), _signatures(_row(104), _row(999))])

        assert line == "1 layer, one evidence root (sandbox process 999)"


class _Llm:
    def __init__(self, answer: str | Exception) -> None:
        self.answer = answer
        self.calls = 0
        self.system = ""

    async def ainvoke(self, messages: list[Any]) -> Any:
        self.calls += 1
        self.system = str(messages[0].content)
        if isinstance(self.answer, Exception):
            raise self.answer
        return MagicMock(content=self.answer)


OTHER = "T1082"  # Claimed, not in the bundle: the question's other technique.


def _review(answer: str | Exception, **kwargs: Any) -> tuple[TechniqueReview | None, _Llm]:
    llm = _Llm(answer)
    judge = JudgeAgent(llm=llm)  # type: ignore[arg-type]
    kwargs = {"ledger": FOREIGN, "submitted": SUBMITTED, **kwargs}
    review = asyncio.run(
        judge.decide_techniques(
            _bundle(TID), _others(), reports={"dynamic": "r"}, evidence_texts={}, **kwargs
        )
    )
    return review, llm


def _others() -> dict[str, AgentISR]:
    claim = ClaimEvidence(
        claim="It reads the system's version",
        evidence_ref="[ev_0001]",
        confidence=0.5,
        technique_id=OTHER,
    )
    return {"dynamic": AgentISR(agent_id="dynamic", domain="dynamic", claims=[claim])}


def _surfaces(review: TechniqueReview | None) -> tuple[Any, dict[str, bool], str]:
    """The technique's cell, where it is published, and the report."""
    from app.worker.analysis_worker import _extract_mitre

    bundle = _bundle(TID)
    bundle.x_malspark_technique_review = review
    dumped = bundle.model_dump()
    cells, mappings = build_capability_matrix(
        stix_output=dumped, isr_reports=_others(), ledger=FOREIGN, verdict="Malware"
    )
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name=SAMPLE),
        capability_matrix=cells,
        ttp_mappings=mappings,
    )
    exported = ExtendedSTIXRenderer().render(report, base_bundle=bundle).model_dump()
    ids = {
        ref.get("external_id")
        for obj in exported["objects"]
        if obj["type"] == "attack-pattern"
        for ref in obj.get("external_references") or []
    }
    mitre = _extract_mitre({"malware_report": report.model_dump(), "stix_output": dumped})
    published = {
        "matrix": TID in {m.technique_id for m in mappings},
        "bundle": TID in ids,
        "mitre": TID in {row["technique_id"] for row in mitre or []},
    }
    cell = next(c for c in cells if c.technique_id == TID)
    return cell, published, MarkdownRenderer().render(report)


NOWHERE = {"matrix": False, "bundle": False, "mitre": False}
EVERYWHERE = {"matrix": True, "bundle": True, "mitre": True}


def _kept(reason: str, entry: str = "ev_0002", row: str = "Key value set") -> str:
    """The judge's answer keeping the technique on one row of one entry."""
    said = {"id": TID, "decision": "keep", "evidence_id": entry, "row": row, "reason": reason}
    return json.dumps([said])


class TestWhatTheAnswerDecides:
    def test_a_keep_publishes_it_with_the_reason(self) -> None:
        # A service the sample installed runs outside its tree by parentage.
        ledger = [_listing(), _signatures(_row(110))]
        review, llm = _review(_kept("ev_0001 installs the service"), ledger=ledger)
        cell, published, _report = _surfaces(review)

        assert llm.calls == 1 and review is not None and "services.exe" in review.foreign[TID]
        assert published == EVERYWHERE
        assert "kept by the judge when asked (ev_0001 installs the service)" in cell.note
        assert FACT in cell.note

    def test_a_keep_that_names_no_row_publishes_it_nowhere(self) -> None:
        review, _ = _review(f"{TID}: keep: the shell sets it\n{OTHER}: keep: read")
        cell, published, report = _surfaces(review)

        assert published == NOWHERE
        assert cell.not_published.startswith("the judge kept it and named no row that shows")
        assert "the judge kept it and named no row that shows the act" in report

    def test_the_system_text_says_what_the_line_is_only_where_one_is_shown(self) -> None:
        _review_, shown = _review(f"{TID}: keep: read")
        _review_, other = _review(f"{OTHER}: keep: read", ledger=None)

        assert shown.system.endswith(TECHNIQUE_QUESTION_FOREIGN_NOTE)
        assert other.system and TECHNIQUE_QUESTION_FOREIGN_NOTE not in other.system

    def test_a_drop_publishes_it_nowhere(self) -> None:
        review, _ = _review(f"{TID}: drop: the shell did it\n{OTHER}: keep: read")
        cell, published, report = _surfaces(review)

        assert published == NOWHERE
        assert cell.not_published.startswith("the judge dropped it (the shell did it), asked after")
        assert "the judge dropped it (the shell did it)" in report

    @pytest.mark.parametrize(
        "answer",
        [
            pytest.param(f"{OTHER}: keep: read", id="left out of the answer"),
            pytest.param("no line in the form asked", id="unreadable"),
            pytest.param(RuntimeError("connection reset"), id="failed"),
        ],
    )
    def test_no_answer_publishes_it_nowhere_and_says_so(self, answer: str | Exception) -> None:
        review, _ = _review(answer)
        cell, published, report = _surfaces(review)

        assert published == NOWHERE
        assert cell.not_published.startswith(JUDGE_NOT_ANSWERED_MARKER)
        assert "dropped" not in cell.not_published
        assert JUDGE_NOT_ANSWERED_MARKER in report

    def test_a_question_never_put_withholds_nothing(self) -> None:
        timed_out, llm = _review("", verdict_timed_out=True)

        assert llm.calls == 0 and timed_out is not None and TID in timed_out.asked
        assert _surfaces(timed_out)[1] == EVERYWHERE
        assert _surfaces(None)[1] == EVERYWHERE

    def test_a_review_with_no_such_technique_is_stored_as_before(self) -> None:
        assert "foreign" not in TechniqueReview(asked=[OTHER]).model_dump()


def test_the_replay_reads_an_unanswered_one_back_from_the_stored_matrix() -> None:
    from scripts.replay.rules import _stored_review

    review, _ = _review(f"{OTHER}: keep: read")
    cell, _published, _report = _surfaces(review)
    stored = SimpleNamespace(report={"capability_matrix": [cell.model_dump()]})
    run = SimpleNamespace(stored=stored, name=lambda *_said: None)

    read_back = _stored_review(run)  # type: ignore[arg-type]

    assert review is not None and read_back.foreign == review.foreign
    assert _surfaces(read_back)[0].not_published == cell.not_published


def test_the_reading_is_linear_in_the_ledger() -> None:
    def build(size: int) -> list[LedgerEntry]:
        rows = [_row(104, description=f"value {n}") for n in range(20)]
        return [_listing(), *(_signatures(*rows, eid=f"ev_{n + 2:04d}") for n in range(size))]

    assert_scales_grown(build, 20, lambda ledger: _asked(ledger))


def test_the_reading_is_linear_in_the_signatures_that_state_their_side() -> None:
    def build(size: int) -> list[LedgerEntry]:
        # None of them listed, and a process of the tree acts on as many outside it.
        sides: dict[str, bool | None] = {f"Signature {n}": False for n in range(size)}
        others = [{"pid": 1000 + n, "ppid": 60, "name": "other.exe"} for n in range(size)]
        acts = _acts("Writes", *(_row(87, target=one["pid"]) for one in others))
        return [_listing(*others), _stated(sides), acts]

    assert_scales_grown(build, 20, lambda ledger: _asked(ledger))


def test_the_reading_is_linear_in_the_statements_and_the_acts() -> None:
    def build(size: int) -> tuple[Any, ...]:
        ledger = [*FOREIGN, _acts("Writes", *(_row(87, target=104) for _n in range(size)))]
        said = [(f"explorer.exe (pid 104) sets value {n}", "[ev_0002]") for n in range(size)]
        processes = SampleProcesses(ledger, SAMPLE)
        return [TID], _claims(*said), ledger, processes, run_roots(ledger)

    assert_scales_grown(build, 20, lambda built: foreign_techniques(*built))
