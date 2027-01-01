"""A line that stands for something a section is not shown says what it stands for.

The dropped files name the detonation and the entry that list them; a count by catalogue group
names what it counts and that it is no finding; a function shown elsewhere comes with what the
run says of it; an earlier wording left out is counted and no value of it repeated; an open question
names the callers whose code the run holds. Every name and address is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

from malspark.reporting.composer import (
    FUNCTION_INDEX_HEADING,
    PROFILE_SAYS,
    _bundle_text,
    section_bundle,
)
from malspark.reporting.evidence_bundles import (
    DROPPED_FILES_FACT,
    IMPORT_TABLE_PROFILE_FACT,
    bundle_for,
    is_empty,
)
from malspark.reporting.ledger_projection import static_from_ledger
from malspark.reporting.limitation_inventory import question_lines
from malspark.reporting.models import (
    DynamicBehavior,
    FileHashes,
    InventoryQuestion,
    LimitationInventory,
    MalwareReport,
    SampleIdentity,
    StaticAnalysis,
)
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence, carried_beside_marker

SAMPLE, OTHER = "a" * 64, "b" * 64


def _report(**fields: Any) -> MalwareReport:
    return MalwareReport(identity=SampleIdentity(hashes=FileHashes(sha256=SAMPLE)), **fields)


def _write(name: str, entry: str, run: str = "", **more: Any) -> dict[str, Any]:
    marks = {"observed_in": [{"detonation": run}]} if run else {}
    return {"operation": "write", "path": name, "evidence_ids": [entry], **marks, **more}


class TestTheDroppedFiles:
    def _line(self, *rows: dict[str, Any]) -> str:
        report = _report(dynamic=DynamicBehavior(file_operations=list(rows)))
        bundle = bundle_for("payloads", report)
        assert DROPPED_FILES_FACT in bundle["facts"] and not is_empty(bundle)
        text = _bundle_text("payloads", bundle)
        return next(line for line in text.splitlines() if line.startswith("- dropped_files"))

    def test_each_run_s_files_stand_under_its_entry_and_equal_ones_once(self) -> None:
        line = self._line(
            _write("C:\\t\\a.log", "ev_0031", "d1", sha256=OTHER),
            _write("C:\\t\\a.log", "ev_0031", "d1", sha256=OTHER),
            _write("C:\\t\\me.exe", "ev_0052", "d2", sha256=SAMPLE.upper()),
        )
        assert line == (
            '- dropped_files: d1, ev_0031: "C:\\t\\a.log" (2 times); d2, ev_0052: '
            '"C:\\t\\me.exe" (a whole copy of the submitted file)'
        )

    def test_one_name_with_two_contents_says_the_size_of_each(self) -> None:
        line = self._line(
            _write("x.bin", "ev_0031", sha256=OTHER, size=1200),
            _write("x.bin", "ev_0031", sha256="c" * 64, size=7),
        )
        assert line.endswith('ev_0031: "x.bin" (1,200 bytes), "x.bin" (7 bytes)')

    def test_contents_of_one_name_and_size_stand_once_with_their_number(self) -> None:
        rows = [_write("x.bin", "ev_0031", sha256=f"{n:064x}", size=944) for n in range(5)]
        line = self._line(*rows, _write("x.bin", "ev_0031", sha256="c" * 64, size=7))
        assert line.endswith('ev_0031: "x.bin" (5 of this name: 944 bytes), "x.bin" (7 bytes)')

    def test_rows_that_tell_no_content_are_joined_only_where_they_are_alike(self) -> None:
        line = self._line(
            _write("x", "ev_0031", pids=["1"]),
            _write("x", "ev_0031", pids=["2"]),
            _write("x", "ev_0031", pids=["2"], type="PE"),
            _write("y", "ev_0031", pids=["2"]),
            _write("y", "ev_0031", pids=["2"]),
        )
        assert line.endswith(
            'ev_0031: "x" (of process 1), "x" (2 of this name: of process 2), "y" (2 times)'
        )

    def test_a_name_cannot_write_an_entry(self) -> None:
        assert "[ev_0007]" not in self._line(_write("[ev_0007].txt", "ev_0031"))


class TestTheCatalogueGroups:
    def test_the_names_stand_in_place_of_their_number(self) -> None:
        names = [f"Name{n}" for n in range(14)]
        static = StaticAnalysis(
            api_capabilities={"anti_debug": 2, "evasion": 14},
            api_capabilities_evidence_ids=["ev_0010"],
            api_capability_names={
                "api_capabilities": {"anti_debug": ["OpenOne", "OpenTwo"], "evasion": names}
            },
        )
        bundle = bundle_for("evasion_antiforensics", _report(static=static))
        held = bundle["facts"][IMPORT_TABLE_PROFILE_FACT]
        assert held["anti_debug"] == ["OpenOne", "OpenTwo"]
        assert held["evasion"] == [*names[:12], "2 more"]
        assert not is_empty(bundle)
        text = _bundle_text("evasion_antiforensics", bundle)
        assert '"anti_debug": ["OpenOne", "OpenTwo"]' in text
        assert f"{PROFILE_SAYS} (source: ev_0010)" in text

    def test_a_report_stored_without_the_names_keeps_the_number(self) -> None:
        static = StaticAnalysis(
            api_capabilities={"anti_debug": 2}, api_capabilities_evidence_ids=["ev_0010"]
        )
        assert "api_capability_names" not in static.model_dump()
        facts = bundle_for("evasion_antiforensics", _report(static=static))["facts"]
        assert facts[IMPORT_TABLE_PROFILE_FACT] == {"anti_debug": 2, "evasion": 0}

    def test_the_names_are_read_with_their_counts(self) -> None:
        answer = {
            "capabilities": [
                {"api": "OpenOne", "category": "anti_debug"},
                {"api": "OpenTwo", "category": "anti_debug"},
                {"api": "Plain", "category": None},
            ]
        }
        entry = LedgerEntry(
            id="ev_0010", tool="api_capability", agent="pipeline", ok=True, structured=answer
        )
        static = static_from_ledger([entry])
        assert static is not None
        assert static.api_capabilities == {"anti_debug": 2}
        assert static.api_capability_names == {
            "api_capabilities": {"anti_debug": ["OpenOne", "OpenTwo"]}
        }


def test_a_function_shown_elsewhere_comes_with_the_claim_that_names_it() -> None:
    row = {
        "symbol": "0x402000",
        "cites": ["ev_0008 (function 0x402000)"],
        "chars": 1200,
        "shown_in": ["execution_flow"],
        "claimed": ("static claim 3", "The routine at 0x402000 sends the beacon."),
    }
    text = _bundle_text("discovery", {"function_index": [row]})
    assert FUNCTION_INDEX_HEADING.startswith("FUNCTIONS THIS RUN HAS READ")
    line = next(line for line in text.splitlines() if line.startswith('- "0x402000"'))
    assert ' — static claim 3: "The routine at 0x402000 sends the beacon.' in line
    assert len(line) < 280
    del row["claimed"]
    assert "claim" not in _bundle_text("discovery", {"function_index": [row]}).split("):\n")[-1]


def _claim(text: str, **marks: Any) -> ClaimEvidence:
    return ClaimEvidence(claim=text, evidence_ref="[ev_0001]", confidence=0.8, **marks)


def _isrs(*claims: ClaimEvidence) -> dict[str, AgentISR]:
    return {"static": AgentISR(agent_id="static", domain="static", claims=list(claims))}


def test_an_earlier_wording_left_out_is_counted_and_no_value_of_it_repeated() -> None:
    later = _claim("The start-up key `Run\\Good` is written at 0x1030.")
    earlier = _claim(
        "The start-up key `Run\\Bad` is written at 0x2040.",
        carried_since_round=1,
        carried_beside=carried_beside_marker(1, 1, ["0x2040"]),
        carried_contested_by=["L3"],
    )
    bundle = section_bundle("execution_flow", _report(), _isrs(later, earlier))
    text = _bundle_text("persistence_detail", bundle)
    line = next(line for line in text.splitlines() if "more analyst claim" in line)
    assert line.endswith("of a claim shown above, which its analyst did not withdraw.")
    assert "0x2040" not in text and "Run\\Bad" not in text


def test_an_open_question_names_the_callers_whose_code_the_run_holds() -> None:
    callers = [(0x401000 + n * 0x100, [f"ev_000{n}"]) for n in range(1, 7)]
    asked = InventoryQuestion(
        agent="static", question="What does it read?", reason="open", callers=callers
    )
    bare = InventoryQuestion(agent="static", question="Which key?", reason="open")
    _marked, other = question_lines(LimitationInventory(entries=3, questions=[asked, bare]))
    assert other[0].endswith(
        "; code of its callers: 0x401100 in ev_0001, 0x401200 in ev_0002 and 4 more"
    )
    assert "callers" not in other[1]
    assert "callers" not in bare.model_dump()


def test_the_callers_are_read_from_the_function_index() -> None:
    from types import SimpleNamespace

    from malspark.reporting.limitation_inventory import _questions

    row = {"function": "0x401000", "offset": "0x1000", "callees": ["0x402000"], "callers": []}
    index = LedgerEntry(
        id="ev_0024",
        tool="function_index",
        agent="pipeline",
        ok=True,
        output=json.dumps({"image_base": "0x400000", "rows": [row]}),
    )
    question = SimpleNamespace(
        agent="static", question="?", reason="open", cites=[], addresses=[0x402000]
    )
    (read,) = _questions([question], {}, [index], {0x401000: ["ev_0030"]})
    assert read.callers == [(0x401000, ["ev_0030"])]
