"""A published line that names an act says whose act it is, and only where the record states it.

A file row, a signature row and a technique's mark take the side their record
states: in the sample's process tree, outside it, or not said. Where it is not
said the line says no side, and where several hits print as one line it says
"outside" only where every one of them states so.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.reporting.builder import build_consolidated_iocs
from malspark.reporting.dedupe import distinct_signatures, side_of_hits
from malspark.reporting.detonation_marks import (
    observed_property,
    technique_words,
    with_technique_marks,
)
from malspark.reporting.ledger_projection import dynamic_from_ledger
from malspark.reporting.models import (
    DynamicBehavior,
    FileHashes,
    MalwareReport,
    ObservedIn,
    SampleIdentity,
    SandboxSignature,
    TTPMapping,
)
from malspark.reporting.renderers import MarkdownRenderer
from malspark.schemas.evidence import EvidenceCounter
from tests.unit._ledger_helpers import entry

OUTSIDE = "(outside the sample's process tree)"
D1 = ObservedIn(detonation="d1")
D2 = ObservedIn(detonation="d2", launched_with="--example-flag on")


def _report(**dynamic: Any) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="6" * 64)),
        verdict="Malware",
        dynamic=DynamicBehavior(**dynamic),
    )


def _hit(side: bool | None, *marks: ObservedIn, **fields: Any) -> SandboxSignature:
    return SandboxSignature(
        **{"name": "Example change", "technique_ids": ["T1490"], **fields},
        sample_process_tree=side,
        observed_in=list(marks),
    )


class TestAWrittenPath:
    @pytest.mark.parametrize(
        ("stated", "said"),
        [
            ({"sample_process_tree": True}, "written by the sample"),
            (
                {"sample_process_tree": False},
                "written by a process outside the sample's process tree",
            ),
            ({}, "written during the run"),
            ({"sample_process_tree": "yes"}, "written during the run"),
        ],
        ids=["in the tree", "outside it", "not said", "no bool"],
    )
    def test_its_context_names_the_writer_only_where_the_row_does(
        self, stated: dict[str, Any], said: str
    ) -> None:
        path = r"C:\Users\user\AppData\Roaming\example.dat"
        report = _report(file_operations=[{"operation": "write", "path": path, **stated}])
        assert [r.context for r in build_consolidated_iocs(report) if r.value == path] == [said]


class TestTheSideIsKept:
    @pytest.mark.parametrize("stated", [True, False, None, "false", 0])
    def test_the_projection_reads_a_bool_and_nothing_else(self, stated: Any) -> None:
        row = {"name": "Example change", "technique_ids": ["T1490"], "sample_process_tree": stated}
        ledger = [entry("sandbox_signatures", {"signatures": [row]}, EvidenceCounter())]
        dynamic = dynamic_from_ledger(ledger)
        assert dynamic is not None
        (signature,) = dynamic.sandbox_signatures
        if isinstance(stated, bool):
            assert signature.model_dump()["sample_process_tree"] is stated
        else:
            assert "sample_process_tree" not in signature.model_dump()

    def test_hits_that_state_other_sides_are_two_rows(self) -> None:
        hits = [_hit(False), _hit(True), _hit(None)]
        assert distinct_signatures([*hits, *hits]) == hits

    @pytest.mark.parametrize(
        ("sides", "said"),
        [
            ([False, False], False),
            ([False, True], True),
            ([False, None], None),
            ([None, True], True),
            ([None], None),
            ([], None),
        ],
    )
    def test_several_hits_are_outside_only_where_each_is(
        self, sides: list[bool | None], said: bool | None
    ) -> None:
        assert side_of_hits([_hit(side) for side in sides]) is said


class TestTheSignatureTable:
    @staticmethod
    def _row(*hits: SandboxSignature) -> str:
        rendered = MarkdownRenderer().render(_report(sandbox_signatures=list(hits)))
        table = rendered.split("### Sandbox signatures", 1)[1].split("\n\n", 2)[1]
        (row,) = [line for line in table.splitlines() if line.startswith("| Example change |")]
        return row

    def test_a_hit_outside_the_tree_says_so_after_its_ids(self) -> None:
        row = self._row(_hit(False, technique_ids=["T1490", "T1112"]))
        assert f"| T1490, T1112 {OUTSIDE} |" in row

    @pytest.mark.parametrize("side", [True, None])
    def test_any_other_hit_reads_as_it_did(self, side: bool | None) -> None:
        assert "| T1490 |" in self._row(_hit(side))

    def test_a_hit_with_no_technique_says_nothing(self) -> None:
        assert OUTSIDE not in self._row(_hit(False, technique_ids=[]))

    @pytest.mark.parametrize(("other", "said"), [(False, True), (True, False), (None, False)])
    def test_hits_printed_as_one_row_say_it_where_each_does(
        self, other: bool | None, said: bool
    ) -> None:
        first, second = _hit(False, pids=["4"]), _hit(other, pids=["9"])
        assert (OUTSIDE in self._row(first, second)) is said
        assert (OUTSIDE in self._row(second, first)) is said


class TestATechniquesMark:
    @staticmethod
    def _marked(*hits: SandboxSignature) -> list[ObservedIn]:
        report = _report(sandbox_signatures=list(hits))
        report.ttp_mappings = [TTPMapping(technique_id="T1490", technique_name="x")]
        with_technique_marks(report.ttp_mappings, report)
        return report.ttp_mappings[0].observed_in

    def test_it_keeps_the_side_for_the_words_and_the_export(self) -> None:
        marks = self._marked(_hit(False, D2))
        assert technique_words("T1490", marks).endswith(
            f"the sandbox signature `Example change` tags this technique {OUTSIDE}"
        )
        assert observed_property(marks) == [
            {
                "detonation": "d2",
                "launched_with": "--example-flag on",
                "signatures": [
                    {
                        "name": "Example change",
                        "technique_id": "T1490",
                        "sample_process_tree": False,
                    }
                ],
            }
        ]

    @pytest.mark.parametrize("side", [True, None])
    def test_any_other_side_reads_as_it_did(self, side: bool | None) -> None:
        assert technique_words("T1490", self._marked(_hit(side, D2))).endswith(
            "tags this technique"
        )

    def test_each_detonation_states_its_own_side(self) -> None:
        first, second = self._marked(_hit(False), _hit(True, D2))
        assert first.signatures[0].sample_process_tree is False
        assert second.signatures[0].sample_process_tree is True

    @pytest.mark.parametrize(("other", "merged"), [(True, True), (None, None), (False, False)])
    def test_one_signature_s_hits_in_one_detonation_are_listed_once(
        self, other: bool | None, merged: bool | None
    ) -> None:
        for hits in (
            [_hit(False, D2, pids=["4"]), _hit(other, D2, pids=["9"])],
            [_hit(other, D2, pids=["9"]), _hit(False, D2, pids=["4"])],
        ):
            (mark,) = self._marked(*hits)
            (signature,) = mark.signatures
            assert signature.sample_process_tree is merged
