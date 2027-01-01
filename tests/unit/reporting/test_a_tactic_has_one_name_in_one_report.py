"""Every surface of a report calls a tactic by one name: the one its rows were written with.

A new report takes the name from the vendored ATT&CK catalogue, whose current
release calls TA0005 Stealth. A stored report keeps the name it holds, in the
tables and the figures alike, also for a technique only a rule named, which has
no row of its own.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.extractors import capability_matrix
from malspark.extractors.capability_matrix import build_capability_matrix, tactic_names
from malspark.reporting.builder import MalwareReportBuilder
from malspark.reporting.figures import build_attack_matrix, build_infection_chain
from malspark.reporting.models import (
    CapabilityCell,
    FileHashes,
    MalwareReport,
    SampleIdentity,
    StaticAnalysis,
    TTPMapping,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.schemas.evidence import EvidenceCounter
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from malspark.tools.knowledge import api_capability
from tests.unit._ledger_helpers import entry

NEW, OLD = "Stealth", "Defense Evasion"
_HIT = {"technique_id": "T1027", "name": "Obfuscated Files", "source": "capa", "rule": "encode"}


def _report(name: str, **fields: Any) -> MalwareReport:
    """A stored report whose two tactics are TA0005, under ``name``, and TA0011."""
    rows = [("T1055", "TA0005", name), ("T1071", "TA0011", "Command and Control")]
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        capability_matrix=[
            CapabilityCell(technique_id=t, technique_name=t, tactic=i, tactic_name=n)
            for t, i, n in rows
        ],
        ttp_mappings=[
            TTPMapping(technique_id=t, technique_name=t, tactic=i, tactic_name=n)
            for t, i, n in rows
        ],
        **fields,
    )


def _surfaces(report: MalwareReport) -> list[str]:
    figures = [build_infection_chain(report), build_attack_matrix(report)]
    return [
        *(MarkdownRenderer(layout=layout).render(report) for layout in (ANALYST, BUNDLE)),
        *(figure.content for figure in figures if figure is not None),
    ]


@pytest.mark.parametrize(("name", "other"), [(NEW, OLD), (OLD, NEW)])
def test_a_report_keeps_the_name_its_rows_hold_on_every_surface(name: str, other: str) -> None:
    surfaces = _surfaces(_report(name, static=StaticAnalysis(api_technique_hits=[_HIT])))
    assert len(surfaces) == 4
    for surface in surfaces:
        assert name in surface and other not in surface
    # The technique only a rule named is under the same name.
    assert f"| {name} (TA0005) | T1027 |" in surfaces[1]


def test_rows_that_carry_the_id_alone_are_named_by_the_catalogue() -> None:
    for surface in _surfaces(_report("")):
        assert NEW in surface and OLD not in surface


def test_two_names_for_one_tactic_print_as_the_first_row_s() -> None:
    report = _report(OLD)
    report.capability_matrix[1] = report.capability_matrix[1].model_copy(
        update={"tactic": "TA0005", "tactic_name": NEW}
    )
    report.ttp_mappings = []
    assert tactic_names(report)["TA0005"] == OLD
    table = MarkdownRenderer(layout=BUNDLE).render(report)
    assert table.count(f"| {OLD} (TA0005) |") == 2 and NEW not in table


def _built() -> MalwareReport:
    """A report built now, over a ledger whose one rule match no analyst claimed."""
    counter = EvidenceCounter()
    names = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
    ledger = [
        entry(
            "pe_info",
            {"imports": [{"dll": "KERNEL32.dll", "function": n} for n in names]},
            counter,
        ),
        entry("api_capability", api_capability(names), counter),
    ]
    return MalwareReportBuilder(
        file_hash="a" * 64,
        file_name="fixture.exe",
        sample_path=None,
        sandbox_report={},
        reports={},
        isr_reports={},
        stix_output={"objects": []},
        run_summary={},
        discussion_history=[],
        final_decision="Malware",
        overall_confidence=0.9,
        malware_category="loader",
        evidence_ledger=ledger,
    ).build_deterministic()


class TestATechniqueOnlyARuleNamed:
    def test_a_new_report_records_the_name_and_keeps_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        report = _built()
        assert report.capability_matrix == []
        assert report.tactic_names == {"TA0005": NEW}
        stored = MalwareReport.model_validate(report.model_dump(mode="json"))
        # A later release calls the tactic something else.
        monkeypatch.setattr(
            capability_matrix, "_resolve_tactic", lambda *_args: ("TA0005", "Another Name")
        )
        assert f"| {NEW} (TA0005) | T1055 |" in MarkdownRenderer(layout=BUNDLE).render(stored)

    def test_a_report_stored_without_the_record_keeps_the_name_it_printed(self) -> None:
        dumped = _built().model_dump(mode="json")
        del dumped["tactic_names"]
        stored = MalwareReport.model_validate(dumped)
        assert f"| {OLD} (TA0005) | T1055 |" in MarkdownRenderer(layout=BUNDLE).render(stored)


def _isr(*techniques: tuple[str, float]) -> dict[str, Any]:
    return {
        "static": AgentISR(
            agent_id="static",
            domain="static",
            claims=[
                ClaimEvidence(
                    claim=f"The sample does what {tid} is.",
                    evidence_ref="[ev_0001]",
                    confidence=confidence,
                    technique_id=tid,
                )
                for tid, confidence in techniques
            ],
        )
    }


class TestTheMatrix:
    def test_a_new_row_has_the_catalogue_s_name(self) -> None:
        cells, mappings = build_capability_matrix(
            stix_output=None, isr_reports=_isr(("T1027", 0.9))
        )
        assert {(row.tactic, row.tactic_name) for row in (*cells, *mappings)} == {("TA0005", NEW)}

    def test_an_id_filed_under_an_older_slug_brings_no_second_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        slugs = {"T1027": "stealth", "T1140": "defense-evasion"}
        monkeypatch.setattr(
            capability_matrix,
            "_resolve_technique_meta",
            lambda tid: ((tid, slugs[tid]), "enterprise"),
        )
        for first, name in (("T1027", NEW), ("T1140", OLD)):
            claims = [(tid, 0.9 if tid == first else 0.5) for tid in slugs]
            cells, mappings = build_capability_matrix(stix_output=None, isr_reports=_isr(*claims))
            assert [cell.technique_id for cell in cells][0] == first
            assert {row.tactic_name for row in (*cells, *mappings)} == {name}


def test_every_tactic_of_the_catalogue_has_its_place_in_the_table_and_a_section() -> None:
    from malspark.reporting.renderers.markdown import _TACTIC_ORDER
    from malspark.reporting.tactic_sections import section_to_fold_into

    columns = [tactic for tactic, _name in capability_matrix.tactic_order("enterprise")]
    assert columns and set(columns) == set(_TACTIC_ORDER)
    # Two tactics that one release parted from one another stand side by side and are told together.
    assert _TACTIC_ORDER.index("TA0112") == _TACTIC_ORDER.index("TA0005") + 1
    assert section_to_fold_into("TA0112") == section_to_fold_into("TA0005")
