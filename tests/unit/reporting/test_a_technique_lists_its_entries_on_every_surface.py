"""A published technique shows one evidence set, the builder's, on every surface.

The capability matrix builder records the ledger entries behind each
technique (``evidence_ids``). The Markdown and analyst ATT&CK tables, the STIX
``uses`` edge, the MISP technique attribute, the ATT&CK Navigator layer, the
ATT&CK defence rows and the API's technique list each print that set, read
through one function (``reporting.technique_evidence``). A technique no entry
stands behind says so on each surface in its own form.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from app.worker.analysis_worker import _extract_mitre
from malspark.agents.judge_postprocess import (
    lift_misplaced_extensions,
    postprocess_judge_bundle,
)
from malspark.memory.attck_defense import AttckObject, TechniqueDefense
from malspark.reporting import builder as builder_module
from malspark.reporting.builder import MalwareReportBuilder, attck_defense_rows
from malspark.reporting.export_gate import TECHNIQUE_WITHOUT_A_SOURCE
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import MalwareReport, TTPMapping
from malspark.reporting.navigator_layer import build_layer
from malspark.reporting.renderers.layout import ANALYST
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.renderers.stix_renderer import ExtendedSTIXRenderer
from malspark.reporting.technique_evidence import (
    NO_LEDGER_ENTRY,
    technique_evidence_ids,
    technique_evidence_words,
)
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence, Finding
from malspark.schemas.stix_models import (
    EVIDENCE_NOTE_PROPERTY,
    EVIDENCE_REFS_PROPERTY,
    Bundle,
    attack_pattern_id,
)

CLAIMED = "T1055"
JUDGE_ONLY = "T1057"
# The ledger in its order, out of numeric order so ledger order shows.
LEDGER = ["ev_0001", "ev_0002", "ev_0004", "ev_0003", "ev_0005"]
# The entries behind the claimed technique, in ledger order: the claim's
# sentence cites ev_0003, its evidence line ev_0001, a finding ev_0004.
# ev_0099 is cited and never issued.
EXPECTED = ["ev_0001", "ev_0004", "ev_0003"]


def _ledger() -> list[LedgerEntry]:
    return [LedgerEntry(id=eid, tool="pe_info", seq=i) for i, eid in enumerate(LEDGER, 1)]


def _isrs() -> dict[str, AgentISR]:
    return {
        "static": AgentISR(
            agent_id="static",
            domain="static",
            claims=[
                ClaimEvidence(
                    claim="It writes into a remote process [ev_0003] and [ev_0099].",
                    evidence_ref="[ev_0001] WriteProcessMemory import",
                    confidence=0.8,
                    technique_id=CLAIMED,
                )
            ],
            findings=[
                Finding(
                    title="injects",
                    detail="it injects",
                    technique_ids=[CLAIMED],
                    evidence_ids=["ev_0004"],
                )
            ],
        )
    }


def _judge() -> Bundle:
    def pattern(index: int, tid: str) -> dict[str, Any]:
        return {
            "type": "attack-pattern",
            "id": f"attack-pattern--{index}",
            "name": tid,
            "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
        }

    def uses(index: int) -> dict[str, Any]:
        return {
            "type": "relationship",
            "id": f"relationship--{index}",
            "relationship_type": "uses",
            "source_ref": "malware--1",
            "target_ref": f"attack-pattern--{index}",
            "x_malspark_confidence": 0.8,
        }

    data = json.loads(
        json.dumps(
            {
                "type": "bundle",
                "objects": [
                    {"type": "malware", "id": "malware--1", "name": "loader", "is_family": False},
                    pattern(1, CLAIMED),
                    pattern(2, JUDGE_ONLY),
                    uses(1),
                    uses(2),
                ],
            }
        )
    )
    lift_misplaced_extensions(data)
    return Bundle.model_validate(postprocess_judge_bundle(data))


def _built(ledger: list[LedgerEntry] | None = None) -> MalwareReport:
    return MalwareReportBuilder(
        file_hash="a" * 64,
        file_name="sample.exe",
        sample_path=None,
        sandbox_report={},
        reports={},
        isr_reports=_isrs(),
        stix_output=_judge().model_dump(mode="json"),
        run_summary={},
        discussion_history=[],
        final_decision="Malware",
        overall_confidence=0.9,
        judge_assessment=None,
        malware_category="loader",
        evidence_ledger=_ledger() if ledger is None else ledger,
    ).build_deterministic()


def _report(ledger: list[LedgerEntry] | None = None) -> MalwareReport:
    """The report as one stored with the judge's own technique published on no entry.

    A run with a ledger withholds such a technique (``reporting.export_gate``), and every
    surface still prints a stored row that has none.
    """
    report = _built(ledger)
    if all(m.technique_id != JUDGE_ONLY for m in report.ttp_mappings):
        report.ttp_mappings.append(_mapping(_built([]), JUDGE_ONLY))
        for cell in report.capability_matrix:
            if cell.technique_id == JUDGE_ONLY:
                cell.not_published = ""
    return report


def _mapping(report: MalwareReport, tid: str) -> TTPMapping:
    (mapping,) = [m for m in report.ttp_mappings if m.technique_id == tid]
    return mapping


def _attack_rows(markdown: str) -> dict[str, list[str]]:
    """The full report's ATT&CK table, cells per technique id."""
    rows: dict[str, list[str]] = {}
    for line in markdown.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 8 and re.fullmatch(r"T\d{4}(\.\d{3})?", cells[1]):
            rows[cells[1]] = cells
    return rows


class TestTheBuilderRecordsTheSet:
    def test_the_entries_its_statements_cite_that_the_run_issued_in_ledger_order(self) -> None:
        report = _report()

        assert _mapping(report, CLAIMED).evidence_ids == EXPECTED
        cell = next(c for c in report.capability_matrix if c.technique_id == CLAIMED)
        assert cell.evidence_ids == EXPECTED

    def test_an_asserting_entry_is_its_own_evidence_and_a_catalogue_lookup_is_none(
        self,
    ) -> None:
        # ev_0006 asserts the technique in its own answer; ev_0007 looks the
        # technique up, ev_0008 another technique. The finding cites all three.
        ledger = [
            *_ledger(),
            LedgerEntry(
                id="ev_0006", tool="capa", structured={"rules": [{"attck": [CLAIMED]}]}, seq=6
            ),
            LedgerEntry(
                id="ev_0007", tool="attck_lookup", args={"technique_id": CLAIMED},
                structured={"name": "Process Injection"}, seq=7,
            ),
            LedgerEntry(
                id="ev_0008", tool="attck_lookup", args={"technique_id": "T1071"},
                structured={"name": "Application Layer Protocol"}, seq=8,
            ),
        ]  # fmt: skip
        isrs = _isrs()
        isrs["static"].findings[0].evidence_ids = ["ev_0004", "ev_0006", "ev_0007", "ev_0008"]

        report = MalwareReportBuilder(
            file_hash="a" * 64,
            file_name="sample.exe",
            sample_path=None,
            sandbox_report={},
            reports={},
            isr_reports=isrs,
            stix_output=_judge().model_dump(mode="json"),
            run_summary={},
            discussion_history=[],
            final_decision="Malware",
            overall_confidence=0.9,
            judge_assessment=None,
            malware_category="loader",
            evidence_ledger=ledger,
        ).build_deterministic()

        assert _mapping(report, CLAIMED).evidence_ids == [*EXPECTED, "ev_0006"]

    def test_a_technique_only_the_judge_names_has_none_and_is_not_published(self) -> None:
        report = _built()

        assert JUDGE_ONLY not in {m.technique_id for m in report.ttp_mappings}
        (cell,) = [c for c in report.capability_matrix if c.technique_id == JUDGE_ONLY]
        assert (cell.evidence_ids, cell.not_published) == ([], TECHNIQUE_WITHOUT_A_SOURCE)

    def test_without_a_ledger_the_ids_its_statements_cite(self) -> None:
        ids = _mapping(_report(ledger=[]), CLAIMED).evidence_ids

        assert ids is not None
        assert set(ids) == {"ev_0001", "ev_0003", "ev_0004", "ev_0099"}

    def test_a_stored_row_without_the_set_reads_its_sources_and_statements(self) -> None:
        stored = {
            "technique_id": CLAIMED,
            "sources": ["ev_0002", "proc:85"],
            "evidence_quotes": ["it injects [ev_0007]"],
        }

        assert technique_evidence_ids(stored) == ["ev_0002", "ev_0007"]
        assert technique_evidence_words(stored) == "ev_0002, ev_0007; sandbox items: proc:85"

    def test_a_stored_row_naming_no_entry_says_nothing_either_way(self) -> None:
        stored = {"technique_id": CLAIMED, "sources": [], "evidence_quotes": ["it injects"]}

        assert technique_evidence_ids(stored) is None
        assert technique_evidence_words(stored) == "-"
        assert technique_evidence_ids({**stored, "evidence_ids": []}) == []
        assert technique_evidence_words({**stored, "evidence_ids": []}) == NO_LEDGER_ENTRY

    def test_a_dumped_row_keeps_the_set_and_a_stored_row_dumps_as_before(self) -> None:
        mapping = _mapping(_report(), JUDGE_ONLY)

        assert mapping.model_dump()["evidence_ids"] == []
        stored = TTPMapping(technique_id=CLAIMED, technique_name="x")
        assert "evidence_ids" not in stored.model_dump()


class TestEverySurfacePrintsTheSet:
    def test_the_markdown_attack_table(self) -> None:
        rows = _attack_rows(MarkdownRenderer().render(_report()))

        assert rows[CLAIMED][-1] == ", ".join(EXPECTED)
        assert rows[JUDGE_ONLY][-1] == NO_LEDGER_ENTRY

    def test_the_analyst_attack_table_cites_one_note_holding_the_set(self) -> None:
        text, notes = MarkdownRenderer(layout=ANALYST).render_with_notes(_report())
        by_number = {note.number: list(note.evidence_ids) for note in notes}

        rows = {
            cells[1]: cells
            for line in text.splitlines()
            if len(cells := [c.strip() for c in line.strip().strip("|").split("|")]) == 5
            and re.fullmatch(r"T\d{4}", cells[1])
        }
        (number,) = re.findall(r"#cite-(\d+)", rows[CLAIMED][-1])
        assert by_number[int(number)] == EXPECTED
        assert rows[JUDGE_ONLY][-1] == NO_LEDGER_ENTRY

    def test_the_stix_uses_edge(self) -> None:
        report = _report()
        objects = (
            ExtendedSTIXRenderer()
            .render(report, _judge(), ledger_ids=LEDGER)
            .model_dump(mode="json")["objects"]
        )

        def edge(tid: str) -> dict[str, Any]:
            (found,) = [
                o
                for o in objects
                if o["type"] == "relationship" and o["target_ref"] == attack_pattern_id(tid)
            ]
            return found

        assert edge(CLAIMED)[EVIDENCE_REFS_PROPERTY] == EXPECTED
        assert EVIDENCE_NOTE_PROPERTY not in edge(CLAIMED)
        assert EVIDENCE_REFS_PROPERTY not in edge(JUDGE_ONLY)
        assert edge(JUDGE_ONLY)[EVIDENCE_NOTE_PROPERTY] == NO_LEDGER_ENTRY
        assert all(
            EVIDENCE_NOTE_PROPERTY not in o
            for o in objects
            if o["id"] not in {edge(CLAIMED)["id"], edge(JUDGE_ONLY)["id"]}
        )

    def test_the_misp_technique_attribute(self) -> None:
        attributes = build_misp_attributes(_report(), [], owner="job")

        def comment(tid: str) -> str:
            (found,) = [a for a in attributes if str(a["value"]).startswith(tid + " ")]
            return str(found["comment"])

        assert f"evidence: {', '.join(EXPECTED)}" in comment(CLAIMED)
        assert f"evidence: {NO_LEDGER_ENTRY}" in comment(JUDGE_ONLY)

    def test_the_navigator_layer(self) -> None:
        layer = build_layer(_report().model_dump(mode="json"))
        comments = {t["techniqueID"]: t["comment"] for t in layer["techniques"]}

        assert comments[CLAIMED] == ", ".join(EXPECTED)
        assert comments[JUDGE_ONLY] == NO_LEDGER_ENTRY

    def test_the_defence_rows(self, monkeypatch: pytest.MonkeyPatch) -> None:
        report = _report()
        monkeypatch.setattr(
            builder_module,
            "defense_for",
            lambda tids: {
                tid: TechniqueDefense(mitigations=[AttckObject("M1040", "Behavior Prevention")])
                for tid in tids
            },
        )

        rows = {r.technique_id: r for r in attck_defense_rows(report.ttp_mappings)}

        assert rows[CLAIMED].evidence_ids == EXPECTED
        assert rows[JUDGE_ONLY].evidence_ids == []

    def test_the_api_technique_list(self) -> None:
        mitre = _extract_mitre({"malware_report": _report().model_dump(mode="json")}) or []
        by_id = {row["technique_id"]: row for row in mitre}

        assert by_id[CLAIMED]["evidence_ids"] == EXPECTED
        assert by_id[JUDGE_ONLY]["evidence_ids"] == []


def _with_items() -> MalwareReport:
    """The report with a sandbox item beside the claimed technique's entries, and the
    judge-only technique resting on sandbox items alone."""
    report = _report()
    _mapping(report, CLAIMED).sources.append("net:3")
    _mapping(report, JUDGE_ONLY).sources.extend(["proc:85", "sig:2"])
    for cell in report.capability_matrix:
        if cell.technique_id == CLAIMED:
            cell.sources.append("net:3")
        if cell.technique_id == JUDGE_ONLY:
            cell.sources.extend(["proc:85", "sig:2"])
    return report


class TestEverySurfacePrintsTheSandboxItemsBesideTheSet:
    WITH_ITEM = f"{', '.join(EXPECTED)}; sandbox items: net:3"
    ITEMS_ONLY = "sandbox items: proc:85, sig:2"

    def test_the_words(self) -> None:
        assert technique_evidence_words({"evidence_ids": [], "sources": ["proc:85"]}) == (
            "sandbox items: proc:85"
        )

    def test_the_markdown_attack_table(self) -> None:
        rows = _attack_rows(MarkdownRenderer().render(_with_items()))

        assert rows[CLAIMED][-1] == self.WITH_ITEM
        assert rows[JUDGE_ONLY][-1] == self.ITEMS_ONLY

    def test_the_analyst_attack_table(self) -> None:
        text = MarkdownRenderer(layout=ANALYST).render(_with_items())

        rows = {
            cells[1]: cells
            for line in text.splitlines()
            if len(cells := [c.strip() for c in line.strip().strip("|").split("|")]) == 5
            and re.fullmatch(r"T\d{4}", cells[1])
        }
        assert rows[CLAIMED][-1].endswith("; sandbox items: net:3")
        assert re.search(r"#cite-\d+", rows[CLAIMED][-1])
        assert rows[JUDGE_ONLY][-1] == self.ITEMS_ONLY

    def test_the_misp_attribute_and_the_navigator_layer(self) -> None:
        report = _with_items()
        attributes = build_misp_attributes(report, [], owner="job")
        (judged,) = [a for a in attributes if str(a["value"]).startswith(JUDGE_ONLY + " ")]
        layer = build_layer(report.model_dump(mode="json"))
        comments = {t["techniqueID"]: t["comment"] for t in layer["techniques"]}

        assert f"evidence: {self.ITEMS_ONLY}" in str(judged["comment"])
        assert comments[CLAIMED] == self.WITH_ITEM
        assert comments[JUDGE_ONLY] == self.ITEMS_ONLY

    def test_the_stix_uses_edge(self) -> None:
        report = _with_items()
        objects = (
            ExtendedSTIXRenderer()
            .render(report, _judge(), ledger_ids=LEDGER)
            .model_dump(mode="json")["objects"]
        )
        edges = {
            o["target_ref"]: o
            for o in objects
            if o["type"] == "relationship" and o["relationship_type"] == "uses"
        }

        claimed = edges[attack_pattern_id(CLAIMED)]
        judged = edges[attack_pattern_id(JUDGE_ONLY)]
        assert claimed[EVIDENCE_REFS_PROPERTY] == EXPECTED
        assert claimed[EVIDENCE_NOTE_PROPERTY] == "sandbox items: net:3"
        assert EVIDENCE_REFS_PROPERTY not in judged
        assert judged[EVIDENCE_NOTE_PROPERTY] == self.ITEMS_ONLY

    def test_the_api_technique_list(self) -> None:
        mitre = _extract_mitre({"malware_report": _with_items().model_dump(mode="json")}) or []
        by_id = {row["technique_id"]: row for row in mitre}

        assert by_id[CLAIMED]["sandbox_items"] == ["net:3"]
        assert by_id[JUDGE_ONLY]["evidence_ids"] == []
        assert by_id[JUDGE_ONLY]["sandbox_items"] == ["proc:85", "sig:2"]
        assert "sandbox_items" not in {
            k
            for row in _extract_mitre({"malware_report": _report().model_dump(mode="json")}) or []
            for k in row
        }


def _with_absence() -> MalwareReport:
    """The report with the claimed technique citing an entry and an item only to state an
    absence, and no sandbox item cited for the behaviour."""
    report = _report()
    absent = ["ev_0005", "net:9"]
    _mapping(report, CLAIMED).sources.extend(absent)
    _mapping(report, CLAIMED).absence_sources = list(absent)
    for cell in report.capability_matrix:
        if cell.technique_id == CLAIMED:
            cell.sources.extend(absent)
            cell.absence_sources = list(absent)
    return report


class TestEverySurfaceShowsTheAbsenceCitedSourcesApart:
    APART = "cited for an absence: ev_0005, net:9"

    def test_the_markdown_attack_table(self) -> None:
        rows = _attack_rows(MarkdownRenderer().render(_with_absence()))

        assert rows[CLAIMED][-1] == f"{', '.join(EXPECTED)}; {self.APART}"

    def test_the_defence_rows(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            builder_module,
            "defense_for",
            lambda tids: {
                tid: TechniqueDefense(mitigations=[AttckObject("M1040", "Behavior Prevention")])
                for tid in tids
            },
        )
        report = _with_absence()
        rows = attck_defense_rows(report.ttp_mappings)
        (row,) = [r for r in rows if r.technique_id == CLAIMED]
        assert row.evidence_ids == EXPECTED
        assert row.absence_sources == ["ev_0005", "net:9"]
        report.attck_defense = rows
        text = MarkdownRenderer().render(report)
        lines = [line for line in text.splitlines() if "M1040" in line and CLAIMED in line]
        assert lines
        assert all(line.rstrip(" |").endswith(self.APART) for line in lines)

    def test_the_stix_uses_edge_with_no_sandbox_item(self) -> None:
        objects = (
            ExtendedSTIXRenderer()
            .render(_with_absence(), _judge(), ledger_ids=LEDGER)
            .model_dump(mode="json")["objects"]
        )
        edges = {
            o["target_ref"]: o
            for o in objects
            if o["type"] == "relationship" and o["relationship_type"] == "uses"
        }
        claimed = edges[attack_pattern_id(CLAIMED)]
        assert claimed[EVIDENCE_REFS_PROPERTY] == EXPECTED
        assert claimed[EVIDENCE_NOTE_PROPERTY] == self.APART

    def test_the_api_technique_list(self) -> None:
        mitre = _extract_mitre({"malware_report": _with_absence().model_dump(mode="json")}) or []
        by_id = {row["technique_id"]: row for row in mitre}

        assert by_id[CLAIMED]["evidence_ids"] == EXPECTED
        assert "sandbox_items" not in by_id[CLAIMED]
        assert by_id[CLAIMED]["absence_sources"] == ["ev_0005", "net:9"]
        assert "absence_sources" not in by_id[JUDGE_ONLY]
