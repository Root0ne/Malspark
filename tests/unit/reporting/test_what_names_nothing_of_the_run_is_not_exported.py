"""A technique, an indicator or a family that names nothing of the run leaves the platform nowhere.

Whoever receives an export can check a finding only by the entry or the sandbox item it
names. One rule (``reporting.export_gate``) is asked where the lists every export reads are
built: the published techniques, the rows of the IOC table and the family an export names.
Its entries are looked for first. What stays without any is kept in the report's own record
with the reason, and is in no bundle, layer, feed, MISP attribute or drafted rule. A list
that was not recorded withholds nothing, and the sample's own digests are never asked.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import pytest

from app.services.report_service import ioc_feed_rows
from malspark.extractors.capability_matrix import (
    TAGGED_BY_A_SIGNATURE_NOTE,
    _claims_naming,
    build_capability_matrix,
)
from malspark.reporting.builder import MalwareReportBuilder, build_consolidated_iocs
from malspark.reporting.detection_signatures import _rule_name_seed
from malspark.reporting.detonation_marks import entries_tagging
from malspark.reporting.export_gate import (
    TECHNIQUE_WITHOUT_A_SOURCE,
    exported_family,
    names_nothing,
)
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import MalwareReport
from malspark.reporting.navigator_layer import build_layer
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.layout import ANALYST, FULL
from malspark.reporting.renderers.stix_renderer import (
    FAMILY_WITHOUT_EVIDENCE_CODE,
    ExtendedSTIXRenderer,
    publishes,
)
from malspark.reporting.row_entries import HELD_IN_NO_ANSWER
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY
from malspark.schemas.stix_models import Bundle, Malware
from tests.linear_cost import assert_scales_grown

TECHNIQUE = "T1055"
OTHER = "T1490"
_KEY = bytes(range(32))
_CHECK = hashlib.sha3_256(b".onion checksum" + _KEY + b"\x03").digest()[:2]
# A hidden service's address, which the publish rule takes on its form alone.
URL = f"http://{base64.b32encode(_KEY + _CHECK + bytes([3])).decode().lower()}.onion/"
FAMILY = "Examplefamily"


def _entry(entry_id: str, tool: str, answer: Any, **over: Any) -> LedgerEntry:
    return LedgerEntry(
        id=entry_id,
        agent=over.pop("agent", "static"),
        tool=tool,
        output=json.dumps(answer),
        structured=answer,
        **over,
    )


def _signatures(entry_id: str, *rows: dict[str, Any], **over: Any) -> LedgerEntry:
    return _entry(entry_id, "sandbox_signatures", {"signatures": list(rows)}, **over)


def _judge(*technique_ids: str, said: str = "") -> dict[str, Any]:
    return {
        "objects": [
            {
                "type": "attack-pattern",
                "id": f"attack-pattern--0f1e2d3c-4b5a-4968-8776-65544333220{index}",
                "name": tid,
                "description": said,
                "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
            }
            for index, tid in enumerate(technique_ids)
        ]
    }


def _claims(
    tid: str | None, ref: str, said: str = "the sample writes code into another process"
) -> dict[str, AgentISR]:
    claim = ClaimEvidence(
        claim=said,
        evidence_ref=ref,
        confidence=0.8,
        technique_id=tid,
    )
    return {"static": AgentISR(agent_id="static", domain="static", claims=[claim])}


IMPORTS = _entry("ev_0001", "pe_imports", {"imports": []})


def _built(
    *ledger: LedgerEntry, stix: dict[str, Any] | None = None, isr: Any = None
) -> MalwareReport:
    return MalwareReportBuilder(
        file_hash="a" * 64,
        file_name="sample.exe",
        sample_path=None,
        sandbox_report=None,
        reports=None,
        isr_reports=isr,
        stix_output=stix,
        run_summary=None,
        discussion_history=None,
        final_decision="Malware",
        overall_confidence=0.9,
        evidence_ledger=list(ledger),
    ).build_deterministic()


def _exports(report: MalwareReport, base: Bundle | None = None) -> dict[str, str]:
    """Every export of ``report`` as text."""
    stored = report.model_dump(mode="json")
    return {
        "stix": ExtendedSTIXRenderer().render(report, base).model_dump_json(),
        "misp": json.dumps(build_misp_attributes(report, owner="job-1")),
        "layer": json.dumps(build_layer(stored)),
        "iocs": json.dumps(ioc_feed_rows(stored)),
        "rules": json.dumps(stored.get("detection_rules") or stored.get("signatures") or []),
    }


class TestATechnique:
    def test_one_no_statement_ties_to_the_run_is_in_no_export_and_keeps_its_reason(self) -> None:
        report = _built(IMPORTS, stix=_judge(TECHNIQUE))

        (cell,) = report.capability_matrix
        assert report.ttp_mappings == []
        assert cell.not_published == TECHNIQUE_WITHOUT_A_SOURCE
        for surface, text in _exports(report).items():
            assert TECHNIQUE not in text, surface

    @pytest.mark.parametrize("layout", [ANALYST, FULL])
    def test_the_report_lists_it_with_what_was_named_and_not_published(self, layout: Any) -> None:
        text = MarkdownRenderer(layout=layout).render(_built(IMPORTS, stix=_judge(TECHNIQUE)))

        assert TECHNIQUE in text
        assert "no statement naming it cites an entry of this run" in text

    def test_one_whose_statement_cites_an_entry_is_published(self) -> None:
        report = _built(IMPORTS, isr=_claims(TECHNIQUE, "[ev_0001] the import table"))

        assert [row.technique_id for row in report.ttp_mappings] == [TECHNIQUE]
        exports = _exports(report)
        assert all(TECHNIQUE in exports[surface] for surface in ("stix", "misp", "layer"))

    def test_one_a_signature_of_the_sample_tags_is_published_on_that_entry(self) -> None:
        report = _built(
            IMPORTS,
            _signatures("ev_0002", {"name": "injects", "technique_ids": [TECHNIQUE]}),
            stix=_judge(f"{TECHNIQUE}.001"),
        )

        (row,) = report.ttp_mappings
        assert row.evidence_ids == ["ev_0002"]
        assert TAGGED_BY_A_SIGNATURE_NOTE in report.capability_matrix[0].note

    def test_one_an_answer_holds_the_judge_s_names_for_is_published_on_that_answer(self) -> None:
        calls = {"calls": ["OpenProcess", "WriteProcessMemory"]}
        report = _built(
            _entry("ev_0001", "example_reader", {"calls": ["OpenProcess"]}),
            _entry("ev_0002", "example_reader", calls),
            _entry("ev_0003", "example_reader", calls, args={"asked": "WriteProcessMemory"}),
            stix=_judge(TECHNIQUE, said="Uses OpenProcess and WriteProcessMemory on a host."),
        )

        (row,) = report.ttp_mappings
        assert row.evidence_ids == ["ev_0002"]
        note = report.capability_matrix[0].note
        assert "names: 'OpenProcess', 'WriteProcessMemory'" in note

    @pytest.mark.parametrize(
        ("said", "published"),
        [
            (f"The buffer is called in the same process, a possible {TECHNIQUE}.", True),
            (f"The buffer is never passed on, so this is not {TECHNIQUE}.", False),
        ],
    )
    def test_one_a_claim_under_another_technique_names_takes_that_claim_s_entries(
        self, said: str, published: bool
    ) -> None:
        report = _built(
            IMPORTS, stix=_judge(TECHNIQUE), isr=_claims(OTHER, "[ev_0001] the listing", said)
        )

        rows = {row.technique_id: row.evidence_ids for row in report.ttp_mappings}
        assert rows.get(TECHNIQUE) == (["ev_0001"] if published else None)

    def test_an_entry_that_only_looked_the_technique_up_speaks_for_nothing(self) -> None:
        looked = _entry(
            "ev_0001", "attck_lookup", {"valid": True}, args={"technique_id": TECHNIQUE}
        )
        report = _built(
            looked,
            stix=_judge(TECHNIQUE, said="Uses `T1055` as written."),
            isr=_claims(OTHER, "[ev_0001]", f"the table lists {TECHNIQUE}"),
        )

        assert TECHNIQUE not in {row.technique_id for row in report.ttp_mappings}

    def test_the_search_is_linear_in_the_claims_and_their_words(self) -> None:
        def claims(size: int) -> list[Any]:
            return [("static", (f"no {TECHNIQUE}, " * size, ["ev_0001"]))]

        assert_scales_grown(
            claims, 400, lambda grown: _claims_naming([TECHNIQUE], grown, [IMPORTS])
        )

    def test_a_run_with_no_ledger_withholds_none(self) -> None:
        _cells, rows = build_capability_matrix(stix_output=_judge(TECHNIQUE), isr_reports=None)

        assert [row.technique_id for row in rows] == [TECHNIQUE]

    def test_a_signature_outside_the_sample_s_tree_and_a_repeat_speak_for_nothing(self) -> None:
        row = {"name": "injects", "technique_ids": [TECHNIQUE]}
        ledger = [
            _signatures("ev_0002", {**row, SAMPLE_TREE_KEY: False}),
            _signatures("ev_0003", {"name": "other", "technique_ids": [OTHER]}),
            _signatures("ev_0004", row),
            _signatures("ev_0005", row, repeated_of="ev_0004"),
        ]

        assert entries_tagging(TECHNIQUE, ledger) == ["ev_0004"]


class TestAnIndicator:
    def _report(self, held: list[str] | None) -> MalwareReport:
        rows = [{"kind": "url", "value": URL, "offset": 64}]
        report = _built(_entry("ev_0001", "iocs_from_file", {"iocs": rows, "total": 1}))
        assert report.row_entries
        report.row_entries = [
            one.model_copy(update={"held_by": held}) for one in report.row_entries
        ]
        report.consolidated_iocs = build_consolidated_iocs(report)
        return report

    def test_one_no_answer_holds_is_refused_in_the_table_and_in_no_export(self) -> None:
        report = self._report([])

        (row,) = [r for r in report.consolidated_iocs if r.value == URL]
        assert not publishes(row.published)
        assert HELD_IN_NO_ANSWER in str(row.published)
        for surface, text in _exports(report).items():
            assert surface == "iocs" or URL not in text, surface
        fed = [r for r in ioc_feed_rows(report.model_dump(mode="json")) if r.get("value") == URL]
        assert not any(publishes(r.get("published")) for r in fed)

    def test_one_an_answer_holds_is_exported(self) -> None:
        report = self._report(["ev_0001"])

        exports = _exports(report)
        assert all(URL in exports[surface] for surface in ("stix", "misp", "iocs"))

    def test_one_an_unread_answer_may_hold_is_published_and_says_so(self) -> None:
        report = self._report([])
        report.answers_not_searched = [("ev_0009", "example_reader")]

        (row,) = [r for r in build_consolidated_iocs(report) if r.value == URL]
        assert publishes(row.published) and HELD_IN_NO_ANSWER in row.context

    def test_the_sample_s_own_digests_are_never_asked(self) -> None:
        report = self._report([])

        own = [r for r in report.consolidated_iocs if r.source == "identity"]
        assert own and all(publishes(r.published) for r in own)


class TestAFamily:
    def _report(self, *, grounded: bool) -> MalwareReport:
        report = _built(IMPORTS)
        report.malware_category = "loader"
        report.attribution.family = FAMILY
        report.attribution.family_source = "judge"
        report.attribution.family_grounded = grounded
        return report

    def test_one_with_no_evidence_cited_is_in_the_report_and_in_no_export(self) -> None:
        report = self._report(grounded=False)

        assert "no evidence cited" in MarkdownRenderer().render(report)
        assert exported_family(report.attribution) == ""
        assert _rule_name_seed(report) == "loader"
        for surface, text in _exports(report).items():
            assert FAMILY not in text, surface

    def test_the_reason_is_recorded_beside_the_export(self) -> None:
        renderer = ExtendedSTIXRenderer()
        renderer.render(self._report(grounded=False))

        ((code, said),) = renderer.declined
        assert code == FAMILY_WITHOUT_EVIDENCE_CODE == "stix.family_without_evidence"
        assert FAMILY in said and "no evidence cited" in said

    def test_the_sample_s_own_object_stands_in_for_a_judge_s_object_named_for_it(self) -> None:
        judge = Malware(name=FAMILY, malware_types=["downloader"], is_family=True)
        report = self._report(grounded=False)
        text = _exports(report, Bundle(objects=[judge]))["stix"]

        assert FAMILY not in text
        (named,) = [o for o in json.loads(text)["objects"] if o["type"] == "malware"]
        assert (named["name"], named["is_family"]) == ("loader", False)
        assert named["id"] != judge.id
        assert judge.name == FAMILY

    def test_one_with_evidence_is_exported(self) -> None:
        report = self._report(grounded=True)

        assert _rule_name_seed(report) == FAMILY
        assert FAMILY in _exports(report)["stix"]


@pytest.mark.parametrize(
    ("entries", "items", "nothing"),
    [
        (None, (), False),
        ([], (), True),
        (["  "], (), True),
        (["ev_0001"], (), False),
        ([], ["sig:3"], False),
    ],
)
def test_an_unrecorded_list_says_nothing_either_way(
    entries: list[str] | None, items: Any, nothing: bool
) -> None:
    assert names_nothing(entries, items) is nothing
