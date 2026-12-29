"""The report's sentences on the run say what the run did, counted from what it holds.

A run with one analyst is no team, and one that held no debate negotiated nothing. A run
that read several detonations holds a report of each, and each report's rows are counted
for itself. How the steps of the execution flow are marked is counted from the steps. A
claim carried forward that an objection names says so.
Every value here is made up for the test.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.extractors.capability_matrix import build_capability_matrix
from malspark.reporting.claim_coverage import claims_not_discussed
from malspark.reporting.evidence_bundles import ROUTED_REF, _claims_text
from malspark.reporting.limitation_inventory import undiscussed_sentence
from malspark.reporting.models import (
    DynamicBehavior,
    FileHashes,
    FlowStep,
    LimitationInventory,
    MalwareReport,
    NetworkDomain,
    NetworkIOCs,
    ObservedIn,
    ProcessNode,
    RegistryMod,
    SampleIdentity,
    SandboxSignature,
    TechnicalAnalysis,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer, _sandbox_held
from malspark.schemas.isr_models import AgentISR, ClaimEvidence

SECOND = [ObservedIn(detonation="d2", launched_with="-x")]
BOTH = [ObservedIn(detonation="d1"), *SECOND]


def _report(**fields: Any) -> MalwareReport:
    return MalwareReport(
        verdict="Malware",
        identity=SampleIdentity(hashes=FileHashes(sha256="ab" * 32), file_name="s.exe"),
        **fields,
    )


def _summary(analysts: int, rounds: int | None, reason: str = "consensus") -> dict[str, Any]:
    held: dict[str, Any] = {
        "profile": {"name": "p", "analysts": [f"a{n}" for n in range(analysts)]}
    }
    if rounds is not None:
        held["negotiation"] = {"rounds_completed": rounds, "termination_reason": reason}
    return held


def _both(report: MalwareReport) -> tuple[str, str]:
    return tuple(MarkdownRenderer(layout=form).render(report) for form in (ANALYST, BUNDLE))  # type: ignore[return-value]


class TestWhoExaminedTheFile:
    def test_one_analyst_is_no_team(self) -> None:
        analyst, bundle = _both(_report(run_summary=_summary(1, 0, "not_applicable")))

        assert "examined by one language-model analyst working over tool servers" in analyst
        assert "produced by one language-model analyst working over tool servers" in bundle
        assert "automated team" not in analyst + bundle

    def test_several_analysts_are_a_team(self) -> None:
        analyst, bundle = _both(_report(run_summary=_summary(3, 2)))

        assert "an automated team of language-model analysts (3 analysts) working" in analyst
        assert "an automated team of language-model analysts working" in bundle

    @pytest.mark.parametrize(
        ("rounds", "reason", "said"),
        [
            (2, "consensus", "The analysts' claims were negotiated, a judge stated the verdict"),
            (0, "not_applicable", "No debate was held; a judge stated the verdict"),
            (0, "unknown", "over tool servers. A judge stated the verdict"),
            (None, "", "over tool servers. A judge stated the verdict"),
        ],
    )
    def test_the_debate_is_said_as_it_was(self, rounds: int | None, reason: str, said: str) -> None:
        report = _report(run_summary=_summary(3, rounds, reason))
        _, bundle = _both(report)
        assert said in bundle

        # Where no judge gave the verdict, the same clause leads what is said of that.
        _, bundle = _both(report.model_copy(update={"verdict_not_given": "it did not answer"}))
        led = said.replace("a judge stated the verdict", "no judge gave a verdict (it did not")
        assert led.replace("A judge stated the verdict", "No judge gave a verdict (it") in bundle


class TestEachDetonationIsCountedForItself:
    @staticmethod
    def _dynamic(**fields: Any) -> DynamicBehavior:
        return DynamicBehavior(
            process_tree=[ProcessNode(pid=1, name="a.exe")],
            detonation_trees={
                "d2": [ProcessNode(pid=1, name="a.exe", children=[ProcessNode(pid=2, name="b")])]
            },
            **fields,
        )

    def test_a_row_is_of_the_detonations_that_observed_it(self) -> None:
        report = _report(
            dynamic=self._dynamic(
                sandbox_signatures=[
                    SandboxSignature(name="one", observed_in=SECOND),
                    SandboxSignature(name="two", observed_in=BOTH),
                ],
                file_operations=[
                    {"operation": "write", "path": "C:\\a", "observed_in": [SECOND[0].model_dump()]}
                ],
                registry_mods=[RegistryMod(hive="HKCU", key="HKCU\\K", operation="modify")],
            ),
            network=NetworkIOCs(
                domains=[NetworkDomain(fqdn="a.example", source="sandbox", observed_in=BOTH)]
            ),
        )

        assert _sandbox_held(report) == [
            "a report is held of each of 2 detonations: the job's own listing 1 process, "
            "1 signature and 1 registry row; detonation 2 listing 2 processes, 2 signatures "
            "and 1 row of its dropped-files list",
            "the source of 1 domain over all detonations",
        ]
        assert (
            "A sandbox report is held of each of 2 detonations: the job's own listing"
            in MarkdownRenderer(layout=ANALYST).render(report)
        )

    def test_a_detonation_with_no_row_says_so(self) -> None:
        report = _report(dynamic=DynamicBehavior(detonation_trees={"d2": []}))

        assert _sandbox_held(report) == [
            "a report is held of each of 2 detonations: the job's own listing no process, "
            "signature, dropped-files row, mutex name, file-operation row or registry row; "
            "detonation 2 listing no process, signature, dropped-files row, mutex name or "
            "file-operation row"
        ]


class TestTheMarksOfTheStepsAreCounted:
    @staticmethod
    def _said(*voices: str) -> str:
        steps = [
            FlowStep(order=n, action=f"It does {n}.", voice=voice, evidence_refs=["ev_0001"])
            for n, voice in enumerate(voices, 1)
        ]
        report = _report(
            technical_analysis=TechnicalAnalysis(execution_flow=steps),
            dynamic=DynamicBehavior(process_tree=[ProcessNode(pid=1, name="a.exe")]),
        )
        return MarkdownRenderer(layout=ANALYST).render(report)

    def test_both_marks_are_counted_as_the_steps_print_them(self) -> None:
        text = self._said("observed", "assessed", "assessed")
        observed, assessed = text.count("_(observed)_"), text.count("_(assessed)_")

        assert (observed, assessed) == (1, 2)
        assert (
            "Of the 3 steps of the execution flow, 1 is marked observed in the sandbox and 2 "
            "are marked assessed, the report model's reading of the evidence."
        ) in text

    def test_a_mark_no_step_carries_is_not_named(self) -> None:
        text = self._said("assessed", "assessed")

        assert "Of the 2 steps of the execution flow, 2 are marked assessed" in text
        assert "marked observed" not in text

    def test_with_no_step_nothing_is_said_of_marks(self) -> None:
        assert "is marked" not in self._said()


class TestAContestedCarriedClaimSaysSo:
    MARK = "; objection L3 names a claim it rests on"

    @staticmethod
    def _isrs(*contested: list[str]) -> dict[str, AgentISR]:
        claims = [
            ClaimEvidence(
                claim=f"The routine at 0x40{n}000 lists hosts.",
                evidence_ref="[ev_0001]",
                confidence=0.8,
                technique_id="T1018",
                carried_since_round=1,
                carried_contested_by=lines,
            )
            for n, lines in enumerate(contested, 1)
        ]
        return {"static": AgentISR(agent_id="static", domain="static", claims=claims)}

    def test_the_technique_row_names_the_line(self) -> None:
        cells, _ = build_capability_matrix(stix_output=None, isr_reports=self._isrs(["L3"]))
        assert self.MARK in str(cells)

        plain, _ = build_capability_matrix(stix_output=None, isr_reports=self._isrs([]))
        assert "objection" not in str(plain)

        several, _ = build_capability_matrix(
            stix_output=None, isr_reports=self._isrs(["L3"], ["L3", "L5"])
        )
        assert "; objections L3 and L5 name a claim it rests on" in str(several)

    def test_the_report_counts_them(self) -> None:
        report = _report()
        report.claims_not_discussed = claims_not_discussed(report, self._isrs(["L3"], []))

        text = MarkdownRenderer(layout=BUNDLE).render(report)

        assert (
            "2 claims carried forward unwritten by a revision (from round 1), 1 of them "
            "named by an objection, are not discussed"
        ) in text

    def test_a_claim_the_bundle_only_counts_is_not_said_to_be_printed_there(self) -> None:
        report = _report()
        report.claims_not_discussed = claims_not_discussed(report, self._isrs(["L3"], []))
        bundle = MarkdownRenderer(layout=BUNDLE).render(report)
        rows = report.claims_not_discussed

        assert not any(row.claim in bundle for row in rows)
        assert "are not discussed in the body; the JSON report holds each whole." in bundle
        said = "2 analyst claims in force are not discussed in this report; the JSON report holds"
        for inventory in (None, LimitationInventory()):
            report.limitation_inventory = inventory
            assert f"{said} each whole." in MarkdownRenderer(layout=ANALYST).render(report)

    @pytest.mark.parametrize(
        ("claims", "counted", "said"),
        [
            (
                1,
                0,
                "1 analyst claim in force is not discussed in this report and is printed whole "
                "in the bundle.",
            ),
            (
                1,
                1,
                "1 analyst claim in force is not discussed in this report; the JSON report "
                "holds it whole.",
            ),
            (
                5,
                2,
                "5 analyst claims in force are not discussed in this report; the bundle prints "
                "3 of them whole, the JSON report all.",
            ),
        ],
    )
    def test_where_each_undiscussed_claim_stands_is_said(
        self, claims: int, counted: int, said: str
    ) -> None:
        assert undiscussed_sentence(claims, counted) == said

    def test_the_writer_reads_it_and_the_route_does_not(self) -> None:
        row = _claims_text(_report(), self._isrs(["L3"]))[0]

        assert "; objection L3 names it" in row["evidence_ref"]
        assert "objection" not in row[ROUTED_REF]
