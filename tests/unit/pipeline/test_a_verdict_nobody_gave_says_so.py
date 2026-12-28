"""A verdict published in place of one nobody gave says so wherever its word is read.

``Suspicious`` stays what the exports, the API and the row carry. Beside it a
field of its own says why no judge gave it, and every rendering prints that
where it prints the word. A verdict the judge gave, in whatever shape, has no
such field and reads as before.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import AsyncMock

import pytest

from malspark.agents.judge_agent import VERDICT_TIMEOUT_REASON, JudgeVerdict
from malspark.pipeline.nodes import make_judge_node
from malspark.pipeline.outcome import VERDICT_REFUSED_BY_CEILING, verdict_not_given
from malspark.reporting.builder import MalwareReportBuilder
from malspark.reporting.misp import build_misp_event
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.html import HtmlRenderer
from malspark.reporting.renderers.plain import plain_report
from malspark.reporting.run_diff import RunRecord, _verdict_items
from malspark.schemas.evidence import EvidenceCounter
from malspark.schemas.stix_models import Bundle
from tests.unit.pipeline.test_a_fallback_verdict_assesses_nothing import _Container, _state

WHY = "the judge did not answer (TimeoutError)"
UNSTATED = "the judge stated no verdict and the objects of its bundle decide none"


def _bundle(objects: list[dict[str, Any]] | None = None, **top: Any) -> Bundle:
    return Bundle.model_validate({"objects": objects or [], **top})


def _fallback(source: str) -> dict[str, Any]:
    return {"x_malspark_fallback_verdict": {"decision": "Suspicious", "source": source}}


class TestWhichVerdictsNobodyGave:
    def test_one_the_platform_wrote_with_no_answer_to_read(self) -> None:
        bundle = _bundle(**_fallback("pipeline"))
        assert verdict_not_given(bundle) == VERDICT_TIMEOUT_REASON
        assert verdict_not_given(bundle, refused=True) == VERDICT_REFUSED_BY_CEILING

    def test_one_neither_the_judge_nor_its_objects_stated(self) -> None:
        assert verdict_not_given(_bundle()) == UNSTATED

    @pytest.mark.parametrize(
        "given",
        [
            {"x_malspark_assessment": {"verdict": "Suspicious"}},
            {"x_malspark_assessment": {"verdict": "Malicious"}},
            _fallback("extracted"),
        ],
        ids=["stated", "a word nobody can read", "read out of its text"],
    )
    def test_a_judge_that_said_something_gave_it(self, given: dict[str, Any]) -> None:
        assert verdict_not_given(_bundle(**given)) == ""


def _judged(**give: Any) -> dict[str, Any]:
    container = _Container(EvidenceCounter())
    container.get_judge_agent(role="judge").give_verdict = AsyncMock(**give)
    return asyncio.run(make_judge_node(container)(_state()))


class TestTheRunSummary:
    def test_a_judge_that_raised(self) -> None:
        update = _judged(side_effect=TimeoutError("waited 1800s for 127.0.0.1:8080"))
        assert update["final_decision"] == "Suspicious"
        assert update["run_summary"]["verdict_not_given"] == WHY
        assert update["verdict_fallback"]["not_given"] == WHY

    @pytest.mark.parametrize(
        ("bundle", "why"),
        [
            (_bundle(), UNSTATED),
            (_bundle(x_malspark_assessment={"verdict": "Suspicious"}), None),
        ],
        ids=["none stated", "stated"],
    )
    def test_a_judge_that_answered(self, bundle: Bundle, why: str | None) -> None:
        answer = JudgeVerdict(bundle=bundle, violations=[], retries=0, fed_back={})
        update = _judged(return_value=answer)
        assert update["final_decision"] == "Suspicious"
        assert update["run_summary"].get("verdict_not_given") == why


def _report(why: str | None = WHY) -> MalwareReport:
    return MalwareReport(
        verdict="Suspicious",
        verdict_not_given=why,
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
    )


class TestTheReport:
    def test_the_builder_takes_it_from_the_run_summary(self) -> None:
        def built(summary: dict[str, Any]) -> MalwareReport:
            return MalwareReportBuilder(
                file_hash="a" * 64,
                file_name="s.exe",
                sample_path=None,
                sandbox_report=None,
                reports={},
                isr_reports={},
                stix_output={},
                run_summary=summary,
                discussion_history=[],
                final_decision="Suspicious",
                overall_confidence=None,
            ).build_deterministic()

        report = built({"verdict_not_given": WHY})
        assert (report.verdict, report.verdict_not_given) == ("Suspicious", WHY)
        assert built({}).verdict_not_given is None

    def test_a_given_verdict_dumps_as_it_did(self) -> None:
        assert "verdict_not_given" not in _report(None).model_dump(mode="json")
        assert json.loads(_report().model_dump_json())["verdict_not_given"] == WHY

    def test_the_verdict_line_and_the_banner_say_it(self) -> None:
        text = MarkdownRenderer().render(_report())
        line = next(row for row in text.splitlines() if row.startswith("**Verdict:**"))
        assert line.startswith(f"**Verdict:** Suspicious (no verdict was given: {WHY};")
        assert "[NO VERDICT GIVEN]" in text and "[NO CONFIDENCE ASSESSED]" not in text
        assert "a judge stated the verdict" not in text

    def test_a_given_verdict_s_page_says_nothing_of_it(self) -> None:
        text = MarkdownRenderer().render(_report(None))
        assert "no verdict was given" not in text and "NO VERDICT GIVEN" not in text

    def test_every_other_page_and_export_says_it(self) -> None:
        page = HtmlRenderer(layout="analyst").render(_report(), embed_figures=False)
        assert f"No verdict was given: <b>{WHY}</b>" in page
        assert '<span class="cover-verdict">Suspicious</span>' in page
        assert WHY in plain_report(_report(), RuntimeError("x"))
        tags = [
            [tag["name"] for tag in build_misp_event(report, [], owner="o")["Event"]["Tag"]]
            for report in (_report(), _report(None))
        ]
        assert all('malspark:verdict="Suspicious"' in held for held in tags)
        assert ['malspark:verdict-given="no"' in held for held in tags] == [True, False]


def test_the_run_diff_tells_the_word_given_from_the_word_nobody_gave() -> None:
    def fields(summary: dict[str, Any]) -> dict[str, Any]:
        row = RunRecord(
            report_id="r",
            job_id="j",
            created_at=None,
            verdict="Suspicious",
            overall_confidence=None,
            malware_category=None,
            malware_report={},
            run_summary=summary,
            stix_bundle=None,
        )
        return _verdict_items(row)[0].fields

    assert fields({"verdict_not_given": WHY})["not_given"] == WHY
    assert "not_given" not in fields({})
