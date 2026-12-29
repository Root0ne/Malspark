"""The judge's decision as the run recorded it, read off the report in one place.

The agreement round (``reporting.section_agreement``) shows it as passages of their own
kind, the source of a sentence's drop and of nothing else (T-717). It is read, never decided
here:

- the verdict and the overall confidence, with the word its band reads as
  (``renderers.markdown.confidence_word``), where the judge assessed one: a verdict with no
  confidence is the pipeline's own, written where the judge never answered, and a report
  whose verdict was not assessed carries none;
- the family the judge named, or none: a family the sandbox supplied where the judge
  abstained (``FamilyAttribution.family_source``) is no family of the judge's;
- each technique published (``ttp_mappings``), and each the judge dropped, which the
  capability matrix keeps out of that list with the judge's reason in its own words
  (``CapabilityCell.not_published``, ``isr_models.judge_dropped_reason``), or was asked about
  and did not answer (``judge_not_answered_reason``), or kept or mapped on no row that shows the
  act (``judge_without_a_row_reason``, ``NO_ANSWER_AND_NO_ROW_REASON``). The judge's
  technique answer itself (``x_malspark_technique_review``) is read once, where the matrix
  is built, and kept by no other stored record; a technique the judge declined to map
  was carried by nothing and has no row, and one a check refused its map of
  (``judge_map_refused_reason``) is no decision of the judge's against it.

No sentence is read here for what it asserts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from malspark.pipeline.outcome import normalise_verdict
from malspark.schemas.isr_models import (
    is_judge_dropped,
    is_judge_not_answered,
    is_judge_without_a_row,
)
from malspark.schemas.judgement import BENIGN_VERDICT

if TYPE_CHECKING:
    from malspark.reporting.models import MalwareReport


@dataclass(frozen=True)
class DecidedTechnique:
    """One technique the decision speaks of: published, or not, with the record's words."""

    technique_id: str
    # The catalogue's own name, else the record's.
    name: str
    published: bool
    # A dropped technique's record, the judge's reason in its own words, or that the judge
    # gave no answer or named no row that shows the act; "" when published.
    said: str = ""


@dataclass(frozen=True)
class JudgeDecision:
    """The judge's decision as the run recorded it (module docstring)."""

    verdict: str | None = None
    confidence: float | None = None
    band: str = ""
    # Whether the judge's verdict stands in the record, so its family (or none) does too.
    assessed: bool = False
    family: str | None = None
    techniques: tuple[DecidedTechnique, ...] = ()


def is_benign(report: MalwareReport) -> bool:
    """Whether the verdict that stands is Benign."""
    return normalise_verdict(report.verdict) == BENIGN_VERDICT


def technique_decisions(report: MalwareReport) -> dict[str, str]:
    """What the run decided of each technique of its table: published, or why it is not.

    The reason is the row's own (``CapabilityCell.not_published``).
    """
    said = {
        str(cell.technique_id or "").strip().upper(): (
            f"not published: {cell.not_published.strip()}"
            if cell.not_published.strip()
            else "published"
        )
        for cell in report.capability_matrix
    }
    said.update(
        {str(m.technique_id or "").strip().upper(): "published" for m in report.ttp_mappings}
    )
    return said


def standing_techniques(report: MalwareReport) -> list[str]:
    """The techniques the run stands by: published, or withheld by a Benign verdict alone."""
    from malspark.extractors.capability_matrix import only_the_verdict_withholds

    found = [str(m.technique_id or "").strip().upper() for m in report.ttp_mappings]
    found += [
        str(cell.technique_id or "").strip().upper()
        for cell in report.capability_matrix
        if only_the_verdict_withholds(cell.not_published)
    ]
    return [tid for tid in dict.fromkeys(found) if tid]


def judge_dropped(report: MalwareReport) -> set[str]:
    """The techniques the judge dropped when asked, by the rows of the report's table."""
    return {
        str(cell.technique_id or "").strip().upper()
        for cell in report.capability_matrix
        if is_judge_dropped(cell.not_published)
    }


def judge_decision(report: MalwareReport) -> JudgeDecision:
    """The judge's decision read off ``report`` (module docstring)."""
    from malspark.memory.attck_loader import technique_entry
    from malspark.reporting.renderers.markdown import confidence_word

    def _name(tid: str, recorded: str) -> str:
        entry = technique_entry(tid)
        return entry.name if entry is not None and entry.name else str(recorded or "").strip()

    techniques: list[DecidedTechnique] = []
    seen: set[str] = set()
    for mapping in report.ttp_mappings:
        tid = str(mapping.technique_id or "").strip().upper()
        if not tid or tid in seen:
            continue
        seen.add(tid)
        techniques.append(
            DecidedTechnique(
                technique_id=tid,
                name=_name(tid, mapping.technique_name),
                published=True,
            )
        )
    for cell in report.capability_matrix:
        tid = str(cell.technique_id or "").strip().upper()
        if not tid or tid in seen:
            continue
        if not any(
            read(cell.not_published)
            for read in (is_judge_dropped, is_judge_not_answered, is_judge_without_a_row)
        ):
            continue
        seen.add(tid)
        techniques.append(
            DecidedTechnique(
                technique_id=tid,
                name=_name(tid, cell.technique_name),
                published=False,
                said=cell.not_published.strip(),
            )
        )
    assessed = report.verdict_not_assessed is None and report.overall_confidence is not None
    attribution = report.attribution
    named = str(attribution.family or "").strip()
    family = named if named and attribution.family_source != "sandbox" else None
    return JudgeDecision(
        verdict=report.verdict if assessed else None,
        confidence=report.overall_confidence if assessed else None,
        band=confidence_word(report.overall_confidence) if assessed else "",
        assessed=assessed,
        family=family if assessed else None,
        techniques=tuple(techniques),
    )


def judge_stated_the_verdict(report: MalwareReport) -> bool:
    """Whether the verdict ``report`` publishes is one the judge itself stated.

    Not one nobody assessed or gave (``verdict_not_given``), one the run put in the place of
    the judge's (``outcome.verdict_for_run``), nor one the pipeline read another way
    (``run_summary["verdict_reading"]``: no answer, none it could read, none stated). A
    confidence is published only with a verdict the judge stated, so an answer cut after
    its assessment counts by it. A report stored before the reading was kept says nothing
    against its verdict.
    """
    from malspark.pipeline.outcome import INCONCLUSIVE_REASONS, VERDICT_READ_STATED

    if report.verdict_not_assessed or report.verdict_not_given:
        return False
    if set(INCONCLUSIVE_REASONS) & set(report.degradation_reasons):
        return False
    reading = report.run_summary.get("verdict_reading") or VERDICT_READ_STATED
    return reading == VERDICT_READ_STATED or report.overall_confidence is not None
