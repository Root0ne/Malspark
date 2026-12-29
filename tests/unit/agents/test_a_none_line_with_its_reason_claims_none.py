"""A TECHNIQUE line that opens with NONE claims none, whatever reason follows it.

An analyst that claims no technique often says why, and names the id it set aside
("NONE (T1497 is not asserted: the code shows no timing check)"). The line claims
nothing, so there is nothing to ask; its words are kept beside the claim and the bundle
prints them. A line that leaves open whether an id applies ("NONE (T1568 likely)"),
lists it beside "none" or names it with no word about it is asked about as before.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.agents.base_agent import (
    read_claim_blocks,
    read_technique_line,
    technique_line_reason,
)
from malspark.pipeline.validation import TECHNIQUE_LINE_UNREAD_CODE, parse_violations
from malspark.reporting.claim_coverage import record_claims
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.schemas.isr_models import AgentISR
from tests.linear_cost import assert_scales

REASONED = (
    "NONE (T1497 is not asserted: the code shows no timing check)",
    "NONE (T1055 is not asserted; the write goes to its own process)",
    "none (T1027 was considered; the strings are plain text)",
    "NONE (the call is an import only, so T1106 has no evidence of use)",
    "**NONE** (T1547.001 needs a write to the key, and none was read)",
    "NONE. T1547.001 is not asserted.",
    "NONE; T1055 is not supported by the listing",
    "NONE — T1055 and T1106 are not claimed here",
    "NONE (an absence, T1562 not shown). T1562.001 is not asserted.",
    "T1070.004 is not asserted here",
    # Asserted on another claim, not on this one.
    "NONE (T1134 is asserted in claim 6, not here)",
    "NONE (T1055 is already claimed)",
    "NONE (T1055 is claimed below)",
    "NONE (T1055 and T1106 are not claimed)",
    "NONE (T1055 isn't shown)",
)

ASKED = (
    "NONE (T1568 likely)",
    "NONE (T1497 is not asserted; T1027 may apply)",
    "NONE (T1041 would apply if the upload were shown)",
    "NONE (T1055 is not asserted; T1106 is asserted)",
    "NONE (T1055 is asserted and T1106 is not)",
    "NONE (T1497 is rejected: T1055 fits better)",
    "NONE (correction: T1055 is asserted)",
    "NONE (the technique is T1055)",
    "NONE (only T1055 is supported)",
    "NONE (T1055 is not only claimed)",
    "NONE (T1027)",
    "NONE (T1027, T1140)",
    "none (At job)",
    "NONE, T1027",
    "NONE; T1027",
    "NONE. T1055 is the technique the listing shows.",
    "NONE. T1055 is not only claimed, it is shown.",
    "NONE (for the loader); T1055",
    "NONE: T1055 is not asserted, T1106 is",
    "NONE. T1055 is not asserted but T1106",
    "None; Process Injection is likely",
    "none for the sample (T1547.014 is the sandbox's label)",
    "nonexistent T1027",
    "T1070.004 is not asserted here; T1027",
    "T1685? NONE (not established)",
    "not asserted. T1685 is the candidate",
)


def _answer(line: str) -> str:
    return (
        "CLAIM 1: The routine writes the value.\n"
        "EVIDENCE: [ev_0001]\n"
        f"TECHNIQUE: {line}\n"
        "CONFIDENCE: 0.6\n"
    )


def _claim(line: str) -> Any:
    (claim,) = read_claim_blocks(_answer(line)).claims
    return claim


@pytest.mark.parametrize("line", REASONED)
def test_the_line_claims_none_and_its_words_are_kept(line: str) -> None:
    claim = _claim(line)

    assert (claim.technique_id, claim.technique_line) == (None, None)
    assert claim.technique_reason == line
    isr = AgentISR(agent_id="static", domain="static", claims=[claim])
    assert TECHNIQUE_LINE_UNREAD_CODE not in [v.code for v in parse_violations(isr)]


@pytest.mark.parametrize("line", ASKED)
def test_a_line_that_names_an_id_and_leaves_it_open_is_asked_about(line: str) -> None:
    ids, unread = read_technique_line(line)

    assert (ids, unread) == ((), line)
    assert technique_line_reason(line) is None


@pytest.mark.parametrize("line", ["NONE", "none", "-", "T1027"])
def test_a_line_with_no_reason_keeps_none(line: str) -> None:
    assert technique_line_reason(line) is None
    assert "technique_reason" not in _claim(line).model_dump(mode="json")


def test_the_bundle_prints_the_reason_beside_the_claim_and_the_report_does_not() -> None:
    line = "NONE (T1497 is not asserted: the code shows no timing check)"
    report = MalwareReport(identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)))
    record_claims(
        report,
        {"static": AgentISR(agent_id="static", domain="static", claims=[_claim(line)])},
    )

    assert f"technique, as written: {line}" in MarkdownRenderer(layout=BUNDLE).render(report)
    assert "timing check" not in MarkdownRenderer(layout=ANALYST).render(report)
    (row,) = report.model_dump(mode="json")["claims_in_force"]
    assert row["technique_reason"] == line


@pytest.mark.parametrize(
    "piece", ["(", "(a) ", "T1055 is not asserted; ", "T1055, ", "none (", " ", "not "]
)
def test_the_cost_grows_with_the_line(piece: str) -> None:
    assert_scales(lambda n: "NONE (" + piece * n + "T1055", 3000, read_technique_line)
