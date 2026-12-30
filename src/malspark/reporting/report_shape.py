"""Which parts of the analyst report a verdict leaves to the evidence bundle.

One table (:data:`SHAPES`), read by every render of the analyst report and by the bundle that
holds what the report leaves out. A verdict it does not name, and a run without one, print
every part.

* **Benign**: what the file is, why it is benign, what looked suspicious and what it is, and
  what was not looked at. The parts a reader acts on against a threat are the bundle's.
* **Malicious**: every part, without the record a reader does not act on.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from malspark.schemas.judgement import BENIGN_VERDICT, MALWARE_VERDICT

if TYPE_CHECKING:
    from malspark.reporting.models import MalwareReport

# The parts, each named by what it holds.
CONTEXT = "the introduction's context"
DIAGRAMS = "the diagrams"
FUNCTIONALITY = "the functionality section"
C2 = "the command and control section"
DETECTION = "the detection section"
RECOMMENDATIONS_WITHOUT_AN_ENTRY = "the recommendations that cite no entry of the run"
TECHNIQUE_ROWS = "the ATT&CK table and its list, but for one line"
RULE_BODIES = "the bodies of the drafted rules"
STATEMENTS = "the analysts' statements in the appendix"
TECHNIQUE_NOTES = "how each technique was decided and which signature tags it"
FURTHER_FILE_ROWS = "dropped files others wrote, and further versions of one file"
EXPORT_REASONS = "why each value is not exported"
REPEATED_OPTIONS = "options the command table states too"

# What the bundle names the execution flow's diagram, where the report leaves it out.
FLOW_DIAGRAM_TITLE = "Execution flow, as a diagram"

# The parts a verdict adds.
SIGNALS = "what looked suspicious and what it is"


@dataclass(frozen=True)
class Shape:
    """The parts a verdict's report leaves to the bundle, and those it adds."""

    left: frozenset[str] = frozenset()
    added: frozenset[str] = frozenset()


WHOLE = Shape()

SHAPES: Mapping[str, Shape] = {
    BENIGN_VERDICT: Shape(
        left=frozenset(
            {
                CONTEXT,
                DIAGRAMS,
                FUNCTIONALITY,
                C2,
                DETECTION,
                RECOMMENDATIONS_WITHOUT_AN_ENTRY,
                TECHNIQUE_ROWS,
                RULE_BODIES,
                STATEMENTS,
            }
        ),
        added=frozenset({SIGNALS}),
    ),
    MALWARE_VERDICT: Shape(
        left=frozenset(
            {
                RULE_BODIES,
                TECHNIQUE_NOTES,
                FURTHER_FILE_ROWS,
                EXPORT_REASONS,
                REPEATED_OPTIONS,
            }
        ),
    ),
}


def shape_of(report: MalwareReport) -> Shape:
    """The shape of ``report``'s verdict; :data:`WHOLE` where no judge gave one."""
    from malspark.pipeline.outcome import normalise_verdict

    if report.verdict_not_assessed or report.verdict_not_given:
        return WHOLE
    return SHAPES.get(normalise_verdict(report.verdict) or "", WHOLE)
