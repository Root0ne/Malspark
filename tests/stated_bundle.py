"""A judge's bundle that states its verdict, for a test about something else.

A bundle that states none is published as inconclusive and marks the run
degraded, so a stand-in for "the judge answered" states one.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from malspark.schemas.stix_models import Bundle, JudgeAssessment


def stated_bundle(verdict: str = "Benign", objects: Sequence[Any] = ()) -> Bundle:
    """A bundle whose assessment states ``verdict``, holding ``objects``."""
    return Bundle(objects=list(objects), x_malspark_assessment=JudgeAssessment(verdict=verdict))
