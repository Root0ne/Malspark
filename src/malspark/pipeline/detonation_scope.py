"""Which claims in force were written before which reported detonation, and how that is said.

A further detonation can report after an analyst has answered. Only an analyst that reads the
sandbox gets a turn on it; the others' claims stand as they were written, and nothing in them
says so. This module is the one place that knows it. When a further detonation reports, every
claim then in force is noted as older than it (:func:`note_reported`); when a claim's analyst
has a turn in which it could read the detonation and leaves the claim as it is, that is noted
too (:func:`note_read`). The notes stand on the claim (``ClaimEvidence.written_before`` and
``read_since``), so they go with it through every merge that carries it, and a claim written
again is a new one without them. A claim nothing is noted on is a claim nothing is said of: one
of an answer still being written when the detonation reported, or of a run stored without notes.

The bundle prints what each claim is older than.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any


def _claims(isr: Any) -> list[Any]:
    return list(getattr(isr, "claims", None) or [])


def note_reported(isr_reports: Mapping[str, Any] | None, detonation: str) -> None:
    """Note on every claim of the answers in force that ``detonation`` reported after it."""
    for isr in (isr_reports or {}).values():
        for claim in _claims(isr):
            # A new list each time: a carried copy of a claim shares its lists.
            older = getattr(claim, "written_before", None) or []
            if detonation not in older:
                claim.written_before = [*older, detonation]


def note_read(isr: Any, detonations: Collection[str]) -> None:
    """Note on each claim of an answer that its analyst had a turn to read ``detonations``.

    Of a claim, only the detonations it is older than are noted: the turn left it standing.
    """
    for claim in _claims(isr):
        read = [name for name in unread(claim) if name in detonations]
        if read:
            claim.read_since = [*(getattr(claim, "read_since", None) or ()), *read]


def unread(claim: Any) -> tuple[str, ...]:
    """The reported detonations ``claim`` was written before and its analyst never read."""
    read = getattr(claim, "read_since", None) or ()
    return tuple(name for name in getattr(claim, "written_before", None) or () if name not in read)


def reported_now(container: Any) -> frozenset[str]:
    """The further detonations of the job that have reported."""
    return frozenset(
        r.name
        for r in getattr(container, "detonations", None) or ()
        if r.ordinal > 1 and r.reported
    )
