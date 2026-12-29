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

The bundle prints what each claim is older than. The mediator, the judge, the writers of the
report and a revising analyst are told of the claims whose analyst never had such a turn
(:func:`unread`), once for each group of claims and by number (:func:`answer_mark`,
:func:`list_mark`). What the mark says holds whatever the claim states: that the claim is
older, and that anything it says the run's sandbox showed or did not show is of an earlier
detonation; what is read from the file itself is said to be tied to none.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Any

# Said before a mediation's closing line where an answer it reads carries a mark. It asks; what
# the mediator lists and how it marks each line stay its own decision.
MEDIATION_SCOPE_NOTE = (
    "A statement about an earlier detonation is not contradicted by what a later one shows: what "
    "differs between detonations is a finding of its own, not a contradiction. A claim that "
    "speaks of the file as such, or of every run of it, may still be listed."
)
# Added to the mark for a writer of the report.
WRITER_SCOPE_NOTE = (
    "Write such an observation as one of that earlier run, never as true of the file or of "
    "every run."
)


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


def _ordinal(name: str) -> int:
    digits = str(name).removeprefix("d")
    return int(digits) if digits.isascii() and digits.isdigit() else 0


def _joined(parts: Sequence[str]) -> str:
    return parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])} and {parts[-1]}"


def _ranges(numbers: Iterable[int]) -> str:
    """``3``, ``1-4 and 7``: the numbers in order, a run of three or more as a range."""
    runs: list[list[int]] = []
    for number in sorted(set(numbers)):
        if runs and number == runs[-1][-1] + 1:
            runs[-1].append(number)
        else:
            runs.append([number])
    parts: list[str] = []
    for run in runs:
        parts.extend([f"{run[0]}-{run[-1]}"] if len(run) > 2 else map(str, run))
    return _joined(parts)


def _said(who: str, one: bool, names: Sequence[str]) -> str:
    """The mark: ``who`` was written before ``names`` reported, and what that means."""
    ordered = sorted(names, key=_ordinal)
    listed = _joined([str(name).removeprefix("d") for name in ordered])
    several, it = len(ordered) > 1, "it says" if one else "they say"
    before = "detonation" if _ordinal(ordered[0]) == 2 else "detonations"
    return (
        f"{who} {'was' if one else 'were'} written before detonation{'s' if several else ''} "
        f"{listed} {'were' if several else 'was'} reported: what {it} was or was not observed in "
        f"this run's sandbox is of the {before} before {'those' if several else 'that one'}. "
        "What is read from the file itself is tied to no detonation."
    )


def _groups(rows: Iterable[tuple[Any, tuple[str, ...]]]) -> dict[tuple[str, ...], list[Any]]:
    """``rows`` (a claim's name, the detonations it is older than) by those detonations."""
    out: dict[tuple[str, ...], list[Any]] = {}
    for key, names in rows:
        if names:
            out.setdefault(names, []).append(key)
    return out


def answer_mark(isr: Any, shown: Collection[int] | None = None) -> str:
    """The mark that heads one answer, or ``""`` where none of its claims carries one.

    One sentence for each group of claims older than the same detonations, naming them by their
    number in the answer in force, or saying that every claim is. ``shown`` are the numbers an
    excerpt quotes: the others are not named.
    """
    if not any(map(unread, _claims(isr))):
        return ""
    from malspark.reporting.claim_coverage import claims_in_force

    held = {c.number: c.unread_detonations for c in claims_in_force({"": isr})}
    if shown is not None:
        held = {n: names for n, names in held.items() if n in shown}
    said = []
    for names, numbers in _groups(held.items()).items():
        if len(numbers) == len(held) and shown is None:
            who, one = "Every claim of this answer", True
        else:
            one = len(numbers) == 1
            who = f"Claim{'' if one else 's'} {_ranges(numbers)}"
        said.append(_said(who, one, names))
    return " ".join(said)


def list_mark(rows: Iterable[tuple[str, int, tuple[str, ...]]]) -> str:
    """The mark of a list of several analysts' claims for a writer of the report, or ``""``.

    ``rows`` are the claims listed: the analyst, the claim's number and :func:`unread`. Each
    group is named by analyst and number, as the list labels its claims.
    """
    groups = _groups(((agent, number), names) for agent, number, names in rows)
    if not groups:
        return ""
    said = []
    for names, claims in groups.items():
        by_agent: dict[str, list[int]] = {}
        for agent, number in claims:
            by_agent.setdefault(agent, []).append(number)
        who = _joined(
            [
                f"{agent} claim{'' if len(set(numbers)) == 1 else 's'} {_ranges(numbers)}"
                for agent, numbers in by_agent.items()
            ]
        )
        said.append(_said(who, len(set(claims)) == 1, names))
    return " ".join([*said, WRITER_SCOPE_NOTE])
