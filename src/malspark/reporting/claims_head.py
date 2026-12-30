"""The list of the claims in force that opens every section's prompt, the same for each.

A section is shown whole the claims of its own subject, and writes for the whole run. This
list lets it see what the others state: each claim in force by its label, its opening and
the entries it cites, an earlier wording of a claim listed beside it left out. A claim an
objection of the debate names says so (``claim_coverage.objection_mark``), with the reason of
the ruling where the mediator upheld the objection. The list stands in the head the
sections share, so a provider that caches a prefix reads it once.

Where a section's whole material passes the room there is for it, the list gives way to the
openings of the claims the section is not shown (:func:`claims_elsewhere`), as many as fit
(``section_selection``).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

from malspark.agents.tool_fence import quoted_value
from malspark.utils.marked_cut import CUT_MARK, cut_at_word

if TYPE_CHECKING:
    from malspark.reporting.section_selection import Elsewhere

# The characters of a claim the list shows, cut at a word.
OPENING_CHARS = 200
# The characters of a ruling's reason the list shows, cut at a word: as many as a ruling's note
# keeps of it (``limit_rulings.REASON_LIMIT``).
REASON_CHARS = 300

_LOOK_HERE_FIRST = (
    "Before this section says that something was not found, not read or not established, look "
    "for it here: where a claim states it, write what that claim states and cite its entries, "
    "without the claim's label. An objection a claim is marked with may speak for it or against "
    "it, and may have been settled since: compare the claim with the others and the entries, and "
    "write what the entries show."
)
CLAIMS_LIST_HEADING = (
    "WHAT THE ANALYSTS STATE IN THIS RUN (every claim in force, whatever its section: "
    "[analyst claim number], its opening, the entries it cites; a parser's fact outranks it). "
    + _LOOK_HERE_FIRST
)
# The heading where the material was selected: the section's own claims stand below it.
CLAIMS_ELSEWHERE_HEADING = (
    "WHAT THE ANALYSTS STATE BESIDE THIS SECTION'S OWN CLAIMS ([analyst claim number], its "
    "opening or all of it, the entries it cites; a parser's fact outranks it). " + _LOOK_HERE_FIRST
)


def claims_list_lines(isr_reports: Mapping[str, Any] | None) -> list[str]:
    """One line per claim in force, in the answers' order; empty for a run with none."""
    from malspark.reporting.claim_coverage import (
        claims_in_force,
        earlier_wordings,
        objection_mark,
    )

    claims = claims_in_force(isr_reports)
    earlier = earlier_wordings(claims)
    said: set[tuple[str, str]] = set()

    def _reason(line: str, why: str) -> str:
        # A line can name many claims: its reason is said in full at the first of them, which
        # every shorter list holds too.
        if not why:
            return ""
        if (line, why) in said:
            return " (the reason is given above)"
        said.add((line, why))
        return f": {_quoted_reason(why)}"

    return [
        f"- [{claim.label}] {quoted_value(opening(claim.claim))}{_cited(claim)}"
        + (f" ({mark})" if (mark := objection_mark(claim, _reason)) else "")
        for claim in claims
        if (claim.agent, claim.number) not in earlier
    ]


def claims_scope_line(isr_reports: Mapping[str, Any] | None) -> str:
    """Which claims the list holds were written before a further detonation reported
    (``detonation_scope.list_mark``), or ``""``."""
    from malspark.pipeline.detonation_scope import list_mark
    from malspark.reporting.claim_coverage import claims_in_force, earlier_wordings

    claims = claims_in_force(isr_reports)
    earlier = earlier_wordings(claims)
    return list_mark(
        (claim.agent, claim.number, claim.written_before)
        for claim in claims
        if (claim.agent, claim.number) not in earlier
    )


def claims_elsewhere(isr_reports: Mapping[str, Any] | None, width: int) -> list[Elsewhere]:
    """Each claim in force by its label, with its line at an opening of ``width`` characters.

    The lines of :func:`claims_list_lines` for a list only some of them are taken from: an
    objection's mark without the ruling's reason, which one line can no longer leave to another.
    """
    from malspark.reporting.claim_coverage import (
        claims_in_force,
        earlier_wordings,
        objection_mark,
    )
    from malspark.reporting.section_selection import Claim, Elsewhere

    claims = claims_in_force(isr_reports)
    earlier = earlier_wordings(claims)
    out = []
    for claim in claims:
        if (claim.agent, claim.number) in earlier:
            continue
        cites, mark = _cited(claim), objection_mark(claim)
        line = f"- [{claim.label}] {quoted_value(opening(claim.claim, width))}{cites}"
        line += f" ({mark})" if mark else ""
        read = f"{claim.claim}\n{claim.evidence_ref or ''}"
        whole = f"- [{claim.label}] {quoted_value(f'{claim.claim} — {claim.evidence_ref or ""}')}"
        whole += f" ({mark})" if mark else ""
        held = Claim(claim.label, whole, claim.claim, cites, mark, read=read)
        out.append(Elsewhere(claim.label, line, held))
    return out


def opening(text: str, width: int = OPENING_CHARS) -> str:
    """The first ``width`` characters of ``text`` on one line, cut at a word."""
    said = " ".join(str(text or "").split())
    if len(said) <= width:
        return said
    head = said[: width + 1]
    at = head.rfind(" ")
    # A run of characters with no space in it is cut where the width ends.
    return (head[:at] if at > 0 else head[:width]) + CUT_MARK


def _quoted_reason(text: str) -> str:
    """A ruling's reason, the mediator's words, as one quoted value; a cut one says how much is
    left out, and only that something is where the note it is read from was cut already."""
    whole = " ".join(text.split())
    shown = cut_at_word(whole, REASON_CHARS)
    if whole.endswith(CUT_MARK):
        return f"{quoted_value(shown)} (more not shown)"
    if shown == whole:
        return quoted_value(whole)
    left = len(whole) - len(shown) + len(CUT_MARK)
    return f"{quoted_value(shown)} ({left} more characters of the reason not shown)"


def cited(text: str) -> str:
    """The ledger entries and sandbox items ``text`` cites, each once, as written after a claim."""
    from malspark.analysis.sandbox_sections import ITEM_ID_RE
    from malspark.schemas.evidence import ENTRY_ID_RE

    found = [m.group(0) for rule in (ENTRY_ID_RE, ITEM_ID_RE) for m in rule.finditer(text)]
    ids = list(dict.fromkeys(name.lower() for name in found))
    return f" [{', '.join(ids)}]" if ids else ""


def _cited(claim: Any) -> str:
    return cited(f"{claim.evidence_ref} {claim.claim}")


def claims_list_text(lines: Sequence[str]) -> str:
    """The list under its heading; ``""`` for a run with no claim."""
    return "\n".join([CLAIMS_LIST_HEADING, *lines]) if lines else ""
