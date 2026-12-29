"""The list of the claims in force that opens every section's prompt, the same for each.

A section is shown whole the claims of its own subject, and writes for the whole run. This
list lets it see what the others state: each claim in force by its label, its opening and
the entries it cites, an earlier wording of a claim listed beside it left out. A claim an
objection of the debate names says so (``claim_coverage.objection_mark``), with the reason of
the ruling where the mediator upheld the objection. The list stands in the head the
sections share, so a provider that caches a prefix reads it once.

Where the model's window is small the list gives way before the section's own claims and
tool answers do: the first claims that fit are listed, and a line counts the rest
(:func:`claims_list_text`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from malspark.agents.tool_fence import quoted_value
from malspark.utils.marked_cut import CUT_MARK, cut_at_word

# The characters of a claim the list shows, cut at a word.
OPENING_CHARS = 200
# The characters of a ruling's reason the list shows, cut at a word: as many as a ruling's note
# keeps of it (``limit_rulings.REASON_LIMIT``).
REASON_CHARS = 300

CLAIMS_LIST_HEADING = (
    "WHAT THE ANALYSTS STATE IN THIS RUN (every claim in force, whatever its section: "
    "[analyst claim number], its opening, the entries it cites; a parser's fact outranks it). "
    "Before this section says that something was not found, not read or not established, look "
    "for it here: where a claim states it, write what that claim states and cite its entries, "
    "without the claim's label. An objection a claim is marked with may speak for it or against "
    "it, and may have been settled since: compare the claim with the others and the entries, and "
    "write what the entries show."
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
    """Which claims the list holds were written before a detonation their analyst never read
    reported (``detonation_scope.list_mark``), or ``""``."""
    from malspark.pipeline.detonation_scope import list_mark
    from malspark.reporting.claim_coverage import claims_in_force, earlier_wordings

    claims = claims_in_force(isr_reports)
    earlier = earlier_wordings(claims)
    return list_mark(
        (claim.agent, claim.number, claim.unread_detonations)
        for claim in claims
        if (claim.agent, claim.number) not in earlier
    )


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


def _cited(claim: Any) -> str:
    """The ledger entries and sandbox items a claim cites, each once, as written after it."""
    from malspark.analysis.sandbox_sections import ITEM_ID_RE
    from malspark.schemas.evidence import ENTRY_ID_RE

    text = f"{claim.evidence_ref} {claim.claim}"
    found = [m.group(0) for rule in (ENTRY_ID_RE, ITEM_ID_RE) for m in rule.finditer(text)]
    ids = list(dict.fromkeys(name.lower() for name in found))
    return f" [{', '.join(ids)}]" if ids else ""


def claims_list_text(lines: Sequence[str], room: int | None = None) -> tuple[str, int]:
    """The list as ``room`` characters hold it, and how many claims it shows.

    ``None`` shows every claim. With fewer shown, the last line counts the others; with none
    shown that line stands alone, whatever the room. ``("", 0)`` for a run with no claim.
    """
    if not lines:
        return "", 0
    whole = "\n".join([CLAIMS_LIST_HEADING, *lines])
    if room is None or len(whole) <= room:
        return whole, len(lines)
    left = room - len(CLAIMS_LIST_HEADING) - len(_not_listed(len(lines), len(lines))) - 1
    shown = 0
    for line in lines:
        left -= len(line) + 1
        if left < 0:
            break
        shown += 1
    rest = _not_listed(len(lines) - shown, len(lines))
    if not shown:
        return rest, 0
    return "\n".join([CLAIMS_LIST_HEADING, *lines[:shown], rest]), shown


def _not_listed(count: int, of: int) -> str:
    return (
        f"- {count} of the {of} claims the analysts state in this run are not listed here, for "
        "want of room in the model's window: what this section is not shown may stand in one."
    )
