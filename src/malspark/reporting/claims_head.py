"""The list of the claims in force that opens every section's prompt, the same for each.

A section is shown whole the claims of its own subject, and writes for the whole run. This
list lets it see what the others state: each claim in force by its label, its opening and
the entries it cites, an earlier wording of a claim listed beside it left out. A claim the
debate left in doubt says so (``claim_coverage.doubt_mark``). The list stands in the head the
sections share, so a provider that caches a prefix reads it once.

Where the model's window is small the list gives way before the section's own claims and
tool answers do: the first claims that fit are listed, and a line counts the rest
(:func:`claims_list_text`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from malspark.agents.tool_fence import quoted_value
from malspark.utils.marked_cut import CUT_MARK

# The characters of a claim the list shows, cut at a word.
OPENING_CHARS = 200

CLAIMS_LIST_HEADING = (
    "WHAT THE ANALYSTS STATE IN THIS RUN (every claim in force, whatever its section: "
    "[analyst claim number], its opening, the entries it cites; a parser's fact outranks it). "
    "Before this section says that something was not found, not read or not established, look "
    "for it here: where a claim states it, write what that claim states and cite its entries, "
    'without the claim\'s label. State a claim marked "in doubt" only with that doubt, or not '
    "at all."
)


def claims_list_lines(isr_reports: Mapping[str, Any] | None) -> list[str]:
    """One line per claim in force, in the answers' order; empty for a run with none."""
    from malspark.reporting.claim_coverage import claims_in_force, doubt_mark, earlier_wordings

    claims = claims_in_force(isr_reports)
    earlier = earlier_wordings(claims)
    return [
        f"- [{claim.label}] {quoted_value(opening(claim.claim))}{_cited(claim)}"
        + (f" ({mark})" if (mark := doubt_mark(claim)) else "")
        for claim in claims
        if (claim.agent, claim.number) not in earlier
    ]


def opening(text: str) -> str:
    """The first :data:`OPENING_CHARS` characters of ``text`` on one line, cut at a word."""
    said = " ".join(str(text or "").split())
    if len(said) <= OPENING_CHARS:
        return said
    head = said[: OPENING_CHARS + 1]
    at = head.rfind(" ")
    # A run of characters with no space in it is cut where the width ends.
    return (head[:at] if at > 0 else head[:OPENING_CHARS]) + CUT_MARK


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
