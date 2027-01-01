"""Which section of the report a tactic's findings belong to: one table, by ATT&CK slug.

The Enterprise, Mobile and ICS matrices share their slugs, so one row serves all three. The
table places an analyst's statement (``composer_pro.statements_to_fold``) and says which
section a technique opens and which claims reach it (``evidence_bundles``).
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from functools import lru_cache

logger = logging.getLogger(__name__)

# The section of a tactic no section writes about yet, and of one the table does not know.
# It keeps its own subject: a technique placed here neither opens it nor draws claims to it,
# only a statement given to it does.
# Execution stands here too: the execution flow tells the order of the steps from every claim
# and would not tell what one statement says of a step.
FALLBACK_SECTION = "payloads"

TACTIC_SECTIONS: dict[str, str] = {
    "reconnaissance": FALLBACK_SECTION,
    "resource-development": FALLBACK_SECTION,
    "initial-access": FALLBACK_SECTION,
    "execution": FALLBACK_SECTION,
    "persistence": "persistence_detail",
    "privilege-escalation": "evasion_antiforensics",
    "stealth": "evasion_antiforensics",
    "defense-impairment": "evasion_antiforensics",
    "defense-evasion": "evasion_antiforensics",
    "evasion": "evasion_antiforensics",
    "credential-access": FALLBACK_SECTION,
    "discovery": "discovery",
    "lateral-movement": FALLBACK_SECTION,
    "collection": FALLBACK_SECTION,
    "command-and-control": "command_and_control",
    "exfiltration": "command_and_control",
    "inhibit-response-function": FALLBACK_SECTION,
    "impair-process-control": FALLBACK_SECTION,
    "impact": FALLBACK_SECTION,
}
# The tactics that say when or with what rights a step is taken, not what it is for: another
# tactic of the same technique that has a section of its own places it (a scheduled task is
# persistence, not execution).
_YIELDING = frozenset(
    {
        "reconnaissance",
        "resource-development",
        "initial-access",
        "execution",
        "privilege-escalation",
    }
)
# What the capability matrix writes for a row without a tactic.
_NO_TACTIC = frozenset({"", "TA0000"})


@lru_cache(maxsize=256)
def _log_unplaced(tactic: str) -> None:
    """Said once for each tactic the table has no row for."""
    logger.warning("No report section is set for the tactic %.60r: %s", tactic, FALLBACK_SECTION)


def section_of(slug: str) -> str:
    """The section of a tactic's slug; the fallback for one the table does not know."""
    if slug not in TACTIC_SECTIONS:
        _log_unplaced(slug)
    return TACTIC_SECTIONS.get(slug, FALLBACK_SECTION)


def _own_sections(tactics: Iterable[str]) -> tuple[str, ...]:
    """The sections of ``tactics``, in their order, without the fallback."""
    return tuple(s for s in dict.fromkeys(map(section_of, tactics)) if s != FALLBACK_SECTION)


def sections_about(tactics: Iterable[str]) -> tuple[str, ...]:
    """The sections that write about a technique with these tactics; none for the fallback's."""
    tactics = tuple(tactics)
    return _own_sections(t for t in tactics if t not in _YIELDING) or _own_sections(tactics)


def section_to_fold_into(tactic_id: str, tactics: Iterable[str] = ()) -> str:
    """The one section a statement is given to, by the ``TA`` id its row stands under.

    ``tactics`` are all the slugs of its technique, read where the row's own tactic yields.
    """
    tactic_id = tactic_id.strip().upper()
    if tactic_id in _NO_TACTIC:
        return FALLBACK_SECTION
    slug = _slug_of(tactic_id)
    if slug in _YIELDING:
        about = sections_about(tactics)
        if about:
            return about[0]
    return section_of(slug or tactic_id)


def _slug_of(tactic_id: str) -> str:
    """A tactic id's slug by the catalogue, else by the table kept for when it is not readable."""
    from malspark.extractors.capability_matrix import _TACTIC_TABLE
    from malspark.memory.attck_loader import _technique_table

    for columns in _technique_table()[1].values():
        for column in columns.values():
            if column.tactic_id == tactic_id:
                return column.shortname
    return next((slug for tid, slug, _name in _TACTIC_TABLE if tid == tactic_id), "")
