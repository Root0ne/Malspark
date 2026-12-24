"""Public text carries no ticket number.

A reader of the documentation or of a changelog entry has no register to look a
number up in. The validation-code page is written from source comments, so a
number in one of those reaches it as well.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_TICKET = re.compile(r"\bT-\d{3,}\b")
# A fragment's file name spells one in small letters (`fix-t123-...`).
_TICKET_IN_A_NAME = re.compile(r"(?:^|-)t\d{3,}[a-z]?-", re.IGNORECASE)

_PAGES = sorted((_ROOT / "apps" / "docs" / "content").rglob("*.mdx"))
_FRAGMENTS = sorted((_ROOT / "changelog.d").glob("*.md"))
_DOCUMENTS = sorted((_ROOT / "docs").rglob("*.md")) + [_ROOT / "README.md"]


def _named(paths: list[Path]) -> list[str]:
    return [
        f"{path.relative_to(_ROOT).as_posix()}:{number}: {found.group(0)}"
        for path in paths
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if (found := _TICKET.search(line))
    ]


@pytest.mark.parametrize(
    "paths", [_PAGES, _FRAGMENTS, _DOCUMENTS], ids=["pages", "fragments", "documents"]
)
def test_no_ticket_number_stands_in_public_text(paths: list[Path]) -> None:
    assert paths
    assert _named(paths) == []


def test_no_fragment_is_named_after_a_ticket() -> None:
    assert [p.name for p in _FRAGMENTS if _TICKET_IN_A_NAME.search(p.name)] == []
