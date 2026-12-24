"""A module gives each of its names one value.

A second assignment further down the file replaces the first for every reader
of the name, those written beside the first one too: a pattern read as another
one, with nothing to say so. Two values take two names. A name that a branch of
an ``if`` or a ``try`` gives a value is a choice, and does not count.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TREES = ("src/malspark", "apps/api/app")


def _names(target: ast.expr) -> Iterator[str]:
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, ast.Tuple | ast.List):
        for item in target.elts:
            yield from _names(item)
    elif isinstance(target, ast.Starred):
        yield from _names(target.value)


def _assigned_twice(source: str) -> list[str]:
    """Each name ``source`` assigns again at module level, with both lines."""
    first: dict[str, int] = {}
    again: list[str] = []
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
        else:
            continue
        for name in (name for target in targets for name in _names(target)):
            if name in first:
                again.append(f"{name}: lines {first[name]} and {node.lineno}")
            first.setdefault(name, node.lineno)
    return again


@pytest.mark.parametrize("tree", TREES)
def test_no_module_level_name_is_assigned_twice(tree: str) -> None:
    files = sorted((ROOT / tree).rglob("*.py"))
    assert files
    found = {
        path.relative_to(ROOT).as_posix(): again
        for path in files
        if (again := _assigned_twice(path.read_text(encoding="utf-8")))
    }
    assert not found, f"give each value a name of its own: {found}"


def test_the_reader_sees_a_second_value_and_not_a_branch() -> None:
    assert _assigned_twice("a = 1\nb: int\n(c, *b) = 2, 3\na: int = 2\n") == ["a: lines 1 and 4"]
    assert not _assigned_twice(
        "a: int\na = 1\nif a:\n    b = 1\nelse:\n    b = 2\n"
        "try:\n    c = 1\nexcept ValueError:\n    c = 2\n"
    )
