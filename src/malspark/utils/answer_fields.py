"""The fields of a tool's answer, read by the type a reader expects.

An answer may come from any server, so a field may hold another type than the
one it is read for. Such a field is read as empty: it states nothing a reader
could use, and no answer ends the reading of the others.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

__all__ = ["cells", "listed", "mapped"]


def listed(answer: Mapping[str, Any], key: str) -> list[Any]:
    """The list ``answer`` holds under ``key``; empty where it holds none."""
    held = answer.get(key)
    return held if isinstance(held, list) else []


def cells(answer: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    """The objects of the list ``answer`` holds under ``key``."""
    return [cell for cell in listed(answer, key) if isinstance(cell, Mapping)]


def mapped(answer: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    """The object ``answer`` holds under ``key``; empty where it holds none."""
    held = answer.get(key)
    return held if isinstance(held, Mapping) else {}
