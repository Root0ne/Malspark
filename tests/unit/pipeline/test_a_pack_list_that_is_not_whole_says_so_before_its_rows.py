"""A pack line's list that is not whole says how many of how many stand in it before its rows.

A count of what is left out that stands behind a list reads as a count of the
list that follows it. Every list of a pack line states it at its head, and a
whole list states nothing.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from malspark.pipeline import triage_pack
from malspark.pipeline.triage_pack import (
    _anti_analysis_item,
    _behaviour_item,
    _blob_item,
    _capa,
    _detection_labels,
    _hash_item,
    _macho,
    _names,
    _places,
)

PLACES = [{"rva": f"0x{at}000"} for at in range(1, 6)]
HELD = [{"entry": f"ev_000{at}", "rva": f"0x{at}000", "matched": "exact"} for at in range(1, 6)]
RULES = [{"rule": f"rule {at}", "attck": [f"T10{at}0"]} for at in range(1, 6)]

LISTS: dict[str, tuple[Callable[[], str], str]] = {
    "names": (lambda: _names("abcde"), "2 of 5 listed: a, b"),
    "slices": (lambda: _macho({"slices": [{}] * 5}), "5 slices: 2 of 5 listed: "),
    "rules": (
        lambda: _capa({"capabilities": RULES}),
        "5 rules matched, 3 of them not listed (they assert 2 of 3 ids: T1030, T1040) (rule 1 ",
    ),
    "rules that assert no id": (
        lambda: _capa({"capabilities": [{"rule": "r"}] * 5}),
        "5 rules matched, 3 of them not listed (r, r)",
    ),
    "hash places": (
        lambda: _hash_item({"value": "v", "occurrences": PLACES}),
        " @ 2 of 5 places: 0x1000",
    ),
    "blob references": (
        lambda: _blob_item({"text": "t", "references": [{"at": p["rva"]} for p in PLACES]}),
        "referred to at 2 of 5 places: 0x1000",
    ),
    "constant places": (lambda: _places(PLACES), "2 of 5 places: 0x1000"),
    "anti-analysis places": (
        lambda: _anti_analysis_item((("c", "w"), [{"offset": p["rva"]} for p in PLACES])),
        "c: w @ 2 of 5 places: 0x1000 0x2000",
    ),
    "observed items": (
        lambda: _behaviour_item({"items": list("abcde"), "held": HELD}, None, "only"),
        "(2 of 5 items: a, b",
    ),
    "holding places": (
        lambda: _behaviour_item({"items": list("abcde"), "held": HELD}, None, "only"),
        "held at 2 of 5 places: [ev_0001]",
    ),
    "labels": (lambda: _detection_labels(list("abcde")), "most first, 2 of 5 listed): a ×1, b ×1"),
}


@pytest.mark.parametrize("name", LISTS)
def test_the_head_of_the_list_says_how_many_of_how_many(name: str) -> None:
    write, head = LISTS[name]
    whole = write()
    detail = replace(triage_pack._detail(), list_head=2, labels_shown=2)
    token = triage_pack._DETAIL.set(detail)
    try:
        cut = write()
    finally:
        triage_pack._DETAIL.reset(token)
    assert head in cut
    for text in (whole, cut):
        assert " more" not in text and "(+" not in text
    assert " of 5" not in whole and "not listed" not in whole


def test_a_rule_s_places_are_counted_before_them() -> None:
    row: dict[str, Any] = {"rule": "r", "addresses": ["0x1", "0x2", "0x3"]}
    assert triage_pack._capa_item(row) == "r @ 0x1 0x2 0x3"
    token = triage_pack._RULE_ADDRESSES.set(2)
    try:
        assert triage_pack._capa_item(row) == "r @ 2 of 3 places: 0x1 0x2"
    finally:
        triage_pack._RULE_ADDRESSES.reset(token)


@pytest.mark.parametrize("room", [None, 0, 7, 10_000])
def test_a_rule_that_matched_all_over_the_file_shows_its_first_places_and_their_number(
    room: int | None,
) -> None:
    """In a window of any size: hundreds of places are no routines to go to."""
    most = triage_pack.RULE_PLACES
    places = [f"0x{0x1000 + 32 * n:x}" for n in range(1048)]
    token = triage_pack._RULE_ADDRESSES.set(room)
    try:
        said = triage_pack._capa_item({"rule": "contain loop", "addresses": places})
        whole = triage_pack._capa_item({"rule": "r", "addresses": places[:most]})
    finally:
        triage_pack._RULE_ADDRESSES.reset(token)
    shown = most if room is None else min(room, most)
    if not shown:
        assert (said, whole) == ("contain loop @ 1048 places", f"r @ {most} places")
        return
    assert said == f"contain loop @ {shown} of 1,048 places: {' '.join(places[:shown])}"
    head = "" if shown == most else f"{shown} of {most} places: "
    assert whole == f"r @ {head}{' '.join(places[:shown])}"


def test_no_room_for_any_name_says_how_many_there_are() -> None:
    assert _names("abcde", head=0) == "0 of 5 listed"
