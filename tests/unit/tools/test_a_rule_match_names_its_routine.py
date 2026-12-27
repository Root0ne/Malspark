"""A capa or YARA match says which routine of the file it lies in, in code.

capa's rules that name a technique carry, per match, the start of the routine
that holds it, the library name capa gives that routine, and up to three other
rules that match in it. A YARA match in code carries the routine the file's
own function table lists; one in a section with no code says it lies in none.

Every document and image here is built by the test.
"""

from __future__ import annotations

import copy
import struct
from pathlib import Path
from typing import Any

import pytest

from malspark.tools import rules as tool
from tests.linear_cost import assert_scales_grown

from .synthetic_pe import TEXT_RVA, SyntheticPE


def _rule(name: str, *addresses: str, attck: bool = False) -> dict[str, Any]:
    return {
        "rule": name,
        "attck": ["Obfuscated Files or Information [T1027]"] if attck else [],
        "addresses": list(addresses),
    }


def _placed(
    *rows: dict[str, Any], starts: list[str], library: Any = "none looked for"
) -> list[dict[str, Any]]:
    held = copy.deepcopy(list(rows))
    tool._add_routines(held, starts, library)
    return held


class TestACapabilityRule:
    def test_each_match_names_its_routine_and_the_other_rules_in_it(self) -> None:
        hides, other = _placed(
            _rule("hide data", "0x1010", "0x2050", attck=True),
            _rule("use a cipher", "0x1080"),
            starts=["0x1000", "0x2000"],
        )

        assert hides["routines"] == [
            {"address": "0x1010", "routine": "0x1000", "also": ["use a cipher"]},
            {"address": "0x2050", "routine": "0x2000"},
        ]
        # Only a rule that names a technique says it.
        assert "routines" not in other

    def test_a_library_routine_is_named(self) -> None:
        (row,) = _placed(
            _rule("hide data", "0x2010", attck=True),
            starts=["0x1000", "0x2000"],
            library=[{"address": "0x2000", "name": "_memcpy"}],
        )

        assert row["routines"] == [{"address": "0x2010", "routine": "0x2000", "library": "_memcpy"}]

    def test_three_other_rules_are_named_the_rarest_first_and_the_rest_counted(self) -> None:
        starts = [hex(0x1000 * n) for n in range(1, 100)]
        hides, *_rest = _placed(
            _rule("hide data", "0x1010", attck=True),
            _rule("in two", "0x1020", "0x2020"),
            *(_rule(f"in one {n}", "0x1030") for n in range(4)),
            starts=starts,
        )

        assert hides["routines"][0]["also"] == ["in one 0", "in one 1", "in one 2"]
        assert hides["routines"][0]["also_left_out"] == 2

    def test_a_rule_found_in_many_routines_is_named_beside_no_match(self) -> None:
        starts = [hex(0x1000 * n) for n in range(1, 41)]
        hides, *_rest = _placed(
            _rule("hide data", "0x1010", attck=True),
            _rule("in three of forty", "0x1020", "0x2020", "0x3020"),
            starts=starts,
        )

        assert hides["routines"] == [{"address": "0x1010", "routine": "0x1000"}]

    def test_a_rule_s_matches_are_listed_to_a_limit_and_the_rest_counted(self) -> None:
        places = [hex(0x1000 + n) for n in range(tool.ROUTINES_PER_RULE + 2)]
        (row,) = _placed(_rule("hide data", *places, attck=True), starts=["0x1000"])

        assert len(row["routines"]) == tool.ROUTINES_PER_RULE
        assert row["routines_left_out"] == 2

    def test_a_file_with_no_function_starts_keeps_its_answer(self) -> None:
        rule = _rule("hide data", "0x1010", attck=True)

        assert _placed(rule, starts=[]) == [rule]

    def test_a_match_outside_the_image_or_before_every_routine_has_none(self) -> None:
        rule = _rule("hide data", "absolute 5", "0x10", attck=True)

        assert _placed(rule, starts=["0x1000"]) == [rule]

    def test_the_reading_is_linear_in_the_matches(self) -> None:
        def build(size: int) -> tuple[list[dict[str, Any]], list[str]]:
            places = [hex(0x1000 * n + 4) for n in range(1, size * 4)]
            rows = [_rule(f"r{n}", *places[n::40], attck=True) for n in range(40)]
            return rows, [hex(0x1000 * n) for n in range(1, size * 4)]

        assert_scales_grown(build, 20, lambda held: tool._add_routines(*copy.copy(held), []))


def _image(*, table: bool) -> bytes:
    image = SyntheticPE()
    unwind = image.put("rdata", 0x100, bytes([1, 0, 0, 0]))
    image.put("text", 0x20, b"MARKER_ONE")
    image.put("rdata", 0x200, b"MARKER_ONE")
    if table:
        image.functions = [(TEXT_RVA, TEXT_RVA + 0x80, unwind)]
    return image.build()


@pytest.mark.parametrize("table", [True, False], ids=["with a table", "without one"])
def test_a_yara_match_names_its_routine_or_that_it_lies_in_none(
    tmp_path: Path, table: bool
) -> None:
    sample = tmp_path / "a.bin"
    sample.write_bytes(_image(table=table))
    ruleset = tmp_path / "marks.yaml"
    ruleset.write_text(
        "rules:\n  - id: marks\n    technique_id: T1027\n    confidence: 0.5\n"
        "    description: a marker\n    platform: [windows]\n    patterns:\n      - MARKER_ONE\n"
    )

    answer = tool.yara_scan(path=str(sample), ruleset=str(ruleset))

    found = [m for row in answer["matches"] for m in row["strings"]]
    assert len(found) == 2
    said = [m.get("routine") for m in sorted(found, key=lambda m: m["offset"])]
    if table:
        assert said == [hex(TEXT_RVA), "none: .rdata holds no code"]
    else:
        assert said == [None, None]


def test_a_yara_scan_of_text_names_no_routine() -> None:
    rows = [{"rule": "marks", "strings": [{"offset": 0}]}]

    assert tool._with_routines(rows, struct.pack("<H", 0x5A4D) + b"\0" * 80) == [
        {"rule": "marks", "strings": [{"offset": 0}]}
    ]
