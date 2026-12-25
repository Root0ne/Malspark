"""A rule that names a PEB read is told beside the fact that the file's code writes none.

The anti-analysis line says where a rule and the platform's own reading of the
code agree on a PEB read. This is the other half: every executable section of
an x64 file read, and no instruction through GS that writes 0x60. It is said
only where the bytes allow it, and the rule is neither removed nor judged.
"""

from __future__ import annotations

from typing import Any

import pytest
from tests.linear_cost import assert_ratio, assert_scales_grown
from tests.unit.tools.synthetic_pe import TEXT_RVA, SyntheticPE

from malspark.analysis import anti_analysis
from malspark.analysis.anti_analysis import no_peb_read_in, read_findings
from malspark.pipeline import triage_pack
from malspark.tools import pe_image

GS_TEB = b"\x65\x48\x8b\x04\x25\x30\x00\x00\x00"
PEB_RULE = {"rule": "PEB access", "namespace": "", "addresses": ["0x1010", "0x1040"]}
LDR_RULE = {
    "rule": "access PEB ldr_data",
    "namespace": "linking/runtime-linking",
    "addresses": ["0x1010"],
}
SAID = (
    "; beside capa's \"PEB access\": no instruction in this x64 file's code reads GS:[0x60], "
    "the PEB, by a written address"
)


def _image(code: dict[int, bytes]) -> Any:
    pe = SyntheticPE(functions=[(TEXT_RVA, TEXT_RVA + 0x100), (0x1100, 0x1200)])
    pe.text[:] = b"\x90" * len(pe.text)
    for offset, blob in code.items():
        pe.put("text", offset, blob)
    return pe_image.parse(pe.build())


def _marked(image: Any, rules: list[dict[str, Any]], mark: str = "") -> dict[str, Any]:
    answer = read_findings([], image=image)
    return triage_pack._anti_analysis_with_capa(answer, rules, ["0x1000", "0x1100"], mark)


class TestTheLine:
    def test_a_rule_with_no_such_read_in_the_code_is_named_beside_it(self) -> None:
        # A GS read through a register beside a stack slot at 0x60: what the rule matches.
        image = _image({0x10: b"\x65\x4d\x8b\x36\x48\x8b\x44\x24\x60"})
        marked = _marked(image, [PEB_RULE, LDR_RULE])
        line = triage_pack._anti_analysis(marked)
        assert "no_peb_read_in" not in marked
        assert '"PEB access", "access PEB ldr_data": no instruction in this x64' in line
        assert line.endswith(
            "(a read through the TEB, one whose address a register completes, or one in code "
            "unpacked at run time is not checked)"
        )

    def test_the_places_that_read_the_teb_are_named(self) -> None:
        marked = _marked(_image({0x110: GS_TEB}), [PEB_RULE])
        assert triage_pack._anti_analysis(marked).endswith(
            f"{SAID} (GS:[0x30], the TEB that points to it, is read at 0x1110; a read whose "
            "address a register completes, or one in code unpacked at run time, is not checked)"
        )

    def test_a_rule_a_read_agrees_with_is_not_named(self) -> None:
        marked = _marked(_image({0x10: GS_TEB}), [PEB_RULE])
        assert marked["stated"][0]["capa"] == [
            {"rule": "PEB access", "at": "0x1010"},
            {"rule": "PEB access", "at": "0x1040"},
        ]
        assert "no_peb_read" not in marked

    def test_another_tool_s_rules_are_read_the_same_way(self) -> None:
        marked = _marked(_image({}), [PEB_RULE], mark=triage_pack.RULES_MARK_NEUTRAL)
        assert marked["no_peb_read"][triage_pack.RULES_MARK_NEUTRAL] == [
            {"rule": "PEB access", "at": "0x1010"}
        ]
        assert "no instruction in this x64" in triage_pack._anti_analysis(marked)

    def test_a_rule_of_another_or_of_several_kinds_is_not_named(self) -> None:
        rules = [
            {
                "rule": "check for PEB NtGlobalFlag flag",
                "namespace": "anti-analysis/anti-debugging/debugger-detection",
                "addresses": ["0x1010"],
            },
            {"rule": "encrypt data", "namespace": "data", "addresses": ["0x1010"]},
        ]
        marked = _marked(_image({}), rules)
        assert "no_peb_read" not in marked and "no_peb_read_in" not in marked

    @pytest.mark.parametrize("places", [[], ["0x9000"], ["file 0x10"], ["0x1010", "va 0x9"]])
    def test_a_rule_outside_the_code_that_was_read_is_not_named(self, places: list[str]) -> None:
        marked = _marked(_image({}), [{**PEB_RULE, "addresses": places}])
        assert "no_peb_read" not in marked

    def test_an_entry_with_only_this_to_say_is_a_new_fact(self) -> None:
        from tests.unit.pipeline.test_deobfuscation_passes_in_the_pack import _entry

        entry = _entry(1, triage_pack.SCAN_TOOL, _marked(_image({}), [PEB_RULE]))
        assert triage_pack._novel_view(entry) is entry


class TestWhenNothingCanBeSaid:
    @pytest.mark.parametrize(
        "read",
        [
            "65 48 8b 04 25 60 00 00 00",  # mov rax, gs:[0x60]
            "65 48 a1 60 00 00 00 00 00 00 00",  # mov rax, gs:[moffs]
            "65 48 8b 40 60",  # mov rax, gs:[rax+0x60]
            "65 4c 8b 5c 24 60",  # mov r11, gs:[rsp+0x60]
            "65 48 8b 80 60 00 00 00",  # mov rax, gs:[rax+0x60], four bytes
            "65 48 8b 84 08 60 00 00 00",  # mov rax, gs:[rax+rcx+0x60]
            "65 48 ff 34 25 60 00 00 00",  # push gs:[0x60]
            "65 67 48 8b 04 25 60 00 00 00",  # with an address-size prefix
            "65 0f b6 41 60",  # movzx eax, byte gs:[rcx+0x60]
            "65 48 03 04 25 60 00 00 00",  # add rax, gs:[0x60]
        ],
    )
    def test_an_instruction_that_writes_the_address_in_any_form(self, read: str) -> None:
        assert no_peb_read_in(_image({0x20: bytes.fromhex(read)})) == []

    def test_a_file_that_is_not_x64_and_no_image(self) -> None:
        image = _image({})
        assert no_peb_read_in(image)
        image.machine = 0x14C
        assert no_peb_read_in(image) == [] and no_peb_read_in(None) == []

    def test_a_section_the_file_cuts_short(self) -> None:
        image = _image({})
        section = image.code_sections()[0]
        image.data = image.data[: section.raw_offset + 8]
        assert no_peb_read_in(image) == []

    @pytest.mark.parametrize("unit", [b"\x65", b"\x65\x66", b"\x65\x48\x8b\x40"])
    def test_the_reading_stays_linear(self, unit: bytes) -> None:
        assert_scales_grown(lambda n: unit * n, 20_000, anti_analysis._GS_60.search)

    def test_a_run_of_the_prefix_costs_what_one_prefix_costs(self) -> None:
        """Each GS byte of a section full of them is one start, not a run to read again."""
        run, single = b"\x65" * 800_000, b"\x65\x90" * 400_000
        search = anti_analysis._GS_60.search
        assert_ratio(lambda: search(single), lambda: search(run), 6, what="a run of prefixes")

    def test_a_repeated_prefix_is_still_read(self) -> None:
        read = bytes.fromhex("65 65 64 65 48 8b 04 25 60 00 00 00")
        assert no_peb_read_in(_image({0x20: read})) == []
