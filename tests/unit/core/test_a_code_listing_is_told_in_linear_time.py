"""Whether a tool's text reads as a code listing is decided in time linear in the text.

A sample's own strings reach the reading through any tool nobody declared, so
an address-like word followed by a long run of blanks is a text it must read.
"""

from __future__ import annotations

import pytest
from tests.linear_cost import assert_scales

from malspark.core.undeclared_tools import holds_code

LINE = "{address}{sep}48 89 e5  mov rbp, rsp"


# How often each text is read: one reading of the smaller text is too quick to time.
@pytest.mark.parametrize(
    ("head", "times"),
    [
        ("deadbeef", 300),
        ("deadbeef:", 300),
        ("deadbeef 48", 100),
        ("0x401000 mov", 100),
        ("1000", 300),
    ],
)
def test_a_long_run_of_blanks_is_read_once(head: str, times: int) -> None:
    def read(text: str) -> None:
        for _ in range(times):
            assert not holds_code(text)

    assert_scales(lambda n: f"{head}{' ' * n}!", 20_000, read)


@pytest.mark.parametrize("sep", [" ", "\t", ": ", " : ", ":\t ", "   "])
def test_a_listing_is_still_one_however_its_address_is_set_off(sep: str) -> None:
    lines = [LINE.format(address=a, sep=sep) for a in ("00401000", "00401003")]
    assert holds_code("\n".join(lines))


def test_an_address_with_nothing_between_it_and_the_text_is_no_listing() -> None:
    assert not holds_code("00401000:mov rbp, rsp\n00401003:mov rbp, rsp")
