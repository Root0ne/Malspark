"""A value of the answer in force that a revision states nowhere is recorded, not asked.

A revision used to replace the answer in force wholesale, and what it no longer
said left no trace. The platform now records, per analyst, round and claim,
the values the answer in force stated that appear nowhere in the revision's
whole text. Nothing is asked: the record is a right-or-absent fact, so the
search is generous about spelling:

- hex and decimal are one number (``0xf`` is ``15``);
- a decompiler's name carries an address (``FUN_180003cf4`` is ``0x3cf4``
  under any image base);
- a defanged value is the value (``relay-node[.]top``);
- a quoted value is tracked only when it has no space inside: quoted prose is
  not a value.

Convergence is a fact of the same kind: a revision that is the answer in force
again after whitespace changed nothing. Every value below is synthetic.
"""

from __future__ import annotations

import pytest

from malspark.pipeline.claim_drops import (
    answer_unchanged,
    claim_values,
    dropped_values,
    dropped_values_sentence,
)
from malspark.schemas.isr_models import AgentISR, ClaimEvidence


def _isr(*claims: str) -> AgentISR:
    return AgentISR(
        agent_id="beta",
        domain="static",
        claims=[ClaimEvidence(claim=c, evidence_ref="[ev_0001]", confidence=0.8) for c in claims],
    )


MAPPING = "Command 15 picks body format 0xa10 for kind 2 (selector 0x3ff0)."


class TestTheValuesOfAClaim:
    def test_hex_decimal_technique_and_quoted_values_are_read(self) -> None:
        values = claim_values('Opens `cfg_name` at 0x00A0, id 15, sends "x-tag" (T1105)')

        assert {"0xa0", "15", "T1105", "cfg_name", "x-tag"} <= values

    def test_quoted_prose_is_not_a_value(self) -> None:
        assert "no write path exists" not in claim_values('It says "no write path exists".')

    def test_an_unbalanced_quote_yields_no_fragment(self) -> None:
        values = claim_values('A "shim, then a call')

        assert not any("shim" in v for v in values)


class TestWhatIsRecorded:
    def test_a_value_stated_nowhere_is_recorded_with_its_claim(self) -> None:
        dropped = dropped_values(_isr(MAPPING), _isr("Body format 0xa10."), "Body format 0xa10.")

        assert [d.claim for d in dropped] == [MAPPING]
        assert set(dropped[0].missing) == {"15", "2", "0x3ff0"}

    def test_a_value_anywhere_in_the_revision_s_text_is_carried(self) -> None:
        text = (
            "CLAIM: Body format 0xa10, kind 2.\nThe selector at 0x3ff0 chooses; command 15 too.\n"
        )

        assert dropped_values(_isr(MAPPING), _isr("Body format 0xa10."), text) == []

    def test_hex_and_decimal_are_one_number(self) -> None:
        text = "Command 0xf picks format 2576 for kind 2 (selector 16368)."

        assert dropped_values(_isr(MAPPING), _isr(text), text) == []

    def test_a_decompiler_name_carries_its_address(self) -> None:
        in_force = _isr("The handler at 0x3cf4 runs it.")
        text = "FUN_180003cf4 runs it."

        assert dropped_values(in_force, _isr(text), text) == []

    def test_a_defanged_value_is_the_value(self) -> None:
        in_force = _isr('Posts to "relay-node.top" at 0x40.')
        text = "Posts to relay-node[.]top at 0x40."

        assert dropped_values(in_force, _isr(text), text) == []

    def test_a_dropped_technique_is_recorded(self) -> None:
        in_force = AgentISR(
            agent_id="beta",
            domain="static",
            claims=[
                ClaimEvidence(
                    claim="Runs a script.",
                    evidence_ref="[ev_0001]",
                    confidence=0.8,
                    technique_id="T1059",
                )
            ],
        )

        dropped = dropped_values(in_force, _isr("Runs a script."), "Runs a script.")

        assert dropped[0].missing == ("T1059",)

    def test_nothing_in_force_records_nothing(self) -> None:
        assert dropped_values(None, _isr("x 0x10"), "x 0x10") == []

    def test_the_sentence_names_the_analyst_round_values_and_claim_defanged(self) -> None:
        in_force = _isr("Posts to https://relay-node.top/gate at 0x40.")
        dropped = dropped_values(in_force, _isr("Other."), "Other.")[0]

        sentence = dropped_values_sentence("beta", 2, dropped)

        assert "beta" in sentence and "round-2" in sentence and "0x40" in sentence
        assert "relay-node.top" not in sentence and "relay-node[.]top" in sentence


class TestAnAnswerThatDidNotChange:
    def test_the_same_answer_after_whitespace_is_unchanged(self) -> None:
        assert answer_unchanged("CLAIM: a\n\nEVIDENCE:  b ", "CLAIM: a EVIDENCE: b") is True

    def test_a_reworded_answer_is_changed(self) -> None:
        assert answer_unchanged("CLAIM: 0x10 injects", "CLAIM: 0x10 does not inject") is False

    def test_a_changed_confidence_is_changed(self) -> None:
        assert answer_unchanged("CONFIDENCE: 0.9", "CONFIDENCE: 0.3") is False

    def test_an_empty_answer_is_never_unchanged(self) -> None:
        assert answer_unchanged("", "") is False


class TestADecimalCountsOnlyAsAStatedValue:
    def test_a_heading_or_a_reference_number_is_not_a_value(self) -> None:
        values = claim_values(
            "CLAIM 3 — Round 2 re-read: as in Claim 14/15 and step 4, the gate aborts "
            "below 75 processes."
        )

        assert "75" in values
        assert not {"3", "2", "14", "15", "4"} & values

    def test_a_number_after_a_word_that_is_not_the_debate_s_numbering_is_a_value(self) -> None:
        values = claim_values("The gate aborts below line 75 and reads no. 5 of section 4.")

        assert {"75", "5", "4"} <= values

    def test_a_cross_reference_to_the_answer_s_own_numbering_is_not_a_value(self) -> None:
        values = claim_values("As in item 3 and items 4/5 (see #12, #13), the key is 0x40.")

        assert not {"3", "4", "5", "12", "13"} & values
        assert "0x40" in values

    def test_a_renumbered_cross_reference_is_not_recorded_as_dropped(self) -> None:
        in_force = _isr("The key at 0x40 opens the gate (see #3 and item 3).")
        text = "CLAIM 1 — The key at 0x40 opens the gate (see #2 and item 2)."

        assert dropped_values(in_force, _isr(text), text, revision_round=1) == []

    def test_a_value_after_a_reference_word_is_recorded_when_the_revision_drops_it(self) -> None:
        in_force = _isr("The check passes at line 75 of the config (Claim 2).")
        text = "CLAIM 1 — The check passes at a threshold in the config."

        dropped = dropped_values(in_force, _isr(text), text, revision_round=1)

        assert [d.missing for d in dropped] == [("75",)]

    def test_a_number_after_a_reference_word_the_revision_states_is_carried(self) -> None:
        in_force = _isr("The check passes at line 75 of the config.")
        text = "CLAIM 1 — The threshold is 75."

        assert dropped_values(in_force, _isr(text), text, revision_round=1) == []

    def test_a_list_number_opening_the_claim_is_not_a_value(self) -> None:
        assert "1" not in claim_values("1. The loop sleeps 180 s.")
        assert "180" in claim_values("1. The loop sleeps 180 s.")

    def test_a_number_inside_a_word_is_not_a_value(self) -> None:
        assert not {"32", "64", "8"} & claim_values("Calls Win32 APIs on x64 in utf-8.")

    def test_a_reverser_shaped_revision_records_only_the_values_it_lost(self) -> None:
        in_force = _isr(
            "[Decoding — CONFIRMED] Round 2 re-read of FUN_10000ae78 (ev_0133, see Claim 4): "
            "seed `u32@[arg1]`, 7 of 105 texts use key 0x33; the loop at 0x5750 waits 180 s.",
        )
        text = (
            "CLAIM 1 — [Decoding] The decoder at 0xae78 (ev_0333): seed `u32@[arg1]`, key "
            "0x33, 105 texts; the loop at 0x5750 waits 180 s.\n"
        )

        dropped = dropped_values(in_force, _isr(text), text, revision_round=3)

        assert [d.missing for d in dropped] == [("7",)]

    def test_the_round_s_own_number_is_not_recorded(self) -> None:
        in_force = _isr("In round 3 the count read 3 entries and 0x40.")

        dropped = dropped_values(in_force, _isr("Other."), "Other.", revision_round=3)

        assert dropped[0].missing == ("0x40",)


# What the answer in force writes, what the revision writes, and what is gone.
PAIRS: list[tuple[str, str, tuple[str, ...]]] = [
    # Ports, in lists of either order, with and without spaces.
    ("port 445", "TCP-443,445", ()),
    ("port 445", "TCP 80-443,445", ()),
    ("port 443", "TCP-443,445", ()),
    ("port 443", "443,445tcp", ()),
    ("port 445", "443,445tcp", ()),
    ("port 443", "443,445/tcp", ()),
    ("443,445", "445,443", ()),
    ("443,445", "443, 445", ()),
    ("443,445", "445 and 443", ()),
    ("443,445", "TCP-443,445", ()),
    ("443,445", "443,445,8443", ()),
    ("443,445", "80,443,445", ()),
    ("135,139,445", "139,445 and 135", ()),
    ("135,139,445", "445,139,135", ()),
    ("139,445 and 135", "135,139,445", ()),
    ("443, 445", "443,445", ()),
    ("443,445", "443", ("443,445",)),
    ("443,445", "443,3389", ("443,445",)),
    ("port 445", "443,446", ("445",)),
    ("port 3389", "443,445", ("3389",)),
    # Other scripts right beside a number.
    ("port 443", "443,445\u7aef\u53e3", ()),
    ("443,445", "\u7aef\u53e3443,445", ()),
    ("port 445", "\u043f\u043e\u0440\u0442443,445", ()),
    ("443,445", "\u7aef\u53e3443,446", ("443,445",)),
    # Sizes, with and without separators and units.
    ("757,440 bytes", "757440 bytes", ()),
    ("757440 bytes", "757,440 bytes", ()),
    ("757,440 bytes", "757,440B", ()),
    ("757440 bytes", "757,440B", ()),
    ("1'048'576 bytes", "1,048,576 bytes", ()),
    ("1,048,576 bytes", "1048576 bytes", ()),
    ("757,440 bytes", "757,552 bytes", ("757,440",)),
    ("757,440 bytes", "some bytes", ("757,440",)),
    ("8,080 bytes", "8 or 80 bytes", ("8,080",)),
    ("2,504 bytes", "2,505 bytes", ("2,504",)),
    ("1,000,000 bytes", "1 000 000 bytes", ()),
    ("1 000 000 bytes", "1,000,000 bytes", ()),
    ("1 000 000 bytes", "1000000 bytes", ()),
    ("1000000 bytes", "1 000 000 bytes", ()),
    ("757,440 bytes", "757 440 bytes", ()),
    ("757440 bytes", "757 440 bytes", ()),
    ("1,000,000 bytes", "1 000 500 bytes", ("1,000,000",)),
    # Ranges, signs and percent marks.
    ("10,000", "5,000-10,000", ()),
    ("10,000", "10,000-20,000", ()),
    ("20,000", "10,000-20,000", ()),
    ("2,504", "+2,504", ()),
    ("2,504", "-2,504", ()),
    ("2,504", "2,504%", ()),
    ("15,000", "10,000-20,000", ("15,000",)),
    # Versions and decimals.
    ("build 19,045", "v19,045", ()),
    ("build 19045", "build19,045", ()),
    ("build 19,045", "10.0.19045", ("19,045",)),
    ("1,234 seconds", "1,234.5 seconds", ("1,234",)),
]


class TestANumberWrittenInGroups:
    @staticmethod
    def _missing(held: str, states: str) -> list[tuple[str, ...]]:
        return [d.missing for d in dropped_values(_isr(held), _isr(states), states)]

    @pytest.mark.parametrize(
        ("text", "values"),
        [
            ("It reads 757,440 bytes.", {"757,440"}),
            ("It reads 1'048'576 bytes.", {"1,048,576"}),
            ("It reads 757,440, 12 and 3 bytes.", {"757,440", "12", "3"}),
            # A list, by its spaces or by a part that is no group of three.
            ("It reads 1, 2 bytes.", {"1", "2"}),
            ("It reads 3,4 and 5 bytes.", {"3", "4", "5"}),
            ("It opens 80,443,8080.", {"80", "443", "8080"}),
            ("It opens 443,445,80.", {"443", "445", "80"}),
            # No whole number, as "1234.5" is none.
            ("It sleeps 1,234.5 seconds.", set()),
            ("It sleeps 0.445,445.5 seconds.", set()),
            # Nor one joined to a letter or a sign, as "1234KB" and "TCP-443" are none.
            ("It reads 1,234KB.", set()),
            ("It opens TCP-443,445.", set()),
            # Written with spaces, where a part shows that it is no list.
            ("It reads 1 000 000 bytes.", {"1,000,000"}),
            ("It reads 1\u00a0000\u202f512 bytes.", {"1,000,512"}),
            ("It reads 757 440 bytes.", {"757", "440"}),
            ("It reads 12 1 000 5 bytes.", {"12", "1", "0", "5"}),
        ],
    )
    def test_it_is_one_number_and_a_list_is_a_list(self, text: str, values: set[str]) -> None:
        assert claim_values(text) == values

    def test_it_is_recorded_as_one_value(self) -> None:
        assert self._missing("It reads 757,440 bytes.", "It reads bytes.") == [("757,440",)]
        assert self._missing("It reads 757,440 bytes.", "It reads 757 bytes.") == [("757,440",)]

    @pytest.mark.parametrize(
        ("held", "states"),
        [("757,440", "757440"), ("757440", "757,440"), ("757,440", "0xb8ec0")],
    )
    def test_its_spelling_is_no_change(self, held: str, states: str) -> None:
        assert self._missing(f"It reads {held} bytes.", f"It reads {states} bytes.") == []

    def test_a_list_without_spaces_is_not_recorded_as_gone(self) -> None:
        assert self._missing("It opens ports 443,445.", "It opens ports 443 and 445.") == []
        assert self._missing("It opens port 443.", "It opens ports 443,445.") == []
        assert self._missing("It opens ports 443,445.", "It opens ports 80,443,445.") == []
        # Each number of it stands, one of them in another list.
        assert self._missing("It reads 757,440.", "It reads 757,552 or 440.") == []
        # A part with a leading zero is no number of a list.
        assert self._missing("It reads 8,080 bytes.", "It reads 8 or 80 bytes.") == [("8,080",)]

    def test_a_long_list_of_three_digit_numbers_is_a_list(self) -> None:
        ports = [str(100 + n % 900) for n in range(2000)]
        listed = ",".join(ports)

        assert claim_values(f"It opens {listed}.") == set(ports)
        assert self._missing("It opens port 445.", f"It opens {listed}.") == []

    @pytest.mark.parametrize(("held", "states", "gone"), PAIRS)
    def test_only_what_no_longer_stands_is_recorded_as_gone(
        self, held: str, states: str, gone: tuple[str, ...]
    ) -> None:
        assert self._missing(f"It uses {held}.", f"It uses {states}.") == ([gone] if gone else [])


def test_two_drives_beside_each_other_are_no_path() -> None:
    assert claim_values("The run opens the E:/F: drives and D:/E drives.") == set()


@pytest.mark.parametrize(
    ("held", "states"),
    [
        ("HKLM:\\Software\\Qx8\\Run", "HKLM\\Software\\Qx8\\Run"),
        ("HKEY_LOCAL_MACHINE\\Software\\Qx8", "`HKLM:\\Software\\Qx8`"),
        ("C:/Tools/qx8.bin", "C:\\Tools\\qx8.bin"),
        ("C:\\Tools\\qx8.bin", '"C:/Tools/qx8.bin"'),
    ],
)
def test_a_path_is_one_value_in_either_spelling(held: str, states: str) -> None:
    in_force = _isr(f"It writes {held} at launch.")

    assert dropped_values(in_force, _isr(f"It writes {states} at launch."), "") == []
    assert len(dropped_values(in_force, _isr("It writes nothing at launch."), "")) == 1
