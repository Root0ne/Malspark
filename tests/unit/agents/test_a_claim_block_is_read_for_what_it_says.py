"""What an answer's claim blocks hold is read as written, or said not to be read.

A confidence given out of another number is not one from 0 to 1; a claim
written under words that are no heading is begun and not read; evidence ends
where the answer's prose begins; and only the placeholder for missing data,
alone in its claim and citing nothing, is no finding.

Every sentence and value here is made up for the test.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from malspark.agents.base_agent import read_claim_blocks
from malspark.agents.claim_headings import count_claims_begun, count_claims_begun_unread
from malspark.agents.static_analyst import StaticAnalyst
from malspark.pipeline.validation import PLACEHOLDER_CLAIM_RECORD, validation_metrics
from malspark.schemas.isr_models import ClaimEvidence
from tests.linear_cost import assert_scales

FIELDS = "EVIDENCE: [ev_0001] strings\nCONFIDENCE: 0.8\nTECHNIQUE: NONE\n"
FIRST = f"CLAIM 1: The file holds a table of values.\n{FIELDS}"


class TestAConfidenceOutOfAnotherNumber:
    @pytest.mark.parametrize(
        "value", ["1/10", "1 / 10", "1 of 10", "1 out of 10", "0.9 Of 10", "0.8/1.05"]
    )
    def test_it_is_unread_and_quoted(self, value: str) -> None:
        read = read_claim_blocks(
            f"CLAIM: The file holds a table.\nEVIDENCE: [ev_0001]\nCONFIDENCE: {value}\n"
        )

        assert read.claims == [] and read.confidence_unreadable == (value,)

    @pytest.mark.parametrize("value", ["0.8/1", "0.8/1.0", "0.8 of 1", "0.8 out of 1.0."])
    def test_a_share_of_one_is_on_this_scale(self, value: str) -> None:
        (claim,) = read_claim_blocks(
            f"CLAIM: The file holds a table.\nEVIDENCE: [ev_0001]\nCONFIDENCE: {value}\n"
        ).claims

        assert claim.confidence == 0.8

    @pytest.mark.parametrize("value", ["0.40 / 0.30", "0.4/0.3", "0.40 (code) / 0.30 (run)"])
    def test_a_second_confidence_after_a_slash_leaves_the_first_read(self, value: str) -> None:
        (claim,) = read_claim_blocks(
            f"CLAIM: The file holds a table.\nEVIDENCE: [ev_0001]\nCONFIDENCE: {value}\n"
        ).claims

        assert claim.confidence == 0.4

    @pytest.mark.parametrize("value", ["0.9 (of the two readings, the first)", "0.9 of course"])
    def test_words_after_the_number_leave_it_read(self, value: str) -> None:
        (claim,) = read_claim_blocks(
            f"CLAIM: The file holds a table.\nEVIDENCE: [ev_0001]\nCONFIDENCE: {value}\n"
        ).claims

        assert claim.confidence == 0.9


class TestAClaimUnderWordsThatAreNoHeading:
    @pytest.mark.parametrize("words", ["Claim 2:", "REVISED CLAIM 2:", "Finding B -"])
    @pytest.mark.parametrize("between", ["", "\n", "---\n"])
    def test_it_is_begun_and_not_read(self, words: str, between: str) -> None:
        text = f"{FIRST}{between}{words} The overlay holds a second file.\n{FIELDS}"

        assert count_claims_begun(text) == 2
        assert count_claims_begun_unread(text) == 1
        read = read_claim_blocks(text)
        assert read.begun == 2 and read.read == 1 and read.unread == 1

    def test_a_heading_already_counted_is_counted_once(self) -> None:
        text = f"{FIRST}CLAIM 2. The overlay holds a second file.\n{FIELDS}"

        assert count_claims_begun(text) == 2

    @pytest.mark.parametrize(
        "block",
        [
            "CLAIM 1: It holds a table.\nCONFIDENCE: 0.8\nTECHNIQUE: NONE\nEVIDENCE: [ev_1]\n",
            "CLAIM 1: The file holds a table.\nEVIDENCE:\n- [ev_0001] a\n- b\nCONFIDENCE: 0.8\n",
            f"{FIRST}A note on the reading.\nEVIDENCE: [ev_0002] also\n",
            f"{FIRST}EVIDENCE: [ev_0002]\nCONFIDENCE: 0.7\n",
            f"CLAIM 1: The file holds a table.\n---\n{FIELDS}",
        ],
    )
    def test_the_fields_of_one_block_begin_no_other_claim(self, block: str) -> None:
        assert count_claims_begun(block) == 1

    def test_many_lines_are_counted_in_linear_time(self) -> None:
        for piece in (f"words\n{FIELDS}", "EVIDENCE: a\n", " \t* CONFIDENCE \n", "---\n"):
            assert_scales(
                lambda n, piece=piece: FIRST + piece * n,  # type: ignore[misc]
                8_000,
                count_claims_begun_unread,
            )


class TestWhereEvidenceEnds:
    def _evidence(self, written: str) -> str:
        text = f"CLAIM: The file holds a table.\nCONFIDENCE: 0.8\nEVIDENCE: {written}"
        (claim,) = read_claim_blocks(text).claims
        return claim.evidence_ref

    def test_prose_in_a_paragraph_of_its_own_is_not_evidence(self) -> None:
        read = self._evidence("[ev_0001] strings\n\nIn sum, entry [ev_0009] says nothing.\n")

        assert "ev_0001" in read and "ev_0009" not in read and "In sum" not in read

    def test_a_list_goes_on_after_a_blank_line(self) -> None:
        read = self._evidence("[ev_0001] strings\n\n- [ev_0002] imports\n\n[ev_0003] sections\n")

        assert all(entry in read for entry in ("ev_0001", "ev_0002", "ev_0003"))

    def test_a_bare_id_or_a_table_goes_on_after_a_blank_line(self) -> None:
        read = self._evidence(
            "[ev_0001] strings\n\nev_0002 imports\n\n| ev_0003 | sections |\n\nproc:4 the process\n"
        )

        assert all(entry in read for entry in ("ev_0002", "ev_0003", "proc:4"))

    def test_a_blank_line_before_the_value_ends_nothing(self) -> None:
        assert "ev_0001" in self._evidence("\n\nThe strings in [ev_0001]\n")

    def test_many_blank_lines_are_read_in_linear_time(self) -> None:
        for piece in ("\n", " \n", "- a\n\n"):
            assert_scales(
                lambda n, piece=piece: (  # type: ignore[misc]
                    f"CLAIM: The file holds a table.\nCONFIDENCE: 0.8\nEVIDENCE: a{piece * n}"
                ),
                16_000,
                read_claim_blocks,
            )


def _claim(text: str, cites: str = "RAW DATA") -> ClaimEvidence:
    return ClaimEvidence(claim=text, evidence_ref=cites, confidence=0.9)


class TestThePlaceholderForMissingData:
    def _agent(self) -> StaticAnalyst:
        return StaticAnalyst(llm=MagicMock(), name="StaticAnalyst")

    @pytest.mark.parametrize(
        "text",
        [
            "Next, the loader decrypts its table and jumps to it.",
            "The configuration names three values:",
            'No registry data found in the overlay, yet "Qx7Camp" is written.',
            "Dynamic analysis cannot be completed because 0x401000 ends the process.",
            "No network data found, yet the sample holds one.example.net.",
            "No binary data was read from C:\\Users\\Public\\drop.bin.",
            "Static analysis could not confirm RC4 in the loader.",
        ],
    )
    def test_a_claim_that_says_something_of_the_sample_stays(self, text: str) -> None:
        claim = _claim(text)

        assert self._agent()._drop_meta_claims([claim]) == [claim]

    @pytest.mark.parametrize(
        "text",
        [
            "No static data available for sample loader.exe.",
            "Static analysis could not be performed because the file is empty.",
            "Static analysis could not be performed because the sample could not be loaded.",
            "Dynamic analysis could not be completed within 120 seconds due to a sandbox error.",
            "Dynamic analysis cannot be completed because the sample calls IsDebuggerPresent.",
        ],
    )
    def test_a_sentence_that_opens_so_and_names_nothing_is_a_placeholder(self, text: str) -> None:
        agent = self._agent()

        assert agent._drop_meta_claims([_claim(text)]) == []
        assert [row["claim"] for row in agent.drain_unparsed_answers()] == [text]

    def test_a_placeholder_that_cites_an_entry_states_what_the_entry_holds(self) -> None:
        claim = _claim("No static data was available for the sample.", "[ev_0001] identity")

        assert self._agent()._drop_meta_claims([claim]) == [claim]

    def test_a_placeholder_taken_out_is_on_the_record(self) -> None:
        agent = self._agent()

        assert agent._drop_meta_claims([_claim("No static data available for sample abc.")]) == []

        (row,) = agent.drain_unparsed_answers()
        assert row["agent"] == "StaticAnalyst"
        assert row["claim"] == "No static data available for sample abc."
        # A list of its own: no answer was left unread.
        metrics = validation_metrics(0, [], unparsed_answers=[row])
        assert "unparsed_answers" not in metrics
        assert [r["claim"] for r in metrics["placeholder_claims"]] == [row["claim"]]

    def test_an_answer_of_a_placeholder_claim_alone_is_on_the_record_too(self) -> None:
        agent = self._agent()

        isr = agent._text_to_isr("CLAIM: No static data available for sample abc.", 1)

        assert isr.claims == []
        (row,) = agent.drain_unparsed_answers()
        assert row["record"] == PLACEHOLDER_CLAIM_RECORD and row["round"] == "1"

    def test_a_claim_block_of_one_sentence_that_opens_as_a_step_is_read(self) -> None:
        text = f"CLAIM: Next, the loader decrypts its table\n{FIELDS}"

        isr = self._agent()._text_to_isr(text, 0)

        assert [c.claim for c in isr.claims] == ["Next, the loader decrypts its table"]
