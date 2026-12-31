"""An entry named on the line under a claim's TECHNIQUE line is the claim's evidence.

An analyst ends its block there with what it left off the EVIDENCE line: a line
of ids alone, or one that begins with the label of the entries cited for an absence. A
sentence that names an id may take the entry back or begin the next claim, and
is left out.

Every sentence and value here is made up for the test.
"""

from __future__ import annotations

import pytest

from malspark.agents.base_agent import read_claim_blocks
from malspark.analysis.stated_absence import stated_absences
from malspark.schemas.isr_models import ClaimEvidence
from tests.linear_cost import assert_scales

HEAD = "CLAIM 1: The file starts a helper.\nEVIDENCE: [ev_0002] strings\nCONFIDENCE: 0.8\n"
BLOCK = f"{HEAD}TECHNIQUE: T1055\n"
MISSING = "NOT IN: a Run value written by the sample [ev_0007]"


def _claim(text: str) -> ClaimEvidence:
    (claim,) = read_claim_blocks(text).claims
    return claim


class TestTheLineRightUnderIt:
    def test_an_absence_stated_there_is_the_claim_s(self) -> None:
        claim = _claim(f"{BLOCK}{MISSING}\n---\nCLAIM 2: Nothing more.\n")

        assert claim.evidence_ref == f"[ev_0002] strings\n{MISSING}"
        assert stated_absences(claim.evidence_ref) == {"ev_0007"}
        assert claim.technique_id == "T1055" and claim.technique_line is None

    @pytest.mark.parametrize(
        "line",
        ["[ev_0007]", "[ev_0007], [ev_0008]", "- ev_0007", "* `ev_0007`", "[proc:12]"],
    )
    def test_every_form_of_it_is_read_as_written(self, line: str) -> None:
        assert _claim(f"{BLOCK}  {line}\n").evidence_ref == f"[ev_0002] strings\n{line}"

    def test_so_are_the_lines_after_it(self) -> None:
        claim = _claim(f"{BLOCK}{MISSING}\n[ev_0009]\nScope: one run.\n[ev_0010]\n")

        assert claim.evidence_ref == f"[ev_0002] strings\n{MISSING}\n[ev_0009]"

    def test_it_is_the_evidence_of_a_claim_that_wrote_no_other(self) -> None:
        text = "CLAIM: The file starts a helper.\nCONFIDENCE: 0.8\nTECHNIQUE: NONE\n[ev_0007]\n"

        (claim,) = read_claim_blocks(text, require_evidence=True).claims
        assert claim.evidence_ref == "[ev_0007]"

    @pytest.mark.parametrize(
        "text",
        [
            "CLAIM: It runs.\nEVIDENCE: [ev_0002]\nTECHNIQUE: T1055\n[ev_0007]\nCONFIDENCE: 0.6\n",
            "CLAIM: It runs.\nTECHNIQUE: T1055\n[ev_0007]\nEVIDENCE: [ev_0002]\nCONFIDENCE: 0.6\n",
        ],
    )
    def test_the_claim_s_own_fields_may_follow_it(self, text: str) -> None:
        claim = _claim(text)

        assert claim.evidence_ref == "[ev_0002]\n[ev_0007]"
        assert claim.technique_id == "T1055" and claim.confidence == 0.6

    def test_evidence_that_already_runs_on_is_not_read_twice(self) -> None:
        field = "TECHNIQUE: T1055 EVIDENCE: [ev_0002]\n  [ev_0007]\n  [ev_0008]\n"
        claim = _claim(f"CLAIM: It runs.\nCONFIDENCE: 0.6\n{field}")

        assert claim.evidence_ref.count("ev_0007") == claim.evidence_ref.count("ev_0008") == 1

    def test_an_id_that_begins_like_one_of_the_evidence_is_kept(self) -> None:
        text = BLOCK.replace("[ev_0002] strings", "[proc:12]")

        assert _claim(f"{text}proc:1\n").evidence_ref == "[proc:12]\nproc:1"

    def test_the_line_ends_of_another_system_change_nothing(self) -> None:
        text = f"{BLOCK}{MISSING}\n".replace("\n", "\r\n")

        assert stated_absences(_claim(text).evidence_ref) == {"ev_0007"}


class TestWhatIsNotTheClaimS:
    @pytest.mark.parametrize(
        "after",
        [
            f"\n{MISSING}",
            "\nOpen questions:\n- Which process wrote it? [ev_0007]",
            "Scope: the strings alone.\n[ev_0007]",
            "DISSENT: the other reading rests on [ev_0007]",
            "WITHDRAW CLAIM 4: [ev_0007] shows another file",
            "**CLAIM 3.** It is settled by [ev_0007].",
            "SUMMARY: the file is a tool [ev_0007].",
            "Summary: the file is a tool [ev_0007].",
            "## Open questions [ev_0007]",
            "Withdrawn from my round-1 report: the link time [ev_0007].",
            "(Retracted from round 0: the link time [ev_0007])",
            "DISSENT — [ev_0007] shows another file",
            "I withdraw claim 4, which cited [ev_0007].",
            "| the link time | [ev_0007] |",
            "> Cite [ev_0007] on every line.",
            "NOT READ: [ev_0007]",
            "NOT IN: NONE",
            'NOT IN: <tool_call>{"name": "read", "arguments": {"id": "ev_0007"}}</tool_call>',
            "EVIDENCE: [ev_0002]; NOT IN: a Run value [ev_0007]",
            "WITHDRAW CLAIM 4: [ev_0003]; NOT IN: [ev_0007]",
            "SUMMARY: nothing is left; NOT IN: [ev_0007]",
            "[ev_0007] is withdrawn: another file",
            "- ev_0007: retracted",
            '<tool_call>{"name": "read", "arguments": {"id": "ev_0007"}}</tool_call>',
        ],
    )
    def test_it_is_left_as_it_was(self, after: str) -> None:
        claim = _claim(f"{BLOCK}{after}\n")

        assert claim.evidence_ref == "[ev_0002] strings" and claim.technique_id == "T1055"

    @pytest.mark.parametrize(
        "words",
        [
            "REVISED CLAIM 2: It ends it [ev_0007].\nEVIDENCE: [ev_0009]\nCONFIDENCE: 0.6\n",
            "REVISED CLAIM 2: It ends it [ev_0007].\n\nEVIDENCE: [ev_0009]\nCONFIDENCE: 0.6\n",
            "[ev_0007] shows that it ends it.\nEVIDENCE: [ev_0009]\nCONFIDENCE: 0.6\n",
            "Claim 2: It ends the helper [ev_0007].\nEvidence: [ev_0009]\nConfidence: 0.6\n",
        ],
    )
    def test_the_words_of_a_claim_begun_under_them_stay_counted_as_not_read(
        self, words: str
    ) -> None:
        read = read_claim_blocks(f"{BLOCK}{words}")

        assert (read.begun, read.unread) == (2, 1)
        assert [c.evidence_ref for c in read.claims] == ["[ev_0002] strings"]
        assert read.claims[0].technique_id == "T1055"

    def test_a_sentence_there_is_no_evidence_of_a_claim_that_wrote_none(self) -> None:
        text = "CLAIM: It runs.\nCONFIDENCE: 0.8\nTECHNIQUE: NONE\nWithdrawn: the time [ev_0007].\n"

        assert read_claim_blocks(text, require_evidence=True).claims == []


def test_the_cost_is_linear() -> None:
    assert_scales(lambda n: BLOCK + f"{MISSING}\n" * n, 500, read_claim_blocks)
    assert_scales(lambda n: BLOCK + f"[ev_0007]\n{'x: ' * 40}\n" * n, 500, read_claim_blocks)
