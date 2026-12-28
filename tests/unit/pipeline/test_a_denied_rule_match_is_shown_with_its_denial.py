"""A rule's match and what an analyst found in the code at its place are read together.

The pack's line keeps the rule's name and its places. Where a claim in force
denies something of that rule, or of a place it matched at, the sentence is
quoted under the pack for every later reader and for the report's writers:

* the line itself says rules matched, and that a match is a lead;
* a place is the same with an image base added to it;
* a sentence that denies nothing, or names no matched place or rule, is not shown;
* what is left out for room is counted, and no claim leaves the pack as it was.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline import nodes, triage_pack
from malspark.pipeline.rule_match_statements import (
    HEADING,
    PER_RULE,
    statements_block,
    statements_on,
)
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.linear_cost import assert_scales

RULES = [
    {"rule": "encrypt with a stream cipher", "addresses": ["0xd8f0", "0xe910"]},
    {"rule": "open remote shell", "addresses": ["0x31c00"]},
    {"rule": "contain loop", "addresses": []},
]


def _isr(*claims: str, agent: str = "reverser") -> dict[str, Any]:
    return {
        agent: AgentISR(
            agent_id=agent,
            domain="code",
            claims=[
                ClaimEvidence(claim=text, evidence_ref="[ev_0040]", confidence=0.8)
                for text in claims
            ],
        )
    }


def test_the_line_says_rules_matched_and_that_a_match_is_a_lead() -> None:
    row = {"rule": "open remote shell", "addresses": ["0x31c00"]}
    one = triage_pack._capa({"capabilities": [row]})
    assert one.startswith("1 rule matched (open remote shell @ 0x31c00)")
    assert one.endswith(triage_pack.A_MATCH_IS_A_LEAD)
    assert triage_pack._capa({"capabilities": [row, row]}).startswith("2 rules matched (")
    assert triage_pack._capa({"capabilities": []}) == "0 rules matched"


def test_a_denial_names_its_rule_by_the_place_with_or_without_the_image_base() -> None:
    claim = "The hit at FUN_1400d8f0 is not a cipher. It updates a model."
    (found,) = statements_on(RULES, _isr(claim))
    assert found.sentence == "The hit at FUN_1400d8f0 is not a cipher."
    assert found.rules == {"encrypt with a stream cipher": ["0xd8f0"]}
    assert found.label == "reverser claim 1"


def test_a_denial_of_one_of_two_rules_at_a_place_names_that_one() -> None:
    rules = [*RULES, {"rule": "contain loop", "addresses": ["0xd8f0"]}]
    (found,) = statements_on(rules, _isr("The routine at 0xd8f0 is not a stream cipher."))
    assert set(found.rules) == {"encrypt with a stream cipher"}
    (found,) = statements_on(rules, _isr("The row at 0xd8f0 is not supported."))
    assert set(found.rules) == {"encrypt with a stream cipher", "contain loop"}


def test_a_denial_names_its_rule_by_name() -> None:
    (found,) = statements_on(RULES, _isr('"Open remote shell" is not supported by the code.'))
    assert found.rules == {"open remote shell": []}


@pytest.mark.parametrize(
    "claim",
    [
        "The hit at 0xd8f0 is a stream cipher.",
        "The routine at 0x5000 is not a cipher.",
        "The file is not packed.",
        # The place was not looked at, or the sentence denies another thing there.
        "The hit at 0xd8f0 was not read.",
        "FUN_0040d8f0 takes no argument.",
        # Another place whose last digits are the same.
        "The hit at 0x5d8f0 is not a cipher.",
    ],
)
def test_any_other_sentence_is_not_shown(claim: str) -> None:
    assert statements_on(RULES, _isr(claim)) == []
    assert statements_block(RULES, _isr(claim), 0) == ""


def test_the_block_quotes_the_sentence_with_who_wrote_it() -> None:
    said = statements_block(RULES, _isr("The hit at 0x31c00 is not a shell."), 0)
    head, line = said.split("\n")
    assert head == HEADING
    assert line.startswith("- on ") and "open remote shell" in line and "@ 0x31c00" in line
    assert "reverser claim 1 wrote" in line and "The hit at 0x31c00 is not a shell." in line


def test_what_is_left_out_is_counted() -> None:
    every = _isr(*(f"Reading {n}: the hit at 0x31c00 is not a shell." for n in range(PER_RULE + 2)))
    said = statements_block(RULES, every, 0)
    assert said.count("\n- on ") == PER_RULE
    assert said.endswith("(2 more such sentences not shown)")
    assert len(statements_block(RULES, every, 420)) <= 420


def test_every_reader_s_pack_holds_it_and_a_run_with_no_denial_reads_as_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rooms: list[int] = []

    def beside(*args: Any, **more: Any) -> str:
        rooms.append(args[3])
        return "PACK"

    monkeypatch.setattr(nodes, "_pack_and_beside", beside)
    monkeypatch.setattr(nodes, "upstream_chars", lambda *_, **__: 4000)
    monkeypatch.setattr(triage_pack, "_rule_rows", lambda _: RULES)
    state: Any = {"evidence_ledger": [], "isr_reports": _isr("The hit at 0x31c00 is not a shell.")}
    for for_reporter in (False, True):
        said = nodes.pack_text(state, None, for_reporter=for_reporter)  # type: ignore[arg-type]
        assert said.startswith(f"PACK\n{HEADING}\n- on ")
        assert rooms[-1] + len(said) - len("PACK") == 4000
    state["isr_reports"] = {}
    assert nodes.pack_text(state, None) == "PACK"  # type: ignore[arg-type]
    assert rooms[-1] == 4000


def test_the_statements_are_read_in_linear_time() -> None:
    assert_scales(
        lambda size: _isr(
            "".join(f"Reading {n}: the hit at 0x31c00 is not a shell. " for n in range(size))
        ),
        1_000,
        lambda isr: statements_on(RULES, isr),
    )
