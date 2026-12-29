"""A rule's match and what an analyst wrote against it are read together.

The pack's line keeps the rule's name and its places. A sentence of a claim in
force is quoted under the pack for every later reader and for the report's
writers where the match itself is what it denies:

* the line itself says rules matched, and that a match is a lead;
* a place is the same with an image base the run knows added to it, and no other;
* a sentence about another thing, one that confirms the match or raises
  suspicion, or one that says the place was not read is not shown;
* a match another claim takes as true is told as disputed, with that claim;
* the block takes only room the pack leaves, a tenth at most, counts what it
  leaves out, and leaves the head of the prompt as it was.
"""

from __future__ import annotations

from typing import Any

import pytest
from langchain_core.messages import HumanMessage

from malspark.agents.base_agent import frame_messages
from malspark.agents.technique_facts import STANDING_FACTS_CHARS, _without_standing_facts
from malspark.core.declared_reading import FACTS_VERSION
from malspark.pipeline import nodes, triage_pack
from malspark.pipeline.rule_match_statements import (
    HEADING,
    PER_RULE,
    denials_by_rule,
    statements_block,
    statements_on,
)
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.linear_cost import assert_scales

BASE = 0x140000000
RULES = [
    {"rule": "encrypt with RC4 stream cipher", "addresses": ["0xd8f0", "0xe910"]},
    {"rule": "open remote shell", "addresses": ["0x31c00", "0x31c10"]},
    {"rule": "create pipe", "addresses": ["0x31c00"]},
    {"rule": "contain loop", "addresses": ["0x31c00", "0xd8f0"]},
    {"rule": "delete file", "addresses": ["0x8150"]},
    {"rule": "encrypt data using AES", "addresses": ["0xeb10"]},
    {"rule": "accept command line arguments", "addresses": ["0x5ba0"]},
]


def _on(*claims: str, **others: str) -> list[Any]:
    reports = _isr(*claims)
    for agent, claim in others.items():
        reports |= _isr(claim, agent=agent)
    return statements_on(RULES, reports, bases=(BASE,), engines=("rulescan",))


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


def _ledger(rules: list[dict[str, Any]]) -> list[LedgerEntry]:
    """The pack's answer of a code rule matcher whose rows are ``rules``."""
    facts = {
        "v": FACTS_VERSION,
        "kind": "capability_rules",
        "rows": "/capabilities/*",
        "places": {"addresses": "/addresses"},
        "values": {"rule": "/rule"},
        "display_name": "rulescan",
    }
    data = {"capabilities": rules}
    return [
        LedgerEntry(
            id="ev_0008", seq=8, agent="pipeline", tool="scan", structured=data, facts=facts
        )
    ]


def test_the_line_says_rules_matched_and_that_a_match_is_a_lead() -> None:
    row = {"rule": "open remote shell", "addresses": ["0x31c00"]}
    one = triage_pack._capa({"capabilities": [row]})
    assert one.startswith("1 rule matched (open remote shell @ 0x31c00)")
    assert one.endswith(triage_pack.A_MATCH_IS_A_LEAD)
    assert triage_pack._capa({"capabilities": [row, row]}).startswith("2 rules matched (")
    assert triage_pack._capa({"capabilities": []}) == "0 rules matched"


def test_a_denial_names_its_rule_by_the_place_with_or_without_the_image_base() -> None:
    (found,) = _on("The hit at FUN_14000d8f0 is not RC4. It updates a model.")
    assert found.sentence == "The hit at FUN_14000d8f0 is not RC4."
    assert found.rules == {"encrypt with RC4 stream cipher": ["0xd8f0"]}
    assert found.label == "reverser claim 1"
    # Written both ways it is one place.
    (found,) = _on("The hit at 0xd8f0 (0x14000d8f0) is not RC4.")
    assert found.rules == {"encrypt with RC4 stream cipher": ["0xd8f0"]}
    # No image base of this run: another place, whose last digits are the same.
    assert _on("The hit at 0x5000d8f0 is not RC4.") == []
    assert _on("The hit at 0x10d8f0 is not RC4.") == []


def test_a_denial_of_one_of_two_rules_at_a_place_names_that_one() -> None:
    (found,) = _on("The RC4 row at 0xd8f0 is not supported.")
    assert set(found.rules) == {"encrypt with RC4 stream cipher"}
    (found,) = _on('The rulescan "open remote shell" label at 0x31c00 is not supported.')
    assert found.rules == {"open remote shell": ["0x31c00"]}
    # Which of the rules at the place is meant is not said.
    assert _on("The row at 0x31c00 is not supported.") == []
    # One rule stands there alone.
    (found,) = _on("The row at 0xe910 is not supported.")
    assert found.rules == {"encrypt with RC4 stream cipher": ["0xe910"]}


@pytest.mark.parametrize(
    ("claim", "rule"),
    [
        ("The rulescan RC4 row at 0xd8f0 is not RC4.", "encrypt with RC4 stream cipher"),
        (
            "The rulescan RC4 label at RVA 0xd8f0 is not supported by the decompile.",
            "encrypt with RC4 stream cipher",
        ),
        (
            "The rulescan cipher row at 0xe910 is also not RC4: it is a match finder.",
            "encrypt with RC4 stream cipher",
        ),
        (
            'The rulescan "open remote shell" match at 0x31c00 is a wrapper and is not, by itself, '
            "a remote shell.",
            "open remote shell",
        ),
        ('"Open remote shell" is not supported by the code.', "open remote shell"),
        (
            "The RC4 hit at 0xd8f0 is a false match: it reads a table.",
            "encrypt with RC4 stream cipher",
        ),
        ("The RC4 hit at 0xd8f0 is a table reader, not RC4.", "encrypt with RC4 stream cipher"),
        (
            'The code starts a process, and rulescan\'s "open remote shell" label (T1059) is not '
            "supported by what I read.",
            "open remote shell",
        ),
        (
            'rulescan\'s "accept command line arguments" row at 0x5ba0 is argument parsing, not '
            "command execution.",
            "accept command line arguments",
        ),
        ('The "open remote shell" rows do not show a remote shell.', "open remote shell"),
    ],
)
def test_a_sentence_whose_subject_is_the_match_is_shown(claim: str, rule: str) -> None:
    (found,) = _on(claim)
    assert set(found.rules) == {rule}


@pytest.mark.parametrize(
    "claim",
    [
        "The hit at 0xd8f0 is a stream cipher.",
        "The routine at 0x5000 is not a cipher.",
        "The file is not packed.",
        # The place was not looked at, or the sentence denies another thing there.
        "The RC4 hit at 0xd8f0 was not read.",
        "FUN_0000d8f0 takes no argument.",
        # It raises suspicion.
        "The RC4 matches (0xd8f0, 0xe910) are not explained by the installer and need a look.",
        "The RC4 match at 0xd8f0 is not part of the bundled library.",
        "The RC4 match at 0xd8f0 is not shown to be benign.",
        # A word of the rule's name in a sentence about something else.
        'In FUN_00031c00, the call to "tool" takes four arguments, not five, from inside a loop.',
        'It deletes a file with FUN_00008150 ("cannot delete the file" when the flag is set).',
        "Main (0x5ba0) branches on the command code, using if-chains, not a table.",
        # It confirms the match.
        'So it is "not shown", not "absent": the AES routine at 0xeb10 stands as stated.',
        "The RC4 match at 0xd8f0 is not a false match.",
        "The RC4 match at 0xd8f0 is not in doubt.",
        "The RC4 match at 0xd8f0 is RC4, not AES.",
        "The RC4 match at 0xd8f0 is not the only sign of RC4.",
        "The RC4 match at 0xd8f0 is not supported by the strings, but the code confirms it.",
        # Another match, another tool's, another claim's, or a condition.
        "The AES match at 0xeb10 is not RC4.",
        "The other scanner's RC4 row at 0xd8f0 is not supported.",
        "The claim that the RC4 row at 0xd8f0 is false is itself wrong.",
        "If the file is packed, the RC4 row at 0xd8f0 is not supported.",
        "Is the RC4 row at 0xd8f0 false?",
        # The match stands; what it was taken as evidence of is another matter.
        'The rulescan "create pipe" rows are not evidence of injection.',
        "The RC4 match at 0xd8f0 is unresolved.",
    ],
)
def test_any_other_sentence_is_not_shown(claim: str) -> None:
    assert _on(claim) == []
    assert statements_block(RULES, _isr(claim), bases=(BASE,), engines=("rulescan",)) == ""


@pytest.mark.parametrize(
    "other",
    [
        "FUN_0000d8f0 is an RC4 key schedule.",
        "The rulescan RC4 hit at 0xd8f0 is confirmed.",
        "The routine at 0xd8f0 is an RC4 key schedule, not a table update.",
        "The strings hold no key, but FUN_14000d8f0 is an RC4 key schedule.",
        "The RC4 match at 0xd8f0 is not a false match.",
        'The sample encrypts its files with RC4 (rulescan "encrypt with RC4 stream cipher").',
        "The technique this claim asserts is taken from rulescan's RC4 tags at 0xd8f0.",
    ],
)
def test_a_match_another_claim_takes_as_true_is_told_as_disputed(other: str) -> None:
    denial = "The RC4 row at 0xd8f0 is not RC4."
    (found,) = [s for s in _on(denial, static=other) if s.label == "reverser claim 1"]
    assert found.disputed_by == [("static claim 1", other)]
    said = statements_block(RULES, _isr(denial) | _isr(other, agent="static"), bases=(BASE,))
    line = next(line for line in said.split("\n") if "reverser claim 1 wrote" in line)
    assert "; disputed: static claim 1 wrote " in line
    # The same analyst's other claim counts too.
    (found, *_) = _on(denial, other)
    assert found.disputed_by == [("reverser claim 2", other)]


@pytest.mark.parametrize(
    "other",
    [
        'rulescan reports "encrypt with RC4 stream cipher" at 0xd8f0.',
        "rulescan reports AES encrypt/decrypt and an RC4 stream/block match at 0xd8f0.",
        "The rulescan RC4 row at 0xd8f0 is a model update.",
        "The RC4 row at 0xd8f0 is unresolved.",
        "The file does not settle: (a) which build it is; (b) what the RC4 code at 0xd8f0 runs.",
        # Another place of the same rule.
        "FUN_0000e910 is an RC4 key schedule.",
        "FUN_0000d8f0 has nine callers.",
    ],
)
def test_a_claim_that_takes_no_side_disputes_nothing(other: str) -> None:
    (found,) = _on("The RC4 row at 0xd8f0 is not RC4.", static=other)
    assert found.disputed_by == []


def test_the_block_quotes_the_sentence_with_who_wrote_it() -> None:
    said = statements_block(RULES, _isr("The shell hit at 0x31c00 is not a shell."))
    head, line = said.split("\n")
    assert head == HEADING
    assert line.startswith("- on ") and "open remote shell" in line and "@ 0x31c00" in line
    assert "reverser claim 1 wrote" in line and "The shell hit at 0x31c00 is not a shell." in line
    assert "disputed" not in line


def test_what_is_left_out_is_counted() -> None:
    every = _isr(
        *(f"Reading {n}: the shell hit at 0x31c00 is not a shell." for n in range(PER_RULE + 2))
    )
    said = statements_block(RULES, every)
    assert said.count("\n- on ") == PER_RULE
    assert said.endswith("(2 more such sentences not shown)")
    for room in range(0, 700, 7):
        held = statements_block(RULES, every, room)
        assert len(held) <= room
        shown = held.count("\n- on ")
        assert not held or held.endswith(
            f"({PER_RULE + 2 - shown} {'more ' if shown else ''}such sentences not shown)"
        )


def _state(*claims: str) -> Any:
    return {"evidence_ledger": _ledger(RULES), "isr_reports": _isr(*claims) if claims else {}}


DENIAL = "The shell hit at 0x31c00 is not a shell."


@pytest.mark.parametrize("for_reporter", [False, True])
def test_the_block_takes_only_room_the_pack_leaves(
    monkeypatch: pytest.MonkeyPatch, for_reporter: bool
) -> None:
    pack = "PACK"
    rooms: list[int] = []

    listed = 0

    def beside(*args: Any, **more: Any) -> tuple[str, int]:
        rooms.append(args[3])
        return pack, listed

    monkeypatch.setattr(nodes, "_pack_and_beside", beside)
    monkeypatch.setattr(nodes, "upstream_chars", lambda *_, **__: 6000)

    def said(state: Any) -> str:
        return nodes.pack_text(state, None, for_reporter=for_reporter)  # type: ignore[arg-type]

    denied = _state(*(f"Reading {n}: {DENIAL.lower()}" for n in range(9)))
    assert said(denied).startswith(f"PACK\n{HEADING}\n- on ")
    assert len(said(denied)) <= len(pack) + 1 + 600
    assert said(denied).endswith(" more such sentences not shown)")
    assert said(_state()) == pack
    # A pack that fills its bound keeps every line of it.
    pack = "P" * 5900
    assert said(denied) == pack
    # The function index's lines stand beside the bound, and take none of the block's room.
    listed = 5000
    assert said(denied).startswith(f"{pack}\n{HEADING}\n- on ")
    assert set(rooms) == {6000}


def test_the_head_of_the_first_turn_is_the_same_whatever_the_claims_deny() -> None:
    pack = "PACK\n[ev_0001] identity: pe"

    def framed(facts: str) -> tuple[str, Any]:
        (turn,) = frame_messages([HumanMessage(content="Analyse it.")], facts_block=facts)
        size = turn.response_metadata[STANDING_FACTS_CHARS]
        return str(turn.content)[:size], turn

    head, _ = framed(pack)
    block = statements_block(RULES, _isr(DENIAL.replace("hit", "hit (T1059)")))
    assert "T1059" in block
    later, turn = framed(f"{pack}\n{block}")
    assert head == later == pack
    # The quoted sentences are data: the ids in them ask for no catalogue facts.
    assert "T1059" not in _without_standing_facts(turn, str(turn.content))


def test_the_statements_are_read_in_linear_time() -> None:
    assert_scales(
        lambda size: _isr(
            "".join(f"Reading {n}: the shell hit at 0x31c00 is not a shell. " for n in range(size))
        ),
        1_000,
        lambda isr: statements_on(RULES, isr),
    )


@pytest.mark.parametrize(
    "piece", ["also ", "(", '"', "“", "~ , ", "rule ", "0x31c00, ", "is x and ", "the "]
)
def test_one_long_sentence_is_read_in_linear_time(piece: str) -> None:
    assert_scales(
        lambda size: _isr(f"The shell hit at 0x31c00 is {piece * size} not a shell."),
        12_000,
        lambda isr: statements_on(RULES, isr),
    )


@pytest.mark.parametrize(
    "said",
    [
        "The shell hit at 0x31c00 {} is not a shell.",
        "The shell hit at 0x31c00 is not a shell. The code at {} opens a shell.",
    ],
)
def test_a_list_of_matched_places_is_read_in_linear_time(said: str) -> None:
    places = [f"0x{0x40000 + 16 * n:x}" for n in range(4_000)]
    rules = [
        *RULES,
        *({"rule": f"shell loop {n}", "addresses": places[n::40]} for n in range(40)),
    ]
    assert_scales(
        lambda size: _isr(said.format(" ".join(places[:size]))),
        500,
        lambda isr: statements_on(rules, isr),
    )


def test_a_row_is_given_the_claims_that_deny_its_match() -> None:
    ledger = _ledger(RULES)
    reports = _isr(DENIAL, "It reads a file.", DENIAL.replace("hit", "match"))
    assert denials_by_rule(ledger, reports) == {
        "open remote shell": "reverser claim 1 (at 0x31c00), reverser claim 3 (at 0x31c00)"
    }
    reports |= _isr("The code at 0x31c00 opens a remote shell.", agent="static")
    assert denials_by_rule([{"no": "entry"}, *ledger], reports) == {
        "open remote shell": "reverser claim 1 (at 0x31c00), reverser claim 3 (at 0x31c00)"
        " (disputed)"
    }
    assert denials_by_rule(ledger, {}) == denials_by_rule([], reports) == {}


def test_a_row_names_the_places_a_claim_speaks_of_where_the_rule_has_others() -> None:
    places = [f"0x{n}000" for n in range(1, 8)]
    rules = [{"rule": "encode data using XOR", "addresses": places}]

    def _said(*claims: str) -> str:
        return denials_by_rule(_ledger(rules), _isr(*claims))["encode data using XOR"]

    one = "The XOR match at 0x1000 is not an encoder."
    assert _said(one) == "reverser claim 1 (at 0x1000)"
    assert _said(f"{one} The XOR match at 0x3000 is not an encoder.") == (
        "reverser claim 1 (at 0x1000, 0x3000)"
    )
    six = f"The XOR matches at {', '.join(places[:6])} are not encoders."
    assert _said(six) == "reverser claim 1 (at 0x1000, 0x2000, 0x3000, 0x4000 and 2 more)"
    # The whole rule: every place of it, or none named.
    assert _said(six.replace(places[5], f"{places[5]}, {places[6]}")) == "reverser claim 1"
    whole = '"Encode data using XOR" is not supported by the code.'
    assert _said(f"{one} {whole}") == _said(f"{whole} {one}") == "reverser claim 1"


@pytest.mark.parametrize(
    ("said", "places"),
    [
        ("is not an encoder at 0x1000.", "0x1000"),
        ("is not an encoder at 0x1000, 0x2000 or in the loop at 0x3000.", "0x1000, 0x2000, 0x3000"),
        ("is not an encoder at 0x1000 and not at 0x3000.", "0x1000, 0x3000"),
        ("is not supported by the code (at 0x140002000).", "0x2000"),
        ("is not an encoder at 0x1000, the one at 0x2000 is.", "0x1000"),
        ("is not an encoder at 0x1000; the routine at 0x2000 adds two values.", "0x1000"),
        ("is not an encoder at 0x1000 and is one at 0x2000.", "0x1000"),
        # A place the next words speak of is not one the denial names.
        ("is not an encoder at 0x1000 and 0x2000 is the real encoder.", "0x1000"),
        ("is not an encoder at 0x1000, and at 0x2000 the code is an encoder.", "0x1000"),
        ("is not an encoder at 0x1000 (0x2000 is).", "0x1000"),
        ("is not an encoder at 0x1000 - the routine at 0x2000 is one.", "0x1000"),
        ("is not an encoder at both 0x1000 and 0x2000.", "0x1000, 0x2000"),
        ("is not an encoder at 0x1000 and 0x2000 - the loop adds.", "0x1000, 0x2000"),
        ("is not an encoder in function 0x1000.", "0x1000"),
        ("is not an encoder at the routine 0x1000.", "0x1000"),
        ("is not an encoder at 0x1000 [ev_0040] and 0x2000 [ev_0041].", "0x1000, 0x2000"),
        # No place of the rule's, or one the denial does not stand at.
        ("is not an encoder at 0x9000.", ""),
        ("is not an encoder outside 0x1000.", ""),
        ("is not an encoder, as the routine at 0x1000 shows.", ""),
        ("is not an encoder at 0x1000, 0x2000, 0x3000 and 0x4000.", ""),
    ],
)
def test_a_place_named_after_the_denial_is_the_one_it_speaks_of(
    said: str, places: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    rules = [
        {"rule": "encode data using XOR", "addresses": ["0x1000", "0x2000", "0x3000", "0x4000"]},
        {"rule": "contain loop", "addresses": ["0x9000"]},
    ]
    monkeypatch.setattr("malspark.pipeline.validation.image_bases_in", lambda entries: (BASE,))
    denied = denials_by_rule(_ledger(rules), _isr(f'The "encode data using XOR" match {said}'))
    assert denied == {
        "encode data using XOR": "reverser claim 1" + (f" (at {places})" if places else "")
    }


def test_a_match_denied_at_one_place_is_not_disputed_at_another() -> None:
    denied = 'The "encrypt with RC4 stream cipher" match is not a cipher at 0xd8f0.'
    there = "The code at {} is the RC4 stream cipher."
    assert not _on(denied, static=there.format("0xe910"))[0].disputed_by
    assert _on(denied, static=there.format("0xd8f0"))[0].disputed_by


@pytest.mark.parametrize("unit", [",a", ", 0x31c00", " at", " and"])
def test_the_places_after_a_denial_are_read_in_linear_time(unit: str) -> None:
    denied = 'The "open remote shell" match is not a shell at 0x31c00'
    assert_scales(lambda n: _isr(denied + unit * n), 2_000, lambda isr: statements_on(RULES, isr))
